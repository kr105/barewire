//! UDP send and receive queues and the buffers they share

use alloc::collections::TryReserveError;
use alloc::vec::Vec;
use core::net::{Ipv4Addr, SocketAddrV4};

use hashbrown::HashMap;

use crate::routes::Ipv4Route;
use crate::{InterfaceId, Seed};

/// A complete UDP datagram with the endpoints selected for this packet
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpDatagram<'a> {
    /// The interface used for this datagram. For [`udp_recv`](crate::Stack::udp_recv)
    /// this is the interface it arrived on
    pub interface: InterfaceId,
    /// The sender, with port zero if it was omitted (RFC 768)
    pub source: SocketAddrV4,
    /// The actual destination, even on a wildcard socket (RFC 1122, section 4.1.3.5)
    pub destination: SocketAddrV4,
    /// The complete payload, which may be empty
    pub payload: &'a [u8],
}

/// Why a datagram could not be queued
pub(super) enum QueueError {
    Full,
    OutOfMemory,
}

/// One direction of a socket, indexed into the stack's shared slots
pub(super) struct Queue {
    first: Option<usize>,
    last: Option<usize>,
    len: usize,
    pub(super) limit: usize,
}

/// Both directions draw slots from the same free list
pub(super) struct Buffers {
    slots: Vec<Slot>,
    free: Option<usize>,
    /// Sends in order per link and next hop, across all sockets
    by_hop: HashMap<(InterfaceId, Ipv4Addr), Sends, Seed>,
}

struct Sends {
    first: usize,
    last: usize,
}

struct Slot {
    interface: InterfaceId,
    /// The second list links sends to the same hop across sockets
    send: Option<SendLinks>,
    source: SocketAddrV4,
    destination: SocketAddrV4,
    payload: Vec<u8>,
    next: Option<usize>,
}

struct SendLinks {
    /// Direct sends use the destination itself as the next hop
    gateway: Option<Ipv4Addr>,
    previous_in_socket: Option<usize>,
    previous_at_hop: Option<usize>,
    next_at_hop: Option<usize>,
}

impl Buffers {
    pub(super) const fn new(seed: Seed) -> Self {
        Self {
            slots: Vec::new(),
            free: None,
            by_hop: HashMap::with_hasher(seed),
        }
    }

    /// Stores the datagram and returns its slot, leaving the free list
    /// intact if the payload does not fit and its buffer cannot grow
    fn store(&mut self, datagram: UdpDatagram<'_>) -> Result<usize, TryReserveError> {
        let mut slot = Slot {
            interface: datagram.interface,
            send: None,
            source: datagram.source,
            destination: datagram.destination,
            payload: Vec::new(),
            next: None,
        };
        if let Some(index) = self.free {
            let free = &mut self.slots[index];
            copy_payload(&mut free.payload, datagram.payload)?;
            slot.payload = core::mem::take(&mut free.payload);
            self.free = free.next;
            *free = slot;
            Ok(index)
        } else {
            self.slots.try_reserve(1)?;
            copy_payload(&mut slot.payload, datagram.payload)?;
            let index = self.slots.len();
            self.slots.push(slot);
            Ok(index)
        }
    }

    /// Stores a send and indexes it by next hop before starting ARP
    fn store_send(&mut self, datagram: UdpDatagram<'_>, hop: Ipv4Addr) -> Result<usize, QueueError> {
        let key = (datagram.interface, hop);
        let last = self.by_hop.get(&key).map(|sends| sends.last);
        if last.is_none() {
            self.by_hop.try_reserve(1).map_err(|_| QueueError::OutOfMemory)?;
        }
        let index = self.store(datagram).map_err(|_| QueueError::OutOfMemory)?;
        self.slots[index].send = Some(SendLinks {
            gateway: (hop != *datagram.destination.ip()).then_some(hop),
            previous_in_socket: None,
            previous_at_hop: last,
            next_at_hop: None,
        });
        if let Some(links) = last.and_then(|i| self.slots[i].send.as_mut()) {
            links.next_at_hop = Some(index);
        }
        if let Some(sends) = self.by_hop.get_mut(&key) {
            sends.last = index;
        } else {
            self.by_hop.insert(
                key,
                Sends {
                    first: index,
                    last: index,
                },
            );
        }
        Ok(index)
    }

    /// Finds the first send for a hop, along with its local endpoint
    pub(super) fn first_send(&self, id: InterfaceId, ip: Ipv4Addr) -> Option<(usize, SocketAddrV4)> {
        let index = self.by_hop.get(&(id, ip))?.first;
        Some((index, self.slots[index].source))
    }

    /// Borrows a slot's contents until the next operation can reuse it
    fn datagram(&self, index: usize) -> UdpDatagram<'_> {
        let slot = &self.slots[index];
        UdpDatagram {
            interface: slot.interface,
            source: slot.source,
            destination: slot.destination,
            payload: &slot.payload,
        }
    }

    /// Frees a slot and reports whether it was the last send for its hop
    pub(super) fn release(&mut self, index: usize) -> bool {
        let slot = &mut self.slots[index];
        slot.next = self.free.replace(index);
        let Some(send) = slot.send.take() else {
            return false;
        };
        let key = (slot.interface, send.gateway.unwrap_or(*slot.destination.ip()));
        let next = send.next_at_hop;
        let previous = send.previous_at_hop;
        if previous.is_none() && next.is_none() {
            self.by_hop.remove(&key);
            return true;
        }
        if let Some(links) = previous.and_then(|i| self.slots[i].send.as_mut()) {
            links.next_at_hop = next;
        } else if let (Some(sends), Some(next)) = (self.by_hop.get_mut(&key), next) {
            sends.first = next;
        }
        if let Some(links) = next.and_then(|i| self.slots[i].send.as_mut()) {
            links.previous_at_hop = previous;
        } else if let (Some(sends), Some(previous)) = (self.by_hop.get_mut(&key), previous) {
            sends.last = previous;
        }
        false
    }
}

fn copy_payload(buffer: &mut Vec<u8>, payload: &[u8]) -> Result<(), TryReserveError> {
    buffer.clear();
    buffer.try_reserve(payload.len())?;
    buffer.extend_from_slice(payload);
    Ok(())
}

impl Queue {
    pub(super) const fn new() -> Self {
        Self {
            first: None,
            last: None,
            len: 0,
            limit: 32,
        }
    }

    /// Appends a received datagram after storing its whole payload
    pub(super) fn receive(&mut self, buffers: &mut Buffers, datagram: UdpDatagram<'_>) -> Result<(), QueueError> {
        if self.len >= self.limit {
            return Err(QueueError::Full);
        }
        let index = buffers.store(datagram).map_err(|_| QueueError::OutOfMemory)?;
        self.append(buffers, index);
        Ok(())
    }

    /// Reserves a send without making it visible in the socket queue
    pub(super) fn prepare_send(
        &self,
        buffers: &mut Buffers,
        datagram: UdpDatagram<'_>,
        next_hop: Ipv4Addr,
    ) -> Result<usize, QueueError> {
        if self.len >= self.limit {
            return Err(QueueError::Full);
        }
        buffers.store_send(datagram, next_hop)
    }

    /// Links a prepared slot at the tail without allocating
    pub(super) fn append(&mut self, buffers: &mut Buffers, index: usize) {
        if let Some(send) = &mut buffers.slots[index].send {
            send.previous_in_socket = self.last;
        }
        if let Some(last) = self.last {
            buffers.slots[last].next = Some(index);
        } else {
            self.first = Some(index);
        }
        self.last = Some(index);
        self.len += 1;
    }

    /// Unlinks a datagram and reports whether it was the last send for its hop
    fn remove(&mut self, buffers: &mut Buffers, index: usize) -> bool {
        let slot = &buffers.slots[index];
        let previous = slot.send.as_ref().and_then(|send| send.previous_in_socket);
        let next = slot.next;
        if let Some(previous) = previous {
            buffers.slots[previous].next = next;
        } else {
            self.first = next;
        }
        if let Some(next) = next {
            if let Some(send) = &mut buffers.slots[next].send {
                send.previous_in_socket = previous;
            }
        } else {
            self.last = previous;
        }
        self.len -= 1;
        buffers.release(index)
    }

    /// Releases matching sends, reporting each route and whether the
    /// last send for its next hop was removed
    pub(super) fn discard_sends(
        &mut self,
        buffers: &mut Buffers,
        mut discard: impl FnMut(Ipv4Route, Ipv4Addr) -> bool,
        mut discarded: impl FnMut(Ipv4Route, bool),
    ) {
        let mut current = self.first;
        while let Some(index) = current {
            let slot = &buffers.slots[index];
            current = slot.next;
            let destination = *slot.destination.ip();
            let route = Ipv4Route {
                interface: slot.interface,
                source: *slot.source.ip(),
                next_hop: slot.send.as_ref().and_then(|s| s.gateway).unwrap_or(destination),
            };
            if discard(route, destination) {
                let last = self.remove(buffers, index);
                discarded(route, last);
            }
        }
    }

    /// Lends the selected datagram until its slot can be reused and reports
    /// whether this was the last send for its hop
    pub(super) fn take<'a>(&mut self, buffers: &'a mut Buffers, index: usize) -> (UdpDatagram<'a>, bool) {
        let last = self.remove(buffers, index);
        (buffers.datagram(index), last)
    }

    /// Takes the oldest received datagram
    pub(super) fn pop<'a>(&mut self, buffers: &'a mut Buffers) -> Option<UdpDatagram<'a>> {
        let index = self.first?;
        let (datagram, _) = self.take(buffers, index);
        Some(datagram)
    }

    /// Returns all received datagrams to the free list on close
    pub(super) fn clear_received(&mut self, buffers: &mut Buffers) {
        if let Some(last) = self.last.take() {
            buffers.slots[last].next = buffers.free;
            buffers.free = self.first.take();
            self.len = 0;
        }
    }
}
