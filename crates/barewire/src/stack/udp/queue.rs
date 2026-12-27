//! UDP send and receive queues and the buffers they share

use alloc::collections::TryReserveError;
use alloc::vec::Vec;
use core::net::{Ipv4Addr, SocketAddrV4};

use hashbrown::HashMap;

use crate::routes::Ipv4Route;
use crate::{InterfaceId, Seed};

mod turns;
use turns::{Ready, Turns};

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
    SharedFull,
    OutOfMemory,
}

/// The two independent costs of a queue, including empty datagrams
#[derive(Clone, Copy)]
pub(super) struct Size {
    pub(super) datagrams: usize,
    pub(super) bytes: usize,
}

impl Size {
    const ZERO: Self = Self { datagrams: 0, bytes: 0 };

    fn remaining(self, used: Self) -> Option<usize> {
        if used.datagrams >= self.datagrams {
            return None;
        }
        self.bytes.checked_sub(used.bytes)
    }

    fn add(&mut self, bytes: usize) {
        self.datagrams += 1;
        self.bytes += bytes;
    }

    fn remove(&mut self, bytes: usize) {
        self.datagrams -= 1;
        self.bytes -= bytes;
    }
}

/// One direction of a socket, indexed into the stack's shared slots
pub(super) struct Queue {
    first: Option<usize>,
    last: Option<usize>,
    used: Size,
    pub(super) limit: Size,
}

/// Both directions reuse slots and payload buffers from the same pool
pub(super) struct Buffers {
    slots: Vec<Slot>,
    /// Separate lists let pressure evict a cached allocation in one step
    cached: Option<usize>,
    empty: Option<usize>,
    /// Live slots with spare payload capacity, in no particular order
    oversized: Vec<usize>,
    used: Size,
    limit: Size,
    /// Payload capacity retained by both live and reusable slots
    reserved: usize,
    /// Sends in order per link and next hop, across all sockets
    by_hop: HashMap<(InterfaceId, Ipv4Addr), Sends, Seed>,
    turns: Vec<Turns>,
}

struct Sends {
    first: usize,
    last: usize,
}

struct Slot {
    interface: InterfaceId,
    /// Sends also belong to a next hop and, once resolved, a ready socket
    send: Option<SendLinks>,
    source: SocketAddrV4,
    destination: SocketAddrV4,
    payload: Vec<u8>,
    oversized_index: Option<usize>,
    next: Option<usize>,
}

struct SendLinks {
    /// Direct sends use the destination itself as the next hop
    gateway: Option<Ipv4Addr>,
    wildcard: bool,
    ready: Option<Ready>,
    previous_in_socket: Option<usize>,
    previous_at_hop: Option<usize>,
    next_at_hop: Option<usize>,
}

impl SendLinks {
    /// Recovers the binding even when the route selected a concrete source
    fn binding(&self, mut source: SocketAddrV4) -> SocketAddrV4 {
        if self.wildcard {
            source.set_ip(Ipv4Addr::UNSPECIFIED);
        }
        source
    }
}

impl Buffers {
    pub(super) const fn new(seed: Seed) -> Self {
        Self {
            slots: Vec::new(),
            cached: None,
            empty: None,
            oversized: Vec::new(),
            used: Size::ZERO,
            limit: Size {
                datagrams: 16_384,
                bytes: 16 * 1024 * 1024,
            },
            reserved: 0,
            by_hop: HashMap::with_hasher(seed),
            turns: Vec::new(),
        }
    }

    pub(super) fn set_limits(&mut self, limit: Size) {
        self.limit = limit;
        self.trim_cache();
    }

    pub(super) fn remaining(&self) -> Option<usize> {
        self.limit.remaining(self.used)
    }

    /// Returns unused allocations above the budget, including buffers
    /// released after the limit was lowered
    pub(super) fn trim_cache(&mut self) {
        self.evict_until(self.limit.bytes);
    }

    fn evict_until(&mut self, budget: usize) {
        while self.reserved > budget {
            let Some(index) = self.cached else { break };
            let slot = &mut self.slots[index];
            self.cached = slot.next;
            self.reserved -= slot.payload.capacity();
            slot.payload = Vec::new();
            slot.next = self.empty.replace(index);
        }
    }

    /// Removes a slot from the compaction candidates on release or resize
    fn remove_oversized(&mut self, index: usize) {
        if let Some(position) = self.slots[index].oversized_index.take() {
            self.oversized.swap_remove(position);
            if let Some(&moved) = self.oversized.get(position) {
                self.slots[moved].oversized_index = Some(position);
            }
        }
    }

    /// Reclaims spare capacity only when it would block a payload that fits
    fn make_room(&mut self, bytes: usize) -> Result<(), TryReserveError> {
        let available = self.cached.map_or(0, |index| self.slots[index].payload.capacity());
        let budget = self.limit.bytes - bytes;
        if self.reserved <= self.limit.bytes && self.reserved - available <= budget {
            return Ok(());
        }
        self.evict_until(budget);
        // Once compacted, a live slot never needs another visit
        while self.reserved > budget {
            let Some(&index) = self.oversized.last() else { break };
            let slot = &mut self.slots[index];
            let mut compact = Vec::new();
            copy_payload(&mut compact, &slot.payload)?;
            self.reserved -= slot.payload.capacity() - compact.capacity();
            slot.payload = compact;
            self.remove_oversized(index);
        }
        Ok(())
    }

    /// Reserves a slot and records any spare capacity left after copying
    fn store(&mut self, datagram: UdpDatagram<'_>) -> Result<usize, TryReserveError> {
        self.make_room(datagram.payload.len())?;
        let mut slot = Slot {
            interface: datagram.interface,
            send: None,
            source: datagram.source,
            destination: datagram.destination,
            payload: Vec::new(),
            oversized_index: None,
            next: None,
        };
        let index = if let Some(index) = self.cached {
            let free = &mut self.slots[index];
            let old = free.payload.capacity();
            copy_payload(&mut free.payload, datagram.payload)?;
            self.reserved += free.payload.capacity() - old;
            slot.payload = core::mem::take(&mut free.payload);
            self.cached = free.next;
            *free = slot;
            index
        } else {
            if self.empty.is_none() {
                self.slots.try_reserve(1)?;
                // Reusing a large buffer for a short packet must never allocate
                self.oversized
                    .try_reserve(self.slots.len() + 1 - self.oversized.len())?;
            }
            copy_payload(&mut slot.payload, datagram.payload)?;
            self.reserved += slot.payload.capacity();
            if let Some(index) = self.empty {
                self.empty = self.slots[index].next;
                self.slots[index] = slot;
                index
            } else {
                let index = self.slots.len();
                self.slots.push(slot);
                index
            }
        };
        let stored = &mut self.slots[index];
        if stored.payload.capacity() > stored.payload.len() {
            stored.oversized_index = Some(self.oversized.len());
            self.oversized.push(index);
        }
        self.used.add(datagram.payload.len());
        Ok(index)
    }

    /// Stores a send and indexes it by next hop before starting ARP
    fn store_send(
        &mut self,
        local: SocketAddrV4,
        datagram: UdpDatagram<'_>,
        hop: Ipv4Addr,
    ) -> Result<usize, QueueError> {
        let link = datagram.interface.0;
        if link >= self.turns.len() {
            self.turns
                .try_reserve(link + 1 - self.turns.len())
                .map_err(|_| QueueError::OutOfMemory)?;
            let seed = *self.by_hop.hasher();
            self.turns.resize_with(link + 1, || Turns::new(seed));
        }
        self.turns[link].reserve(local)?;
        let key = (datagram.interface, hop);
        let last = self.by_hop.get(&key).map(|sends| sends.last);
        if last.is_none() {
            self.by_hop.try_reserve(1).map_err(|_| QueueError::OutOfMemory)?;
        }
        let index = self.store(datagram).map_err(|_| QueueError::OutOfMemory)?;
        self.turns[link].queued(local);
        self.slots[index].send = Some(SendLinks {
            wildcard: local.ip().is_unspecified(),
            ready: None,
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
        let slot = &self.slots[index];
        Some((index, slot.send.as_ref()?.binding(slot.source)))
    }

    /// Makes a newly queued send to a known neighbor eligible for a turn
    pub(super) fn schedule(&mut self, index: usize) {
        let slot = &self.slots[index];
        if let Some(send) = &slot.send {
            let local = send.binding(slot.source);
            self.turns[slot.interface.0].schedule(&mut self.slots, local, index);
        }
    }

    /// Wakes sends for a newly resolved hop in the order they were queued
    pub(super) fn resolve(&mut self, id: InterfaceId, ip: Ipv4Addr) -> bool {
        let Some(sends) = self.by_hop.get(&(id, ip)) else {
            return false;
        };
        let mut current = Some(sends.first);
        while let Some(index) = current {
            self.schedule(index);
            current = self.slots[index].send.as_ref().and_then(|send| send.next_at_hop);
        }
        true
    }

    pub(super) fn has_ready(&self, id: InterfaceId) -> bool {
        self.turns.get(id.0).is_some_and(Turns::has_ready)
    }

    /// Returns the socket, slot and next hop for this link's turn
    pub(super) fn next_ready(&mut self, id: InterfaceId) -> Option<(SocketAddrV4, usize, Ipv4Addr)> {
        let (local, index) = self.turns.get_mut(id.0)?.next()?;
        let slot = &self.slots[index];
        let hop = slot.send.as_ref()?.gateway.unwrap_or(*slot.destination.ip());
        Some((local, index, hop))
    }

    /// Borrows a slot's contents until the next operation can reuse it
    pub(super) fn datagram(&self, index: usize) -> UdpDatagram<'_> {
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
        let last = self.recycle(index);
        self.trim_cache();
        last
    }

    /// Returns a slot to the pool while keeping its payload available to a reader
    fn recycle(&mut self, index: usize) -> bool {
        self.remove_oversized(index);
        let slot = &mut self.slots[index];
        self.used.remove(slot.payload.len());
        slot.next = if slot.payload.capacity() == 0 {
            self.empty.replace(index)
        } else {
            self.cached.replace(index)
        };
        let Some(send) = slot.send.take() else {
            return false;
        };
        let link = slot.interface;
        let key = (link, send.gateway.unwrap_or(*slot.destination.ip()));
        let local = send.binding(slot.source);
        self.turns[link.0].remove(&mut self.slots, local, send.ready.as_ref());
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
    buffer.try_reserve_exact(payload.len())?;
    buffer.extend_from_slice(payload);
    Ok(())
}

impl Queue {
    pub(super) const fn new() -> Self {
        Self {
            first: None,
            last: None,
            used: Size::ZERO,
            limit: Size {
                datagrams: 32,
                bytes: 256 * 1024,
            },
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.first.is_none()
    }

    pub(super) fn remaining(&self) -> Option<usize> {
        self.limit.remaining(self.used)
    }

    /// Checks both limits before growing any table or starting ARP
    fn check_space(&self, buffers: &Buffers, bytes: usize) -> Result<(), QueueError> {
        if self.remaining().is_none_or(|space| bytes > space) {
            return Err(QueueError::Full);
        }
        if buffers.remaining().is_none_or(|space| bytes > space) {
            return Err(QueueError::SharedFull);
        }
        Ok(())
    }

    /// Queues a whole datagram and reports whether the queue became readable
    pub(super) fn receive(&mut self, buffers: &mut Buffers, datagram: UdpDatagram<'_>) -> Result<bool, QueueError> {
        self.check_space(buffers, datagram.payload.len())?;
        let index = buffers.store(datagram).map_err(|_| QueueError::OutOfMemory)?;
        let was_empty = self.is_empty();
        self.append(buffers, index);
        Ok(was_empty)
    }

    /// Reserves a send without making it visible in the socket queue
    pub(super) fn prepare_send(
        &self,
        buffers: &mut Buffers,
        local: SocketAddrV4,
        datagram: UdpDatagram<'_>,
        next_hop: Ipv4Addr,
    ) -> Result<usize, QueueError> {
        self.check_space(buffers, datagram.payload.len())?;
        buffers.store_send(local, datagram, next_hop)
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
        self.used.add(buffers.slots[index].payload.len());
    }

    /// Unlinks a datagram and reports whether it was the last send for its hop
    pub(super) fn remove(&mut self, buffers: &mut Buffers, index: usize) -> bool {
        self.unlink(buffers, index);
        buffers.release(index)
    }

    fn unlink(&mut self, buffers: &mut Buffers, index: usize) {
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
        self.used.remove(buffers.slots[index].payload.len());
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

    /// Lends the oldest datagram, reclaiming a previous loan first
    pub(super) fn pop<'a>(&mut self, buffers: &'a mut Buffers) -> Option<UdpDatagram<'a>> {
        // An over-budget payload must stay alive until the caller finishes reading it
        buffers.trim_cache();
        let index = self.first?;
        self.unlink(buffers, index);
        buffers.recycle(index);
        Some(buffers.datagram(index))
    }

    /// Releases all received datagrams and any previous loan on close
    pub(super) fn clear_received(&mut self, buffers: &mut Buffers) {
        buffers.trim_cache();
        while let Some(index) = self.first {
            self.remove(buffers, index);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Buffers, InterfaceId, Ipv4Addr, Queue, Seed, Size, SocketAddrV4, UdpDatagram};

    #[test]
    fn a_zero_budget_reclaims_payloads_on_read_and_close_without_another_admission() {
        let mut buffers = Buffers::new(Seed([7; 16]));
        let mut queue = Queue::new();
        let packet = UdpDatagram {
            interface: InterfaceId(0),
            source: SocketAddrV4::new(Ipv4Addr::new(10, 77, 0, 1), 9000),
            destination: SocketAddrV4::new(Ipv4Addr::new(10, 77, 0, 2), 8080),
            payload: &[0x55; 1024],
        };
        for close in [false, true] {
            buffers.set_limits(Size {
                datagrams: 4,
                bytes: 4096,
            });
            for _ in 0..4 {
                assert!(queue.receive(&mut buffers, packet).is_ok());
            }
            buffers.set_limits(Size::ZERO);
            assert_eq!(queue.pop(&mut buffers), Some(packet));
            if close {
                queue.clear_received(&mut buffers);
            } else {
                for _ in 0..3 {
                    assert_eq!(queue.pop(&mut buffers), Some(packet));
                }
                assert_eq!(queue.pop(&mut buffers), None);
            }
            assert!(buffers.slots.iter().all(|slot| slot.payload.capacity() == 0));
        }
    }
}
