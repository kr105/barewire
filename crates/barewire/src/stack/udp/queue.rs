//! UDP send and receive queues and the buffers they share

use alloc::collections::TryReserveError;
use alloc::vec::Vec;
use core::net::SocketAddrV4;

use crate::InterfaceId;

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

/// Every slot belongs to one socket's queue or the free list
pub(super) struct Buffers {
    slots: Vec<Slot>,
    free: Option<usize>,
}

struct Slot {
    interface: InterfaceId,
    source: SocketAddrV4,
    destination: SocketAddrV4,
    payload: Vec<u8>,
    next: Option<usize>,
}

impl Buffers {
    pub(super) const fn new() -> Self {
        Self {
            slots: Vec::new(),
            free: None,
        }
    }

    /// Stores the datagram and returns its slot, leaving the free list
    /// intact if the payload does not fit and its buffer cannot grow
    fn store(&mut self, datagram: UdpDatagram<'_>) -> Result<usize, TryReserveError> {
        let mut slot = Slot {
            interface: datagram.interface,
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

    /// Appends a datagram only after its entire payload has been stored
    pub(super) fn push(&mut self, buffers: &mut Buffers, datagram: UdpDatagram<'_>) -> Result<(), QueueError> {
        if self.len >= self.limit {
            return Err(QueueError::Full);
        }
        let index = buffers.store(datagram).map_err(|_| QueueError::OutOfMemory)?;
        if let Some(last) = self.last {
            buffers.slots[last].next = Some(index);
        } else {
            self.first = Some(index);
        }
        self.last = Some(index);
        self.len += 1;
        Ok(())
    }

    /// Takes the oldest datagram and makes its slot available for reuse
    /// as soon as the borrower releases the payload
    pub(super) fn pop<'a>(&mut self, buffers: &'a mut Buffers) -> Option<UdpDatagram<'a>> {
        let index = self.first?;
        let slot = &mut buffers.slots[index];
        self.first = slot.next;
        if self.first.is_none() {
            self.last = None;
        }
        self.len -= 1;
        slot.next = buffers.free.replace(index);
        Some(UdpDatagram {
            interface: slot.interface,
            source: slot.source,
            destination: slot.destination,
            payload: &slot.payload,
        })
    }

    /// Returns the entire queue to the free list on close
    pub(super) fn clear(&mut self, buffers: &mut Buffers) {
        if let Some(last) = self.last.take() {
            buffers.slots[last].next = buffers.free;
            buffers.free = self.first.take();
            self.len = 0;
        }
    }
}
