//! UDP readiness and coalesced notifications

use alloc::vec::Vec;
use core::net::SocketAddrV4;

use crate::table_list::{Links, List};

use super::{Bindings, Buffers, Error, Socket, Stack, UdpSocketId, ipv4, udp};

/// What a UDP socket can do at the time of the query
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpReadiness {
    /// At least one datagram is waiting, possibly with an empty payload
    pub readable: bool,
    /// Largest payload allowed by the socket, shared limits and IPv4 length
    ///
    /// `None` means no datagram fits, `Some(0)` allows only an empty one
    /// This reserves no space and does not check the route, MTU, ARP or allocator
    pub send_capacity: Option<usize>,
}

impl Stack {
    /// Returns the socket's current readiness without consuming an event
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnknownSocket`] for a closed socket
    pub fn udp_readiness(&self, id: UdpSocketId) -> Result<UdpReadiness, Error> {
        Ok(id.get(&self.udp.bound)?.readiness(&self.udp.buffers))
    }

    /// Returns the next socket with new data or room to retry a send
    ///
    /// A receive queue signals once when it goes from empty to readable.
    /// Drain it with [`udp_recv`](Self::udp_recv) until it returns `Ok(None)`
    ///
    /// After [`Error::SendQueueFull`] or [`Error::UdpBufferFull`], the socket
    /// signals once when the last refused payload fits again. A successful
    /// send cancels that wait. Both changes can share one notification
    pub fn udp_next_event(&mut self) -> Option<(UdpSocketId, UdpReadiness)> {
        self.udp.buffers.trim_cache();
        self.udp.events.next(&mut self.udp.bound, &self.udp.buffers)
    }
}

impl Socket {
    fn readiness(&self, buffers: &Buffers) -> UdpReadiness {
        let max = usize::from(u16::MAX) - ipv4::MIN_HEADER_LEN - udp::HEADER_LEN;
        let send_capacity = self
            .outgoing
            .remaining()
            .zip(buffers.remaining())
            .map(|(local, shared)| local.min(shared).min(max));
        UdpReadiness {
            readable: !self.incoming.is_empty(),
            send_capacity,
        }
    }
}

#[derive(Default)]
pub(super) struct Interest {
    read: Option<Links<SocketAddrV4>>,
    send: Wait,
}

/// A writer waits for its own queue first, then for the shared pool
#[derive(Default)]
enum Wait {
    #[default]
    None,
    Local {
        bytes: usize,
    },
    Shared {
        index: usize,
    },
}

struct Writer {
    local: SocketAddrV4,
    bytes: usize,
}

pub(super) struct Events {
    readers: List<SocketAddrV4, Socket>,
    /// A min-heap lets one comparison rule out all writes when space is scarce
    writers: Vec<Writer>,
    writer_turn: bool,
}

impl Events {
    pub(super) const fn new() -> Self {
        Self {
            readers: List::new(|socket| &mut socket.interest.read),
            writers: Vec::new(),
            writer_turn: false,
        }
    }

    /// Reserves one entry per binding so signaling never needs to allocate
    pub(super) fn reserve(&mut self, sockets: usize) -> Result<(), Error> {
        self.writers
            .try_reserve(sockets - self.writers.len())
            .map_err(|_| Error::OutOfMemory)
    }

    pub(super) fn notify_read(&mut self, bound: &mut Bindings, local: SocketAddrV4) {
        self.readers.put_last(bound, local);
    }

    pub(super) fn cancel_read(&mut self, bound: &mut Bindings, local: SocketAddrV4) {
        self.readers.remove(bound, local);
    }

    /// Replaces any earlier wait with the size of the last refused payload
    pub(super) fn blocked(&mut self, bound: &mut Bindings, local: SocketAddrV4, bytes: usize) {
        self.cancel_send(bound, local);
        if let Some(socket) = bound.get_mut(&local) {
            socket.interest.send = Wait::Local { bytes };
            self.space_changed(bound, local);
        }
    }

    /// Moves a writer to the shared pool once its own queue can accept the payload
    fn promote(&mut self, local: SocketAddrV4, socket: &mut Socket) -> bool {
        let Wait::Local { bytes } = socket.interest.send else {
            return false;
        };
        if socket.outgoing.remaining().is_none_or(|space| space < bytes) {
            return false;
        }
        socket.interest.send = Wait::Shared {
            index: self.writers.len(),
        };
        self.writers.push(Writer { local, bytes });
        true
    }

    /// Checks just the writer whose send queue or limit changed
    pub(super) fn space_changed(&mut self, bound: &mut Bindings, local: SocketAddrV4) {
        let Some(socket) = bound.get_mut(&local) else { return };
        if let Wait::Shared { index } = socket.interest.send {
            let bytes = self.writers[index].bytes;
            if socket.outgoing.remaining().is_none_or(|space| space < bytes) {
                self.cancel_send(bound, local);
                if let Some(socket) = bound.get_mut(&local) {
                    socket.interest.send = Wait::Local { bytes };
                }
            }
        } else if self.promote(local, socket) {
            self.sift_up(bound, self.writers.len() - 1);
        }
    }

    /// After a route change many queues can regain space at once. Build
    /// the heap in one pass so cancelling a batch stays linear
    pub(super) fn after_discard(&mut self, bound: &mut Bindings) {
        let before = self.writers.len();
        for (&local, socket) in bound.iter_mut() {
            self.promote(local, socket);
        }
        if self.writers.len() != before {
            for i in (0..self.writers.len() / 2).rev() {
                self.sift_down(bound, i);
            }
        }
    }

    /// Cancels a wait on success, notification or close, repairing only
    /// the path affected by moving the last writer into its place
    pub(super) fn cancel_send(&mut self, bound: &mut Bindings, local: SocketAddrV4) {
        let Some(socket) = bound.get_mut(&local) else { return };
        let Wait::Shared { index } = core::mem::take(&mut socket.interest.send) else {
            return;
        };
        self.writers.swap_remove(index);
        if index < self.writers.len() {
            if index > 0 && self.writers[index].bytes < self.writers[(index - 1) / 2].bytes {
                self.sift_up(bound, index);
            } else {
                self.sift_down(bound, index);
            }
        }
    }

    fn record_position(&self, bound: &mut Bindings, index: usize) {
        if let Some(socket) = bound.get_mut(&self.writers[index].local) {
            socket.interest.send = Wait::Shared { index };
        }
    }

    fn sift_up(&mut self, bound: &mut Bindings, mut index: usize) {
        while index > 0 {
            let parent = (index - 1) / 2;
            if self.writers[parent].bytes <= self.writers[index].bytes {
                break;
            }
            self.writers.swap(index, parent);
            self.record_position(bound, index);
            index = parent;
        }
        self.record_position(bound, index);
    }

    fn sift_down(&mut self, bound: &mut Bindings, mut index: usize) {
        while index < self.writers.len() / 2 {
            let mut child = index * 2 + 1;
            if child + 1 < self.writers.len() && self.writers[child + 1].bytes < self.writers[child].bytes {
                child += 1;
            }
            if self.writers[index].bytes <= self.writers[child].bytes {
                break;
            }
            self.writers.swap(index, child);
            self.record_position(bound, index);
            index = child;
        }
        self.record_position(bound, index);
    }

    /// Alternates ready readers and writers and combines both signals for one socket
    fn next(&mut self, bound: &mut Bindings, buffers: &Buffers) -> Option<(UdpSocketId, UdpReadiness)> {
        let space = buffers.remaining();
        let writer = self.writers.first().filter(|w| space.is_some_and(|n| n >= w.bytes));
        let local = match (self.readers.first, writer) {
            (Some(_), Some(writer)) if self.writer_turn => writer.local,
            (Some(reader), _) => reader,
            (None, Some(writer)) => writer.local,
            (None, None) => return None,
        };
        let socket = bound.get(&local)?;
        let id = UdpSocketId {
            local,
            generation: socket.generation,
        };
        let state = socket.readiness(buffers);
        let writable = match socket.interest.send {
            Wait::Shared { index } => space.is_some_and(|n| n >= self.writers[index].bytes),
            _ => false,
        };
        self.readers.remove(bound, local);
        if writable {
            self.cancel_send(bound, local);
        }
        self.writer_turn = !writable;
        Some((id, state))
    }
}
