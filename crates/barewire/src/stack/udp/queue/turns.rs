//! Ready UDP sockets on one interface

use crate::table_list::{Links, List};

use super::{HashMap, QueueError, Seed, Slot, SocketAddrV4};

/// Each ready socket has one turn, regardless of the number of next hops
pub(super) struct Turns {
    order: List<SocketAddrV4, Sender>,
    senders: HashMap<SocketAddrV4, Sender, Seed>,
}

#[derive(Default)]
struct Sender {
    /// Includes unresolved sends so learning a MAC needs no allocation
    queued: usize,
    turn: Option<Links<SocketAddrV4>>,
    first: Option<usize>,
    last: Option<usize>,
}

/// A ready send can be removed out of order by a route change or ARP timeout
pub(super) struct Ready {
    previous: Option<usize>,
    next: Option<usize>,
}

fn links(slots: &mut [Slot], index: usize) -> Option<&mut Ready> {
    slots[index].send.as_mut()?.ready.as_mut()
}

impl Turns {
    pub(super) fn new(seed: Seed) -> Self {
        Self {
            order: List::new(|sender| &mut sender.turn),
            senders: HashMap::with_hasher(seed),
        }
    }

    /// Makes room for a turn even if the send has to wait for ARP
    pub(super) fn reserve(&mut self, local: SocketAddrV4) -> Result<(), QueueError> {
        if !self.senders.contains_key(&local) {
            self.senders.try_reserve(1).map_err(|_| QueueError::OutOfMemory)?;
        }
        Ok(())
    }

    pub(super) fn queued(&mut self, local: SocketAddrV4) {
        if let Some(sender) = self.senders.get_mut(&local) {
            sender.queued += 1;
        } else {
            self.senders.insert(
                local,
                Sender {
                    queued: 1,
                    ..Sender::default()
                },
            );
        }
    }

    /// Appends a send in readiness order and schedules a newly ready socket
    pub(super) fn schedule(&mut self, slots: &mut [Slot], local: SocketAddrV4, index: usize) {
        let Some(sender) = self.senders.get_mut(&local) else {
            return;
        };
        let previous = sender.last.replace(index);
        if let Some(tail) = previous.and_then(|i| links(slots, i)) {
            tail.next = Some(index);
        } else {
            sender.first = Some(index);
            self.order.put_last(&mut self.senders, local);
        }
        if let Some(send) = &mut slots[index].send {
            send.ready = Some(Ready { previous, next: None });
        }
    }

    pub(super) fn has_ready(&self) -> bool {
        self.order.first.is_some()
    }

    /// Selects the oldest ready send and gives the next turn to another socket
    pub(super) fn next(&mut self) -> Option<(SocketAddrV4, usize)> {
        let local = self.order.first?;
        let sender = self.senders.get(&local)?;
        let first = sender.first?;
        if sender.last != Some(first) {
            self.order.put_last(&mut self.senders, local);
        }
        Some((local, first))
    }

    /// Removes a send and retires its socket once it has no more work on this link
    pub(super) fn remove(&mut self, slots: &mut [Slot], local: SocketAddrV4, ready: Option<&Ready>) {
        let Some(sender) = self.senders.get_mut(&local) else {
            return;
        };
        sender.queued -= 1;
        let drained = sender.queued == 0;
        if let Some(&Ready { previous, next }) = ready {
            if let Some(before) = previous.and_then(|i| links(slots, i)) {
                before.next = next;
            } else {
                sender.first = next;
            }
            if let Some(after) = next.and_then(|i| links(slots, i)) {
                after.previous = previous;
            } else {
                sender.last = previous;
            }
            if sender.first.is_none() {
                self.order.remove(&mut self.senders, local);
            }
        }
        if drained {
            self.senders.remove(&local);
        }
    }
}
