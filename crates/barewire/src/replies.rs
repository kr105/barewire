//! The replies that wait to be sent

use alloc::collections::{TryReserveError, VecDeque};
use alloc::vec::Vec;
use core::net::Ipv4Addr;

use crate::counters::BufferTooShort;

/// An interface reserves its reply slots up front. A slot waiting for ARP
/// joins the ready queue only when the next hop answers, so other replies
/// can leave in the meantime
pub(crate) struct Replies {
    free: Vec<Vec<u8>>,
    pending: Vec<(Ipv4Addr, Vec<u8>)>,
    ready: VecDeque<Vec<u8>>,
}

impl Replies {
    /// Reserves `slots` buffers, each for a frame of up to `slot_len` bytes
    pub(crate) fn new(slots: usize, slot_len: usize) -> Result<Self, TryReserveError> {
        let mut free = Vec::new();
        let mut pending = Vec::new();
        let mut ready = VecDeque::new();
        free.try_reserve_exact(slots)?;
        pending.try_reserve_exact(slots.saturating_sub(1))?;
        ready.try_reserve_exact(slots)?;
        for _ in 0..slots {
            let mut slot = Vec::new();
            slot.try_reserve_exact(slot_len)?;
            free.push(slot);
        }
        Ok(Self { free, pending, ready })
    }

    /// Queues a ready reply and returns its zeroed frame to be written
    pub(crate) fn add(&mut self, len: usize) -> Option<&mut [u8]> {
        let slot = self.free.pop()?;
        self.ready.push_back(slot);
        Some(prepare(self.ready.back_mut()?, len))
    }

    /// Checks whether an echo reply has a free slot or one it can replace
    pub(crate) fn can_queue_echo(&self, ip: Ipv4Addr) -> bool {
        !self.free.is_empty() || self.has_pending(ip)
    }

    pub(crate) fn has_pending(&self, ip: Ipv4Addr) -> bool {
        self.pending.iter().any(|(hop, _)| *hop == ip)
    }

    /// Saves the latest echo reply per unresolved hop (RFC 1122, section
    /// 2.3.2.2), returning its frame and whether it replaced an older one
    pub(crate) fn defer(&mut self, ip: Ipv4Addr, len: usize) -> Option<(&mut [u8], bool)> {
        if let Some(index) = self.pending.iter().position(|(hop, _)| *hop == ip) {
            return Some((prepare(&mut self.pending[index].1, len), true));
        }
        // Leave a slot for an ARP reply even if no pending lookup succeeds
        if self.free.len() <= 1 {
            return None;
        }
        self.pending.push((ip, self.free.pop()?));
        Some((prepare(&mut self.pending.last_mut()?.1, len), false))
    }

    /// Moves the pending reply to the ready queue for its Ethernet header
    pub(crate) fn resolve(&mut self, ip: Ipv4Addr) -> Option<&mut [u8]> {
        let slot = self.take_pending(ip)?;
        self.ready.push_back(slot);
        self.ready.back_mut().map(Vec::as_mut_slice)
    }

    /// Frees the reply waiting for a failed lookup, if any
    pub(crate) fn expire(&mut self, ip: Ipv4Addr) -> bool {
        let Some(slot) = self.take_pending(ip) else {
            return false;
        };
        self.free.push(slot);
        true
    }

    fn take_pending(&mut self, ip: Ipv4Addr) -> Option<Vec<u8>> {
        let index = self.pending.iter().position(|(hop, _)| *hop == ip)?;
        Some(self.pending.swap_remove(index).1)
    }

    /// Frees all queued replies and reports which lookups lost a waiting echo
    pub(crate) fn clear(&mut self, mut released: impl FnMut(Ipv4Addr)) -> usize {
        let dropped = self.waiting();
        self.free.extend(self.ready.drain(..));
        for (ip, slot) in self.pending.drain(..) {
            self.free.push(slot);
            released(ip);
        }
        dropped
    }

    /// Returns how many replies hold a slot, including those waiting for ARP
    pub(crate) fn waiting(&self) -> usize {
        self.ready.len() + self.pending.len()
    }

    pub(crate) fn has_ready(&self) -> bool {
        !self.ready.is_empty()
    }

    /// Writes the oldest ready reply and frees its slot even if it did not fit
    pub(crate) fn send(&mut self, buffer: &mut [u8]) -> Option<Result<usize, BufferTooShort>> {
        let reply = self.ready.pop_front()?;
        let len = reply.len();
        let result = match buffer.get_mut(..len) {
            Some(buffer) => {
                buffer.copy_from_slice(&reply);
                Ok(len)
            }
            None => Err(BufferTooShort),
        };
        self.free.push(reply);
        Some(result)
    }
}

/// Clears the previous frame before handing the slot to a packet writer
fn prepare(slot: &mut Vec<u8>, len: usize) -> &mut [u8] {
    slot.clear();
    slot.resize(len, 0);
    slot
}
