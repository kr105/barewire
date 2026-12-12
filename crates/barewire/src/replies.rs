//! The replies that wait to be sent

use alloc::collections::{TryReserveError, VecDeque};
use alloc::vec::Vec;

use crate::counters::BufferTooShort;

/// The replies of an interface that wait to be sent
///
/// Each waits in a slot: a buffer reserved beforehand, so that answering a
/// frame does not reserve memory. A slot is in `free` until a reply is written
/// in it, then in `waiting` until the reply is sent, and then in `free` again.
pub(crate) struct Replies {
    /// The slots that hold no reply
    free: Vec<Vec<u8>>,
    /// The slots that hold one, oldest first
    waiting: VecDeque<Vec<u8>>,
}

impl Replies {
    /// Reserves `slots` slots, each for a reply of up to `slot_len` bytes
    pub(crate) fn new(slots: usize, slot_len: usize) -> Result<Self, TryReserveError> {
        let mut free = Vec::new();
        let mut waiting = VecDeque::new();
        free.try_reserve_exact(slots)?;
        waiting.try_reserve_exact(slots)?;
        for _ in 0..slots {
            let mut slot = Vec::new();
            slot.try_reserve_exact(slot_len)?;
            free.push(slot);
        }
        Ok(Self { free, waiting })
    }

    /// Adds a reply of `len` bytes, all zero, and returns it to be written
    ///
    /// Returns `None` if no slot is free. A `len` longer than a slot would make
    /// it grow: check it first.
    pub(crate) fn add(&mut self, len: usize) -> Option<&mut [u8]> {
        let mut slot = self.free.pop()?;
        slot.clear(); // so that nothing is left of the reply it held before
        slot.resize(len, 0);
        self.waiting.push_back(slot);
        self.waiting.back_mut().map(Vec::as_mut_slice)
    }

    /// Frees the slots of the replies that wait, and returns how many there were
    pub(crate) fn clear(&mut self) -> usize {
        let dropped = self.waiting.len();
        self.free.extend(self.waiting.drain(..));
        dropped
    }

    /// Returns `true` if at least one slot is free
    pub(crate) fn has_free(&self) -> bool {
        !self.free.is_empty()
    }

    /// Returns how many replies wait
    pub(crate) fn waiting(&self) -> usize {
        self.waiting.len()
    }

    /// Writes the oldest reply at the start of `buffer`, and returns its
    /// length, or why it is dropped
    ///
    /// Returns `None` if none waits.
    pub(crate) fn send(&mut self, buffer: &mut [u8]) -> Option<Result<usize, BufferTooShort>> {
        let reply = self.waiting.pop_front()?;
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
