//! What the stack counts

use barewire_packet as packet;

/// What an interface has counted since it was added
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counters {
    /// Frames that arrived, those dropped included
    pub received: u64,
    /// Frames that were sent
    pub sent: u64,
    /// Frames that were dropped
    pub drops: Drops,
}

/// The frames that an interface dropped, by reason
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Drops {
    /// Received, but cut short, or with a field that is invalid
    pub malformed: u64,
    /// Received, but with a checksum that does not match
    pub bad_checksum: u64,
    /// Received, but from an address that its sender cannot have
    pub bad_source: u64,
    /// Received, but for a MAC or IP address that the interface does not have
    pub not_for_us: u64,
    /// Received, but of a protocol or a kind that the stack does not handle
    pub unsupported: u64,
    /// Not answered, because no route reaches the destination
    pub no_route: u64,
    /// Not answered, because the MAC address to reply to was not known
    pub unknown_neighbor: u64,
    /// Not answered, because the reply is longer than the MTU
    pub reply_too_long: u64,
    /// Not answered, because the reply had no slot to wait in
    pub no_reply_slot: u64,
    /// Not sent, because the frame did not fit the buffer to write it in
    pub buffer_too_short: u64,
    /// Not sent, because the interface was configured again while the reply waited
    pub reconfigured: u64,
}

/// Why a frame was dropped
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(missing_docs)] // described in `Drops`
pub enum DropReason {
    Malformed,
    BadChecksum,
    BadSource,
    NotForUs,
    Unsupported,
    NoRoute,
    UnknownNeighbor,
    ReplyTooLong,
    NoReplySlot,
    BufferTooShort,
    Reconfigured,
    /// Received through an interface that the stack does not have
    UnknownInterface,
}

/// A frame that cannot be viewed as a packet is malformed
impl From<packet::Error> for DropReason {
    fn from(_: packet::Error) -> Self {
        Self::Malformed
    }
}

impl Counters {
    /// Counts `frames` frames dropped
    pub(crate) fn count_drops(&mut self, reason: DropReason, frames: u64) {
        let drops = &mut self.drops;
        let counter = match reason {
            DropReason::Malformed => &mut drops.malformed,
            DropReason::BadChecksum => &mut drops.bad_checksum,
            DropReason::BadSource => &mut drops.bad_source,
            DropReason::NotForUs => &mut drops.not_for_us,
            DropReason::Unsupported => &mut drops.unsupported,
            DropReason::NoRoute => &mut drops.no_route,
            DropReason::UnknownNeighbor => &mut drops.unknown_neighbor,
            DropReason::ReplyTooLong => &mut drops.reply_too_long,
            DropReason::NoReplySlot => &mut drops.no_reply_slot,
            DropReason::BufferTooShort => &mut drops.buffer_too_short,
            DropReason::Reconfigured => &mut drops.reconfigured,
            DropReason::UnknownInterface => return, // no interface to count it
        };
        *counter += frames;
    }
}
