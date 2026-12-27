//! What the stack counts

use barewire_packet as packet;

use crate::neighbors::InsertError;

/// What an interface has counted since it was added
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counters {
    /// Frames that arrived, those dropped included
    pub received: u64,
    /// Frames that were sent
    pub sent: u64,
    /// Frames and queued datagrams that were dropped
    pub drops: Drops,
    /// Times an ARP request came from a new neighbor that could not be added to
    /// the table, which does not prevent the answer
    pub not_learned: u64,
}

/// What an interface dropped, by reason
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
    /// Received, but as an answer to a request that the stack did not make
    pub unsolicited: u64,
    /// UDP datagrams for an address and port with no bound socket
    pub no_udp_socket: u64,
    /// UDP datagrams from a different peer than the one the socket selected
    pub wrong_udp_peer: u64,
    /// UDP datagrams that arrived at a full receive queue
    pub udp_queue_full: u64,
    /// UDP arrivals that exceeded a shared datagram or payload limit
    pub udp_buffer_full: u64,
    /// Not answered, because no route reaches the destination
    pub no_route: u64,
    /// Echo replies that could not wait for ARP without taking the last slot
    pub unknown_neighbor: u64,
    /// Pending echo replies replaced by a newer one for the same next hop
    pub echo_replaced: u64,
    /// Echo replies and UDP datagrams discarded when ARP retries ran out
    pub arp_timeout: u64,
    /// Not answered, because the neighbor table had no room to start ARP resolution
    pub neighbor_table_full: u64,
    /// Dropped because ARP resolution or UDP reception could not reserve memory
    pub out_of_memory: u64,
    /// Not answered, because the reply is longer than the MTU, or than IPv4
    /// allows
    pub reply_too_long: u64,
    /// Not answered, because the reply had no slot to wait in
    pub no_reply_slot: u64,
    /// Not sent, because the frame did not fit the buffer to write it in
    pub buffer_too_short: u64,
    /// Queued replies and UDP sends dropped after a configuration or route change
    pub reconfigured: u64,
}

/// Why a received frame was dropped, as its counter in [`Drops`] describes
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(missing_docs)] // described in `Drops`
pub enum DropReason {
    Malformed,
    BadChecksum,
    BadSource,
    NotForUs,
    Unsupported,
    Unsolicited,
    NoUdpSocket,
    WrongUdpPeer,
    UdpQueueFull,
    UdpBufferFull,
    NoRoute,
    UnknownNeighbor,
    NeighborTableFull,
    OutOfMemory,
    ReplyTooLong,
    NoReplySlot,
}

/// A frame that cannot be viewed as a packet is malformed
impl From<packet::Error> for DropReason {
    fn from(_: packet::Error) -> Self {
        Self::Malformed
    }
}

/// A reply needs a table entry to resolve its next hop
impl From<InsertError> for DropReason {
    fn from(error: InsertError) -> Self {
        match error {
            InsertError::Full => Self::NeighborTableFull,
            InsertError::OutOfMemory => Self::OutOfMemory,
        }
    }
}

/// A frame to send did not fit the buffer to write it in
pub(crate) struct BufferTooShort;

/// Outgoing packet lengths are validated before queueing, so writing
/// them can fail only when the device buffer is too short
impl From<packet::Error> for BufferTooShort {
    fn from(_: packet::Error) -> Self {
        Self
    }
}

impl Counters {
    /// Counts a received frame dropped
    pub(crate) fn count_drop(&mut self, reason: DropReason) {
        let drops = &mut self.drops;
        let counter = match reason {
            DropReason::Malformed => &mut drops.malformed,
            DropReason::BadChecksum => &mut drops.bad_checksum,
            DropReason::BadSource => &mut drops.bad_source,
            DropReason::NotForUs => &mut drops.not_for_us,
            DropReason::Unsupported => &mut drops.unsupported,
            DropReason::Unsolicited => &mut drops.unsolicited,
            DropReason::NoUdpSocket => &mut drops.no_udp_socket,
            DropReason::WrongUdpPeer => &mut drops.wrong_udp_peer,
            DropReason::UdpQueueFull => &mut drops.udp_queue_full,
            DropReason::UdpBufferFull => &mut drops.udp_buffer_full,
            DropReason::NoRoute => &mut drops.no_route,
            DropReason::UnknownNeighbor => &mut drops.unknown_neighbor,
            DropReason::NeighborTableFull => &mut drops.neighbor_table_full,
            DropReason::OutOfMemory => &mut drops.out_of_memory,
            DropReason::ReplyTooLong => &mut drops.reply_too_long,
            DropReason::NoReplySlot => &mut drops.no_reply_slot,
        };
        *counter += 1;
    }
}
