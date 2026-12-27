//! The interfaces of the stack: the link, its neighbors, and the frames that
//! wait to be sent

use core::net::Ipv4Addr;
use core::time::Duration;

use barewire_packet::ethernet::{self, EtherType, Frame};
use barewire_packet::{self as packet, MacAddress};

use crate::counters::{BufferTooShort, Counters, DropReason};
use crate::neighbors::Neighbors;
use crate::replies::Replies;
use crate::routes::InterfaceRoutes;
use crate::{Error, Received, Seed};

mod arp;

/// How many replies an interface can take from the queue before checking for a due ARP request
const MAX_REPLY_BURST: u8 = 4;

/// How an interface is configured
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InterfaceConfig {
    /// The MAC address
    pub mac: MacAddress,
    /// The length of the longest packet it sends, without the Ethernet header
    ///
    /// At least [68 bytes](packet::ipv4::MIN_MTU) for IPv4
    pub mtu: usize,
    /// How many replies can wait to be sent
    ///
    /// Each takes the memory of the longest frame, whatever its length.
    pub reply_slots: usize,
    /// How many neighbors it remembers at most
    ///
    /// Zero disables neighbor resolution. The interface can still answer ARP requests
    pub max_neighbors: usize,
    /// How long it uses a neighbor without confirming its MAC address again
    ///
    /// At least a second. RFC 1122, section 2.3.2.1, suggests a minute or less.
    pub confirm_neighbors_after: Duration,
}

impl InterfaceConfig {
    /// Checks that the MTU meets the IPv4 minimum
    fn validate(&self) -> Result<(), Error> {
        if self.mtu < packet::ipv4::MIN_MTU {
            return Err(Error::InvalidMtu);
        }
        Ok(())
    }

    /// Reserves one frame buffer per reply slot
    fn reserve_replies(&self) -> Result<Replies, Error> {
        let slot_len = self.mtu.checked_add(ethernet::HEADER_LEN).ok_or(Error::OutOfMemory)?;
        Replies::new(self.reply_slots, slot_len).map_err(|_| Error::OutOfMemory)
    }
}

/// An interface, through which the stack receives and sends frames
pub(crate) struct Interface {
    config: InterfaceConfig,
    neighbors: Neighbors,
    replies: Replies,
    /// Replies taken since the last check, across calls to `transmit`
    reply_burst: u8,
    counters: Counters,
}

impl Interface {
    /// Creates an interface without addresses
    pub(crate) fn new(config: InterfaceConfig, seed: Seed) -> Result<Self, Error> {
        config.validate()?;
        Ok(Self {
            config,
            neighbors: Neighbors::new(config.max_neighbors, config.confirm_neighbors_after, seed),
            replies: config.reserve_replies()?,
            reply_burst: 0,
            counters: Counters::default(),
        })
    }

    /// Changes the configuration, drops the replies that wait, and forgets the
    /// neighbors that no longer fit
    pub(crate) fn configure(&mut self, config: InterfaceConfig) -> Result<(), Error> {
        if self.config == config {
            return Ok(());
        }
        config.validate()?;
        let replies = config.reserve_replies()?;
        self.counters.drops.reconfigured += self.replies.waiting() as u64;
        self.replies = replies;
        self.neighbors
            .configure(config.max_neighbors, config.confirm_neighbors_after);
        self.config = config;
        Ok(())
    }

    /// Returns the maximum packet length without the Ethernet header
    pub(crate) fn mtu(&self) -> usize {
        self.config.mtu
    }

    /// Returns what the interface has counted
    pub(crate) fn counters(&self) -> &Counters {
        &self.counters
    }

    /// Forgets a neighbor whose address is now the stack's, and drops the
    /// replies that wait
    pub(crate) fn address_became_local(&mut self, ip: Ipv4Addr) {
        self.neighbors.forget(ip);
        self.drop_replies();
    }

    /// Forgets the neighbors that are no longer on the link, and drops the
    /// replies that wait
    pub(crate) fn routes_changed(&mut self, routes: InterfaceRoutes<'_>) {
        self.neighbors.retain(|ip| routes.is_neighbor(ip));
        self.drop_replies();
    }

    /// Drops the replies that wait, written for addresses and routes that changed
    fn drop_replies(&mut self) {
        self.counters.drops.reconfigured += self.replies.clear() as u64;
    }

    /// Handles a frame that arrived, and returns the IPv4 packet that it
    /// carries for the stack, if any
    ///
    /// ARP belongs to the link, and is answered here.
    pub(crate) fn receive<'a>(
        &mut self,
        now: Duration,
        routes: InterfaceRoutes<'_>,
        bytes: &'a [u8],
    ) -> Result<Option<&'a [u8]>, DropReason> {
        let frame = Frame::new(bytes)?;
        if frame.source().is_multicast() {
            return Err(DropReason::BadSource);
        }
        match frame.ethertype() {
            EtherType::ARP => {
                self.handle_arp(now, routes, &frame)?;
                Ok(None) // nothing is left for the stack
            }
            EtherType::IPV4 => {
                // Only frames for its MAC: a datagram for one host that comes in a
                // link-layer broadcast is discarded (RFC 1122, section 3.3.6), and
                // the stack takes no IP broadcasts or multicasts
                if frame.destination() != self.config.mac {
                    return Err(DropReason::NotForUs);
                }
                // the payload, borrowed from `bytes` to outlive `frame`
                let packet = &bytes[ethernet::HEADER_LEN..];
                Ok(Some(packet))
            }
            _ => Err(DropReason::Unsupported),
        }
    }

    /// Counts a frame that arrived, and what became of it
    pub(crate) fn count_received(&mut self, handled: Result<(), DropReason>) -> Received {
        self.counters.received += 1;
        match handled {
            Ok(()) => Received::Handled,
            Err(reason) => {
                self.counters.count_drop(reason);
                Received::Dropped(reason)
            }
        }
    }

    /// Writes the next frame to send at the start of `buffer`, and returns its
    /// length
    pub(crate) fn transmit(&mut self, now: Duration, routes: InterfaceRoutes<'_>, buffer: &mut [u8]) -> Option<usize> {
        while let Some(result) = self.next_frame(now, routes, buffer) {
            match result {
                Ok(len) => {
                    self.counters.sent += 1;
                    return Some(len);
                }
                Err(BufferTooShort) => self.counters.drops.buffer_too_short += 1,
            }
        }
        None
    }

    /// Writes the next frame to send, or returns why it is dropped
    ///
    /// Gives ARP a turn even if a new reply arrives for every buffer
    fn next_frame(
        &mut self,
        now: Duration,
        routes: InterfaceRoutes<'_>,
        buffer: &mut [u8],
    ) -> Option<Result<usize, BufferTooShort>> {
        if self.replies.waiting() == 0 || self.reply_burst == MAX_REPLY_BURST {
            self.reply_burst = 0;
            if let Some(request) = self.send_arp_request(now, routes, buffer) {
                return Some(request);
            }
        }
        let reply = self.replies.send(buffer)?;
        self.reply_burst += 1;
        Some(reply)
    }

    /// Returns when `transmit` has something to send, even if nothing arrives
    pub(crate) fn next_deadline(&self) -> Option<Duration> {
        if self.replies.waiting() > 0 {
            return Some(Duration::ZERO); // now
        }
        self.neighbors.next_deadline()
    }

    /// Checks that a reply of `payload_len` bytes fits the MTU and has a free
    /// slot to wait in
    fn check_reply(&self, payload_len: usize) -> Result<(), DropReason> {
        if payload_len > self.config.mtu {
            return Err(DropReason::ReplyTooLong);
        }
        if !self.replies.has_free() {
            return Err(DropReason::NoReplySlot);
        }
        Ok(())
    }

    /// Adds a reply to the ones that wait, and returns its payload, to be
    /// written
    ///
    /// Adds nothing if the reply is longer than the MTU, or has no slot to wait
    /// in.
    fn add_reply(
        &mut self,
        destination: MacAddress,
        ethertype: EtherType,
        payload_len: usize,
    ) -> Result<&mut [u8], DropReason> {
        self.check_reply(payload_len)?;
        let frame = self
            .replies
            .add(ethernet::HEADER_LEN + payload_len)
            .ok_or(DropReason::NoReplySlot)?;
        write_header(frame, destination, self.config.mac, ethertype)?;
        Ok(&mut frame[ethernet::HEADER_LEN..])
    }

    /// Adds an IPv4 reply of `len` bytes for `next_hop` to the ones that wait,
    /// and returns it, to be written
    ///
    /// Checks the MTU and reply slots first, so that no neighbor is asked for in
    /// vain. Returns [`DropReason::UnknownNeighbor`] only while ARP resolution is
    /// pending
    pub(crate) fn add_ipv4_reply(
        &mut self,
        now: Duration,
        next_hop: Ipv4Addr,
        len: usize,
    ) -> Result<&mut [u8], DropReason> {
        self.check_reply(len)?;
        let destination = self.neighbors.find(now, next_hop)?.ok_or(DropReason::UnknownNeighbor)?;
        self.add_reply(destination, EtherType::IPV4, len)
    }
}

/// Writes the Ethernet header of a frame
fn write_header(
    frame: &mut [u8],
    destination: MacAddress,
    source: MacAddress,
    ethertype: EtherType,
) -> Result<(), packet::Error> {
    let mut frame = Frame::new(frame)?;
    frame.set_destination(destination);
    frame.set_source(source);
    frame.set_ethertype(ethertype);
    Ok(())
}
