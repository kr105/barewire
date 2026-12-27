//! The interfaces of the stack: the link, its neighbors, and the frames that
//! wait to be sent

use core::net::Ipv4Addr;
use core::time::Duration;

use barewire_packet::ethernet::{self, EtherType, Frame};
use barewire_packet::{self as packet, MacAddress};

use crate::counters::{BufferTooShort, Counters, DropReason};
use crate::neighbors::{InsertError, Neighbors};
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
    /// Each takes the memory of the longest frame. Echo replies waiting
    /// for ARP leave at least one slot for ready replies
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
    /// Alternate control traffic and UDP when both have work
    udp_turn: bool,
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
            udp_turn: false,
            counters: Counters::default(),
        })
    }

    /// Reports whether the configuration changed. A change drops queued
    /// replies, cancels unresolved lookups and keeps the neighbors that fit
    pub(crate) fn configure(&mut self, config: InterfaceConfig) -> Result<bool, Error> {
        if self.config == config {
            return Ok(false);
        }
        config.validate()?;
        let replies = config.reserve_replies()?;
        self.count_reconfigured(self.replies.waiting());
        self.replies = replies;
        self.neighbors
            .configure(config.max_neighbors, config.confirm_neighbors_after);
        self.config = config;
        Ok(true)
    }

    /// Schedules UDP for a known hop or starts ARP to resolve it
    pub(crate) fn prepare_udp_send(&mut self, now: Duration, ip: Ipv4Addr) -> Result<(), InsertError> {
        if self.neighbors.find(now, ip)?.is_some() {
            self.neighbors.schedule_udp(ip);
        }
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

    /// Counts a send invalidated by a configuration change and retires its
    /// hop when no other datagrams use it
    pub(crate) fn udp_invalidated(&mut self, ip: Ipv4Addr, last: bool) {
        self.count_reconfigured(1);
        if last {
            self.udp_drained(ip);
        }
    }

    fn count_reconfigured(&mut self, dropped: usize) {
        self.counters.drops.reconfigured += dropped as u64;
    }

    /// Stops scheduling a drained hop and cancels any lookup unused by echoes
    pub(crate) fn udp_drained(&mut self, ip: Ipv4Addr) {
        if self.neighbors.unschedule_udp(ip) {
            return;
        }
        if !self.replies.has_pending(ip) {
            self.neighbors.cancel_lookup(ip);
        }
    }

    /// Forgets a neighbor whose address is now the stack's, and drops the
    /// replies that wait
    pub(crate) fn address_became_local(&mut self, ip: Ipv4Addr, has_sends: impl Fn(Ipv4Addr) -> bool) {
        self.neighbors.forget(ip);
        self.drop_replies(has_sends);
    }

    /// Forgets the neighbors that are no longer on the link, and drops the
    /// replies that wait
    pub(crate) fn routes_changed(&mut self, routes: InterfaceRoutes<'_>, has_sends: impl Fn(Ipv4Addr) -> bool) {
        self.neighbors.retain(|ip, _| routes.is_neighbor(ip));
        self.drop_replies(has_sends);
    }

    /// Drops stale replies and cancels their lookups unless a socket still needs them
    fn drop_replies(&mut self, has_sends: impl Fn(Ipv4Addr) -> bool) {
        let dropped = self.replies.clear(|ip| {
            if !has_sends(ip) {
                self.neighbors.cancel_lookup(ip);
            }
        });
        self.count_reconfigured(dropped);
    }

    /// Handles a frame that arrived, and returns the IPv4 packet that it
    /// carries for the stack, if any
    ///
    /// ARP belongs to the link, and is answered here
    pub(crate) fn receive<'a>(
        &mut self,
        now: Duration,
        routes: InterfaceRoutes<'_>,
        bytes: &'a [u8],
        has_sends: impl FnOnce(Ipv4Addr) -> bool,
    ) -> Result<Option<&'a [u8]>, DropReason> {
        let frame = Frame::new(bytes)?;
        if frame.source().is_multicast() {
            return Err(DropReason::BadSource);
        }
        match frame.ethertype() {
            EtherType::ARP => {
                self.handle_arp(now, routes, &frame, has_sends)?;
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

    /// Makes ARP retries ready and releases packets for expired lookups
    pub(crate) fn advance_time(&mut self, now: Duration, mut expire_sends: impl FnMut(Ipv4Addr) -> usize) {
        while let Some(ip) = self.neighbors.advance_time(now) {
            let echo = self.replies.expire(ip);
            let datagrams = expire_sends(ip);
            self.counters.drops.arp_timeout += u64::from(echo) + datagrams as u64;
        }
    }

    /// Sends a reply or an ARP request, yielding alternate turns to ready UDP
    pub(crate) fn transmit_control(
        &mut self,
        now: Duration,
        routes: InterfaceRoutes<'_>,
        buffer: &mut [u8],
    ) -> Option<Result<usize, BufferTooShort>> {
        let udp_ready = self.neighbors.has_ready_udp();
        if self.udp_turn && udp_ready {
            return None;
        }
        self.udp_turn = udp_ready;
        if !self.replies.has_ready() || self.reply_burst == MAX_REPLY_BURST {
            self.reply_burst = 0;
            if let Some(request) = self.send_arp_request(now, routes, buffer) {
                return Some(request);
            }
        }
        let reply = self.replies.send(buffer)?;
        self.reply_burst += 1;
        Some(reply)
    }

    /// Gives UDP a turn and returns the next hop and its current MAC
    pub(crate) fn next_udp(&mut self, now: Duration) -> Option<(Ipv4Addr, MacAddress)> {
        self.udp_turn = false;
        self.neighbors.next_udp(now)
    }

    /// Writes the Ethernet header and lends exactly the requested IPv4 packet
    pub(crate) fn ipv4_frame<'a>(
        &self,
        buffer: &'a mut [u8],
        mac: MacAddress,
        packet_len: usize,
    ) -> Result<&'a mut [u8], BufferTooShort> {
        let frame = buffer
            .get_mut(..ethernet::HEADER_LEN + packet_len)
            .ok_or(BufferTooShort)?;
        write_header(frame, mac, self.config.mac, EtherType::IPV4)?;
        Ok(&mut frame[ethernet::HEADER_LEN..])
    }

    /// Counts the frame or the drop and returns the length only on success
    pub(crate) fn count_transmit(&mut self, result: Result<usize, BufferTooShort>) -> Option<usize> {
        let len = result.ok();
        if len.is_some() {
            self.counters.sent += 1;
        } else {
            self.counters.drops.buffer_too_short += 1;
        }
        len
    }

    /// Returns when a reply or datagram is ready or an ARP timer is due
    pub(crate) fn next_deadline(&self) -> Option<Duration> {
        if self.replies.has_ready() || self.neighbors.has_ready_udp() {
            return Some(Duration::ZERO); // now
        }
        self.neighbors.next_deadline()
    }

    /// Queues a ready reply and returns its payload to be written
    fn add_reply(
        &mut self,
        destination: MacAddress,
        ethertype: EtherType,
        payload_len: usize,
    ) -> Result<&mut [u8], DropReason> {
        if payload_len > self.config.mtu {
            return Err(DropReason::ReplyTooLong);
        }
        let frame = self
            .replies
            .add(ethernet::HEADER_LEN + payload_len)
            .ok_or(DropReason::NoReplySlot)?;
        write_header(frame, destination, self.config.mac, ethertype)?;
        Ok(&mut frame[ethernet::HEADER_LEN..])
    }

    /// Queues an echo reply for `next_hop`, deferring its Ethernet header
    /// until ARP resolves, and returns the IPv4 packet to be written
    pub(crate) fn add_echo_reply(
        &mut self,
        now: Duration,
        next_hop: Ipv4Addr,
        len: usize,
    ) -> Result<&mut [u8], DropReason> {
        if len > self.config.mtu {
            return Err(DropReason::ReplyTooLong);
        }
        if !self.replies.can_queue_echo(next_hop) {
            return Err(DropReason::NoReplySlot);
        }
        if let Some(mac) = self.neighbors.find(now, next_hop)? {
            return self.add_reply(mac, EtherType::IPV4, len);
        }
        let (frame, replaced) = self
            .replies
            .defer(next_hop, ethernet::HEADER_LEN + len)
            .ok_or(DropReason::UnknownNeighbor)?;
        if replaced {
            self.counters.drops.echo_replaced += 1;
        }
        Ok(&mut frame[ethernet::HEADER_LEN..])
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
