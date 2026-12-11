//! The interfaces of the stack

use core::net::Ipv4Addr;
use core::time::Duration;

use barewire_packet::ethernet::{self, EtherType, Frame};
use barewire_packet::{self as packet, MacAddress};

use crate::counters::{BufferTooShort, Counters, DropReason};
use crate::neighbors::Neighbors;
use crate::replies::Replies;
use crate::routes::{Route, Routes, is_special};
use crate::{Error, Received, Seed};

mod arp;
mod ipv4;

/// How an interface is configured
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InterfaceConfig {
    /// The MAC address
    pub mac: MacAddress,
    /// The length of the longest packet it sends, without the Ethernet header
    pub mtu: usize,
    /// How many replies can wait to be sent
    ///
    /// Each takes the memory of the longest frame, whatever its length.
    pub reply_slots: usize,
    /// How many neighbors it remembers at most
    pub max_neighbors: usize,
    /// How long it uses a neighbor without confirming its MAC address again
    ///
    /// At least a second. RFC 1122, section 2.3.2.1, suggests a minute or less.
    pub confirm_neighbors_after: Duration,
}

impl InterfaceConfig {
    /// Reserves the memory of the replies
    fn reserve_replies(&self) -> Result<Replies, Error> {
        let slot_len = self
            .mtu
            .checked_add(ethernet::HEADER_LEN)
            .ok_or(Error::OutOfMemory)?;
        Replies::new(self.reply_slots, slot_len).map_err(|_| Error::OutOfMemory)
    }
}

/// An interface, through which the stack receives and sends frames
pub(crate) struct Interface {
    config: InterfaceConfig,
    routes: Routes,
    neighbors: Neighbors,
    replies: Replies,
    counters: Counters,
}

impl Interface {
    /// Creates an interface without addresses
    pub(crate) fn new(config: InterfaceConfig, seed: Seed) -> Result<Self, Error> {
        Ok(Self {
            config,
            routes: Routes::new(seed),
            neighbors: Neighbors::new(config.max_neighbors, config.confirm_neighbors_after, seed),
            replies: config.reserve_replies()?,
            counters: Counters::default(),
        })
    }

    /// Changes the configuration, drops the replies that wait, and forgets the
    /// neighbors that no longer fit
    pub(crate) fn configure(&mut self, config: InterfaceConfig) -> Result<(), Error> {
        let replies = config.reserve_replies()?;
        self.counters.drops.reconfigured += self.replies.waiting() as u64;
        self.replies = replies;
        self.neighbors
            .configure(config.max_neighbors, config.confirm_neighbors_after);
        self.config = config;
        Ok(())
    }

    /// Returns what the interface has counted
    pub(crate) fn counters(&self) -> &Counters {
        &self.counters
    }

    /// Adds an address, or changes its prefix if the interface already has it
    pub(crate) fn add_address(&mut self, ip: Ipv4Addr, prefix_len: u8) -> Result<(), Error> {
        self.routes.add_address(ip, prefix_len)
    }

    /// Removes an address, if the interface has it
    pub(crate) fn remove_address(&mut self, ip: Ipv4Addr) {
        self.routes.remove_address(ip);
    }

    /// Adds a route, directly on the link or through a gateway
    pub(crate) fn add_route(
        &mut self,
        network: Ipv4Addr,
        prefix_len: u8,
        gateway: Option<Ipv4Addr>,
    ) -> Result<(), Error> {
        self.routes.add_route(network, prefix_len, gateway)
    }

    /// Removes an explicit route, if the interface has it
    pub(crate) fn remove_route(&mut self, network: Ipv4Addr, prefix_len: u8) -> Result<(), Error> {
        self.routes.remove_route(network, prefix_len)
    }

    /// Returns `true` if the interface has an address
    fn has_address(&self, ip: Ipv4Addr) -> bool {
        self.routes.is_own(ip)
    }

    /// Returns `true` if `ip` can be the address of another host: one that
    /// packets come from and go to (RFC 1122, section 3.2.1.3)
    fn can_be_another_host(&self, ip: Ipv4Addr) -> bool {
        !is_special(ip) && !self.routes.is_own(ip) && !self.routes.is_reserved(ip)
    }

    /// Returns the interface's address to use when talking to `ip`, if `ip` can
    /// be a neighbor
    fn address_for(&self, ip: Ipv4Addr) -> Option<Ipv4Addr> {
        if !self.can_be_another_host(ip) {
            return None;
        }
        match self.routes.find(ip) {
            Some(Route::OnLink { source }) => Some(source),
            _ => None,
        }
    }

    /// Returns `true` if `ip` can be a neighbor: a host reached directly on the
    /// link
    fn is_neighbor(&self, ip: Ipv4Addr) -> bool {
        self.address_for(ip).is_some()
    }

    /// Returns the neighbor that a packet for `ip` goes to: `ip` itself if it
    /// is reached directly on the link, or else the gateway (RFC 1122, section
    /// 3.3.1.1)
    fn next_hop(&self, ip: Ipv4Addr) -> Option<Ipv4Addr> {
        if !self.can_be_another_host(ip) {
            return None;
        }
        match self.routes.find(ip)? {
            Route::OnLink { .. } => Some(ip),
            Route::Gateway(gateway) if self.is_neighbor(gateway) => Some(gateway),
            Route::Gateway(_) => None,
        }
    }

    /// Handles a frame that arrived
    pub(crate) fn receive(&mut self, now: Duration, frame: &[u8]) -> Received {
        self.counters.received += 1;
        match self.handle(now, frame) {
            Ok(()) => Received::Handled,
            Err(reason) => {
                self.counters.count_drop(reason);
                Received::Dropped(reason)
            }
        }
    }

    /// Writes the next frame to send at the start of `buffer`, and returns its
    /// length
    pub(crate) fn transmit(&mut self, now: Duration, buffer: &mut [u8]) -> Option<usize> {
        while let Some(result) = self.next_frame(now, buffer) {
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

    /// Writes the next frame to send, or returns why it is dropped: first the
    /// replies, then the ARP requests
    fn next_frame(
        &mut self,
        now: Duration,
        buffer: &mut [u8],
    ) -> Option<Result<usize, BufferTooShort>> {
        self.replies
            .send(buffer)
            .or_else(|| self.send_arp_request(now, buffer))
    }

    /// Returns when `transmit` has something to send, even if nothing arrives
    pub(crate) fn next_deadline(&self) -> Option<Duration> {
        if self.replies.waiting() > 0 {
            return Some(Duration::ZERO); // now
        }
        self.neighbors.next_deadline()
    }

    /// Handles a frame, or returns why it is dropped
    fn handle(&mut self, now: Duration, frame: &[u8]) -> Result<(), DropReason> {
        let frame = Frame::new(frame)?;
        if frame.source().is_multicast() {
            return Err(DropReason::BadSource);
        }
        match frame.ethertype() {
            EtherType::ARP => self.handle_arp(now, &frame),
            EtherType::IPV4 => self.handle_ipv4(now, &frame),
            _ => Err(DropReason::Unsupported),
        }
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
