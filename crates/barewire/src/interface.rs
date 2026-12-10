//! The interfaces of the stack

use alloc::vec::Vec;
use core::net::Ipv4Addr;
use core::time::Duration;

use barewire_packet::MacAddress;
use barewire_packet::ethernet::{self, EtherType, Frame};

use crate::counters::{Counters, DropReason};
use crate::neighbors::{Neighbors, Seed};
use crate::replies::Replies;
use crate::{Error, Received};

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

/// An address of an interface, and the network it is in
struct Address {
    ip: Ipv4Addr,
    /// How many bits, from the first, are the ones of the network
    prefix_len: u8,
}

impl Address {
    /// Creates an address, checking its prefix
    fn new(ip: Ipv4Addr, prefix_len: u8) -> Result<Self, Error> {
        if prefix_len > 32 {
            return Err(Error::InvalidPrefix);
        }
        Ok(Self { ip, prefix_len })
    }

    /// Returns the mask of the network: a one in each of its bits
    fn mask(&self) -> u32 {
        let host_bits = 32 - u32::from(self.prefix_len);
        u32::MAX.checked_shl(host_bits).unwrap_or(0) // a shift by 32 would overflow
    }

    /// Returns `true` if `ip` is in the network
    fn contains(&self, ip: Ipv4Addr) -> bool {
        (self.ip.to_bits() ^ ip.to_bits()) & self.mask() == 0
    }

    /// Returns `true` if `ip` is the first or the last of the network, which
    /// no host can have (RFC 1122, section 3.2.1.3)
    ///
    /// In a network of two addresses, both are of hosts (RFC 3021), and so is
    /// the only one in a network of one.
    fn is_reserved(&self, ip: Ipv4Addr) -> bool {
        let host = ip.to_bits() & !self.mask();
        self.prefix_len < 31 && self.contains(ip) && (host == 0 || host == !self.mask())
    }
}

/// An interface, through which the stack receives and sends frames
pub(crate) struct Interface {
    config: InterfaceConfig,
    addresses: Vec<Address>,
    gateway: Option<Ipv4Addr>,
    neighbors: Neighbors,
    replies: Replies,
    counters: Counters,
}

impl Interface {
    /// Creates an interface without addresses
    pub(crate) fn new(config: InterfaceConfig, seed: Seed) -> Result<Self, Error> {
        Ok(Self {
            config,
            addresses: Vec::new(),
            gateway: None,
            neighbors: Neighbors::new(config.max_neighbors, config.confirm_neighbors_after, seed),
            replies: config.reserve_replies()?,
            counters: Counters::default(),
        })
    }

    /// Changes the configuration, drops the replies that wait, and forgets the
    /// neighbors that no longer fit
    pub(crate) fn configure(&mut self, config: InterfaceConfig) -> Result<(), Error> {
        let replies = config.reserve_replies()?;
        let waiting = self.replies.waiting() as u64;
        self.counters.count_drops(DropReason::Reconfigured, waiting);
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
        let new = Address::new(ip, prefix_len)?;
        if let Some(address) = self.addresses.iter_mut().find(|address| address.ip == ip) {
            *address = new;
            return Ok(());
        }
        self.addresses
            .try_reserve_exact(1)
            .map_err(|_| Error::OutOfMemory)?;
        self.addresses.push(new);
        Ok(())
    }

    /// Removes an address, if the interface has it
    pub(crate) fn remove_address(&mut self, ip: Ipv4Addr) {
        self.addresses.retain(|address| address.ip != ip);
    }

    /// Sets the gateway, or removes it with `None`
    pub(crate) fn set_gateway(&mut self, gateway: Option<Ipv4Addr>) {
        self.gateway = gateway;
    }

    /// Returns `true` if the interface has an address
    fn has_address(&self, ip: Ipv4Addr) -> bool {
        self.addresses.iter().any(|address| address.ip == ip)
    }

    /// Returns the interface's address in the same network as `ip`, if any
    fn address_for(&self, ip: Ipv4Addr) -> Option<Ipv4Addr> {
        let address = self.addresses.iter().find(|address| address.contains(ip));
        address.map(|address| address.ip)
    }

    /// Returns `true` if `ip` can be a neighbor: a host in one of the
    /// interface's networks
    fn is_neighbor(&self, ip: Ipv4Addr) -> bool {
        self.is_valid_source(ip) && self.address_for(ip).is_some()
    }

    /// Returns the neighbor that a packet for `ip` goes to: `ip` itself if it is
    /// in one of the interface's networks, or else the gateway (RFC 1122,
    /// section 3.3.1.1)
    fn next_hop(&self, ip: Ipv4Addr) -> Option<Ipv4Addr> {
        let next_hop = if self.address_for(ip).is_some() {
            ip
        } else {
            self.gateway?
        };
        self.is_neighbor(next_hop).then_some(next_hop)
    }

    /// Returns `true` if a packet can come from `ip` (RFC 1122, section
    /// 3.2.1.3)
    fn is_valid_source(&self, ip: Ipv4Addr) -> bool {
        let is_special =
            ip.is_unspecified() || ip.is_broadcast() || ip.is_multicast() || ip.is_loopback();
        let is_ours_or_reserved = |address: &Address| address.ip == ip || address.is_reserved(ip);
        !is_special && !self.addresses.iter().any(is_ours_or_reserved)
    }

    /// Handles a frame that arrived
    pub(crate) fn receive(&mut self, now: Duration, frame: &[u8]) -> Received {
        self.counters.received += 1;
        match self.handle(now, frame) {
            Ok(()) => Received::Handled,
            Err(reason) => {
                self.counters.count_drops(reason, 1);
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
                Err(reason) => self.counters.count_drops(reason, 1),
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
    ) -> Option<Result<usize, DropReason>> {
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
) -> Result<(), DropReason> {
    let mut frame = Frame::new(frame)?;
    frame.set_destination(destination);
    frame.set_source(source);
    frame.set_ethertype(ethertype);
    Ok(())
}
