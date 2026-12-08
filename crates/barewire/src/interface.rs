//! The interfaces of the stack

use alloc::vec::Vec;
use core::net::Ipv4Addr;

use barewire_packet::arp::{self, Operation};
use barewire_packet::ethernet::{self, EtherType, Frame};
use barewire_packet::icmpv4::{self, MessageType};
use barewire_packet::{IpProtocol, MacAddress, ipv4};

use crate::Error;
use crate::counters::{Counters, DropReason};
use crate::replies::Replies;

/// The TTL of the packets the stack sends: the default that IANA recommends,
/// in the IP Time to Live Parameter list of its Internet Protocol Version 4
/// (IPv4) Parameters registry
const TTL: u8 = 64;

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
    addresses: Vec<Ipv4Addr>,
    replies: Replies,
    counters: Counters,
}

impl Interface {
    /// Creates an interface without addresses
    pub(crate) fn new(config: InterfaceConfig) -> Result<Self, Error> {
        Ok(Self {
            config,
            addresses: Vec::new(),
            replies: config.reserve_replies()?,
            counters: Counters::default(),
        })
    }

    /// Changes the configuration, and drops the replies that wait
    pub(crate) fn configure(&mut self, config: InterfaceConfig) -> Result<(), Error> {
        let replies = config.reserve_replies()?;
        let waiting = self.replies.waiting() as u64;
        self.counters.count_drops(DropReason::Reconfigured, waiting);
        self.replies = replies;
        self.config = config;
        Ok(())
    }

    /// Returns what the interface has counted
    pub(crate) fn counters(&self) -> &Counters {
        &self.counters
    }

    /// Adds an address, unless the interface already has it
    pub(crate) fn add_address(&mut self, ip: Ipv4Addr) -> Result<(), Error> {
        if !self.addresses.contains(&ip) {
            self.addresses
                .try_reserve_exact(1)
                .map_err(|_| Error::OutOfMemory)?;
            self.addresses.push(ip);
        }
        Ok(())
    }

    /// Removes an address, if the interface has it
    pub(crate) fn remove_address(&mut self, ip: Ipv4Addr) {
        self.addresses.retain(|&address| address != ip);
    }

    /// Handles a frame that arrived
    pub(crate) fn receive(&mut self, frame: &[u8]) {
        self.counters.received += 1;
        if let Err(reason) = self.handle(frame) {
            self.counters.count_drops(reason, 1);
        }
    }

    /// Writes the next frame to send at the start of `buffer`, and returns its
    /// length
    pub(crate) fn transmit(&mut self, buffer: &mut [u8]) -> Option<usize> {
        while let Some(result) = self.replies.send(buffer) {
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

    /// Handles a frame, or returns why it is dropped
    fn handle(&mut self, frame: &[u8]) -> Result<(), DropReason> {
        let frame = Frame::new(frame)?;
        match frame.ethertype() {
            EtherType::ARP => self.handle_arp(&frame),
            EtherType::IPV4 => self.handle_ipv4(&frame),
            _ => Err(DropReason::Unsupported),
        }
    }

    /// Answers an ARP request for one of the interface's addresses
    fn handle_arp(&mut self, frame: &Frame<&[u8]>) -> Result<(), DropReason> {
        if frame.destination() != self.config.mac && !frame.destination().is_broadcast() {
            return Err(DropReason::NotForUs);
        }
        let request = arp::Packet::new(frame.payload())?;
        if !request.is_ethernet_ipv4() || request.operation() != Operation::REQUEST {
            return Err(DropReason::Unsupported);
        }
        if !self.addresses.contains(&request.target_ip()) {
            return Err(DropReason::NotForUs);
        }

        let mac = self.config.mac;
        let payload = self.add_reply(request.sender_mac(), EtherType::ARP, arp::LEN)?;
        let mut reply = arp::Packet::new(payload)?;
        reply.set_ethernet_ipv4();
        reply.set_operation(Operation::REPLY);
        reply.set_sender_mac(mac);
        reply.set_sender_ip(request.target_ip());
        reply.set_target_mac(request.sender_mac());
        reply.set_target_ip(request.sender_ip());
        Ok(())
    }

    /// Handles an IPv4 packet, if it is a whole one for one of the interface's
    /// addresses
    fn handle_ipv4(&mut self, frame: &Frame<&[u8]>) -> Result<(), DropReason> {
        // A packet for one host does not travel in a broadcast (RFC 1122,
        // section 3.3.6)
        if frame.destination() != self.config.mac {
            return Err(DropReason::NotForUs);
        }
        let packet = ipv4::Packet::new(frame.payload())?;
        if !packet.verify_checksum() {
            return Err(DropReason::BadChecksum);
        }
        if !self.addresses.contains(&packet.destination()) {
            return Err(DropReason::NotForUs);
        }
        if !is_valid_source(packet.source()) {
            return Err(DropReason::BadSource);
        }
        if packet.more_fragments() || packet.fragment_offset() != 0 {
            return Err(DropReason::Unsupported);
        }
        match packet.protocol() {
            IpProtocol::ICMP => self.handle_icmpv4(frame.source(), &packet),
            _ => Err(DropReason::Unsupported),
        }
    }

    /// Answers a ping that came from `source`
    fn handle_icmpv4(
        &mut self,
        source: MacAddress,
        packet: &ipv4::Packet<&[u8]>,
    ) -> Result<(), DropReason> {
        let request = icmpv4::Message::new(packet.payload())?;
        if !request.verify_checksum() {
            return Err(DropReason::BadChecksum);
        }
        if request.message_type() != MessageType::ECHO_REQUEST {
            return Err(DropReason::Unsupported);
        }

        let len = ipv4::MIN_HEADER_LEN + packet.payload().len();
        let payload = self.add_reply(source, EtherType::IPV4, len)?;
        let mut reply = ipv4::Packet::init(payload)?;
        // A packet that is never fragmented needs no identification (RFC 6864)
        reply.set_dont_fragment(true);
        reply.set_ttl(TTL);
        reply.set_protocol(IpProtocol::ICMP);
        reply.set_source(packet.destination());
        reply.set_destination(packet.source());
        reply.fill_checksum();
        reply.payload_mut().copy_from_slice(packet.payload());

        let mut message = icmpv4::Message::new(reply.payload_mut())?;
        message.set_message_type(MessageType::ECHO_REPLY);
        message.fill_checksum();
        Ok(())
    }

    /// Adds a reply to the ones that wait, and returns its payload, to be
    /// written
    ///
    /// Adds nothing if the reply is not for one host, is longer than the MTU,
    /// or has no slot to wait in.
    fn add_reply(
        &mut self,
        destination: MacAddress,
        ethertype: EtherType,
        payload_len: usize,
    ) -> Result<&mut [u8], DropReason> {
        if !destination.is_unicast() {
            return Err(DropReason::BadSource);
        }
        if payload_len > self.config.mtu {
            return Err(DropReason::ReplyTooLong);
        }
        let bytes = self
            .replies
            .add(ethernet::HEADER_LEN + payload_len)
            .ok_or(DropReason::NoReplySlot)?;
        let mut frame = Frame::new(bytes)?;
        frame.set_destination(destination);
        frame.set_source(self.config.mac);
        frame.set_ethertype(ethertype);
        Ok(&mut frame.into_inner()[ethernet::HEADER_LEN..])
    }
}

/// Returns `true` if a packet can come from `ip` (RFC 1122, section 3.2.1.3)
fn is_valid_source(ip: Ipv4Addr) -> bool {
    !(ip.is_unspecified() || ip.is_broadcast() || ip.is_multicast() || ip.is_loopback())
}
