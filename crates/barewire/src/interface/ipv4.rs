//! The IPv4 that an interface receives, and the pings it answers

use core::time::Duration;

use barewire_packet::ethernet::{EtherType, Frame};
use barewire_packet::icmpv4::{self, MessageType};
use barewire_packet::{IpProtocol, MacAddress, ipv4};

use super::Interface;
use crate::counters::DropReason;

/// The TTL of the packets the stack sends: the default that IANA recommends,
/// in the IP Time to Live Parameter list of its Internet Protocol Version 4
/// (IPv4) Parameters registry
const TTL: u8 = 64;

impl Interface {
    /// Handles an IPv4 packet, if it is a whole one for one of the interface's
    /// addresses
    pub(super) fn handle_ipv4(
        &mut self,
        now: Duration,
        frame: &Frame<&[u8]>,
    ) -> Result<(), DropReason> {
        // A packet for one host does not travel in a broadcast (RFC 1122,
        // section 3.3.6)
        if frame.destination() != self.config.mac {
            return Err(DropReason::NotForUs);
        }
        let packet = ipv4::Packet::new(frame.payload())?;
        if !packet.verify_checksum() {
            return Err(DropReason::BadChecksum);
        }
        if !self.has_address(packet.destination()) {
            return Err(DropReason::NotForUs);
        }
        if !self.is_valid_source(packet.source()) {
            return Err(DropReason::BadSource);
        }
        if packet.more_fragments() || packet.fragment_offset() != 0 {
            return Err(DropReason::Unsupported);
        }
        match packet.protocol() {
            IpProtocol::ICMP => self.handle_icmpv4(now, frame.source(), &packet),
            _ => Err(DropReason::Unsupported),
        }
    }

    /// Answers a ping that came from `source`
    fn handle_icmpv4(
        &mut self,
        now: Duration,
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

        let destination = if self.address_for(packet.source()).is_some() {
            self.neighbors
                .find(now, packet.source())
                .ok_or(DropReason::UnknownNeighbor)?
        } else {
            source // there are no routes yet: it goes back the way it came
        };
        let len = ipv4::MIN_HEADER_LEN + packet.payload().len();
        let payload = self.add_reply(destination, EtherType::IPV4, len)?;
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
}
