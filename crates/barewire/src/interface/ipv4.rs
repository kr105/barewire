//! The IPv4 that an interface receives, and the pings it answers

use core::time::Duration;

use barewire_packet::ethernet::{EtherType, Frame};
use barewire_packet::icmpv4::{self, MessageType};
use barewire_packet::{IpProtocol, ipv4};

use super::Interface;
use crate::counters::DropReason;
use crate::routes::Route;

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
        let route_back = self.route_back(packet.source())?;
        if packet.more_fragments() || packet.fragment_offset() != 0 {
            return Err(DropReason::Unsupported);
        }
        match packet.protocol() {
            IpProtocol::ICMP => self.handle_icmpv4(now, &packet, route_back),
            _ => Err(DropReason::Unsupported),
        }
    }

    /// Answers a ping, through the route back to who sent it
    fn handle_icmpv4(
        &mut self,
        now: Duration,
        packet: &ipv4::Packet<&[u8]>,
        route_back: Option<Route>,
    ) -> Result<(), DropReason> {
        let request = icmpv4::Message::new(packet.payload())?;
        if !request.verify_checksum() {
            return Err(DropReason::BadChecksum);
        }
        if request.message_type() != MessageType::ECHO_REQUEST {
            return Err(DropReason::Unsupported);
        }

        let next_hop = self
            .next_hop(packet.source(), route_back)
            .ok_or(DropReason::NoRoute)?;
        let destination = self
            .neighbors
            .find(now, next_hop)
            .ok_or(DropReason::UnknownNeighbor)?;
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
