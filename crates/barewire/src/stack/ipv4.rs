//! The IPv4 packets the stack receives and sends

use core::net::{Ipv4Addr, SocketAddrV4};
use core::time::Duration;

use barewire_packet::icmpv4::{self, MessageType};
use barewire_packet::{self as packet, IpProtocol, MacAddress, ethernet, ipv4, udp};

use super::{InterfaceId, Stack, UdpDatagram};
use crate::counters::{BufferTooShort, DropReason};
use crate::interface::Interface;

/// The TTL of the packets the stack sends: the default that IANA recommends,
/// in the IP Time to Live Parameter list of its Internet Protocol Version 4
/// (IPv4) Parameters registry
const TTL: u8 = 64;

impl Stack {
    /// Handles an IPv4 packet that arrived through an interface, if it is a
    /// whole one for one of the interface's addresses
    pub(super) fn receive_ipv4(&mut self, now: Duration, id: InterfaceId, packet: &[u8]) -> Result<(), DropReason> {
        let packet = ipv4::Packet::new(packet)?;
        if !packet.verify_checksum() {
            return Err(DropReason::BadChecksum);
        }
        let routes = self.routes.of(id);
        if !routes.is_own(packet.destination()) {
            return Err(DropReason::NotForUs);
        }
        if !routes.can_be_another_host(packet.source()) {
            return Err(DropReason::BadSource);
        }
        if packet.more_fragments() || packet.fragment_offset() != 0 {
            return Err(DropReason::Unsupported);
        }
        match packet.protocol() {
            IpProtocol::ICMP => self.receive_icmpv4(now, id, &packet),
            IpProtocol::UDP => self.receive_udp(id, &packet),
            _ => Err(DropReason::Unsupported),
        }
    }

    /// Validates a UDP datagram and passes it to the socket table for delivery
    fn receive_udp(&mut self, interface: InterfaceId, packet: &ipv4::Packet<&[u8]>) -> Result<(), DropReason> {
        let datagram = udp::Datagram::new(packet.payload())?;
        let source = packet.source();
        let destination = packet.destination();

        // IPv4 allows an omitted UDP checksum. Silently drop datagrams with
        // an invalid checksum (RFC 1122, section 4.1.3.4)
        if datagram.verify_ipv4_checksum(source, destination) == udp::ChecksumStatus::Invalid {
            return Err(DropReason::BadChecksum);
        }

        self.udp.receive(UdpDatagram {
            interface,
            source: SocketAddrV4::new(source, datagram.source_port()),
            destination: SocketAddrV4::new(destination, datagram.destination_port()),
            payload: datagram.payload(),
        })
    }

    /// Answers a ping
    fn receive_icmpv4(
        &mut self,
        now: Duration,
        id: InterfaceId,
        packet: &ipv4::Packet<&[u8]>,
    ) -> Result<(), DropReason> {
        let request = icmpv4::Message::new(packet.payload())?;
        if !request.verify_checksum() {
            return Err(DropReason::BadChecksum);
        }
        if request.message_type() != MessageType::ECHO_REQUEST {
            return Err(DropReason::Unsupported);
        }
        // Echo requests and replies use code 0 (RFC 792, page 14)
        if request.code() != 0 {
            return Err(DropReason::Malformed);
        }

        // from the address that the request was for (RFC 1122, section 3.2.2.6)
        let (source, destination) = (packet.destination(), packet.source());
        let len = packet.payload().len();
        let payload = self.add_echo_reply(now, id, source, destination, len)?;
        payload.copy_from_slice(packet.payload());
        let mut reply = icmpv4::Message::new(payload)?;
        reply.set_message_type(MessageType::ECHO_REPLY);
        reply.fill_checksum();
        Ok(())
    }

    /// Routes and queues an echo reply on the incoming interface and returns
    /// its payload of `payload_len` bytes, to be written
    fn add_echo_reply(
        &mut self,
        now: Duration,
        id: InterfaceId,
        source: Ipv4Addr,
        destination: Ipv4Addr,
        payload_len: usize,
    ) -> Result<&mut [u8], DropReason> {
        let route = self
            .routes
            .lookup(source, destination, Some(id))
            .ok_or(DropReason::NoRoute)?;
        // its total length has 16 bits (RFC 791, section 3.1)
        let len = payload_len
            .checked_add(ipv4::MIN_HEADER_LEN)
            .filter(|&len| u16::try_from(len).is_ok())
            .ok_or(DropReason::ReplyTooLong)?;
        let interface = &mut self.interfaces[route.interface.0];
        let packet = interface.add_echo_reply(now, route.next_hop, len)?;
        Ok(write_header(packet, IpProtocol::ICMP, route.source, destination)?)
    }
}

/// Writes a complete UDP frame into the device buffer and returns its length
pub(super) fn write_udp(
    interface: &Interface,
    buffer: &mut [u8],
    mac: MacAddress,
    datagram: UdpDatagram<'_>,
) -> Result<usize, BufferTooShort> {
    let len = ipv4::MIN_HEADER_LEN + udp::HEADER_LEN + datagram.payload.len();
    let packet = interface.ipv4_frame(buffer, mac, len)?;
    let source = *datagram.source.ip();
    let destination = *datagram.destination.ip();
    let payload = write_header(packet, IpProtocol::UDP, source, destination)?;
    let mut udp = udp::Datagram::init(payload)?;
    udp.set_source_port(datagram.source.port());
    udp.set_destination_port(datagram.destination.port());
    udp.payload_mut().copy_from_slice(datagram.payload);
    udp.fill_ipv4_checksum(source, destination);
    Ok(ethernet::HEADER_LEN + len)
}

/// Writes an IPv4 header without options and returns the payload to fill
fn write_header(
    packet: &mut [u8],
    protocol: IpProtocol,
    source: Ipv4Addr,
    destination: Ipv4Addr,
) -> Result<&mut [u8], packet::Error> {
    let mut header = ipv4::Packet::init(&mut *packet)?;
    // A packet that is never fragmented needs no identification (RFC 6864)
    header.set_dont_fragment(true);
    header.set_ttl(TTL);
    header.set_protocol(protocol);
    header.set_source(source);
    header.set_destination(destination);
    header.fill_checksum();
    Ok(&mut packet[ipv4::MIN_HEADER_LEN..])
}
