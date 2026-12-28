//! A test host with a fixed transmit buffer and a virtual clock

use std::net::Ipv4Addr;
use std::time::Duration;

use barewire::packet::arp::{self, Operation};
use barewire::packet::ethernet::{self, EtherType, Frame};
use barewire::packet::{IpProtocol, MacAddress, icmpv4, ipv4, udp};
use barewire::{InterfaceConfig, InterfaceId, Received, Stack};

pub const IP: Ipv4Addr = address(2);
pub const PEER: Ipv4Addr = address(1);
pub const CONFIG: InterfaceConfig = InterfaceConfig {
    mac: mac(IP),
    mtu: 1500,
    reply_slots: 8,
    max_neighbors: 8,
    confirm_neighbors_after: Duration::from_secs(30),
};

pub const fn address(last: u8) -> Ipv4Addr {
    Ipv4Addr::new(10, 77, 0, last)
}

pub fn other_addresses(count: u8) -> impl Iterator<Item = Ipv4Addr> {
    (0..count).map(|n| Ipv4Addr::new(10, 78, n, 2))
}

const fn mac(ip: Ipv4Addr) -> MacAddress {
    MacAddress([2, 0, 0, 0, 0, ip.octets()[3]])
}

pub fn arp(operation: Operation, from: Ipv4Addr, target: Ipv4Addr) -> [u8; ethernet::HEADER_LEN + arp::LEN] {
    let mut bytes = [0; ethernet::HEADER_LEN + arp::LEN];
    let mut frame = Frame::new(&mut bytes[..]).unwrap();
    frame.set_destination(CONFIG.mac);
    frame.set_source(mac(from));
    frame.set_ethertype(EtherType::ARP);
    let mut packet = arp::Packet::new(frame.payload_mut()).unwrap();
    packet.set_ethernet_ipv4();
    packet.set_operation(operation);
    packet.set_sender_ip(from);
    packet.set_sender_mac(mac(from));
    packet.set_target_ip(target);
    packet.set_target_mac(CONFIG.mac);
    bytes
}

pub fn ping(from: Ipv4Addr) -> [u8; ethernet::HEADER_LEN + ipv4::MIN_HEADER_LEN + icmpv4::HEADER_LEN] {
    let mut bytes = [0; ethernet::HEADER_LEN + ipv4::MIN_HEADER_LEN + icmpv4::HEADER_LEN];
    let mut frame = Frame::new(&mut bytes[..]).unwrap();
    frame.set_destination(CONFIG.mac);
    frame.set_source(mac(from));
    frame.set_ethertype(EtherType::IPV4);
    let mut packet = ipv4::Packet::init(frame.payload_mut()).unwrap();
    packet.set_source(from);
    packet.set_destination(IP);
    packet.set_ttl(64);
    packet.set_protocol(IpProtocol::ICMP);
    packet.fill_checksum();
    let mut message = icmpv4::Message::init(packet.payload_mut()).unwrap();
    message.set_message_type(icmpv4::MessageType::ECHO_REQUEST);
    message.fill_checksum();
    bytes
}

/// A datagram from PEER:9000 to IP:8080
pub fn udp(payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; ethernet::HEADER_LEN + ipv4::MIN_HEADER_LEN + udp::HEADER_LEN + payload.len()];
    let mut frame = Frame::new(&mut bytes[..]).unwrap();
    frame.set_destination(CONFIG.mac);
    frame.set_source(mac(PEER));
    frame.set_ethertype(EtherType::IPV4);
    let mut packet = ipv4::Packet::init(frame.payload_mut()).unwrap();
    packet.set_source(PEER);
    packet.set_destination(IP);
    packet.set_ttl(64);
    packet.set_protocol(IpProtocol::UDP);
    packet.fill_checksum();
    let mut datagram = udp::Datagram::init(packet.payload_mut()).unwrap();
    datagram.set_source_port(9000);
    datagram.set_destination_port(8080);
    datagram.payload_mut().copy_from_slice(payload);
    datagram.fill_ipv4_checksum(PEER, IP);
    bytes
}

pub struct Host {
    pub stack: Stack,
    pub id: InterfaceId,
    pub now: Duration,
    buffer: [u8; ethernet::HEADER_LEN + CONFIG.mtu],
}

impl Host {
    pub fn new(config: InterfaceConfig) -> Self {
        let mut stack = Stack::new([7; 16]);
        let id = stack.add_interface(config).unwrap();
        Self {
            stack,
            id,
            now: Duration::ZERO,
            buffer: [0; ethernet::HEADER_LEN + CONFIG.mtu],
        }
    }

    pub fn connected() -> Self {
        Self::on_link(IP)
    }

    pub fn on_link(ip: Ipv4Addr) -> Self {
        let mut host = Self::new(InterfaceConfig { mac: mac(ip), ..CONFIG });
        host.stack.add_address(host.id, ip, 24).unwrap();
        host
    }

    /// Gives an interface an address in each of `count` other networks
    pub fn add_networks(&mut self, id: InterfaceId, count: u8) {
        for ip in other_addresses(count) {
            self.stack.add_address(id, ip, 24).unwrap();
        }
    }

    pub fn receive(&mut self, bytes: &[u8]) -> Received {
        self.stack.receive(self.now, self.id, bytes).unwrap()
    }

    pub fn transmit(&mut self) -> Option<&[u8]> {
        let len = self.stack.transmit(self.now, self.id, &mut self.buffer).unwrap()?;
        Some(&self.buffer[..len])
    }

    pub fn expect_arp(&mut self, operation: Operation, target: Ipv4Addr) {
        let frame = Frame::new(self.transmit().unwrap()).unwrap();
        assert_eq!(frame.ethertype(), EtherType::ARP);
        let packet = arp::Packet::new(frame.payload()).unwrap();
        assert_eq!(packet.operation(), operation);
        assert_eq!(packet.target_ip(), target);
    }

    pub fn learn(&mut self, ip: Ipv4Addr) {
        assert_eq!(self.receive(&arp(Operation::REQUEST, ip, IP)), Received::Handled);
        self.expect_arp(Operation::REPLY, ip);
        assert_eq!(self.stack.counters(self.id).unwrap().not_learned, 0);
    }

    pub fn expect_echo_reply(&mut self, next_hop: Ipv4Addr) {
        let frame = Frame::new(self.transmit().unwrap()).unwrap();
        assert_eq!(frame.destination(), mac(next_hop));
        let packet = ipv4::Packet::new(frame.payload()).unwrap();
        let message = icmpv4::Message::new(packet.payload()).unwrap();
        assert_eq!(message.message_type(), icmpv4::MessageType::ECHO_REPLY);
        assert!(message.verify_checksum());
    }
}
