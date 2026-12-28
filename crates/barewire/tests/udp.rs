//! End-to-end UDP over Ethernet links driven by a virtual clock

use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use barewire::packet::arp::{self, Operation};
use barewire::packet::ethernet::{self, EtherType, Frame};
use barewire::packet::{IpProtocol, MacAddress, ipv4, udp};
use barewire::{DropReason, Drops, Error, InterfaceConfig, InterfaceId, Received, Stack, UdpDatagram, UdpSocketId};

const START: Duration = Duration::ZERO;
const MAX_PACKET: usize = u16::MAX as usize;

fn attach(stack: &mut Stack, ip: Ipv4Addr, mac: MacAddress, mtu: usize) -> InterfaceId {
    let id = stack
        .add_interface(InterfaceConfig {
            mac,
            mtu,
            reply_slots: 2,
            max_neighbors: 4,
            confirm_neighbors_after: Duration::from_secs(30),
        })
        .unwrap();
    stack.add_address(id, ip, 24).unwrap();
    id
}

fn transmit<'a>(stack: &mut Stack, interface: InterfaceId, now: Duration, buffer: &'a mut [u8]) -> &'a mut [u8] {
    let len = stack.transmit(now, interface, buffer).unwrap().expect("missing frame");
    &mut buffer[..len]
}

struct Host {
    stack: Stack,
    socket: UdpSocketId,
    direct: InterfaceId,
    address: SocketAddrV4,
}

impl Host {
    fn new(number: u8, port: u16) -> Self {
        let mut stack = Stack::new([number; 16]);
        let ip = Ipv4Addr::new(10, 77, 0, number);
        let direct = attach(&mut stack, ip, MacAddress([2, 0, 0, 0, 0, number]), MAX_PACKET);
        let socket = stack.udp_bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port)).unwrap();
        Self {
            stack,
            socket,
            direct,
            address: SocketAddrV4::new(ip, port),
        }
    }

    /// Passes one Ethernet frame to the peer on the direct link
    fn deliver(&mut self, peer: &mut Self, now: Duration, buffer: &mut [u8]) -> Received {
        let frame = transmit(&mut self.stack, self.direct, now, buffer);
        peer.stack.receive(now, peer.direct, frame).unwrap()
    }

    /// Delivers a direct ARP request and leaves the reply on the wire
    fn direct_arp_reply<'a>(&mut self, peer: &mut Self, now: Duration, buffer: &'a mut [u8]) -> &'a [u8] {
        let request: &[u8] = transmit(&mut self.stack, self.direct, now, buffer);
        let frame = Frame::new(request).unwrap();
        assert_eq!(frame.ethertype(), EtherType::ARP);
        assert_eq!(
            arp::Packet::new(frame.payload()).unwrap().operation(),
            Operation::REQUEST
        );
        assert_eq!(peer.stack.receive(now, peer.direct, request), Ok(Received::Handled));

        let reply: &[u8] = transmit(&mut peer.stack, peer.direct, now, buffer);
        let frame = Frame::new(reply).unwrap();
        assert_eq!(frame.ethertype(), EtherType::ARP);
        assert_eq!(arp::Packet::new(frame.payload()).unwrap().operation(), Operation::REPLY);
        reply
    }

    /// Exchanges the ARP request and reply for a pending direct send
    fn resolve_direct(&mut self, peer: &mut Self, now: Duration, buffer: &mut [u8]) {
        let reply = self.direct_arp_reply(peer, now, buffer);
        assert_eq!(self.stack.receive(now, self.direct, reply), Ok(Received::Handled));
    }

    fn expect(&mut self, interface: InterfaceId, source: SocketAddrV4, destination: SocketAddrV4, payload: &[u8]) {
        let actual = self.stack.udp_recv(self.socket).unwrap().expect("missing datagram");
        assert_eq!(
            actual,
            UdpDatagram {
                interface,
                source,
                destination,
                payload
            }
        );
    }

    fn expect_idle(&mut self, now: Duration, buffer: &mut [u8]) {
        assert_eq!(self.stack.udp_next_event(), None);
        assert_eq!(self.stack.udp_recv(self.socket), Ok(None));
        assert_eq!(self.stack.next_deadline(), None);
        assert_eq!(self.stack.transmit(now, self.direct, buffer), Ok(None));
    }
}

#[test]
fn direct_delivery_preserves_both_endpoints_and_every_byte_at_the_ipv4_limit() {
    let mut a = Host::new(1, 8000);
    let mut b = Host::new(2, 9000);
    a.stack.udp_connect(a.socket, b.address).unwrap();
    b.stack.udp_connect(b.socket, a.address).unwrap();
    let mut buffer = vec![0; ethernet::HEADER_LEN + MAX_PACKET];
    let original: Vec<u8> = (0..=65_507_u32).map(|i| (i ^ (i >> 8)).to_le_bytes()[0]).collect();
    assert_eq!(a.stack.udp_send(a.socket, &original), Err(Error::DatagramTooLong));

    for (round, len) in [0, 1, 2, 1471, 1472, 1473, 65_506, 65_507].into_iter().enumerate() {
        let mut payload = original[..len].to_vec();
        a.stack.udp_send(a.socket, &payload).unwrap();
        // The caller owns its bytes again as soon as the send succeeds
        payload.reverse();
        if round == 0 {
            a.resolve_direct(&mut b, START, &mut buffer);
        }
        assert_eq!(a.deliver(&mut b, START, &mut buffer), Received::Handled);
        buffer.fill(0xa5);
        b.expect(b.direct, a.address, b.address, &original[..len]);

        b.stack.udp_send(b.socket, &payload).unwrap();
        assert_eq!(b.deliver(&mut a, START, &mut buffer), Received::Handled);
        buffer.fill(0x5a);
        a.expect(a.direct, b.address, a.address, &payload);
        a.expect_idle(START, &mut buffer);
        b.expect_idle(START, &mut buffer);
    }
    for host in [&a, &b] {
        assert_eq!(host.stack.counters(host.direct).unwrap().drops, Drops::default());
    }
}

#[test]
fn queue_pressure_and_a_lost_datagram_do_not_leak_across_rebinding() {
    let mut a = Host::new(1, 8000);
    let mut b = Host::new(2, 9000);
    let mut buffer = [0; 1514];
    a.stack.udp_connect(a.socket, b.address).unwrap();
    a.stack.udp_set_send_limit(a.socket, 2).unwrap();
    b.stack.udp_set_receive_limit(b.socket, 1).unwrap();
    assert_eq!(b.stack.udp_bind(b.address), Err(Error::AddressInUse));
    a.stack.udp_send(a.socket, b"lost").unwrap();
    a.stack.udp_send(a.socket, b"first").unwrap();
    assert_eq!(a.stack.udp_send(a.socket, b"overflow"), Err(Error::SendQueueFull));

    a.resolve_direct(&mut b, START, &mut buffer);
    assert_eq!(a.stack.udp_next_event(), None);
    // Lose a UDP frame after the device has accepted it
    let lost = transmit(&mut a.stack, a.direct, START, &mut buffer);
    let frame = Frame::new(lost).unwrap();
    assert_eq!(frame.ethertype(), EtherType::IPV4);
    let packet = ipv4::Packet::new(frame.payload()).unwrap();
    assert_eq!(packet.protocol(), IpProtocol::UDP);
    assert_eq!(udp::Datagram::new(packet.payload()).unwrap().payload(), b"lost");
    let (ready, state) = a.stack.udp_next_event().unwrap();
    assert_eq!(ready, a.socket);
    assert!(state.send_capacity.is_some_and(|n| n >= b"overflow".len()));
    a.stack.udp_send(ready, b"overflow").unwrap();
    assert_eq!(a.deliver(&mut b, START, &mut buffer), Received::Handled);
    assert_eq!(
        a.deliver(&mut b, START, &mut buffer),
        Received::Dropped(DropReason::UdpQueueFull)
    );
    b.expect(b.direct, a.address, b.address, b"first");

    a.stack.udp_send(a.socket, b"stale").unwrap();
    assert_eq!(a.deliver(&mut b, START, &mut buffer), Received::Handled);
    let old = b.socket;
    let binding = b.stack.udp_local_addr(old).unwrap();
    b.stack.udp_close(old).unwrap();
    b.socket = b.stack.udp_bind(binding).unwrap();
    b.expect_idle(START, &mut buffer);

    let later = Duration::from_secs(5);
    assert_eq!(a.stack.transmit(later, a.direct, &mut buffer), Ok(None));
    a.stack.udp_send(a.socket, b"fresh").unwrap();
    assert_eq!(a.deliver(&mut b, later, &mut buffer), Received::Handled);
    let (ready, state) = b.stack.udp_next_event().unwrap();
    assert_eq!(ready, b.socket);
    assert!(state.readable);
    assert_eq!(b.stack.udp_recv(old), Err(Error::UnknownSocket));
    b.expect(b.direct, a.address, b.address, b"fresh");
    b.stack.udp_send_to(ready, a.address, b"ack").unwrap();
    assert_eq!(b.deliver(&mut a, later, &mut buffer), Received::Handled);
    a.expect(a.direct, b.address, a.address, b"ack");
    a.expect_idle(later, &mut buffer);
    b.expect_idle(later, &mut buffer);
    assert_eq!(a.stack.counters(a.direct).unwrap().drops, Drops::default());
    assert_eq!(
        b.stack.counters(b.direct).unwrap().drops,
        Drops {
            udp_queue_full: 1,
            ..Drops::default()
        }
    );
}

/// One side of a simulated router with a single host on each subnet
struct Uplink {
    interface: InterfaceId,
    local: SocketAddrV4,
    mac: MacAddress,
    gateway: Ipv4Addr,
    gateway_mac: MacAddress,
}

impl Uplink {
    fn new(host: &mut Host, subnet: u8) -> Self {
        let ip = Ipv4Addr::new(10, 78, subnet, 2);
        let mac = MacAddress([2, 0, 0, 1, subnet, 2]);
        let gateway = Ipv4Addr::new(10, 78, subnet, 1);
        let interface = attach(&mut host.stack, ip, mac, 1500);
        host.stack
            .add_route(interface, Ipv4Addr::UNSPECIFIED, 0, Some(gateway))
            .unwrap();
        Self {
            interface,
            local: SocketAddrV4::new(ip, host.address.port()),
            mac,
            gateway,
            gateway_mac: MacAddress([2, 0, 0, 1, subnet, 1]),
        }
    }

    /// Answers only a request for the gateway on this link
    fn answer_arp(&self, host: &mut Host, buffer: &mut [u8]) {
        let bytes = transmit(&mut host.stack, self.interface, START, buffer);
        let mut frame = Frame::new(&mut *bytes).unwrap();
        assert_eq!(frame.ethertype(), EtherType::ARP);
        assert_eq!(frame.source(), self.mac);
        assert_eq!(frame.destination(), MacAddress::BROADCAST);
        frame.set_destination(self.mac);
        frame.set_source(self.gateway_mac);
        let mut arp = arp::Packet::new(frame.payload_mut()).unwrap();
        assert!(arp.is_ethernet_ipv4());
        assert_eq!(arp.operation(), Operation::REQUEST);
        assert_eq!(arp.sender_ip(), *self.local.ip());
        assert_eq!(arp.sender_mac(), self.mac);
        assert_eq!(arp.target_ip(), self.gateway);
        arp.set_operation(Operation::REPLY);
        arp.set_sender_mac(self.gateway_mac);
        arp.set_sender_ip(self.gateway);
        arp.set_target_mac(self.mac);
        arp.set_target_ip(*self.local.ip());
        assert_eq!(host.stack.receive(START, self.interface, bytes), Ok(Received::Handled));
    }

    /// Forwards one IPv4 frame across the router without touching the UDP datagram
    fn forward(&self, from: &mut Host, other: &Self, to: &mut Host, buffer: &mut [u8]) {
        let bytes = transmit(&mut from.stack, self.interface, START, buffer);
        let mut frame = Frame::new(&mut *bytes).unwrap();
        assert_eq!(frame.ethertype(), EtherType::IPV4);
        assert_eq!(frame.source(), self.mac);
        assert_eq!(frame.destination(), self.gateway_mac);
        frame.set_source(other.gateway_mac);
        frame.set_destination(other.mac);
        let mut packet = ipv4::Packet::new(frame.payload_mut()).unwrap();
        assert_eq!(packet.source(), *self.local.ip());
        assert_eq!(packet.destination(), *other.local.ip());
        assert!(packet.verify_checksum());
        assert!(packet.ttl() > 1);
        packet.set_ttl(packet.ttl() - 1);
        packet.fill_checksum();
        assert_eq!(to.stack.receive(START, other.interface, bytes), Ok(Received::Handled));
    }
}

#[test]
fn a_lost_direct_arp_reply_does_not_block_the_same_sockets_through_a_router() {
    let mut a = Host::new(1, 8000);
    let mut b = Host::new(2, 9000);
    let west = Uplink::new(&mut a, 1);
    let east = Uplink::new(&mut b, 2);
    let mut buffer = [0; 1514];

    a.stack.udp_send_to(a.socket, b.address, b"direct").unwrap();
    // Drop the real reply on the direct link and leave the lookup running
    a.direct_arp_reply(&mut b, START, &mut buffer);
    let retry = a.stack.next_deadline().unwrap();
    assert_eq!(retry, Duration::from_secs(1));

    let request: [u8; 1472] = std::array::from_fn(|i| (i ^ (i >> 8)).to_le_bytes()[0]);
    let reply = b"reply\0via router";
    a.stack.udp_send_to(a.socket, east.local, &request).unwrap();
    west.answer_arp(&mut a, &mut buffer);
    west.forward(&mut a, &east, &mut b, &mut buffer);
    b.expect(east.interface, west.local, east.local, &request);

    b.stack.udp_send_to(b.socket, west.local, reply).unwrap();
    east.answer_arp(&mut b, &mut buffer);
    east.forward(&mut b, &west, &mut a, &mut buffer);
    a.expect(west.interface, east.local, west.local, reply);
    assert_eq!(a.stack.next_deadline(), Some(retry));
    let before = retry.checked_sub(Duration::from_nanos(1)).unwrap();
    assert_eq!(a.stack.transmit(before, a.direct, &mut buffer), Ok(None));

    a.resolve_direct(&mut b, retry, &mut buffer);
    assert_eq!(a.deliver(&mut b, retry, &mut buffer), Received::Handled);
    b.expect(b.direct, a.address, b.address, b"direct");
    b.stack.udp_send_to(b.socket, a.address, b"back").unwrap();
    assert_eq!(b.deliver(&mut a, retry, &mut buffer), Received::Handled);
    a.expect(a.direct, b.address, a.address, b"back");
    for (host, uplink) in [(&mut a, west), (&mut b, east)] {
        host.expect_idle(retry, &mut buffer);
        assert_eq!(host.stack.transmit(retry, uplink.interface, &mut buffer), Ok(None));
        for interface in [host.direct, uplink.interface] {
            assert_eq!(host.stack.counters(interface).unwrap().drops, Drops::default());
        }
    }
}
