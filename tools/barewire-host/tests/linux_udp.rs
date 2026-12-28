//! Exchanges UDP datagrams with Linux on the TAPs created by scripts/test-linux-udp.sh
#![cfg(target_os = "linux")]

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::time::{Duration, Instant};

use barewire::packet::ethernet::{self, EtherType, Frame};
use barewire::packet::{MacAddress, arp, ipv4, udp};
use barewire::{DropReason, Drops, Error, InterfaceConfig, InterfaceId, Received, Stack};
use barewire_linux::Device;
use barewire_tap::TapDevice;

const TIMEOUT: Duration = Duration::from_secs(3);

struct Link {
    device: TapDevice,
    stack: Stack,
    interface: InterfaceId,
    local: Ipv4Addr,
    linux: Ipv4Addr,
    start: Instant,
    buffer: Vec<u8>,
}

impl Link {
    /// Attaches one stack to its own link so tests can run in parallel
    fn new(number: u8) -> Self {
        let name = format!("bwudp{number}");
        let device = TapDevice::open(&name).unwrap();
        // Linux can drop the first ARP reply while the newly attached TAP is still down
        let state = format!("/sys/class/net/{name}/operstate");
        let end = Instant::now() + TIMEOUT;
        while std::fs::read_to_string(&state).unwrap().trim() != "up" {
            assert!(Instant::now() < end, "{name} did not come up");
            std::thread::sleep(Duration::from_millis(1));
        }
        let mtu = device.mtu().unwrap();
        let mut stack = Stack::new(barewire_linux::random_seed().unwrap());
        let interface = stack
            .add_interface(InterfaceConfig {
                mac: MacAddress([2, 0, 0, 0, number, 2]),
                mtu,
                reply_slots: 4,
                max_neighbors: 8,
                confirm_neighbors_after: Duration::from_secs(30),
            })
            .unwrap();
        let local = Ipv4Addr::new(10, 77, number, 2);
        let linux = Ipv4Addr::new(10, 77, number, 1);
        stack.add_address(interface, local, 24).unwrap();
        Self {
            device,
            stack,
            interface,
            local,
            linux,
            start: Instant::now(),
            buffer: vec![0; ethernet::HEADER_LEN + mtu],
        }
    }

    /// Writes all available frames to Linux and counts IPv4 packets
    fn flush(&mut self) -> usize {
        let mut packets = 0;
        while let Some(len) = self
            .stack
            .transmit(self.start.elapsed(), self.interface, &mut self.buffer)
            .unwrap()
        {
            let bytes = &self.buffer[..len];
            if Frame::new(bytes).unwrap().ethertype() == EtherType::IPV4 {
                packets += 1;
            }
            self.device.send(bytes).unwrap();
        }
        packets
    }

    /// Delivers the next IPv4 packet from Linux, servicing ARP along the way
    fn receive(&mut self) -> Received {
        let end = Instant::now() + TIMEOUT;
        loop {
            let bytes = self
                .device
                .receive(Some(end.saturating_duration_since(Instant::now())))
                .unwrap()
                .expect("TAP timeout");
            let kind = Frame::new(bytes).unwrap().ethertype();
            let received = self.stack.receive(self.start.elapsed(), self.interface, bytes).unwrap();
            if kind == EtherType::IPV4 {
                return received;
            }
            assert_eq!(kind, EtherType::ARP);
            assert_eq!(received, Received::Handled);
            self.flush();
        }
    }
}

fn linux_socket(ip: Ipv4Addr) -> (UdpSocket, SocketAddrV4) {
    let socket = UdpSocket::bind((ip, 0)).unwrap();
    socket.set_read_timeout(Some(TIMEOUT)).unwrap();
    let SocketAddr::V4(address) = socket.local_addr().unwrap() else {
        unreachable!()
    };
    (socket, address)
}

#[test]
#[ignore = "run scripts/test-linux-udp.sh"]
fn every_unfragmented_length_in_both_directions() {
    for (number, mtu) in [(1, 68), (2, 576), (3, 1500), (4, 9000), (5, 65521)] {
        let mut link = Link::new(number);
        assert_eq!(link.device.mtu().unwrap(), mtu);
        let (linux, peer) = linux_socket(link.linux);
        let local = SocketAddrV4::new(link.local, 8080);
        let socket = link.stack.udp_bind(local).unwrap();
        link.stack.udp_connect(socket, peer).unwrap();
        linux.connect(local).unwrap();

        let max = mtu - ipv4::MIN_HEADER_LEN - udp::HEADER_LEN;
        let data: Vec<_> = (0..=max).map(|i| (i ^ (i >> 8)).to_le_bytes()[0]).collect();
        let mut buffer = vec![0; max + 1];
        for len in 0..=max {
            let payload = &data[..len];
            assert_eq!(linux.send(payload).unwrap(), len);
            assert_eq!(link.receive(), Received::Handled, "MTU {mtu}, length {len}");
            let datagram = link.stack.udp_recv(socket).unwrap().unwrap();
            assert_eq!(datagram.source, peer);
            assert_eq!(datagram.destination, local);
            assert_eq!(datagram.payload, payload);

            link.stack.udp_send(socket, payload).unwrap();
            assert_eq!(link.flush(), 1);
            let received = linux.recv(&mut buffer).unwrap();
            assert_eq!(received, len);
            assert_eq!(&buffer[..received], payload);
        }
        assert_eq!(link.stack.udp_send(socket, &data), Err(Error::DatagramTooLong));
        assert_eq!(link.stack.counters(link.interface).unwrap().drops, Drops::default());
        println!("MTU {mtu}, lengths 0..={max} in both directions");
    }
}

#[test]
#[ignore = "run scripts/test-linux-udp.sh"]
fn queued_burst_survives_a_lost_arp_reply() {
    let mut link = Link::new(6);
    let (linux, peer) = linux_socket(link.linux);
    let local = SocketAddrV4::new(link.local, 8080);
    let socket = link.stack.udp_bind(local).unwrap();
    for n in 0..32_u8 {
        link.stack.udp_send_to(socket, peer, &[n]).unwrap();
    }
    assert_eq!(link.stack.udp_send_to(socket, peer, b"full"), Err(Error::SendQueueFull));
    assert_eq!(link.flush(), 0);

    // Discard the first answer from Linux and wake at the stack's deadline
    let answer = link.device.receive(Some(TIMEOUT)).unwrap().unwrap();
    let frame = Frame::new(answer).unwrap();
    assert_eq!(frame.ethertype(), EtherType::ARP);
    assert_eq!(
        arp::Packet::new(frame.payload()).unwrap().operation(),
        arp::Operation::REPLY
    );
    let deadline = link.stack.next_deadline().unwrap();
    std::thread::sleep(deadline.saturating_sub(link.start.elapsed()));
    assert_eq!(link.flush(), 0);
    let retry = link.device.receive(Some(TIMEOUT)).unwrap().unwrap();
    assert_eq!(
        link.stack.receive(link.start.elapsed(), link.interface, retry),
        Ok(Received::Handled)
    );
    assert_eq!(link.stack.udp_next_event(), None);
    assert_eq!(link.flush(), 32);
    let (ready, state) = link.stack.udp_next_event().unwrap();
    assert_eq!(ready, socket);
    assert!(state.send_capacity.is_some_and(|bytes| bytes >= 4));
    assert_eq!(link.stack.udp_next_event(), None);
    for n in 0..32_u8 {
        let mut buffer = [0; 2];
        assert_eq!(linux.recv_from(&mut buffer).unwrap(), (1, SocketAddr::V4(local)));
        assert_eq!(buffer[0], n);
    }
    assert_eq!(link.stack.next_deadline(), None);
    assert_eq!(link.stack.counters(link.interface).unwrap().sent, 34);
}

#[test]
#[ignore = "run scripts/test-linux-udp.sh"]
fn peer_filter_queue_limit_and_rebinding_with_two_linux_sockets() {
    let mut link = Link::new(7);
    let (first, peer) = linux_socket(link.linux);
    let (second, other) = linux_socket(link.linux);
    let local = SocketAddrV4::new(link.local, 8080);
    let socket = link.stack.udp_bind(local).unwrap();
    link.stack.udp_set_receive_limit(socket, 4).unwrap();
    link.stack.udp_connect(socket, peer).unwrap();

    second.send_to(b"wrong port", local).unwrap();
    assert_eq!(link.receive(), Received::Dropped(DropReason::WrongUdpPeer));
    for n in 0..5_u8 {
        first.send_to(&[n], local).unwrap();
    }
    for _ in 0..4 {
        assert_eq!(link.receive(), Received::Handled);
    }
    assert_eq!(link.receive(), Received::Dropped(DropReason::UdpQueueFull));
    for n in 0..4_u8 {
        assert_eq!(link.stack.udp_recv(socket).unwrap().unwrap().payload, &[n]);
    }
    link.stack.udp_close(socket).unwrap();
    first.send_to(b"closed", local).unwrap();
    assert_eq!(link.receive(), Received::Dropped(DropReason::NoUdpSocket));

    let wildcard = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, local.port());
    let rebound = link.stack.udp_bind(wildcard).unwrap();
    second.send_to(b"new", local).unwrap();
    assert_eq!(link.receive(), Received::Handled);
    let received = link.stack.udp_recv(rebound).unwrap().unwrap();
    assert_eq!(received.destination, local);
    assert_eq!(received.source, other);
    assert_eq!(received.payload, b"new");
    link.stack.udp_send_to(rebound, other, b"reply").unwrap();
    assert_eq!(link.flush(), 1);
    let mut buffer = [0; 6];
    assert_eq!(second.recv_from(&mut buffer).unwrap(), (5, SocketAddr::V4(local)));
    assert_eq!(&buffer[..5], b"reply");
    assert_eq!(
        link.stack.counters(link.interface).unwrap().drops,
        Drops {
            wrong_udp_peer: 1,
            udp_queue_full: 1,
            no_udp_socket: 1,
            ..Drops::default()
        }
    );
}

#[test]
#[ignore = "run scripts/test-linux-udp.sh"]
fn an_off_link_linux_address_uses_the_gateway_mac() {
    let mut link = Link::new(8);
    // Linux owns this address on loopback and answers ARP for the gateway on TAP
    let (linux, peer) = linux_socket(Ipv4Addr::new(192, 0, 2, 1));
    link.stack
        .add_route(link.interface, Ipv4Addr::UNSPECIFIED, 0, Some(link.linux))
        .unwrap();
    let socket = link
        .stack
        .udp_bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
        .unwrap();
    let local = SocketAddrV4::new(link.local, link.stack.udp_local_addr(socket).unwrap().port());
    link.stack.udp_send_to(socket, peer, b"via gateway").unwrap();
    assert_eq!(link.flush(), 0);
    let answer = link.device.receive(Some(TIMEOUT)).unwrap().unwrap();
    let frame = Frame::new(answer).unwrap();
    assert_eq!(frame.ethertype(), EtherType::ARP);
    assert_eq!(arp::Packet::new(frame.payload()).unwrap().sender_ip(), link.linux);
    assert_eq!(
        link.stack.receive(link.start.elapsed(), link.interface, answer),
        Ok(Received::Handled)
    );
    assert_eq!(link.flush(), 1);
    let mut buffer = [0; 12];
    assert_eq!(linux.recv_from(&mut buffer).unwrap(), (11, SocketAddr::V4(local)));
    assert_eq!(&buffer[..11], b"via gateway");
    linux.send_to(b"return", local).unwrap();
    assert_eq!(link.receive(), Received::Handled);
    let datagram = link.stack.udp_recv(socket).unwrap().unwrap();
    assert_eq!(datagram.source, peer);
    assert_eq!(datagram.destination, local);
    assert_eq!(datagram.payload, b"return");
}

#[test]
#[ignore = "run scripts/test-linux-udp.sh"]
fn both_stacks_encode_a_zero_checksum_and_reject_corruption() {
    let mut link = Link::new(9);
    let local = SocketAddrV4::new(link.local, 8080);
    let peer = SocketAddrV4::new(link.linux, 9000);
    let socket = link.stack.udp_bind(local).unwrap();
    let linux = UdpSocket::bind(peer).unwrap();
    linux.set_read_timeout(Some(TIMEOUT)).unwrap();
    linux.connect(local).unwrap();

    linux.send(b"warm up ARP").unwrap();
    assert_eq!(link.receive(), Received::Handled);
    link.stack.udp_recv(socket).unwrap().unwrap();

    // For these addresses and ports this payload makes the checksum zero
    // in both directions. RFC 768 encodes it as all ones on the wire
    let payload = [0x96, 0x85];
    linux.send(&payload).unwrap();
    let mut incoming = link.device.receive(Some(TIMEOUT)).unwrap().unwrap().to_vec();
    let ip = ipv4::Packet::new(&incoming[ethernet::HEADER_LEN..]).unwrap();
    assert_eq!(udp::Datagram::new(ip.payload()).unwrap().checksum(), 0xffff);
    let payload_start = ethernet::HEADER_LEN + ip.header_len() + udp::HEADER_LEN;
    incoming[payload_start] ^= 1;
    let received = link
        .stack
        .receive(link.start.elapsed(), link.interface, &incoming)
        .unwrap();
    assert_eq!(received, Received::Dropped(DropReason::BadChecksum));
    assert_eq!(link.stack.udp_recv(socket).unwrap(), None);
    linux.send(&payload).unwrap();
    assert_eq!(link.receive(), Received::Handled);
    assert_eq!(link.stack.udp_recv(socket).unwrap().unwrap().payload, payload);

    link.stack.udp_send_to(socket, peer, &payload).unwrap();
    let len = link
        .stack
        .transmit(link.start.elapsed(), link.interface, &mut link.buffer)
        .unwrap()
        .unwrap();
    let outgoing = &mut link.buffer[..len];
    let ip = ipv4::Packet::new(&outgoing[ethernet::HEADER_LEN..]).unwrap();
    assert_eq!(udp::Datagram::new(ip.payload()).unwrap().checksum(), 0xffff);
    // A good frame after the corrupted one lets Linux prove the drop without a timeout
    outgoing[len - 1] ^= 1;
    link.device.send(outgoing).unwrap();
    outgoing[len - 1] ^= 1;
    link.device.send(outgoing).unwrap();
    let mut bytes = [0; 3];
    let len = linux.recv(&mut bytes).unwrap();
    assert_eq!(&bytes[..len], payload);
}

#[test]
#[ignore = "run scripts/test-linux-udp.sh"]
fn concurrent_flows_keep_ports_and_payloads_separate() {
    fn message(port: u16, sequence: u16) -> [u8; 4] {
        let [a, b] = port.to_be_bytes();
        let [c, d] = sequence.to_be_bytes();
        [a, b, c, d]
    }

    let mut link = Link::new(10);
    let mut pairs = Vec::new();
    for port in 8000..8032 {
        let local = SocketAddrV4::new(link.local, port);
        let (linux, peer) = linux_socket(link.linux);
        let socket = link.stack.udp_bind(local).unwrap();
        link.stack.udp_connect(socket, peer).unwrap();
        linux.connect(local).unwrap();
        pairs.push((port, linux));
    }

    // The shared pool can hold exactly one request or reply per flow
    link.stack.set_udp_buffer_limits(pairs.len(), pairs.len() * 4);
    for sequence in 0..1024_u16 {
        for (port, linux) in pairs.iter().rev() {
            linux.send(&message(*port, sequence)).unwrap();
        }
        for _ in &pairs {
            assert_eq!(link.receive(), Received::Handled);
        }
        for _ in &pairs {
            let (socket, state) = link.stack.udp_next_event().unwrap();
            assert!(state.readable);
            assert_eq!(state.send_capacity, None);
            let port = link.stack.udp_local_addr(socket).unwrap().port();
            let request = link.stack.udp_recv(socket).unwrap().unwrap();
            assert_eq!(request.payload, message(port, sequence));
            let mut reply = [0; 4];
            reply.copy_from_slice(request.payload);
            reply.reverse();
            link.stack.udp_send(socket, &reply).unwrap();
        }
        assert_eq!(link.stack.udp_next_event(), None);
        assert_eq!(link.flush(), pairs.len());
        for (port, linux) in &pairs {
            let mut bytes = [0; 5];
            let len = linux.recv(&mut bytes).unwrap();
            let mut expected = message(*port, sequence);
            expected.reverse();
            assert_eq!(&bytes[..len], expected);
        }
    }
    assert_eq!(link.stack.counters(link.interface).unwrap().drops, Drops::default());
    assert_eq!(link.stack.next_deadline(), None);
}
