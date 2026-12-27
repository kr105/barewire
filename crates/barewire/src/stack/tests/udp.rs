//! UDP socket operations and the datagrams they queue

use alloc::vec;
use alloc::vec::Vec;
use core::net::{Ipv4Addr, SocketAddrV4};

use barewire_packet::ethernet::{self, EtherType, Frame};
use barewire_packet::{IpProtocol, ipv4, udp};

use super::{
    ASK, CONFIG, Duration, ECHO_REPLY, ECHO_REQUEST, IP, MAC, Operation, PEER_IP, PEER_MAC, SECOND, arp, new_stack,
    ping_from, receive, receive_at, transmit, transmit_at,
};
use crate::{DropReason, Drops, Error, Received, Stack, UdpDatagram};

const LOCAL: SocketAddrV4 = SocketAddrV4::new(IP, 8080);
const ANY: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 8080);
const PEER: SocketAddrV4 = SocketAddrV4::new(PEER_IP, 9000);

const UDP_START: usize = ethernet::HEADER_LEN + ipv4::MIN_HEADER_LEN;

fn frame(source: SocketAddrV4, destination: SocketAddrV4, data: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; UDP_START + udp::HEADER_LEN + data.len()];
    let mut frame = Frame::new(&mut bytes[..]).unwrap();
    frame.set_destination(MAC);
    frame.set_source(PEER_MAC);
    frame.set_ethertype(EtherType::IPV4);
    let mut packet = ipv4::Packet::init(frame.payload_mut()).unwrap();
    packet.set_source(*source.ip());
    packet.set_destination(*destination.ip());
    packet.set_ttl(64);
    packet.set_protocol(IpProtocol::UDP);
    packet.fill_checksum();
    let mut datagram = udp::Datagram::init(packet.payload_mut()).unwrap();
    datagram.set_source_port(source.port());
    datagram.set_destination_port(destination.port());
    datagram.payload_mut().copy_from_slice(data);
    datagram.fill_ipv4_checksum(*source.ip(), *destination.ip());
    bytes
}

#[test]
fn only_distinct_local_ips_can_share_a_port() {
    let (mut stack, _) = new_stack(CONFIG);
    let other = stack.add_interface(CONFIG).unwrap();
    let ip = Ipv4Addr::new(10, 78, 0, 2);
    let local = SocketAddrV4::new(ip, 8080);
    assert_eq!(stack.udp_bind(local), Err(Error::InvalidAddress));
    stack.add_address(other, ip, 24).unwrap();

    let first = stack.udp_bind(LOCAL).unwrap();
    let second = stack.udp_bind(local).unwrap();
    assert_eq!(stack.udp_bind(LOCAL), Err(Error::AddressInUse));
    assert_eq!(stack.udp_bind(ANY), Err(Error::AddressInUse));
    stack.udp_close(first).unwrap();
    assert_eq!(stack.udp_bind(ANY), Err(Error::AddressInUse));

    stack.remove_address(other, ip).unwrap();
    assert_eq!(stack.udp_local_addr(second), Ok(local));
    assert_eq!(stack.udp_bind(ANY), Err(Error::AddressInUse));
    stack.udp_close(second).unwrap();
    stack.udp_bind(ANY).unwrap();
    assert_eq!(stack.udp_bind(ANY), Err(Error::AddressInUse));
    assert_eq!(stack.udp_bind(LOCAL), Err(Error::AddressInUse));
}

#[test]
fn connecting_changes_only_the_peer() {
    let (mut stack, interface) = new_stack(CONFIG);
    let id = stack.udp_bind(ANY).unwrap();
    stack.udp_connect(id, PEER).unwrap();
    for invalid in [
        SocketAddrV4::new(PEER_IP, 0),
        LOCAL,
        ANY,
        SocketAddrV4::new(Ipv4Addr::BROADCAST, 9000),
        SocketAddrV4::new(Ipv4Addr::new(224, 0, 0, 1), 9000),
    ] {
        assert_eq!(stack.udp_connect(id, invalid), Err(Error::InvalidAddress));
        assert_eq!(stack.udp_send_to(id, invalid, b""), Err(Error::InvalidAddress));
        assert_eq!(stack.udp_peer_addr(id), Ok(Some(PEER)));
    }

    let remote = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 1234);
    stack.udp_connect(id, remote).unwrap();
    assert_eq!(stack.udp_peer_addr(id), Ok(Some(remote)));
    assert_eq!(stack.udp_local_addr(id), Ok(ANY));
    stack.udp_disconnect(id).unwrap();
    assert_eq!(stack.udp_peer_addr(id), Ok(None));
    assert_eq!(stack.udp_bind(LOCAL), Err(Error::AddressInUse));
    assert_eq!(stack.next_deadline(), None);
    assert_eq!(transmit(&mut stack, interface), None);
}

#[test]
fn closing_invalidates_every_copy_even_after_rebinding() {
    let (mut stack, interface) = new_stack(CONFIG);
    let old = stack.udp_bind(LOCAL).unwrap();
    let bytes = frame(PEER, LOCAL, b"before close");
    assert_eq!(receive(&mut stack, interface, &bytes), Received::Handled);
    stack.udp_send_to(old, PEER, b"outgoing").unwrap();
    stack.udp_close(old).unwrap();
    assert_eq!(stack.udp_close(old), Err(Error::UnknownSocket));

    let new = stack.udp_bind(LOCAL).unwrap();
    assert_ne!(old, new);
    stack.udp_connect(new, PEER).unwrap();
    assert_eq!(stack.udp_local_addr(old), Err(Error::UnknownSocket));
    assert_eq!(stack.udp_peer_addr(old), Err(Error::UnknownSocket));
    assert_eq!(stack.udp_connect(old, PEER), Err(Error::UnknownSocket));
    assert_eq!(stack.udp_disconnect(old), Err(Error::UnknownSocket));
    assert_eq!(stack.udp_set_receive_limit(old, 0), Err(Error::UnknownSocket));
    assert_eq!(stack.udp_recv(old), Err(Error::UnknownSocket));
    assert_eq!(stack.udp_set_send_limit(old, 0), Err(Error::UnknownSocket));
    assert_eq!(stack.udp_send(old, b""), Err(Error::UnknownSocket));
    assert_eq!(stack.udp_send_to(old, PEER, b""), Err(Error::UnknownSocket));
    assert_eq!(stack.udp_close(old), Err(Error::UnknownSocket));
    assert_eq!(stack.udp_recv(new), Ok(None));
    assert_eq!(stack.udp.pop_outgoing(new), None);
    assert_eq!(stack.udp_peer_addr(new), Ok(Some(PEER)));
    assert_eq!(stack.udp_bind(ANY), Err(Error::AddressInUse));
}

#[test]
fn port_zero_searches_the_entire_dynamic_range() {
    let (mut stack, _) = new_stack(CONFIG);
    for port in 49153..65535 {
        stack.udp_bind(SocketAddrV4::new(IP, port)).unwrap();
    }
    let wildcard = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0);
    let first = stack.udp_bind(wildcard).unwrap();
    let second = stack.udp_bind(wildcard).unwrap();
    let mut ports = [
        stack.udp_local_addr(first).unwrap().port(),
        stack.udp_local_addr(second).unwrap().port(),
    ];
    ports.sort_unstable();
    assert_eq!(ports, [49152, 65535]);
    let specific = SocketAddrV4::new(IP, 0);
    assert_eq!(stack.udp_bind(specific), Err(Error::AddressInUse));
    let released = stack.udp_local_addr(first).unwrap().port();
    stack.udp_close(first).unwrap();
    let id = stack.udp_bind(specific).unwrap();
    assert_eq!(stack.udp_local_addr(id), Ok(SocketAddrV4::new(IP, released)));
}

#[test]
fn lowering_the_socket_limit_keeps_existing_sockets() {
    let mut stack = Stack::new([0; 16]);
    let id = stack.udp_bind(ANY).unwrap();
    let another = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 8081);
    stack.set_max_udp_sockets(0);
    assert_eq!(stack.udp_local_addr(id), Ok(ANY));
    assert_eq!(stack.udp_bind(another), Err(Error::SocketLimitReached));
    stack.udp_close(id).unwrap();
    assert_eq!(stack.udp_bind(ANY), Err(Error::SocketLimitReached));

    stack.set_max_udp_sockets(1);
    stack.udp_bind(ANY).unwrap();
    assert_eq!(stack.udp_bind(another), Err(Error::SocketLimitReached));
}

#[test]
fn ephemeral_port_sequences_are_reproducible_and_depend_on_the_seed() {
    fn sequence(seed: u8) -> [u16; 16] {
        let mut stack = Stack::new([seed; 16]);
        let local = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0);
        core::array::from_fn(|_| {
            let id = stack.udp_bind(local).unwrap();
            let port = stack.udp_local_addr(id).unwrap().port();
            stack.udp_close(id).unwrap();
            port
        })
    }

    let ports = sequence(0);
    assert_eq!(ports, sequence(0));
    assert_ne!(ports, sequence(1));
    assert!(ports.iter().any(|&port| port != ports[0]));
}

#[test]
fn a_wildcard_socket_keeps_the_actual_destination_and_the_complete_payload() {
    let (mut stack, interface) = new_stack(CONFIG);
    let id = stack.udp_bind(ANY).unwrap();
    let mut bytes = frame(PEER, LOCAL, b"hello");
    bytes.extend_from_slice(&[0xa5; 13]); // Ethernet padding
    assert_eq!(receive(&mut stack, interface, &bytes), Received::Handled);

    let other = stack.add_interface(CONFIG).unwrap();
    let ip = Ipv4Addr::new(10, 78, 0, 2);
    stack.add_address(other, ip, 24).unwrap();
    let source = SocketAddrV4::new(PEER_IP, 0);
    let destination = SocketAddrV4::new(ip, LOCAL.port());
    let mut empty = frame(source, destination, b"");
    udp::Datagram::new(&mut empty[UDP_START..]).unwrap().set_checksum(0);
    assert_eq!(receive(&mut stack, other, &empty), Received::Handled);

    let first = stack.udp_recv(id).unwrap().unwrap();
    assert_eq!(
        first,
        UdpDatagram {
            interface,
            source: PEER,
            destination: LOCAL,
            payload: b"hello"
        }
    );
    let second = stack.udp_recv(id).unwrap().unwrap();
    assert_eq!(
        second,
        UdpDatagram {
            interface: other,
            source,
            destination,
            payload: b""
        }
    );
    assert_eq!(stack.udp_recv(id), Ok(None));
}

#[test]
fn sockets_sharing_a_port_only_receive_datagrams_for_their_own_ip() {
    let (mut stack, interface) = new_stack(CONFIG);
    let other = stack.add_interface(CONFIG).unwrap();
    let ip = Ipv4Addr::new(10, 78, 0, 2);
    stack.add_address(other, ip, 24).unwrap();
    let local = SocketAddrV4::new(ip, LOCAL.port());
    let first = stack.udp_bind(LOCAL).unwrap();
    let bytes = frame(PEER, local, b"second");
    assert_eq!(
        receive(&mut stack, interface, &bytes),
        Received::Dropped(DropReason::NotForUs)
    );
    assert_eq!(
        receive(&mut stack, other, &bytes),
        Received::Dropped(DropReason::NoUdpSocket)
    );

    let second = stack.udp_bind(local).unwrap();
    assert_eq!(receive(&mut stack, other, &bytes), Received::Handled);
    let bytes = frame(PEER, LOCAL, b"first");
    assert_eq!(receive(&mut stack, interface, &bytes), Received::Handled);
    assert_eq!(stack.udp_recv(first).unwrap().unwrap().payload, b"first");
    assert_eq!(stack.udp_recv(second).unwrap().unwrap().payload, b"second");
    assert_eq!(
        stack.counters(other).unwrap().drops,
        Drops {
            no_udp_socket: 1,
            ..Drops::default()
        }
    );
}

#[test]
fn a_connected_socket_filters_new_arrivals_by_both_ip_and_port() {
    let (mut stack, interface) = new_stack(CONFIG);
    let id = stack.udp_bind(ANY).unwrap();
    stack.udp_connect(id, PEER).unwrap();
    let other_ip = SocketAddrV4::new(Ipv4Addr::new(10, 77, 0, 3), PEER.port());
    let other_port = SocketAddrV4::new(PEER_IP, 9001);
    for source in [other_ip, other_port] {
        let bytes = frame(source, LOCAL, b"wrong peer");
        assert_eq!(
            receive(&mut stack, interface, &bytes),
            Received::Dropped(DropReason::WrongUdpPeer)
        );
    }
    assert_eq!(
        stack.counters(interface).unwrap().drops,
        Drops {
            wrong_udp_peer: 2,
            ..Drops::default()
        }
    );

    for peer in [PEER, other_ip] {
        stack.udp_connect(id, peer).unwrap();
        let bytes = frame(peer, LOCAL, b"connected");
        assert_eq!(receive(&mut stack, interface, &bytes), Received::Handled);
    }
    stack.udp_disconnect(id).unwrap();
    let bytes = frame(other_port, LOCAL, b"disconnected");
    assert_eq!(receive(&mut stack, interface, &bytes), Received::Handled);
    for peer in [PEER, other_ip, other_port] {
        assert_eq!(stack.udp_recv(id).unwrap().unwrap().source, peer);
    }
    assert_eq!(stack.udp_recv(id), Ok(None));
}

#[test]
fn udp_checks_length_and_checksum_before_delivery() {
    let (mut stack, interface) = new_stack(CONFIG);
    let id = stack.udp_bind(LOCAL).unwrap();
    let mut bytes = frame(PEER, LOCAL, b"hello");
    for len in [7, 14] {
        bytes[UDP_START + 5] = len;
        assert_eq!(
            receive(&mut stack, interface, &bytes),
            Received::Dropped(DropReason::Malformed)
        );
    }
    let mut bytes = frame(PEER, LOCAL, b"hello");
    bytes[UDP_START + udp::HEADER_LEN] ^= 1;
    assert_eq!(
        receive(&mut stack, interface, &bytes),
        Received::Dropped(DropReason::BadChecksum)
    );
    assert_eq!(stack.udp_recv(id), Ok(None));
    assert_eq!(
        stack.counters(interface).unwrap().drops,
        Drops {
            malformed: 2,
            bad_checksum: 1,
            ..Drops::default()
        }
    );
}

#[test]
fn a_full_queue_keeps_older_datagrams_and_accepts_more_after_a_read() {
    let (mut stack, interface) = new_stack(CONFIG);
    let id = stack.udp_bind(LOCAL).unwrap();
    stack.udp_set_receive_limit(id, 2).unwrap();
    let empty = frame(PEER, LOCAL, b"");
    let data = frame(PEER, LOCAL, b"data");
    assert_eq!(receive(&mut stack, interface, &empty), Received::Handled);
    assert_eq!(receive(&mut stack, interface, &data), Received::Handled);
    let full = Received::Dropped(DropReason::UdpQueueFull);
    assert_eq!(receive(&mut stack, interface, &data), full);
    stack.udp_set_receive_limit(id, 1).unwrap();
    assert_eq!(receive(&mut stack, interface, &data), full);
    assert_eq!(stack.udp_recv(id).unwrap().unwrap().payload, b"");
    assert_eq!(receive(&mut stack, interface, &data), full);
    assert_eq!(stack.udp_recv(id).unwrap().unwrap().payload, b"data");
    assert_eq!(receive(&mut stack, interface, &empty), Received::Handled);
    assert_eq!(stack.udp_recv(id).unwrap().unwrap().payload, b"");
    assert_eq!(stack.udp_recv(id), Ok(None));
    assert_eq!(
        stack.counters(interface).unwrap().drops,
        Drops {
            udp_queue_full: 3,
            ..Drops::default()
        }
    );
}

#[test]
fn queued_sends_keep_their_endpoints_and_bytes_when_the_peer_changes() {
    let (mut stack, first) = new_stack(CONFIG);
    let second = stack.add_interface(CONFIG).unwrap();
    let ip = Ipv4Addr::new(10, 78, 0, 2);
    let gateway = Ipv4Addr::new(10, 78, 0, 1);
    let remote = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 1234);
    stack.add_address(second, ip, 24).unwrap();
    stack
        .add_route(second, Ipv4Addr::UNSPECIFIED, 0, Some(gateway))
        .unwrap();

    let id = stack.udp_bind(ANY).unwrap();
    assert_eq!(stack.udp_send(id, b"hello"), Err(Error::NotConnected));
    stack.udp_connect(id, PEER).unwrap();
    let mut bytes = *b"hello";
    stack.udp_send(id, &bytes).unwrap();
    bytes.fill(0);
    stack.udp_send_to(id, remote, b"").unwrap();
    assert_eq!(stack.udp_peer_addr(id), Ok(Some(PEER)));
    assert_eq!(stack.udp_local_addr(id), Ok(ANY));
    stack.udp_disconnect(id).unwrap();
    assert_eq!(stack.udp_send(id, b""), Err(Error::NotConnected));

    assert_eq!(
        stack.udp.pop_outgoing(id),
        Some(UdpDatagram {
            interface: first,
            source: LOCAL,
            destination: PEER,
            payload: b"hello",
        })
    );
    assert_eq!(
        stack.udp.pop_outgoing(id),
        Some(UdpDatagram {
            interface: second,
            source: SocketAddrV4::new(ip, ANY.port()),
            destination: remote,
            payload: b"",
        })
    );
    assert_eq!(stack.udp.pop_outgoing(id), None);
}

#[test]
fn a_connected_send_checks_the_current_addresses_and_route() {
    let (mut stack, interface) = new_stack(CONFIG);
    let local = SocketAddrV4::new(Ipv4Addr::new(10, 77, 0, 3), 8080);
    let remote = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 9000);
    stack.add_address(interface, *local.ip(), 32).unwrap();
    let id = stack.udp_bind(local).unwrap();
    stack.udp_set_send_limit(id, 1).unwrap();
    stack.udp_connect(id, remote).unwrap();
    assert_eq!(stack.udp_send(id, b"no route"), Err(Error::NoRoute));

    stack.add_route(interface, *remote.ip(), 32, Some(PEER_IP)).unwrap();
    stack.add_address(interface, *remote.ip(), 32).unwrap();
    assert_eq!(stack.udp_send(id, b"local peer"), Err(Error::InvalidAddress));
    stack.remove_address(interface, *remote.ip()).unwrap();
    stack.remove_address(interface, *local.ip()).unwrap();
    assert_eq!(stack.udp_send(id, b"lost source"), Err(Error::InvalidAddress));
    stack.add_address(interface, *local.ip(), 32).unwrap();
    stack.udp_send(id, b"ok").unwrap();
    assert_eq!(stack.udp.pop_outgoing(id).unwrap().source, local);
}

#[test]
fn sends_fit_both_the_selected_mtu_and_the_ipv4_length_field() {
    let (mut stack, large) = new_stack(crate::InterfaceConfig {
        mtu: 65_536,
        reply_slots: 0,
        ..CONFIG
    });
    let small = stack
        .add_interface(crate::InterfaceConfig { mtu: 68, ..CONFIG })
        .unwrap();
    stack.add_address(small, Ipv4Addr::new(10, 78, 0, 2), 24).unwrap();
    let other = SocketAddrV4::new(Ipv4Addr::new(10, 78, 0, 1), 9000);
    let id = stack.udp_bind(ANY).unwrap();
    stack.udp_set_send_limit(id, 1).unwrap();
    let bytes = vec![0xa5; 65_508];
    for (destination, interface, limit) in [(other, small, 40), (PEER, large, 65_507)] {
        let over = stack.udp_send_to(id, destination, &bytes[..=limit]);
        assert_eq!(over, Err(Error::DatagramTooLong));
        stack.udp_send_to(id, destination, &bytes[..limit]).unwrap();
        let queued = stack.udp.pop_outgoing(id).unwrap();
        assert_eq!(queued.interface, interface);
        assert_eq!(queued.payload, &bytes[..limit]);
    }
}

#[test]
fn lowering_the_send_limit_keeps_queued_data_and_allows_reception() {
    let (mut stack, interface) = new_stack(CONFIG);
    let id = stack.udp_bind(LOCAL).unwrap();
    stack.udp_set_send_limit(id, 2).unwrap();
    stack.udp_send_to(id, PEER, b"first").unwrap();
    stack.udp_send_to(id, PEER, b"").unwrap();
    let full = Err(Error::SendQueueFull);
    assert_eq!(stack.udp_send_to(id, PEER, b"third"), full);
    stack.udp_set_send_limit(id, 1).unwrap();
    let bytes = frame(PEER, LOCAL, b"incoming");
    assert_eq!(receive(&mut stack, interface, &bytes), Received::Handled);
    assert_eq!(stack.udp.pop_outgoing(id).unwrap().payload, b"first");
    assert_eq!(stack.udp_send_to(id, PEER, b"third"), full);
    assert_eq!(stack.udp_recv(id).unwrap().unwrap().payload, b"incoming");
    assert_eq!(stack.udp.pop_outgoing(id).unwrap().payload, b"");
    stack.udp_send_to(id, PEER, b"third").unwrap();
    assert_eq!(stack.udp.pop_outgoing(id).unwrap().payload, b"third");
    stack.udp_set_send_limit(id, 0).unwrap();
    assert_eq!(stack.udp_send_to(id, PEER, b""), full);
    assert_eq!(stack.counters(interface).unwrap().drops, Drops::default());
}

#[test]
fn udp_and_echo_wait_for_the_same_gateway_on_each_link() {
    let (mut stack, a) = new_stack(CONFIG);
    let b = stack.add_interface(CONFIG).unwrap();
    let other_ip = Ipv4Addr::new(10, 77, 0, 3);
    stack.add_address(b, other_ip, 24).unwrap();
    let far = Ipv4Addr::new(192, 0, 2, 1);
    let remote = SocketAddrV4::new(far, 9000);
    for interface in [a, b] {
        stack
            .add_route(interface, Ipv4Addr::UNSPECIFIED, 0, Some(PEER_IP))
            .unwrap();
    }
    let first = stack.udp_bind(LOCAL).unwrap();
    let second = stack.udp_bind(SocketAddrV4::new(other_ip, LOCAL.port())).unwrap();
    for socket in [first, second] {
        stack.udp_send_to(socket, remote, b"one").unwrap();
        stack.udp_send_to(socket, PEER, b"two").unwrap();
    }
    assert_eq!(stack.next_deadline(), Some(Duration::ZERO));
    assert_eq!(transmit(&mut stack, a).unwrap(), ASK);
    assert_eq!(
        transmit(&mut stack, b).unwrap(),
        arp(Operation::REQUEST, MAC, other_ip, PEER_IP)
    );
    assert_eq!(receive(&mut stack, a, &ping_from(far)), Received::Handled);
    assert_eq!(stack.next_deadline(), Some(SECOND));

    // Only a resolves. The same IP on b must keep retrying independently
    let answer = arp(Operation::REPLY, PEER_MAC, PEER_IP, IP);
    assert_eq!(receive(&mut stack, a, &answer), Received::Handled);
    let reply = transmit(&mut stack, a).unwrap();
    assert_eq!(reply[..6], PEER_MAC.0);
    assert_eq!(reply[30..34], far.octets());
    for second in 1..=2 {
        let request = transmit_at(SECOND * second, &mut stack, b).unwrap();
        assert_eq!(request[38..42], PEER_IP.octets());
    }
    // Advancing time on a also releases expired sends on b
    assert_eq!(transmit_at(SECOND * 3, &mut stack, a), None);
    assert_eq!(stack.counters(b).unwrap().drops.arp_timeout, 2);
    assert_eq!(stack.next_deadline(), None);
    assert_eq!(transmit_at(SECOND * 3, &mut stack, b), None);
    assert_eq!(stack.counters(a).unwrap().drops, Drops::default());
    assert_eq!(stack.udp.pop_outgoing(second), None);
    let datagram = stack.udp.pop_outgoing(first).unwrap();
    assert_eq!(datagram.destination, remote);
    assert_eq!(datagram.payload, b"one");
    assert_eq!(stack.udp.pop_outgoing(first).unwrap().payload, b"two");
}

#[test]
fn an_arp_timeout_releases_echo_and_udp_slots_without_losing_ready_datagrams() {
    let (mut stack, id) = new_stack(crate::InterfaceConfig {
        reply_slots: 2,
        ..CONFIG
    });
    let socket = stack.udp_bind(LOCAL).unwrap();
    stack.udp_set_send_limit(socket, 3).unwrap();
    let other = SocketAddrV4::new(Ipv4Addr::new(10, 77, 0, 3), 8000);
    stack.udp_send_to(socket, PEER, b"lost").unwrap();
    stack.udp_send_to(socket, other, b"keep").unwrap();
    stack.udp_send_to(socket, PEER, b"also lost").unwrap();
    assert_eq!(receive(&mut stack, id, &ECHO_REQUEST), Received::Handled);
    assert_eq!(transmit(&mut stack, id).unwrap(), ASK);
    let answer = arp(Operation::REPLY, PEER_MAC, *other.ip(), IP);
    assert_eq!(receive(&mut stack, id, &answer), Received::Handled);
    for second in 1..=2 {
        assert_eq!(transmit_at(SECOND * second, &mut stack, id).unwrap(), ASK);
    }
    assert_eq!(stack.udp_send_to(socket, other, b""), Err(Error::SendQueueFull));
    let now = SECOND * 3;
    assert_eq!(transmit_at(now, &mut stack, id), None);
    assert_eq!(stack.counters(id).unwrap().drops.arp_timeout, 3);
    assert_eq!(stack.next_deadline(), None);

    let late = arp(Operation::REPLY, PEER_MAC, PEER_IP, IP);
    assert_eq!(
        receive_at(now, &mut stack, id, &late),
        Received::Dropped(DropReason::Unsolicited)
    );
    stack.udp_send_to(socket, other, b"next").unwrap();
    stack.udp_send_to(socket, PEER, b"retry").unwrap();
    assert_eq!(stack.next_deadline(), Some(now));
    assert_eq!(receive_at(now, &mut stack, id, &ECHO_REQUEST), Received::Handled);
    assert_eq!(transmit_at(now, &mut stack, id).unwrap(), ASK);
    assert_eq!(receive_at(now, &mut stack, id, &late), Received::Handled);
    assert_eq!(transmit_at(now, &mut stack, id).unwrap(), ECHO_REPLY);
    assert_eq!(transmit_at(now, &mut stack, id), None);
    for payload in [b"keep".as_slice(), b"next", b"retry"] {
        assert_eq!(stack.udp.pop_outgoing(socket).unwrap().payload, payload);
    }
    assert_eq!(stack.counters(id).unwrap().drops.arp_timeout, 3);
}

#[test]
fn route_changes_drop_only_sends_whose_selected_path_changed() {
    let (mut stack, first) = new_stack(CONFIG);
    let second = stack.add_interface(CONFIG).unwrap();
    let other_ip = Ipv4Addr::new(10, 78, 0, 2);
    let gateway = Ipv4Addr::new(10, 78, 0, 1);
    stack.add_address(second, other_ip, 24).unwrap();
    let far = Ipv4Addr::new(192, 0, 2, 1);
    let remote = SocketAddrV4::new(far, 9000);
    stack.add_route(first, Ipv4Addr::UNSPECIFIED, 0, Some(PEER_IP)).unwrap();
    let wildcard = stack.udp_bind(ANY).unwrap();
    let bound = stack.udp_bind(SocketAddrV4::new(IP, 8081)).unwrap();
    stack.udp_send_to(wildcard, PEER, b"before").unwrap();
    stack.udp_send_to(wildcard, remote, b"redirected").unwrap();
    stack.udp_send_to(wildcard, PEER, b"after").unwrap();
    stack.udp_send_to(bound, remote, b"bound").unwrap();
    assert_eq!(receive(&mut stack, first, &ping_from(far)), Received::Handled);
    assert_eq!(transmit(&mut stack, first).unwrap(), ASK);

    stack.add_route(second, far, 32, Some(gateway)).unwrap();
    assert_eq!(stack.counters(first).unwrap().drops.reconfigured, 1);
    assert_eq!(stack.counters(second).unwrap().drops.reconfigured, 0);
    stack.udp_send_to(wildcard, remote, b"new route").unwrap();
    stack.configure_interface(second, CONFIG).unwrap();
    stack.add_route(second, far, 32, Some(gateway)).unwrap();
    assert_eq!(stack.counters(second).unwrap().drops.reconfigured, 0);

    // Replacing the original gateway invalidates the bound send and echo
    let next = Ipv4Addr::new(10, 77, 0, 254);
    stack.add_route(first, Ipv4Addr::UNSPECIFIED, 0, Some(next)).unwrap();
    assert_eq!(stack.counters(first).unwrap().drops.reconfigured, 3);
    assert_eq!(stack.udp.pop_outgoing(bound), None);
    let answer = arp(Operation::REPLY, PEER_MAC, PEER_IP, IP);
    assert_eq!(receive(&mut stack, first, &answer), Received::Handled);
    assert_eq!(transmit(&mut stack, first), None);
    stack
        .configure_interface(
            second,
            crate::InterfaceConfig {
                max_neighbors: 0,
                ..CONFIG
            },
        )
        .unwrap();
    assert_eq!(stack.counters(second).unwrap().drops.reconfigured, 1);
    assert_eq!(stack.udp.pop_outgoing(wildcard).unwrap().payload, b"before");
    assert_eq!(stack.udp.pop_outgoing(wildcard).unwrap().payload, b"after");
    assert_eq!(stack.udp.pop_outgoing(wildcard), None);
}

#[test]
fn a_full_neighbor_table_rejects_only_sends_to_new_hops() {
    let (mut stack, id) = new_stack(crate::InterfaceConfig {
        max_neighbors: 1,
        ..CONFIG
    });
    let socket = stack.udp_bind(LOCAL).unwrap();
    stack.udp_set_send_limit(socket, 2).unwrap();
    stack.udp_send_to(socket, PEER, b"first").unwrap();
    let other = SocketAddrV4::new(Ipv4Addr::new(10, 77, 0, 3), 8000);
    assert_eq!(
        stack.udp_send_to(socket, other, b"other"),
        Err(Error::NeighborTableFull)
    );
    stack.udp_send_to(socket, PEER, b"second").unwrap();
    assert_eq!(transmit(&mut stack, id).unwrap(), ASK);
    assert_eq!(transmit(&mut stack, id), None);
    assert_eq!(stack.counters(id).unwrap().drops, Drops::default());
    assert_eq!(stack.udp.pop_outgoing(socket).unwrap().payload, b"first");
    assert_eq!(stack.udp.pop_outgoing(socket).unwrap().payload, b"second");
}

#[test]
fn closing_the_last_socket_frees_the_neighbor_slot() {
    let (mut stack, id) = new_stack(crate::InterfaceConfig {
        max_neighbors: 1,
        ..CONFIG
    });
    let first = stack.udp_bind(ANY).unwrap();
    stack.udp_send_to(first, PEER, b"cancel").unwrap();
    stack.udp_close(first).unwrap();
    assert_eq!(stack.next_deadline(), None);

    let other = Ipv4Addr::new(10, 77, 0, 3);
    let second = stack.udp_bind(LOCAL).unwrap();
    stack
        .udp_send_to(second, SocketAddrV4::new(other, 9000), b"new")
        .unwrap();
    assert_eq!(transmit(&mut stack, id).unwrap()[38..42], other.octets());
    stack.udp_close(second).unwrap();
    assert_eq!(transmit_at(SECOND, &mut stack, id), None);
    assert_eq!(stack.next_deadline(), None);
    assert_eq!(stack.counters(id).unwrap().drops, Drops::default());
}

#[test]
fn a_new_gateway_can_use_the_slot_of_the_old_lookup() {
    let (mut stack, id) = new_stack(crate::InterfaceConfig {
        max_neighbors: 1,
        ..CONFIG
    });
    let socket = stack.udp_bind(LOCAL).unwrap();
    let remote = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 9000);
    stack.add_route(id, Ipv4Addr::UNSPECIFIED, 0, Some(PEER_IP)).unwrap();
    stack.udp_send_to(socket, remote, b"old").unwrap();
    assert_eq!(receive(&mut stack, id, &ping_from(*remote.ip())), Received::Handled);
    assert_eq!(transmit(&mut stack, id).unwrap(), ASK);

    let other = Ipv4Addr::new(10, 77, 0, 254);
    stack.add_route(id, Ipv4Addr::UNSPECIFIED, 0, Some(other)).unwrap();
    assert_eq!(stack.counters(id).unwrap().drops.reconfigured, 2);
    stack.udp_send_to(socket, remote, b"new").unwrap();
    assert_eq!(transmit(&mut stack, id).unwrap()[38..42], other.octets());
    assert_eq!(transmit_at(SECOND, &mut stack, id).unwrap()[38..42], other.octets());
    assert_eq!(transmit_at(SECOND, &mut stack, id), None);
}

#[test]
fn closing_sockets_keeps_a_lookup_shared_by_other_sockets_or_an_echo() {
    let (mut stack, id) = new_stack(CONFIG);
    let mut sockets = Vec::new();
    for port in 8080..8085 {
        let ip = if port % 2 == 0 { IP } else { Ipv4Addr::UNSPECIFIED };
        let socket = stack.udp_bind(SocketAddrV4::new(ip, port)).unwrap();
        stack.udp_send_to(socket, PEER, b"waiting").unwrap();
        sockets.push(socket);
    }
    assert_eq!(transmit(&mut stack, id).unwrap(), ASK);
    // Unlink the middle, tail and head of the list for this hop
    for i in [2, 0, 4] {
        stack.udp_close(sockets[i]).unwrap();
    }
    let rebound = stack.udp_bind(LOCAL).unwrap();
    for n in 1..=2 {
        assert_eq!(transmit_at(SECOND * n, &mut stack, id).unwrap(), ASK);
    }
    let now = SECOND * 3;
    assert_eq!(transmit_at(now, &mut stack, id), None);
    assert_eq!(stack.counters(id).unwrap().drops.arp_timeout, 2);
    for i in [1, 3] {
        assert_eq!(stack.udp.pop_outgoing(sockets[i]), None);
    }

    stack.udp_send_to(rebound, PEER, b"waiting").unwrap();
    assert_eq!(receive_at(now, &mut stack, id, &ECHO_REQUEST), Received::Handled);
    stack.udp_close(rebound).unwrap();
    assert_eq!(transmit_at(now, &mut stack, id).unwrap(), ASK);
    let answer = arp(Operation::REPLY, PEER_MAC, PEER_IP, IP);
    assert_eq!(receive_at(now, &mut stack, id, &answer), Received::Handled);
    assert_eq!(transmit_at(now, &mut stack, id).unwrap(), ECHO_REPLY);
}

#[test]
fn a_send_at_the_arp_deadline_starts_a_new_lookup_before_transmit() {
    for rebind in [false, true] {
        let (mut stack, id) = new_stack(CONFIG);
        let mut socket = stack.udp_bind(LOCAL).unwrap();
        stack.udp_set_send_limit(socket, 1).unwrap();
        stack.udp_send_to(socket, PEER, b"old").unwrap();
        for n in 0..3 {
            assert_eq!(transmit_at(SECOND * n, &mut stack, id).unwrap(), ASK);
        }
        if rebind {
            stack.udp_close(socket).unwrap();
            socket = stack.udp_bind(LOCAL).unwrap();
        }

        // A receive turn can deliver a request to the application before the
        // device offers a transmit buffer for the same instant
        let now = SECOND * 3;
        let request = frame(PEER, LOCAL, b"request");
        assert_eq!(receive_at(now, &mut stack, id, &request), Received::Handled);
        let source = stack.udp_recv(socket).unwrap().unwrap().source;
        stack.udp_send_to(socket, source, b"fresh").unwrap();
        assert_eq!(transmit_at(now, &mut stack, id).unwrap(), ASK);
        assert_eq!(stack.counters(id).unwrap().drops.arp_timeout, u64::from(!rebind));
        assert_eq!(stack.udp.pop_outgoing(socket).unwrap().payload, b"fresh");
    }
}

#[test]
fn advancing_time_after_idle_makes_old_neighbors_replaceable() {
    let (mut stack, id) = super::stack_with_peer(crate::InterfaceConfig {
        max_neighbors: 1,
        ..CONFIG
    });
    assert_eq!(receive(&mut stack, id, &ECHO_REQUEST), Received::Handled);
    assert_eq!(transmit(&mut stack, id).unwrap(), ECHO_REPLY);
    let socket = stack.udp_bind(ANY).unwrap();
    let next = Ipv4Addr::new(10, 77, 0, 3);
    let other = SocketAddrV4::new(next, 9000);
    assert_eq!(
        stack.udp_send_to(socket, other, b"early"),
        Err(Error::NeighborTableFull)
    );
    assert_eq!(stack.next_deadline(), None);

    let now = CONFIG.confirm_neighbors_after;
    stack.advance_time(now);
    stack.udp_send_to(socket, other, b"later").unwrap();
    assert_eq!(stack.next_deadline(), Some(now));
    assert_eq!(transmit_at(now, &mut stack, id).unwrap()[38..42], next.octets());
}

#[test]
fn reopening_does_not_repeat_an_arp_request_within_one_second() {
    let (mut stack, id) = new_stack(CONFIG);
    let old = stack.udp_bind(LOCAL).unwrap();
    stack.udp_send_to(old, PEER, b"old").unwrap();
    for n in 0..3 {
        assert_eq!(transmit_at(SECOND * n, &mut stack, id).unwrap(), ASK);
    }
    stack.udp_close(old).unwrap();
    let new = stack.udp_bind(LOCAL).unwrap();
    stack.udp_send_to(new, PEER, b"fresh").unwrap();
    assert_eq!(transmit_at(SECOND * 2, &mut stack, id), None);
    for n in 3..6 {
        assert_eq!(stack.next_deadline(), Some(SECOND * n));
        assert_eq!(transmit_at(SECOND * n, &mut stack, id).unwrap(), ASK);
    }
    assert_eq!(stack.counters(id).unwrap().drops.arp_timeout, 0);
}
