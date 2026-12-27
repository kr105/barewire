//! UDP socket operations and the datagrams they queue

use alloc::vec;
use alloc::vec::Vec;
use core::net::{Ipv4Addr, SocketAddrV4};

use barewire_packet::ethernet::{self, EtherType, Frame};
use barewire_packet::{IpProtocol, ipv4, udp};

use super::{CONFIG, IP, MAC, PEER_IP, PEER_MAC, new_stack, receive, transmit};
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
