//! UDP socket operations through the public stack API

use core::net::{Ipv4Addr, SocketAddrV4};

use super::{CONFIG, IP, PEER_IP, new_stack, transmit};
use crate::{Error, Stack};

const LOCAL: SocketAddrV4 = SocketAddrV4::new(IP, 8080);
const ANY: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 8080);
const PEER: SocketAddrV4 = SocketAddrV4::new(PEER_IP, 9000);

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
    let (mut stack, _) = new_stack(CONFIG);
    let old = stack.udp_bind(LOCAL).unwrap();
    stack.udp_close(old).unwrap();
    assert_eq!(stack.udp_close(old), Err(Error::UnknownSocket));

    let new = stack.udp_bind(LOCAL).unwrap();
    assert_ne!(old, new);
    stack.udp_connect(new, PEER).unwrap();
    assert_eq!(stack.udp_local_addr(old), Err(Error::UnknownSocket));
    assert_eq!(stack.udp_peer_addr(old), Err(Error::UnknownSocket));
    assert_eq!(stack.udp_connect(old, PEER), Err(Error::UnknownSocket));
    assert_eq!(stack.udp_disconnect(old), Err(Error::UnknownSocket));
    assert_eq!(stack.udp_close(old), Err(Error::UnknownSocket));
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
