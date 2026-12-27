//! IPv4 route selection for outgoing packets and replies

use core::net::Ipv4Addr;

use super::{CONFIG, ECHO_REPLY, ECHO_REQUEST, IP, PEER_IP, new_stack, receive, stack_with_peer, transmit};
use crate::Received;
use crate::routes::Ipv4Route;

const ANY: Ipv4Addr = Ipv4Addr::UNSPECIFIED;
const NETWORK: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 0);
const LOCAL: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
const REMOTE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

#[test]
fn a_bound_source_limits_which_interfaces_can_compete() {
    let (mut stack, a) = new_stack(CONFIG);
    let b = stack.add_interface(CONFIG).unwrap();
    stack.add_route(a, ANY, 0, Some(PEER_IP)).unwrap();
    stack.add_address(b, LOCAL, 24).unwrap();

    let direct = Ipv4Route {
        interface: b,
        source: LOCAL,
        next_hop: REMOTE,
    };
    assert_eq!(stack.routes.lookup(ANY, REMOTE, None), Some(direct));
    assert_eq!(stack.routes.lookup(LOCAL, REMOTE, Some(a)), None);
    assert_eq!(
        stack.routes.lookup(IP, REMOTE, None),
        Some(Ipv4Route {
            interface: a,
            source: IP,
            next_hop: PEER_IP,
        })
    );

    // A shared source lets the longer prefix win without changing the source
    stack.add_address(b, IP, 32).unwrap();
    assert_eq!(
        stack.routes.lookup(IP, REMOTE, None),
        Some(Ipv4Route { source: IP, ..direct })
    );

    // A packet tied to one interface cannot use the other owner's route
    stack.remove_route(a, ANY, 0).unwrap();
    assert_eq!(stack.routes.lookup(IP, REMOTE, Some(a)), None);
    stack.remove_address(a, IP).unwrap();
    stack.remove_address(b, IP).unwrap();
    assert_eq!(stack.routes.lookup(IP, REMOTE, None), None);
}

#[test]
fn a_longer_prefix_on_another_interface_cannot_redirect_an_echo_reply() {
    let (mut stack, a) = stack_with_peer(CONFIG);
    let b = stack.add_interface(CONFIG).unwrap();
    stack.add_address(b, IP, 25).unwrap();

    // Both interfaces own IP, but b's /25 beats a's /24 for a new packet
    assert_eq!(stack.routes.lookup(IP, PEER_IP, None).unwrap().interface, b);
    assert_eq!(receive(&mut stack, a, &ECHO_REQUEST), Received::Handled);
    assert_eq!(transmit(&mut stack, a).unwrap(), ECHO_REPLY);
    assert_eq!(transmit(&mut stack, b), None);
}

#[test]
fn equal_prefixes_prefer_connected_networks_then_the_oldest_interface() {
    let (mut stack, a) = new_stack(CONFIG);
    let b = stack.add_interface(CONFIG).unwrap();
    stack.add_address(b, LOCAL, 24).unwrap();
    stack.add_route(a, NETWORK, 24, Some(PEER_IP)).unwrap();
    assert_eq!(stack.routes.lookup(ANY, REMOTE, None).unwrap().interface, b);

    let other = Ipv4Addr::new(192, 0, 2, 3);
    stack.add_address(a, other, 24).unwrap();
    assert_eq!(
        stack.routes.lookup(ANY, REMOTE, None),
        Some(Ipv4Route {
            interface: a,
            source: other,
            next_hop: REMOTE,
        })
    );
}

#[test]
fn the_gateway_must_be_on_the_selected_link_and_supplies_the_default_source() {
    let (mut stack, a) = new_stack(CONFIG);
    let b = stack.add_interface(CONFIG).unwrap();
    let destination = Ipv4Addr::new(203, 0, 113, 1);
    stack.add_address(b, LOCAL, 24).unwrap();
    stack.add_route(a, ANY, 0, Some(PEER_IP)).unwrap();
    stack.add_route(a, destination, 32, Some(REMOTE)).unwrap();

    // The gateway is only reachable on b. The host route rules out the default
    assert_eq!(stack.routes.lookup(ANY, destination, None), None);
    stack.add_route(b, destination, 32, Some(REMOTE)).unwrap();
    assert_eq!(stack.routes.lookup(ANY, destination, None).unwrap().interface, b);

    stack.add_address(a, LOCAL, 24).unwrap();
    let route = Ipv4Route {
        interface: a,
        source: LOCAL,
        next_hop: REMOTE,
    };
    assert_eq!(stack.routes.lookup(ANY, destination, None), Some(route));
    stack.remove_address(a, LOCAL).unwrap();
    stack.add_route(a, REMOTE, 32, None).unwrap();
    assert_eq!(
        stack.routes.lookup(ANY, destination, None),
        Some(Ipv4Route { source: IP, ..route })
    );
}

#[test]
fn an_explicit_on_link_route_uses_the_oldest_remaining_address() {
    let (mut stack, a) = new_stack(CONFIG);
    let b = stack.add_interface(CONFIG).unwrap();
    let newer = Ipv4Addr::new(203, 0, 113, 2);
    stack.add_route(a, ANY, 0, Some(PEER_IP)).unwrap();
    stack.add_address(b, LOCAL, 32).unwrap();
    stack.add_address(b, newer, 32).unwrap();
    stack.add_route(b, REMOTE, 32, None).unwrap();

    for source in [LOCAL, newer] {
        assert_eq!(
            stack.routes.lookup(ANY, REMOTE, None),
            Some(Ipv4Route {
                interface: b,
                source,
                next_hop: REMOTE,
            })
        );
        stack.remove_address(b, source).unwrap();
    }

    // The host route still takes precedence even without a source address
    assert_eq!(stack.routes.lookup(ANY, REMOTE, None), None);
    stack.remove_route(b, REMOTE, 32).unwrap();
    assert_eq!(stack.routes.lookup(ANY, REMOTE, None).unwrap().interface, a);
}

#[test]
fn network_ends_are_reserved_per_link_and_local_addresses_on_all_links() {
    let (mut stack, a) = new_stack(CONFIG);
    let b = stack.add_interface(CONFIG).unwrap();
    let broadcast = Ipv4Addr::new(192, 0, 2, 255);
    stack.add_address(b, LOCAL, 24).unwrap();
    stack.add_route(a, ANY, 0, Some(PEER_IP)).unwrap();
    for ip in [LOCAL, NETWORK, broadcast, Ipv4Addr::BROADCAST, Ipv4Addr::LOCALHOST] {
        assert_eq!(stack.routes.lookup(ANY, ip, None), None, "{ip}");
    }

    // Only b reserves the ends of this /24. An equal prefix on a can reach them
    stack.add_route(a, NETWORK, 24, Some(PEER_IP)).unwrap();
    for ip in [NETWORK, broadcast] {
        assert_eq!(stack.routes.lookup(ANY, ip, Some(b)), None);
        assert_eq!(
            stack.routes.lookup(ANY, ip, None),
            Some(Ipv4Route {
                interface: a,
                source: IP,
                next_hop: PEER_IP,
            })
        );
    }
    assert_eq!(stack.routes.lookup(ANY, LOCAL, None), None);
}
