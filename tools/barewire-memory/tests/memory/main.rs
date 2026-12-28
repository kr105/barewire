//! Memory failures and allocation-free operation through the public stack API

use std::fmt::Debug;
use std::net::{Ipv4Addr, SocketAddrV4};

use barewire::packet::arp::Operation;
use barewire::{DropReason, Drops, Error, InterfaceConfig, Received};

mod allocator;
mod host;
mod udp_exchange;

use host::{CONFIG, Host, IP, PEER, address, arp, other_addresses, ping, udp};

/// Count allocations on a successful run, then fail each on a fresh host
/// and retry on the same host
fn check_failures<H, T>(
    setup: impl Fn() -> H,
    operation: impl Fn(&mut H) -> T,
    failed: impl Fn(&mut H, T),
    succeeded: impl Fn(&mut H, T),
) -> usize {
    let mut host = setup();
    let (calls, result) = allocator::count(|| operation(&mut host));
    succeeded(&mut host, result);
    for n in 1..=calls {
        let mut host = setup();
        let result = allocator::fail_at(n, || operation(&mut host));
        failed(&mut host, result);
        let retry = operation(&mut host);
        succeeded(&mut host, retry);
    }
    calls
}

fn check_change<T: Debug>(
    setup: impl Fn() -> Host,
    change: impl Fn(&mut Host) -> Result<T, Error>,
    unchanged: impl Fn(&mut Host),
    changed: impl Fn(&mut Host, T),
) {
    let calls = check_failures(
        setup,
        change,
        |host, result| {
            assert_eq!(result.unwrap_err(), Error::OutOfMemory);
            unchanged(host);
        },
        |host, result| changed(host, result.unwrap()),
    );
    assert!(calls > 0, "the configuration change made no allocations");
}

fn with_pending_reply() -> Host {
    let mut host = Host::connected();
    assert_eq!(host.receive(&arp(Operation::REQUEST, PEER, IP)), Received::Handled);
    host
}

#[test]
fn a_failed_udp_bind_leaves_the_port_free() {
    let local = SocketAddrV4::new(IP, 8080);
    let any = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 8080);
    check_change(
        Host::connected,
        |host| host.stack.udp_bind(local),
        |host| {
            let id = host.stack.udp_bind(any).unwrap();
            host.stack.udp_close(id).unwrap();
        },
        |host, id| {
            assert_eq!(host.stack.udp_bind(any), Err(Error::AddressInUse));
            let (calls, ()) = allocator::count(|| {
                host.stack.udp_connect(id, SocketAddrV4::new(PEER, 9000)).unwrap();
                host.stack.udp_disconnect(id).unwrap();
                host.stack.udp_close(id).unwrap();
            });
            assert_eq!(calls, 0);
            host.stack.udp_bind(any).unwrap();
        },
    );
}

#[test]
fn a_failed_udp_receive_keeps_the_queue_and_can_be_retried() {
    let hello = udp(b"hello");
    for waiting in 0..=8 {
        let calls = check_failures(
            || {
                let mut host = Host::connected();
                let id = host.stack.udp_bind(SocketAddrV4::new(IP, 8080)).unwrap();
                host.stack.udp_set_receive_limit(id, waiting + 1).unwrap();
                for _ in 0..waiting {
                    assert_eq!(host.receive(&hello), Received::Handled);
                }
                (host, id)
            },
            |(host, _)| host.receive(&hello),
            |(host, _), result| {
                assert_eq!(result, Received::Dropped(DropReason::OutOfMemory));
                let drops = host.stack.counters(host.id).unwrap().drops;
                assert_eq!(
                    drops,
                    Drops {
                        out_of_memory: 1,
                        ..Drops::default()
                    }
                );
            },
            |(host, id), result| {
                assert_eq!(result, Received::Handled);
                for _ in 0..=waiting {
                    assert_eq!(host.stack.udp_recv(*id).unwrap().unwrap().payload, b"hello");
                }
                assert_eq!(host.stack.udp_recv(*id), Ok(None));
            },
        );
        if waiting == 0 {
            assert!(calls > 0, "the first UDP datagram made no allocations");
        }
    }
}

#[test]
fn a_failed_udp_send_preserves_the_queue_and_allows_a_retry() {
    let peer = SocketAddrV4::new(PEER, 9000);
    let mut failures = 0;
    for waiting in 0..=8 {
        failures += check_failures(
            || {
                let mut host = Host::connected();
                let id = host.stack.udp_bind(SocketAddrV4::new(IP, 8080)).unwrap();
                host.stack.udp_connect(id, peer).unwrap();
                host.stack.udp_set_send_limit(id, waiting + 1).unwrap();
                for _ in 0..waiting {
                    host.stack.udp_send(id, b"waiting").unwrap();
                }
                (host, id)
            },
            |(host, id)| host.stack.udp_send(*id, b"next"),
            |(host, _), result| {
                assert_eq!(result, Err(Error::OutOfMemory));
                assert_eq!(host.stack.counters(host.id).unwrap().drops, Drops::default());
                assert_eq!(host.stack.next_deadline(), (waiting > 0).then_some(host.now));
            },
            |(host, id), result| {
                // The retry must take the last slot, leaving every earlier send in place
                result.unwrap();
                assert_eq!(host.stack.udp_send(*id, b""), Err(Error::SendQueueFull));
                host.expect_arp(Operation::REQUEST, PEER);
                assert_eq!(host.transmit(), None);
            },
        );
    }
    assert!(failures > 0);
}

#[test]
fn sharing_a_pending_hop_needs_no_new_table_entry() {
    // Exercise full tables without assuming how many keys trigger growth
    for count in 1..=32 {
        let mut host = Host::new(InterfaceConfig {
            max_neighbors: 32,
            ..CONFIG
        });
        host.stack.add_address(host.id, IP, 24).unwrap();
        let first = host.stack.udp_bind(SocketAddrV4::new(IP, 8080)).unwrap();
        let second = host.stack.udp_bind(SocketAddrV4::new(IP, 8081)).unwrap();
        for n in 10..10 + count {
            host.stack
                .udp_send_to(first, SocketAddrV4::new(address(n), 9000), b"one")
                .unwrap();
        }
        // Return a payload buffer so the next send needs only the existing hop
        assert_eq!(host.receive(&udp(b"warm")), Received::Handled);
        host.stack.udp_recv(first).unwrap().unwrap();
        let (calls, ()) = allocator::count(|| {
            host.stack
                .udp_send_to(second, SocketAddrV4::new(address(10), 9000), b"two")
                .unwrap();
            host.stack.udp_close(second).unwrap();
        });
        assert_eq!(calls, 0, "{count} next hops");
    }
}

#[test]
fn udp_and_echo_reuse_their_slots_after_arp_expires() {
    let mut host = Host::connected();
    let id = host.stack.udp_bind(SocketAddrV4::new(IP, 8080)).unwrap();
    host.stack.udp_set_send_limit(id, 1).unwrap();
    let peer = SocketAddrV4::new(PEER, 9000);
    let echo = ping(PEER);
    let queue = |host: &mut Host| {
        host.stack.udp_send_to(id, peer, b"waiting").unwrap();
        assert_eq!(host.receive(&echo), Received::Handled);
    };
    queue(&mut host);
    let (calls, ()) = allocator::count(|| {
        for _ in 0..1_000 {
            assert_eq!(host.receive(&echo), Received::Handled);
            for _ in 0..3 {
                host.expect_arp(Operation::REQUEST, PEER);
                host.now = host.stack.next_deadline().unwrap();
            }
            assert_eq!(host.transmit(), None);
            queue(&mut host);
        }
        assert_eq!(host.receive(&arp(Operation::REPLY, PEER, IP)), Received::Handled);
        host.expect_echo_reply(PEER);
        for _ in 0..1_000 {
            let frame = host.transmit().unwrap();
            assert!(frame.ends_with(b"waiting"));
            host.stack.udp_send_to(id, peer, b"waiting").unwrap();
        }
        assert!(host.transmit().unwrap().ends_with(b"waiting"));
        assert_eq!(host.stack.next_deadline(), None);
    });
    assert_eq!(calls, 0);
    let drops = host.stack.counters(host.id).unwrap().drops;
    assert_eq!(drops.arp_timeout, 2_000);
    assert_eq!(drops.echo_replaced, 1_000);
}

#[test]
fn udp_reuses_buffers_in_both_directions_across_sockets() {
    let mut host = Host::connected();
    let local = SocketAddrV4::new(IP, 8080);
    let peer = SocketAddrV4::new(PEER, 9000);
    let frame = udp(b"received");
    let first = host.stack.udp_bind(local).unwrap();
    host.stack.udp_send_to(first, peer, b"outgoing").unwrap();
    host.stack.udp_close(first).unwrap();
    let second = host.stack.udp_bind(local).unwrap();
    let (calls, ()) = allocator::count(|| {
        assert_eq!(host.receive(&frame), Received::Handled);
        assert_eq!(host.stack.udp_recv(second).unwrap().unwrap().payload, b"received");
        host.stack.udp_send_to(second, peer, b"reused").unwrap();
    });
    assert_eq!(calls, 0);
}

#[test]
fn udp_reuses_buffers_after_read_close_and_failure() {
    use barewire::packet;

    const MAX_PAYLOAD: &[u8] = &[0xa5; u16::MAX as usize - packet::ipv4::MIN_HEADER_LEN - packet::udp::HEADER_LEN];
    let hello = udp(b"hello");
    let large = udp(MAX_PAYLOAD);

    let check_reuse = |host: &mut Host, id| {
        let (calls, ()) = allocator::count(|| {
            for _ in 0..1_000 {
                for _ in 0..3 {
                    assert_eq!(host.receive(&hello), Received::Handled);
                }
                for _ in 0..3 {
                    assert_eq!(host.stack.udp_recv(id).unwrap().unwrap().payload, b"hello");
                }
            }
        });
        assert_eq!(calls, 0);
    };

    let calls = check_failures(
        || {
            let mut host = Host::connected();
            let local = SocketAddrV4::new(IP, 8080);
            let first = host.stack.udp_bind(local).unwrap();
            for _ in 0..3 {
                assert_eq!(host.receive(&hello), Received::Handled);
            }
            host.stack.udp_recv(first).unwrap().unwrap();
            host.stack.udp_close(first).unwrap();
            let next = host.stack.udp_bind(local).unwrap();
            (host, next)
        },
        |(host, _)| host.receive(&large),
        |(host, id), result| {
            assert_eq!(result, Received::Dropped(DropReason::OutOfMemory));
            check_reuse(host, *id);
        },
        |(host, id), result| {
            assert_eq!(result, Received::Handled);
            assert_eq!(host.stack.udp_recv(*id).unwrap().unwrap().payload, MAX_PAYLOAD);
            check_reuse(host, *id);
        },
    );
    assert!(calls > 0, "the large datagram made no allocations");
}

#[test]
fn adding_an_interface_keeps_the_first_one_working() {
    // The lists of interfaces grow only at some sizes
    for others in 0..=4 {
        check_change(
            || {
                let mut host = with_pending_reply();
                for _ in 0..others {
                    host.stack.add_interface(CONFIG).unwrap();
                }
                host
            },
            |host| host.stack.add_interface(CONFIG),
            |host| host.expect_arp(Operation::REPLY, PEER),
            |host, new| {
                assert_ne!(new, host.id);
                host.stack.add_address(new, IP, 24).unwrap();
                assert_eq!(host.receive(&ping(PEER)), Received::Handled);
            },
        );
    }
}

#[test]
fn reconfiguration_preserves_queued_replies_and_neighbors_on_failure() {
    let config = InterfaceConfig {
        max_neighbors: 0,
        ..CONFIG
    };
    check_change(
        with_pending_reply,
        |host| host.stack.configure_interface(host.id, config),
        |host| {
            host.expect_arp(Operation::REPLY, PEER);
            assert_eq!(host.receive(&ping(PEER)), Received::Handled);
            host.expect_echo_reply(PEER);
        },
        |host, ()| {
            assert_eq!(host.transmit(), None);
            assert_eq!(
                host.receive(&ping(PEER)),
                Received::Dropped(DropReason::NeighborTableFull)
            );
        },
    );
}

#[test]
fn adding_an_address_is_atomic() {
    // Each table grows at a different number of networks
    for networks in 0..=8 {
        check_change(
            || {
                let mut host = Host::new(CONFIG);
                host.add_networks(host.id, networks);
                host
            },
            |host| host.stack.add_address(host.id, IP, 24),
            |host| {
                assert_eq!(host.receive(&ping(PEER)), Received::Dropped(DropReason::NotForUs));
                for ip in other_addresses(networks) {
                    let request = arp(Operation::REQUEST, PEER, ip);
                    assert_eq!(host.receive(&request), Received::Handled, "lost {ip}");
                    host.expect_arp(Operation::REPLY, PEER);
                }
            },
            |host, ()| {
                assert_eq!(host.receive(&ping(PEER)), Received::Handled);
                host.expect_arp(Operation::REQUEST, PEER);
            },
        );
    }
}

#[test]
fn removing_a_shared_address_does_not_allocate() {
    // Its entry stays for the other interface, even in a table with no room left
    for networks in 0..=8 {
        let mut host = Host::connected();
        let other = host.stack.add_interface(CONFIG).unwrap();
        host.stack.add_address(other, IP, 24).unwrap();
        host.add_networks(other, networks);
        let (calls, result) = allocator::count(|| host.stack.remove_address(host.id, IP));
        result.unwrap();
        assert_eq!(calls, 0);
    }
}

#[test]
fn a_failed_prefix_change_keeps_the_old_network() {
    let peer = address(200);
    check_change(
        Host::connected,
        |host| host.stack.add_address(host.id, IP, 25),
        |host| {
            assert_eq!(host.receive(&ping(peer)), Received::Handled);
            host.expect_arp(Operation::REQUEST, peer);
        },
        |host, ()| {
            assert_eq!(host.stack.next_deadline(), None);
            assert_eq!(host.receive(&ping(peer)), Received::Dropped(DropReason::NoRoute));
        },
    );
}

#[test]
fn a_failed_route_does_not_install_the_gateway() {
    fn with_default_route_elsewhere() -> Host {
        let mut host = with_pending_reply();
        let other = host.stack.add_interface(CONFIG).unwrap();
        host.stack
            .add_route(other, Ipv4Addr::UNSPECIFIED, 0, Some(PEER))
            .unwrap();
        host
    }

    let remote = ping(Ipv4Addr::new(192, 0, 2, 1));
    for setup in [with_pending_reply, with_default_route_elsewhere] {
        check_change(
            setup,
            |host| host.stack.add_route(host.id, Ipv4Addr::UNSPECIFIED, 0, Some(PEER)),
            |host| {
                host.expect_arp(Operation::REPLY, PEER);
                assert_eq!(host.receive(&remote), Received::Dropped(DropReason::NoRoute));
            },
            |host, ()| {
                assert_eq!(host.receive(&remote), Received::Handled);
                host.expect_echo_reply(PEER);
            },
        );
    }
}

/// Check both the first insertion and replacements that need to grow the table
fn check_insertions(frame: &[u8], failed: impl Fn(&mut Host, Received), succeeded: impl Fn(&mut Host, Received)) {
    let mut replacements = 0;
    // Try several table sizes so the test does not need the hash map's growth policy
    for size in 0..=32 {
        let neighbors = (10..10 + size).map(address);
        let calls = check_failures(
            || {
                let mut host = Host::new(InterfaceConfig {
                    max_neighbors: usize::from(size.max(1)),
                    ..CONFIG
                });
                host.stack.add_address(host.id, IP, 24).unwrap();
                for ip in neighbors.clone() {
                    host.learn(ip);
                }
                host.now = CONFIG.confirm_neighbors_after;
                host
            },
            |host| host.receive(frame),
            |host, result| {
                failed(host, result);
                assert_eq!(host.stack.next_deadline(), None);
                assert_eq!(host.transmit(), None);

                // Only entries still in the table accept an ARP reply
                for ip in neighbors.clone() {
                    assert_eq!(host.receive(&arp(Operation::REPLY, ip, IP)), Received::Handled);
                }
                let reply = host.receive(&arp(Operation::REPLY, PEER, IP));
                assert_eq!(reply, Received::Dropped(DropReason::Unsolicited));
                host.now += CONFIG.confirm_neighbors_after;
            },
            &succeeded,
        );
        if size == 0 {
            assert!(calls > 0, "the first insertion made no allocations");
        } else {
            replacements += calls;
        }
    }
    assert!(replacements > 0, "no replacement needed an allocation");
}

#[test]
fn a_failed_lookup_keeps_old_neighbors_and_schedules_no_request() {
    check_insertions(
        &ping(PEER),
        |host, result| {
            assert_eq!(result, Received::Dropped(DropReason::OutOfMemory));
            let counters = host.stack.counters(host.id).unwrap();
            assert_eq!(counters.not_learned, 0);
            assert_eq!(
                counters.drops,
                Drops {
                    out_of_memory: 1,
                    ..Drops::default()
                }
            );
        },
        |host, result| {
            assert_eq!(result, Received::Handled);
            assert_eq!(host.stack.next_deadline(), Some(host.now));
            host.expect_arp(Operation::REQUEST, PEER);
        },
    );
}

#[test]
fn failed_learning_keeps_old_neighbors_and_still_answers_arp() {
    check_insertions(
        &arp(Operation::REQUEST, PEER, IP),
        |host, result| {
            assert_eq!(result, Received::Handled);
            host.expect_arp(Operation::REPLY, PEER);
            let counters = host.stack.counters(host.id).unwrap();
            assert_eq!(counters.not_learned, 1);
            assert_eq!(counters.drops, Drops::default());
        },
        |host, result| {
            assert_eq!(result, Received::Handled);
            host.expect_arp(Operation::REPLY, PEER);
            assert_eq!(host.receive(&ping(PEER)), Received::Handled);
            host.expect_echo_reply(PEER);
        },
    );
}

#[test]
fn pings_from_a_known_neighbor_do_not_allocate() {
    let mut host = Host::connected();
    host.learn(PEER);
    let request = ping(PEER);
    let (calls, ()) = allocator::count(|| {
        for _ in 0..1_000 {
            assert_eq!(host.receive(&request), Received::Handled);
            host.expect_echo_reply(PEER);
        }
    });
    assert_eq!(calls, 0);
}

#[test]
fn changing_gateways_reuses_all_reply_slots() {
    let mut host = Host::connected();
    let mut gateway = PEER;
    let other = address(254);
    host.learn(gateway);
    host.learn(other);
    let remote = ping(Ipv4Addr::new(192, 0, 2, 1));
    let set_gateway = |host: &mut Host, ip| {
        host.stack
            .add_route(host.id, Ipv4Addr::UNSPECIFIED, 0, Some(ip))
            .unwrap();
    };
    set_gateway(&mut host, gateway);
    let (calls, ()) = allocator::count(|| {
        for _ in 0..1_000 {
            for _ in 0..CONFIG.reply_slots {
                assert_eq!(host.receive(&remote), Received::Handled);
            }
            set_gateway(&mut host, gateway);
            assert!(host.stack.next_deadline().is_some());
            gateway = if gateway == PEER { other } else { PEER };
            set_gateway(&mut host, gateway);
            assert_eq!(host.stack.next_deadline(), None);
        }
    });
    assert_eq!(calls, 0);
}

#[test]
fn udp_reclaims_spare_payload_capacity_without_losing_live_data() {
    let small = udp(b"a");
    let rest = udp(b"bcdefgh");
    let calls = check_failures(
        || {
            let mut host = Host::connected();
            let id = host.stack.udp_bind(SocketAddrV4::new(IP, 8080)).unwrap();
            host.stack.set_udp_buffer_limits(2, 8);
            assert_eq!(host.receive(&udp(b"12345678")), Received::Handled);
            host.stack.udp_recv(id).unwrap().unwrap();
            // The first byte reuses the entire allocation until another packet needs it
            let (calls, received) = allocator::count(|| host.receive(&small));
            assert_eq!(received, Received::Handled);
            assert_eq!(calls, 0);
            (host, id)
        },
        |(host, _)| host.receive(&rest),
        |(host, id), result| {
            assert_eq!(result, Received::Dropped(DropReason::OutOfMemory));
            assert_eq!(host.stack.udp_readiness(*id).unwrap().send_capacity, Some(7));
        },
        |(host, id), result| {
            assert_eq!(result, Received::Handled);
            assert_eq!(host.stack.udp_recv(*id).unwrap().unwrap().payload, b"a");
            assert_eq!(host.stack.udp_recv(*id).unwrap().unwrap().payload, b"bcdefgh");
        },
    );
    assert!(calls >= 2);
}

#[test]
fn resolving_a_shared_hop_and_notifying_blocked_sockets_needs_no_memory() {
    let mut host = Host::connected();
    let peer = SocketAddrV4::new(PEER, 9000);
    let mut senders = Vec::new();
    for port in 8080..8144 {
        let id = host.stack.udp_bind(SocketAddrV4::new(IP, port)).unwrap();
        host.stack.udp_set_send_limit(id, 1).unwrap();
        host.stack.udp_send_to(id, peer, &port.to_be_bytes()).unwrap();
        senders.push(id);
    }
    host.expect_arp(Operation::REQUEST, PEER);
    let answer = arp(Operation::REPLY, PEER, IP);
    let (calls, ()) = allocator::count(|| {
        for &id in &senders {
            assert_eq!(host.stack.udp_send_to(id, peer, b""), Err(Error::SendQueueFull));
        }
        assert_eq!(host.receive(&answer), Received::Handled);
        assert_eq!(host.stack.udp_next_event(), None);
        for &id in &senders {
            let local = host.stack.udp_local_addr(id).unwrap();
            let packet = host.transmit().unwrap();
            assert_eq!(packet[packet.len() - 2..], local.port().to_be_bytes());
            let (ready, state) = host.stack.udp_next_event().unwrap();
            assert_eq!(ready, id);
            assert!(state.send_capacity.is_some());
        }
        assert_eq!(host.stack.udp_next_event(), None);
        assert_eq!(host.transmit(), None);
    });
    assert_eq!(calls, 0);
}
