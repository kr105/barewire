//! Drive an Ethernet stack with raw frames and sequences of socket and link operations
#![no_main]

use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use barewire::packet::ethernet::{self, EtherType, Frame};
use barewire::packet::{IpProtocol, MacAddress, arp, icmpv4, ipv4, udp};
use barewire::{DropReason, Error, InterfaceConfig, InterfaceId, Received, Stack, UdpDatagram, UdpSocketId};
use libfuzzer_sys::fuzz_target;

const LOCAL: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 8000);
const PEER: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 2), 9000);
const CONFIG: InterfaceConfig = InterfaceConfig {
    mac: MacAddress([2, 0, 0, 0, 0, 1]),
    mtu: 1500,
    reply_slots: 2,
    max_neighbors: 4,
    confirm_neighbors_after: Duration::from_secs(2),
};

const UDP: u8 = 0;
const CORRUPT_UDP: u8 = 1;
const PING: u8 = 2;
const ARP: u8 = 3;
const SEND: u8 = 4;
const SEND_LIMIT: usize = 4;
const BYTE_LIMIT: usize = 64;

/// Small limits let short inputs exercise both ways to fill a send queue
fn bind(stack: &mut Stack) -> UdpSocketId {
    let socket = stack.udp_bind(LOCAL).unwrap();
    stack.udp_set_send_limit(socket, SEND_LIMIT).unwrap();
    stack.udp_set_send_byte_limit(socket, BYTE_LIMIT).unwrap();
    socket
}

/// Change the peer's MAC independently of whether it asks for us or answers us
fn receive_arp(stack: &mut Stack, id: InterfaceId, now: Duration, tag: u8) {
    let mac = MacAddress([2, 0, 0, 0, tag >> 4, 2]);
    let reply = tag & 8 != 0;
    let mut buffer = [0; ethernet::HEADER_LEN + arp::LEN];
    let mut frame = Frame::new(&mut buffer[..]).unwrap();
    frame.set_source(mac);
    frame.set_destination(CONFIG.mac);
    frame.set_ethertype(EtherType::ARP);
    let mut packet = arp::Packet::new(frame.payload_mut()).unwrap();
    packet.set_ethernet_ipv4();
    packet.set_operation(if reply {
        arp::Operation::REPLY
    } else {
        arp::Operation::REQUEST
    });
    packet.set_sender_mac(mac);
    packet.set_sender_ip(*PEER.ip());
    packet.set_target_ip(*LOCAL.ip());
    if reply {
        packet.set_target_mac(CONFIG.mac);
    }
    let result = stack.receive(now, id, &buffer).unwrap();
    if let Received::Dropped(reason) = result {
        assert_eq!(
            reason,
            if reply {
                DropReason::Unsolicited
            } else {
                DropReason::NoReplySlot
            }
        );
    }
}

/// Supply valid outer headers so mutations can reach UDP and ICMP directly
fn incoming(buffer: &mut [u8], kind: u8, payload: &[u8]) -> usize {
    let mut frame = Frame::new(buffer).unwrap();
    frame.set_source(MacAddress([2, 0, 0, 0, 0, 2]));
    frame.set_destination(CONFIG.mac);
    frame.set_ethertype(EtherType::IPV4);
    let header = if kind == PING {
        icmpv4::HEADER_LEN
    } else {
        udp::HEADER_LEN
    };
    let len = ipv4::MIN_HEADER_LEN + header + payload.len();
    let mut ip = ipv4::Packet::init(&mut frame.payload_mut()[..len]).unwrap();
    ip.set_source(*PEER.ip());
    ip.set_destination(*LOCAL.ip());
    ip.set_ttl(64);
    if kind == PING {
        ip.set_protocol(IpProtocol::ICMP);
        let mut echo = icmpv4::Message::init(ip.payload_mut()).unwrap();
        echo.set_message_type(icmpv4::MessageType::ECHO_REQUEST);
        echo.payload_mut().copy_from_slice(payload);
        echo.fill_checksum();
    } else {
        ip.set_protocol(IpProtocol::UDP);
        let mut datagram = udp::Datagram::init(ip.payload_mut()).unwrap();
        datagram.set_source_port(PEER.port());
        datagram.set_destination_port(LOCAL.port());
        datagram.payload_mut().copy_from_slice(payload);
        datagram.fill_ipv4_checksum(*PEER.ip(), *LOCAL.ip());
        if kind == CORRUPT_UDP {
            // A changed source port keeps the datagram well formed but invalidates the checksum
            datagram.set_source_port(PEER.port() + 1);
        }
    }
    ip.fill_checksum();
    ethernet::HEADER_LEN + len
}

/// Validate every emitted frame, including replies to arbitrary input
fn transmit(stack: &mut Stack, id: InterfaceId, now: Duration, buffer: &mut [u8]) {
    let Some(len) = stack.transmit(now, id, buffer).unwrap() else {
        return;
    };
    let frame = Frame::new(&buffer[..len]).unwrap();
    assert_eq!(frame.source(), CONFIG.mac);
    if frame.ethertype() == EtherType::ARP {
        let arp = arp::Packet::new(frame.payload()).unwrap();
        assert!(arp.is_ethernet_ipv4());
        assert_eq!(arp.sender_ip(), *LOCAL.ip());
        return;
    }
    assert_eq!(frame.ethertype(), EtherType::IPV4);
    let ip = ipv4::Packet::new(frame.payload()).unwrap();
    assert!(ip.verify_checksum());
    assert_eq!(ip.source(), *LOCAL.ip());
    match ip.protocol() {
        IpProtocol::ICMP => {
            let echo = icmpv4::Message::new(ip.payload()).unwrap();
            assert_eq!(echo.message_type(), icmpv4::MessageType::ECHO_REPLY);
            assert!(echo.verify_checksum());
        }
        IpProtocol::UDP => {
            let data = udp::Datagram::new(ip.payload()).unwrap();
            assert_eq!(ip.destination(), *PEER.ip());
            assert_eq!(data.source_port(), LOCAL.port());
            assert_eq!(data.destination_port(), PEER.port());
            assert_eq!(
                data.verify_ipv4_checksum(ip.source(), ip.destination()),
                udp::ChecksumStatus::Valid
            );
        }
        _ => unreachable!(),
    }
}

fuzz_target!(|bytes: &[u8]| {
    let mut stack = Stack::new([7; 16]);
    let id = stack.add_interface(CONFIG).unwrap();
    stack.add_address(id, *LOCAL.ip(), 24).unwrap();
    let mut socket = bind(&mut stack);
    let mut now = Duration::ZERO;
    let mut buffer = [0; ethernet::HEADER_LEN + CONFIG.mtu];

    // Try the whole input as a frame before interpreting it as an operation sequence
    stack.receive(now, id, bytes).unwrap();
    stack.udp_recv(socket).unwrap();

    let mut input = bytes;
    while let Some((&tag, rest)) = input.split_first() {
        // A final raw frame can arrive while a lookup or a send is pending
        if tag == 0xff {
            stack.receive(now, id, rest).unwrap();
            break;
        }
        // The low three bits select an operation and the rest supply its argument
        let kind = tag & 7;
        let arg = usize::from(tag >> 3);
        let size = if matches!(kind, UDP | CORRUPT_UDP | PING | SEND) {
            arg.min(rest.len())
        } else {
            0
        };
        let (payload, remaining) = rest.split_at(size);
        input = remaining;
        match kind {
            ARP => receive_arp(&mut stack, id, now, tag),
            UDP | CORRUPT_UDP | PING => {
                let len = incoming(&mut buffer, kind, payload);
                let result = stack.receive(now, id, &buffer[..len]).unwrap();
                if kind == UDP {
                    assert_eq!(result, Received::Handled);
                    assert_eq!(
                        stack.udp_recv(socket).unwrap(),
                        Some(UdpDatagram {
                            interface: id,
                            source: PEER,
                            destination: LOCAL,
                            payload
                        })
                    );
                } else if kind == CORRUPT_UDP {
                    assert_eq!(result, Received::Dropped(DropReason::BadChecksum));
                } else {
                    assert!(matches!(
                        result,
                        Received::Handled | Received::Dropped(DropReason::NoReplySlot | DropReason::UnknownNeighbor)
                    ));
                }
                assert_eq!(stack.udp_recv(socket).unwrap(), None);
            }
            SEND => {
                let capacity = stack.udp_readiness(socket).unwrap().send_capacity;
                let expected = if capacity.is_some_and(|n| n >= payload.len()) {
                    Ok(())
                } else {
                    Err(Error::SendQueueFull)
                };
                assert_eq!(stack.udp_send_to(socket, PEER, payload), expected);
            }
            5 => {
                let capacity = if arg == 0 { buffer.len() } else { arg * 4 };
                transmit(&mut stack, id, now, &mut buffer[..capacity]);
            }
            6 => {
                now += Duration::from_millis(u64::from(tag >> 3) * 250);
                stack.advance_time(now);
            }
            7 => {
                stack.udp_close(socket).unwrap();
                assert_eq!(stack.udp_recv(socket), Err(Error::UnknownSocket));
                socket = bind(&mut stack);
            }
            _ => unreachable!(),
        }
    }

    // With no further input each queued packet can leave once and each lookup
    // needs at most three requests and a final timeout
    for _ in 0..SEND_LIMIT + CONFIG.reply_slots + 4 * CONFIG.max_neighbors {
        let Some(deadline) = stack.next_deadline() else { break };
        now = now.max(deadline);
        transmit(&mut stack, id, now, &mut buffer);
    }
    assert_eq!(stack.next_deadline(), None);
    assert_eq!(stack.udp_readiness(socket).unwrap().send_capacity, Some(BYTE_LIMIT));
    assert_eq!(stack.transmit(now, id, &mut buffer).unwrap(), None);
});
