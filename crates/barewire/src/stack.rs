//! The stack itself

use alloc::vec::Vec;
use core::net::Ipv4Addr;

use crate::Error;
use crate::counters::Counters;
use crate::interface::{Interface, InterfaceConfig};

/// A network stack, with any number of interfaces
///
/// It does no I/O: hand it the frames that arrive with
/// [`receive`](Self::receive), and send the ones that
/// [`transmit`](Self::transmit) writes.
///
/// For now, it only answers ARP requests (RFC 826) and pings (RFC 792).
#[derive(Default)]
pub struct Stack {
    interfaces: Vec<Interface>,
}

/// An interface of a [`Stack`], as [`Stack::add_interface`] returns it
///
/// It means nothing to another stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct InterfaceId(usize);

impl Stack {
    /// Creates a stack without interfaces
    #[must_use]
    pub const fn new() -> Self {
        Self {
            interfaces: Vec::new(),
        }
    }

    /// Adds an interface, without addresses, reserving all the memory that its
    /// replies use
    ///
    /// # Errors
    ///
    /// Returns [`Error::OutOfMemory`] if there is not enough memory. Nothing is
    /// added.
    pub fn add_interface(&mut self, config: InterfaceConfig) -> Result<InterfaceId, Error> {
        let interface = Interface::new(config)?;
        self.interfaces
            .try_reserve_exact(1)
            .map_err(|_| Error::OutOfMemory)?;
        let id = InterfaceId(self.interfaces.len());
        self.interfaces.push(interface);
        Ok(id)
    }

    /// Changes the configuration of an interface, which keeps its addresses
    ///
    /// The replies that wait to be sent are dropped: they were written with the
    /// configuration it had.
    ///
    /// # Errors
    ///
    /// Returns [`Error::OutOfMemory`] if there is not enough memory, and
    /// [`Error::UnknownInterface`] if the stack has no such interface. Nothing
    /// changes.
    pub fn configure_interface(
        &mut self,
        id: InterfaceId,
        config: InterfaceConfig,
    ) -> Result<(), Error> {
        self.interface_mut(id)?.configure(config)
    }

    /// Adds an address to an interface, unless it already has it
    ///
    /// An interface only answers for its own addresses: what arrives for an
    /// address of another is dropped, as in the Strong ES Model (RFC 1122,
    /// section 3.3.4.2). To answer on several interfaces, add the address to
    /// each.
    ///
    /// # Errors
    ///
    /// Returns [`Error::OutOfMemory`] if there is not enough memory, and
    /// [`Error::UnknownInterface`] if the stack has no such interface.
    pub fn add_address(&mut self, id: InterfaceId, ip: Ipv4Addr) -> Result<(), Error> {
        self.interface_mut(id)?.add_address(ip)
    }

    /// Removes an address from an interface, if it has it
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnknownInterface`] if the stack has no such interface.
    pub fn remove_address(&mut self, id: InterfaceId, ip: Ipv4Addr) -> Result<(), Error> {
        self.interface_mut(id)?.remove_address(ip);
        Ok(())
    }

    /// Handles a frame that arrived through an interface
    ///
    /// If it asks for a reply, the reply waits for
    /// [`transmit`](Self::transmit), in one of the interface's
    /// [`reply_slots`](InterfaceConfig::reply_slots). What is dropped, and
    /// why, goes to the interface's [`counters`](Self::counters). A frame from
    /// an interface that the stack does not have is ignored.
    pub fn receive(&mut self, id: InterfaceId, frame: &[u8]) {
        if let Ok(interface) = self.interface_mut(id) {
            interface.receive(frame);
        }
    }

    /// Writes the next frame to send through an interface at the start of
    /// `buffer`, and returns its length
    ///
    /// Returns `None` if there is nothing to send. A buffer that fits the
    /// Ethernet header and the [`mtu`](InterfaceConfig::mtu) fits any frame:
    /// one that does not fit is dropped.
    pub fn transmit(&mut self, id: InterfaceId, buffer: &mut [u8]) -> Option<usize> {
        self.interface_mut(id).ok()?.transmit(buffer)
    }

    /// Returns what an interface has counted
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnknownInterface`] if the stack has no such interface.
    pub fn counters(&self, id: InterfaceId) -> Result<&Counters, Error> {
        let interface = self.interfaces.get(id.0).ok_or(Error::UnknownInterface)?;
        Ok(interface.counters())
    }

    /// Finds an interface
    fn interface_mut(&mut self, id: InterfaceId) -> Result<&mut Interface, Error> {
        self.interfaces.get_mut(id.0).ok_or(Error::UnknownInterface)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Drops;
    use alloc::vec;

    use barewire_packet::ethernet::{self, EtherType, Frame};
    use barewire_packet::icmpv4::{self, MessageType};
    use barewire_packet::{IpProtocol, MacAddress, ipv4};

    const MAC: MacAddress = MacAddress([0x02, 0, 0, 0, 0, 0x02]);
    const IP: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 2);
    const PEER_MAC: MacAddress = MacAddress([0x02, 0, 0, 0, 0, 0x01]);
    const PEER_IP: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 1);
    const CONFIG: InterfaceConfig = InterfaceConfig {
        mac: MAC,
        mtu: 1500,
        reply_slots: 8,
    };

    /// The peer asks for the stack's MAC
    #[rustfmt::skip]
    const ARP_REQUEST: [u8; 42] = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // Ethernet destination
        0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // Ethernet source
        0x08, 0x06, // ARP
        0x00, 0x01, 0x08, 0x00, 0x06, 0x04, // Ethernet and IPv4, address lengths
        0x00, 0x01, // request
        0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 10, 77, 0, 1, // sender
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 10, 77, 0, 2, // target
    ];
    #[rustfmt::skip]
    const ARP_REPLY: [u8; 42] = [
        0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // Ethernet destination
        0x02, 0x00, 0x00, 0x00, 0x00, 0x02, // Ethernet source
        0x08, 0x06, // ARP
        0x00, 0x01, 0x08, 0x00, 0x06, 0x04, // Ethernet and IPv4, address lengths
        0x00, 0x02, // reply
        0x02, 0x00, 0x00, 0x00, 0x00, 0x02, 10, 77, 0, 2, // sender
        0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 10, 77, 0, 1, // target
    ];
    /// A ping with IP options, an odd number of data bytes and Ethernet padding
    #[rustfmt::skip]
    const ECHO_REQUEST: [u8; 60] = [
        0x02, 0x00, 0x00, 0x00, 0x00, 0x02, // Ethernet destination
        0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // Ethernet source
        0x08, 0x00, // IPv4
        0x46, 0x00, 0x00, 0x29, // version 4, IHL 6, DSCP/ECN 0, total length 41
        0x1c, 0x46, 0x00, 0x00, // identification, no flags, offset 0
        0x3f, 0x01, 0x47, 0xf1, // TTL 63, ICMP, checksum
        10, 77, 0, 1, // source
        10, 77, 0, 2, // destination
        0x01, 0x01, 0x01, 0x00, // options: three no-operations, end
        0x08, 0x00, 0x06, 0x34, // echo request, code 0, checksum
        0x12, 0x34, 0x00, 0x02, // identifier, sequence number 2
        b'b', b'a', b'r', b'e', b'w', b'i', b'r', b'e', b'!', // data
        0xa5, 0x00, 0x00, 0x00, 0x00, // padding, not all zero
    ];
    #[rustfmt::skip]
    const ECHO_REPLY: [u8; 51] = [
        0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // Ethernet destination
        0x02, 0x00, 0x00, 0x00, 0x00, 0x02, // Ethernet source
        0x08, 0x00, // IPv4
        0x45, 0x00, 0x00, 0x25, // version 4, IHL 5, DSCP/ECN 0, total length 37
        0x00, 0x00, 0x40, 0x00, // identification 0, DF, offset 0
        0x40, 0x01, 0x26, 0x3c, // TTL 64, ICMP, checksum
        10, 77, 0, 2, // source
        10, 77, 0, 1, // destination
        0x00, 0x00, 0x0e, 0x34, // echo reply, code 0, checksum
        0x12, 0x34, 0x00, 0x02, // identifier, sequence number 2
        b'b', b'a', b'r', b'e', b'w', b'i', b'r', b'e', b'!', // data
    ];

    /// A stack with one interface, which has `IP`
    fn new_stack(config: InterfaceConfig) -> (Stack, InterfaceId) {
        let mut stack = Stack::new();
        let interface = stack.add_interface(config).unwrap();
        stack.add_address(interface, IP).unwrap();
        (stack, interface)
    }

    /// The next frame that an interface sends
    fn transmit(stack: &mut Stack, interface: InterfaceId) -> Option<Vec<u8>> {
        let mut buffer = vec![0; 16_384];
        let len = stack.transmit(interface, &mut buffer)?;
        buffer.truncate(len);
        Some(buffer)
    }

    /// What a new stack sends after receiving `frame`
    fn reply_to(frame: &[u8]) -> Option<Vec<u8>> {
        let (mut stack, interface) = new_stack(CONFIG);
        stack.receive(interface, frame);
        let reply = transmit(&mut stack, interface);
        assert_eq!(transmit(&mut stack, interface), None); // a reply leaves only once
        reply
    }

    /// A ping from the peer with `data_len` bytes of data
    fn ping(sequence: u16, data_len: usize) -> Vec<u8> {
        let message_len = icmpv4::HEADER_LEN + data_len;
        let mut bytes = vec![0; ethernet::HEADER_LEN + ipv4::MIN_HEADER_LEN + message_len];
        let mut frame = Frame::new(&mut bytes[..]).unwrap();
        frame.set_destination(MAC);
        frame.set_source(PEER_MAC);
        frame.set_ethertype(EtherType::IPV4);
        let mut packet = ipv4::Packet::init(frame.payload_mut()).unwrap();
        packet.set_ttl(63);
        packet.set_protocol(IpProtocol::ICMP);
        packet.set_source(PEER_IP);
        packet.set_destination(IP);
        packet.fill_checksum();
        let mut message = icmpv4::Message::init(packet.payload_mut()).unwrap();
        message.set_message_type(MessageType::ECHO_REQUEST);
        message.set_echo_sequence(sequence);
        message.fill_checksum();
        bytes
    }

    #[test]
    fn answers_arp_requests() {
        assert_eq!(reply_to(&ARP_REQUEST).unwrap(), ARP_REPLY);

        // Linux asks again without broadcast, to check a MAC it already knows
        let mut unicast = ARP_REQUEST;
        unicast[..6].copy_from_slice(&MAC.0);
        assert_eq!(reply_to(&unicast).unwrap(), ARP_REPLY);

        // a host asks from 0.0.0.0 to check that the address is free (RFC 5227)
        let mut probe = ARP_REQUEST;
        probe[28..32].fill(0);
        assert!(reply_to(&probe).is_some());
    }

    #[test]
    fn answers_pings() {
        assert_eq!(reply_to(&ECHO_REQUEST).unwrap(), ECHO_REPLY);
    }

    type Edit<T> = fn(&mut T);
    type PacketEdit = fn(&mut ipv4::Packet<&mut [u8]>);

    /// Checks that a new stack does not answer `frame`, and that it counts what
    /// `count` does
    fn assert_dropped(frame: &[u8], count: Edit<Drops>, case: usize) {
        let mut drops = Drops::default();
        count(&mut drops);
        let (mut stack, interface) = new_stack(CONFIG);
        stack.receive(interface, frame);
        assert_eq!(transmit(&mut stack, interface), None, "case {case}");
        let counters = Counters {
            received: 1,
            sent: 0,
            drops,
        };
        assert_eq!(stack.counters(interface), Ok(&counters), "case {case}");
    }

    #[test]
    fn ignores_arp_it_must_not_answer() {
        #[rustfmt::skip]
        let cases: [(Edit<Drops>, Edit<[u8; 42]>); 5] = [
            (|drops| drops.not_for_us = 1, |bytes| bytes[..6].copy_from_slice(&PEER_MAC.0)), // to another MAC
            (|drops| drops.not_for_us = 1, |bytes| bytes[41] = 3), // for another IP
            (|drops| drops.bad_source = 1, |bytes| bytes[22..28].fill(0xff)), // from the broadcast MAC
            (|drops| drops.unsupported = 1, |bytes| bytes[15] = 6), // not Ethernet
            (|drops| drops.unsupported = 1, |bytes| bytes[21] = 2), // a reply
        ];
        for (case, (count, edit)) in cases.into_iter().enumerate() {
            let mut bytes = ARP_REQUEST;
            edit(&mut bytes);
            assert_dropped(&bytes, count, case);
        }
        assert_dropped(&ARP_REQUEST[..41], |drops| drops.malformed = 1, cases.len());
    }

    #[test]
    fn ignores_ipv4_it_must_not_answer() {
        #[rustfmt::skip]
        let frame_cases: [(Edit<Drops>, Edit<[u8; 60]>); 6] = [
            (|drops| drops.not_for_us = 1, |bytes| bytes[5] = 0x03), // to another MAC
            (|drops| drops.not_for_us = 1, |bytes| bytes[..6].fill(0xff)), // to the broadcast MAC
            (|drops| drops.bad_source = 1, |bytes| bytes[6] = 0x03), // from a multicast MAC
            (|drops| drops.bad_checksum = 1, |bytes| bytes[24] ^= 0x01), // of IPv4
            (|drops| drops.bad_checksum = 1, |bytes| bytes[54] ^= 0x01), // of ICMP
            (|drops| drops.unsupported = 1, |bytes| bytes[12..14].copy_from_slice(&[0x86, 0xdd])), // IPv6
        ];
        for (case, (count, edit)) in frame_cases.into_iter().enumerate() {
            let mut bytes = ECHO_REQUEST;
            edit(&mut bytes);
            assert_dropped(&bytes, count, case);
        }

        #[rustfmt::skip]
        let packet_cases: [(Edit<Drops>, PacketEdit); 9] = [
            (|drops| drops.not_for_us = 1, |packet| packet.set_destination(Ipv4Addr::new(10, 77, 0, 255))),
            (|drops| drops.bad_source = 1, |packet| packet.set_source(Ipv4Addr::UNSPECIFIED)),
            (|drops| drops.bad_source = 1, |packet| packet.set_source(Ipv4Addr::BROADCAST)),
            (|drops| drops.bad_source = 1, |packet| packet.set_source(Ipv4Addr::new(224, 0, 0, 1))),
            (|drops| drops.bad_source = 1, |packet| packet.set_source(Ipv4Addr::LOCALHOST)),
            (|drops| drops.unsupported = 1, |packet| packet.set_more_fragments(true)),
            (|drops| drops.unsupported = 1, |packet| packet.set_fragment_offset(8)),
            (|drops| drops.unsupported = 1, |packet| packet.set_protocol(IpProtocol::UDP)),
            (|drops| drops.unsupported = 1, |packet| {
                // two stacks answering each other's replies would never stop
                let mut message = icmpv4::Message::new(packet.payload_mut()).unwrap();
                message.set_message_type(MessageType::ECHO_REPLY);
                message.fill_checksum();
            }),
        ];
        for (case, (count, edit)) in packet_cases.into_iter().enumerate() {
            let mut bytes = ECHO_REQUEST;
            let mut packet = ipv4::Packet::new(&mut bytes[ethernet::HEADER_LEN..]).unwrap();
            edit(&mut packet);
            packet.fill_checksum();
            assert_dropped(&bytes, count, frame_cases.len() + case);
        }
    }

    #[test]
    fn lengths_at_the_limit() {
        for frame in [&ARP_REQUEST[..], &ECHO_REQUEST[..]] {
            for len in 0..frame.len() {
                let _ = reply_to(&frame[..len]); // must not panic
            }
        }

        // a whole packet, but too short for the message in it
        for total_len in 24..41 {
            let mut bytes = ECHO_REQUEST;
            bytes[17] = total_len;
            ipv4::Packet::new(&mut bytes[ethernet::HEADER_LEN..])
                .unwrap()
                .fill_checksum();
            assert_eq!(reply_to(&bytes), None, "total length {total_len}");
        }

        // the largest reply that fits the MTU, and one byte more
        for (mtu, data_len) in [(1300, 1272), (9000, 8972)] {
            let (mut stack, interface) = new_stack(InterfaceConfig { mtu, ..CONFIG });
            stack.receive(interface, &ping(1, data_len + 1));
            assert_eq!(transmit(&mut stack, interface), None);
            stack.receive(interface, &ping(1, data_len));
            let reply = transmit(&mut stack, interface).unwrap();
            assert_eq!(reply.len(), ethernet::HEADER_LEN + mtu);
            let counters = stack.counters(interface).unwrap();
            assert_eq!((counters.received, counters.sent), (2, 1));
            assert_eq!(counters.drops.reply_too_long, 1);
        }

        // nothing fits, or there is nowhere to wait
        for (mtu, reply_slots) in [(0, 8), (1500, 0)] {
            let (mut stack, interface) = new_stack(InterfaceConfig {
                mac: MAC,
                mtu,
                reply_slots,
            });
            stack.receive(interface, &ARP_REQUEST);
            assert_eq!(transmit(&mut stack, interface), None);
        }

        // a reply that does not fit the buffer does not block the next one,
        // and frees its slot
        let (mut stack, interface) = new_stack(InterfaceConfig {
            reply_slots: 2,
            ..CONFIG
        });
        for _ in 0..2 {
            stack.receive(interface, &ECHO_REQUEST);
            stack.receive(interface, &ARP_REQUEST);
            let mut buffer = [0; ARP_REPLY.len()];
            let len = stack.transmit(interface, &mut buffer);
            assert_eq!(len, Some(ARP_REPLY.len()));
            assert_eq!(buffer, ARP_REPLY);
        }
        let counters = stack.counters(interface).unwrap();
        assert_eq!((counters.received, counters.sent), (4, 2));
        assert_eq!(counters.drops.buffer_too_short, 2);
    }

    #[test]
    fn replies_wait_in_order_up_to_a_limit() {
        let (mut stack, interface) = new_stack(CONFIG);
        // the second time, every slot has been used before
        for _ in 0..2 {
            for sequence in 1..=9 {
                stack.receive(interface, &ping(sequence, 0));
            }
            for sequence in 1..=8 {
                let reply = transmit(&mut stack, interface).unwrap();
                let packet = ipv4::Packet::new(&reply[ethernet::HEADER_LEN..]).unwrap();
                let message = icmpv4::Message::new(packet.payload()).unwrap();
                assert_eq!(message.echo_sequence(), sequence);
            }
            assert_eq!(transmit(&mut stack, interface), None);
        }
        let counters = stack.counters(interface).unwrap();
        assert_eq!((counters.received, counters.sent), (18, 16));
        assert_eq!(counters.drops.no_reply_slot, 2);
    }

    #[test]
    fn interfaces_answer_only_for_their_own_addresses() {
        let (mut stack, a) = new_stack(CONFIG);
        let b_mac = MacAddress([0x02, 0, 0, 0, 0, 0x0b]);
        let b = stack
            .add_interface(InterfaceConfig {
                mac: b_mac,
                ..CONFIG
            })
            .unwrap();

        // the address is of `a`, and the peer asks on `b`
        let mut ping = ECHO_REQUEST;
        ping[..6].copy_from_slice(&b_mac.0);
        stack.receive(b, &ARP_REQUEST);
        stack.receive(b, &ping);
        assert_eq!(transmit(&mut stack, b), None);
        assert_eq!(transmit(&mut stack, a), None);

        // a reply leaves through the interface that was asked
        stack.receive(a, &ARP_REQUEST);
        assert_eq!(transmit(&mut stack, b), None);
        assert_eq!(transmit(&mut stack, a).unwrap(), ARP_REPLY);

        // with the address on both, each one answers with its own MAC
        stack.add_address(b, IP).unwrap();
        stack.receive(b, &ARP_REQUEST);
        let reply = transmit(&mut stack, b).unwrap();
        assert_eq!(reply[6..12], b_mac.0); // Ethernet source
        assert_eq!(reply[22..28], b_mac.0); // ARP sender
    }

    #[test]
    fn configuration_changes_while_running() {
        let (mut stack, interface) = new_stack(CONFIG);
        stack.receive(interface, &ARP_REQUEST);
        let mac = MacAddress([0x02, 0, 0, 0, 0, 0x0c]);
        let config = InterfaceConfig {
            mac,
            reply_slots: 1,
            ..CONFIG
        };
        stack.configure_interface(interface, config).unwrap();
        assert_eq!(transmit(&mut stack, interface), None); // the one that waited had the old MAC

        stack.receive(interface, &ARP_REQUEST);
        stack.receive(interface, &ARP_REQUEST); // there is only one slot now
        assert_eq!(transmit(&mut stack, interface).unwrap()[6..12], mac.0);
        assert_eq!(transmit(&mut stack, interface), None);

        stack.add_address(interface, IP).unwrap(); // already there, so removing it once is enough
        stack.remove_address(interface, IP).unwrap();
        stack.receive(interface, &ARP_REQUEST);
        assert_eq!(transmit(&mut stack, interface), None);

        let counters = Counters {
            received: 4,
            sent: 1,
            drops: Drops {
                reconfigured: 1,
                no_reply_slot: 1,
                not_for_us: 1,
                ..Drops::default()
            },
        };
        assert_eq!(stack.counters(interface), Ok(&counters));
    }

    #[test]
    fn running_out_of_memory_changes_nothing() {
        let (mut stack, interface) = new_stack(CONFIG);
        stack.receive(interface, &ARP_REQUEST);
        for (mtu, reply_slots) in [
            (usize::MAX, 8), // overflows with the Ethernet header
            (usize::MAX / 2, 8),
            (1500, usize::MAX),
        ] {
            let config = InterfaceConfig {
                mac: PEER_MAC,
                mtu,
                reply_slots,
            };
            assert_eq!(stack.add_interface(config), Err(Error::OutOfMemory));
            assert_eq!(
                stack.configure_interface(interface, config),
                Err(Error::OutOfMemory)
            );
        }
        stack.receive(interface, &ARP_REQUEST); // the MAC is the same as for the one that waits
        assert_eq!(transmit(&mut stack, interface).unwrap(), ARP_REPLY);
        assert_eq!(transmit(&mut stack, interface).unwrap(), ARP_REPLY);
    }

    #[test]
    fn unknown_interface_is_not_a_panic() {
        let (mut other, _) = new_stack(CONFIG);
        let unknown = other.add_interface(CONFIG).unwrap();
        let (mut stack, _) = new_stack(CONFIG);
        assert_eq!(stack.add_address(unknown, IP), Err(Error::UnknownInterface));
        stack.receive(unknown, &ARP_REQUEST);
        assert_eq!(transmit(&mut stack, unknown), None);
    }
}
