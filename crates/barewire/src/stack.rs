//! The stack itself

use alloc::collections::{TryReserveError, VecDeque};
use core::net::Ipv4Addr;

use barewire_packet::arp::{self, Operation};
use barewire_packet::ethernet::{self, EtherType, Frame};
use barewire_packet::icmpv4::{self, MessageType};
use barewire_packet::{IpProtocol, MacAddress, ipv4};

/// The TTL of the packets the stack sends: the default that IANA recommends,
/// in the IP Time to Live Parameter list of its Internet Protocol Version 4
/// (IPv4) Parameters registry
const TTL: u8 = 64;

/// A network stack with a MAC and an IPv4 address
///
/// It does no I/O: hand it the frames that arrive with
/// [`receive`](Self::receive), and send the ones that
/// [`transmit`](Self::transmit) writes.
///
/// For now, it only answers ARP requests (RFC 826) and pings (RFC 792).
pub struct Stack {
    mac: MacAddress,
    ip: Ipv4Addr,
    /// The replies that wait to be sent, oldest first
    replies: VecDeque<Reply>,
}

/// A frame that waits to be sent
struct Reply {
    bytes: [u8; Stack::MAX_REPLY_LEN],
    len: usize,
}

impl Stack {
    /// How many replies can wait to be sent
    pub const MAX_REPLIES: usize = 8;

    /// The length of the longest reply: an Ethernet frame with an MTU of 1500
    pub const MAX_REPLY_LEN: usize = ethernet::HEADER_LEN + 1500;

    /// Creates a stack, reserving all the memory it uses
    ///
    /// # Errors
    ///
    /// Returns [`TryReserveError`] if there is not enough memory.
    pub fn new(mac: MacAddress, ip: Ipv4Addr) -> Result<Self, TryReserveError> {
        let mut replies = VecDeque::new();
        replies.try_reserve_exact(Self::MAX_REPLIES)?;
        Ok(Self { mac, ip, replies })
    }

    /// Handles a frame that arrived
    ///
    /// If it asks for a reply, the reply waits for
    /// [`transmit`](Self::transmit). Up to [`MAX_REPLIES`](Self::MAX_REPLIES)
    /// can wait: one more, or one longer than
    /// [`MAX_REPLY_LEN`](Self::MAX_REPLY_LEN), is dropped. A frame that is
    /// invalid, or not for this stack, is ignored.
    pub fn receive(&mut self, frame: &[u8]) {
        let Ok(frame) = Frame::new(frame) else {
            return;
        };
        match frame.ethertype() {
            EtherType::ARP => self.receive_arp(&frame),
            EtherType::IPV4 => self.receive_ipv4(&frame),
            _ => {}
        }
    }

    /// Writes the next frame to send at the start of `buffer`, and returns its
    /// length
    ///
    /// Returns `None` if there is nothing to send. A buffer of
    /// [`MAX_REPLY_LEN`](Self::MAX_REPLY_LEN) bytes fits any frame: one that
    /// does not fit is dropped.
    pub fn transmit(&mut self, buffer: &mut [u8]) -> Option<usize> {
        while let Some(reply) = self.replies.pop_front() {
            if let Some(buffer) = buffer.get_mut(..reply.len) {
                buffer.copy_from_slice(&reply.bytes[..reply.len]);
                return Some(reply.len);
            }
        }
        None
    }

    /// Answers an ARP request for the stack's address
    fn receive_arp(&mut self, frame: &Frame<&[u8]>) {
        if frame.destination() != self.mac && !frame.destination().is_broadcast() {
            return;
        }
        let Ok(request) = arp::Packet::new(frame.payload()) else {
            return;
        };
        if !request.is_ethernet_ipv4()
            || request.operation() != Operation::REQUEST
            || request.target_ip() != self.ip
        {
            return;
        }

        let mac = self.mac;
        let Some(payload) = self.add_reply(request.sender_mac(), EtherType::ARP, arp::LEN) else {
            return;
        };
        let Ok(mut reply) = arp::Packet::new(payload) else {
            return;
        };
        reply.set_ethernet_ipv4();
        reply.set_operation(Operation::REPLY);
        reply.set_sender_mac(mac);
        reply.set_sender_ip(request.target_ip());
        reply.set_target_mac(request.sender_mac());
        reply.set_target_ip(request.sender_ip());
    }

    /// Handles an IPv4 packet, if it is a whole one for the stack's address
    fn receive_ipv4(&mut self, frame: &Frame<&[u8]>) {
        // A packet for one host does not travel in a broadcast (RFC 1122,
        // section 3.3.6)
        if frame.destination() != self.mac {
            return;
        }
        let Ok(packet) = ipv4::Packet::new(frame.payload()) else {
            return;
        };
        if !packet.verify_checksum()
            || packet.destination() != self.ip
            || !is_valid_source(packet.source())
            || packet.more_fragments()
            || packet.fragment_offset() != 0
        {
            return;
        }
        if packet.protocol() == IpProtocol::ICMP {
            self.receive_icmpv4(frame.source(), &packet);
        }
    }

    /// Answers a ping that came from `source`
    fn receive_icmpv4(&mut self, source: MacAddress, packet: &ipv4::Packet<&[u8]>) {
        let Ok(request) = icmpv4::Message::new(packet.payload()) else {
            return;
        };
        if request.message_type() != MessageType::ECHO_REQUEST || !request.verify_checksum() {
            return;
        }

        let len = ipv4::MIN_HEADER_LEN + packet.payload().len();
        let Some(payload) = self.add_reply(source, EtherType::IPV4, len) else {
            return;
        };
        let Ok(mut reply) = ipv4::Packet::init(payload) else {
            return;
        };
        // A packet that is never fragmented needs no identification (RFC 6864)
        reply.set_dont_fragment(true);
        reply.set_ttl(TTL);
        reply.set_protocol(IpProtocol::ICMP);
        reply.set_source(packet.destination());
        reply.set_destination(packet.source());
        reply.fill_checksum();
        reply.payload_mut().copy_from_slice(packet.payload());

        let Ok(mut message) = icmpv4::Message::new(reply.payload_mut()) else {
            return;
        };
        message.set_message_type(MessageType::ECHO_REPLY);
        message.fill_checksum();
    }

    /// Adds a reply to the ones that wait, and returns its payload, to be
    /// written
    ///
    /// Returns `None`, and adds nothing, if the reply is too long, is not for
    /// one host, or has no room to wait.
    fn add_reply(
        &mut self,
        destination: MacAddress,
        ethertype: EtherType,
        payload_len: usize,
    ) -> Option<&mut [u8]> {
        let len = ethernet::HEADER_LEN + payload_len;
        if len > Self::MAX_REPLY_LEN
            || !destination.is_unicast()
            || self.replies.len() == Self::MAX_REPLIES
        {
            return None;
        }
        self.replies.push_back(Reply {
            bytes: [0; Self::MAX_REPLY_LEN],
            len,
        });
        let reply = self.replies.back_mut()?;
        let mut frame = Frame::new(&mut reply.bytes[..len]).ok()?;
        frame.set_destination(destination);
        frame.set_source(self.mac);
        frame.set_ethertype(ethertype);
        Some(&mut frame.into_inner()[ethernet::HEADER_LEN..])
    }
}

/// Returns `true` if a packet can come from `ip` (RFC 1122, section 3.2.1.3)
fn is_valid_source(ip: Ipv4Addr) -> bool {
    !(ip.is_unspecified() || ip.is_broadcast() || ip.is_multicast() || ip.is_loopback())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;

    const MAC: MacAddress = MacAddress([0x02, 0, 0, 0, 0, 0x02]);
    const IP: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 2);
    const PEER_MAC: MacAddress = MacAddress([0x02, 0, 0, 0, 0, 0x01]);
    const PEER_IP: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 1);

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

    /// What a new stack sends after receiving `frame`
    fn reply_to(frame: &[u8]) -> Option<Vec<u8>> {
        let mut stack = Stack::new(MAC, IP).unwrap();
        stack.receive(frame);
        let mut buffer = [0; 2048];
        let len = stack.transmit(&mut buffer)?;
        assert_eq!(stack.transmit(&mut [0; 2048]), None); // a reply leaves only once
        Some(buffer[..len].to_vec())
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

    #[test]
    fn ignores_what_it_must_not_answer() {
        let arp_edits: [fn(&mut [u8; 42]); 5] = [
            |bytes| bytes[..6].copy_from_slice(&[0x02, 0, 0, 0, 0, 0x03]), // to another MAC
            |bytes| bytes[15] = 6,                                         // not Ethernet
            |bytes| bytes[21] = 2,                                         // a reply
            |bytes| bytes[22..28].fill(0xff),                              // from the broadcast MAC
            |bytes| bytes[41] = 3,                                         // for another IP
        ];
        for (case, edit) in arp_edits.iter().enumerate() {
            let mut bytes = ARP_REQUEST;
            edit(&mut bytes);
            assert_eq!(reply_to(&bytes), None, "ARP case {case}");
        }

        let frame_edits: [fn(&mut [u8; 60]); 5] = [
            |bytes| bytes[5] = 0x03,       // to another MAC
            |bytes| bytes[..6].fill(0xff), // to the broadcast MAC
            |bytes| bytes[6] = 0x03,       // from a multicast MAC
            |bytes| bytes[24] ^= 0x01,     // a bad IPv4 checksum
            |bytes| bytes[54] ^= 0x01,     // a bad ICMP checksum
        ];
        for (case, edit) in frame_edits.iter().enumerate() {
            let mut bytes = ECHO_REQUEST;
            edit(&mut bytes);
            assert_eq!(reply_to(&bytes), None, "frame case {case}");
        }

        let packet_edits: [fn(&mut ipv4::Packet<&mut [u8]>); 9] = [
            |packet| packet.set_destination(Ipv4Addr::new(10, 77, 0, 255)),
            |packet| packet.set_source(Ipv4Addr::UNSPECIFIED),
            |packet| packet.set_source(Ipv4Addr::BROADCAST),
            |packet| packet.set_source(Ipv4Addr::new(224, 0, 0, 1)),
            |packet| packet.set_source(Ipv4Addr::LOCALHOST),
            |packet| packet.set_more_fragments(true),
            |packet| packet.set_fragment_offset(8),
            |packet| packet.set_protocol(IpProtocol::UDP),
            |packet| {
                // two stacks answering each other's replies would never stop
                let mut message = icmpv4::Message::new(packet.payload_mut()).unwrap();
                message.set_message_type(MessageType::ECHO_REPLY);
                message.fill_checksum();
            },
        ];
        for (case, edit) in packet_edits.iter().enumerate() {
            let mut bytes = ECHO_REQUEST;
            let mut packet = ipv4::Packet::new(&mut bytes[ethernet::HEADER_LEN..]).unwrap();
            edit(&mut packet);
            packet.fill_checksum();
            assert_eq!(reply_to(&bytes), None, "packet case {case}");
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

        // the largest reply that fits, and one byte more
        assert_eq!(reply_to(&ping(1, 1472)).unwrap().len(), 1514);
        assert_eq!(reply_to(&ping(1, 1473)), None);

        // a reply that does not fit the buffer does not block the next one
        let mut stack = Stack::new(MAC, IP).unwrap();
        stack.receive(&ECHO_REQUEST);
        stack.receive(&ARP_REQUEST);
        let mut buffer = [0; ARP_REPLY.len()];
        assert_eq!(stack.transmit(&mut buffer), Some(ARP_REPLY.len()));
        assert_eq!(buffer, ARP_REPLY);
    }

    #[test]
    fn replies_wait_in_order_up_to_a_limit() {
        let mut stack = Stack::new(MAC, IP).unwrap();
        for sequence in 1..=9 {
            stack.receive(&ping(sequence, 0));
        }
        let mut buffer = [0; 2048];
        for sequence in 1..=8 {
            let len = stack.transmit(&mut buffer).unwrap();
            let packet = ipv4::Packet::new(&buffer[ethernet::HEADER_LEN..len]).unwrap();
            let message = icmpv4::Message::new(packet.payload()).unwrap();
            assert_eq!(message.echo_sequence(), sequence);
        }
        assert_eq!(stack.transmit(&mut buffer), None);
    }
}
