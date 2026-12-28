//! Compare packet views with the fields and lengths on the wire
#![no_main]

use std::net::Ipv4Addr;

use barewire::packet::{arp, ethernet, icmpv4, ipv4, udp};
use libfuzzer_sys::fuzz_target;

/// Folds each carry immediately so the check is independent of the stack's wide sum
fn sum(mut acc: u16, bytes: &[u8]) -> u16 {
    for pair in bytes.chunks(2) {
        let word = u16::from_be_bytes([pair[0], pair.get(1).copied().unwrap_or(0)]);
        let (low, carry) = acc.overflowing_add(word);
        acc = low + u16::from(carry);
    }
    acc
}

fn check_ipv4(bytes: &[u8]) {
    let packet = ipv4::Packet::new(bytes);
    let quote = ipv4::Packet::new_truncated(bytes);
    if bytes.len() < 20 {
        assert!(packet.is_err() && quote.is_err());
        return;
    }
    let header = usize::from(bytes[0] & 15) * 4;
    let length = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
    let valid = bytes[0] >> 4 == 4 && (20..=length.min(bytes.len())).contains(&header);
    assert_eq!(quote.is_ok(), valid);
    assert_eq!(packet.is_ok(), valid && length <= bytes.len());
    if let Ok(ip) = quote {
        assert_eq!(ip.source().octets(), bytes[12..16]);
        assert_eq!(ip.destination().octets(), bytes[16..20]);
        assert_eq!(ip.options(), &bytes[20..header]);
        assert_eq!(ip.payload(), &bytes[header..length.min(bytes.len())]);
        assert_eq!(ip.verify_checksum(), sum(0, &bytes[..header]) == 0xffff);
    }
}

fn check_udp(bytes: &[u8]) {
    let datagram = udp::Datagram::new(bytes);
    if bytes.len() < 8 {
        assert!(datagram.is_err());
        return;
    }
    let length = usize::from(u16::from_be_bytes([bytes[4], bytes[5]]));
    assert_eq!(datagram.is_ok(), (8..=bytes.len()).contains(&length));
    if let Ok(udp) = datagram {
        assert_eq!(udp.source_port().to_be_bytes(), bytes[..2]);
        assert_eq!(udp.destination_port().to_be_bytes(), bytes[2..4]);
        assert_eq!(udp.payload(), &bytes[8..length]);

        // The IPv4 pseudo-header uses the declared UDP length, excluding padding (RFC 768)
        let src = Ipv4Addr::new(192, 0, 2, 1);
        let dst = Ipv4Addr::new(198, 51, 100, 7);
        let addresses = sum(sum(0, &src.octets()), &dst.octets());
        let pseudo = sum(addresses, &[0, 17, bytes[4], bytes[5]]);
        let status = if bytes[6..8] == [0, 0] {
            udp::ChecksumStatus::Omitted
        } else if sum(pseudo, &bytes[..length]) == 0xffff {
            udp::ChecksumStatus::Valid
        } else {
            udp::ChecksumStatus::Invalid
        };
        assert_eq!(udp.verify_ipv4_checksum(src, dst), status);
    }
}

fuzz_target!(|bytes: &[u8]| {
    // Try each layer independently so an unrelated outer header cannot block it
    let frame = ethernet::Frame::new(bytes);
    assert_eq!(frame.is_ok(), bytes.len() >= 14);
    if let Ok(frame) = frame {
        assert_eq!(frame.destination().0, bytes[..6]);
        assert_eq!(frame.source().0, bytes[6..12]);
        assert_eq!(frame.ethertype().0.to_be_bytes(), bytes[12..14]);
        assert_eq!(frame.payload(), &bytes[14..]);
    }

    let arp = arp::Packet::new(bytes);
    assert_eq!(arp.is_ok(), bytes.len() >= 28);
    if let Ok(arp) = arp {
        assert_eq!(arp.is_ethernet_ipv4(), bytes[..6] == [0, 1, 8, 0, 6, 4]);
        assert_eq!(arp.operation().0.to_be_bytes(), bytes[6..8]);
        assert_eq!(arp.sender_mac().0, bytes[8..14]);
        assert_eq!(arp.sender_ip().octets(), bytes[14..18]);
        assert_eq!(arp.target_mac().0, bytes[18..24]);
        assert_eq!(arp.target_ip().octets(), bytes[24..28]);
    }

    let message = icmpv4::Message::new(bytes);
    assert_eq!(message.is_ok(), bytes.len() >= 8);
    if let Ok(message) = message {
        assert_eq!(message.verify_checksum(), sum(0, bytes) == 0xffff);
        assert_eq!(message.payload(), &bytes[8..]);
    }
    check_ipv4(bytes);
    check_udp(bytes);
});
