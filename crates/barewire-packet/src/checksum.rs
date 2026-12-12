//! The Internet checksum (RFC 1071)

use core::net::Ipv4Addr;

use crate::IpProtocol;

/// Returns the one's complement of the one's complement sum of `data`, read
/// as big-endian 16-bit words, an odd last byte padded with a zero
///
/// Over bytes that already hold a correct checksum, the result is zero
pub(crate) fn checksum(data: &[u8]) -> u16 {
    finish(sum(data))
}

/// Includes the IPv4 pseudo-header in the transport checksum (RFC 768)
///
/// The pseudo-header ends on a word boundary, so the data can be summed
/// separately (RFC 1071, section 2)
pub(crate) fn ipv4_transport_checksum(
    source: Ipv4Addr,
    destination: Ipv4Addr,
    protocol: IpProtocol,
    data: &[u8],
) -> u16 {
    let addresses = sum(&source.octets()) + sum(&destination.octets());
    let pseudo_header = addresses + u64::from(protocol.0) + data.len() as u64;
    finish(pseudo_header + sum(data))
}

/// Adds big-endian words, padding an odd final byte with zero
fn sum(data: &[u8]) -> u64 {
    // With 64 bits we can sum even the largest IPv4 packet before folding carries
    let mut sum: u64 = 0;
    let mut words = data.chunks_exact(2);
    for word in &mut words {
        sum += u64::from(u16::from_be_bytes([word[0], word[1]]));
    }
    if let [last] = words.remainder() {
        sum += u64::from(u16::from_be_bytes([*last, 0]));
    }
    sum
}

/// Folds the carries into the low word and takes its one's complement
fn finish(mut sum: u64) -> u16 {
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    #[allow(clippy::cast_possible_truncation)] // the loop leaves at most 16 bits
    let folded = sum as u16;
    !folded
}
