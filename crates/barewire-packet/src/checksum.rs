//! The internet checksum (RFC 1071), shared by IPv4, ICMP, UDP and TCP

/// Returns the one's complement of the one's complement sum of `data`, read
/// as big-endian 16-bit words, an odd last byte padded with a zero
///
/// Over bytes that already hold a correct checksum, the result is zero.
pub(crate) fn checksum(data: &[u8]) -> u16 {
    // 64 bits cannot overflow, whatever the length of `data`
    let mut sum: u64 = 0;
    let mut words = data.chunks_exact(2);
    for word in &mut words {
        sum += u64::from(u16::from_be_bytes([word[0], word[1]]));
    }
    if let [last] = words.remainder() {
        sum += u64::from(u16::from_be_bytes([*last, 0]));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    #[allow(clippy::cast_possible_truncation)] // the loop leaves at most 16 bits
    let folded = sum as u16;
    !folded
}
