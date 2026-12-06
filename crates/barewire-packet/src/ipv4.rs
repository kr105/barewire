//! IPv4 packets (RFC 791)

use core::fmt;
use core::net::Ipv4Addr;
use core::ops::Range;

use crate::checksum::checksum;
use crate::{Error, IpProtocol};

/// Byte offsets of each field within the header
mod field {
    use core::ops::Range;

    pub const VER_IHL: usize = 0;
    pub const DSCP_ECN: usize = 1;
    pub const TOTAL_LEN: Range<usize> = 2..4;
    pub const IDENT: Range<usize> = 4..6;
    pub const FLAGS_FRAG: Range<usize> = 6..8;
    pub const TTL: usize = 8;
    pub const PROTOCOL: usize = 9;
    pub const CHECKSUM: Range<usize> = 10..12;
    pub const SOURCE: Range<usize> = 12..16;
    pub const DESTINATION: Range<usize> = 16..20;
}

/// Length of a header without options
pub const MIN_HEADER_LEN: usize = field::DESTINATION.end;

/// The don't fragment flag, in the flags and fragment offset field
const DONT_FRAGMENT: u16 = 0x4000;

/// The more fragments flag, in the flags and fragment offset field
const MORE_FRAGMENTS: u16 = 0x2000;

/// The fragment offset, in units of 8 bytes, in the flags and fragment
/// offset field
const FRAGMENT_OFFSET: u16 = 0x1fff;

/// A view over a buffer holding an IPv4 packet
///
/// Fields are read from and written to the buffer in place; nothing is
/// copied. `T` is the buffer: `&[u8]` gives a read-only view, while
/// `&mut [u8]` or an owned array can also be written.
///
/// [`new`](Self::new) takes a whole packet: it checks the version and the two
/// lengths, so that `20 ≤ header length ≤ total length ≤ buffer length`.
/// [`new_truncated`](Self::new_truncated) also takes a packet cut short after
/// its header. Either way, the accessors never panic. This assumes `T` hands
/// out the same bytes on every `as_ref` and `as_mut` call, as all standard
/// buffer types do. Bytes past the total length, such as Ethernet padding,
/// are ignored, and [`into_inner`](Self::into_inner) returns them with the
/// rest.
///
/// Options are skipped, not interpreted: [`options`](Self::options) returns
/// their raw bytes. The checksum is not verified until
/// [`verify_checksum`](Self::verify_checksum) is called.
///
/// To build a packet, [`init`](Self::init) writes a fresh header.
#[derive(Clone, Copy)]
pub struct Packet<T> {
    buffer: T,
}

impl<T: AsRef<[u8]>> Packet<T> {
    /// Wraps a buffer holding a whole packet, checking its header
    ///
    /// # Errors
    ///
    /// Returns [`Error::Truncated`] if the buffer is shorter than
    /// [`MIN_HEADER_LEN`] or than the total length, and [`Error::Malformed`]
    /// if the version is not 4, the header is shorter than
    /// [`MIN_HEADER_LEN`], or the total length is shorter than the header.
    pub fn new(buffer: T) -> Result<Self, Error> {
        let packet = Self { buffer };
        packet.check_header()?;
        if packet.total_len() > packet.buffer.as_ref().len() {
            return Err(Error::Truncated);
        }
        Ok(packet)
    }

    /// Wraps a buffer holding a packet that may be cut short after its
    /// header, such as the one an ICMP error quotes (RFC 792) or one from a
    /// capture that did not keep whole packets
    ///
    /// The [`payload`](Self::payload) can end anywhere, or be empty: check its
    /// length before reading the ports of a TCP or UDP packet. Check
    /// [`fragment_offset`](Self::fragment_offset) too: only the first fragment
    /// has them.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Truncated`] if the buffer is shorter than the header,
    /// and [`Error::Malformed`] in the same cases as [`new`](Self::new).
    pub fn new_truncated(buffer: T) -> Result<Self, Error> {
        let packet = Self { buffer };
        packet.check_header()?;
        Ok(packet)
    }

    /// Checks that the header is valid and that the buffer holds all of it
    fn check_header(&self) -> Result<(), Error> {
        let bytes = self.buffer.as_ref();
        if bytes.len() < MIN_HEADER_LEN {
            return Err(Error::Truncated);
        }
        if bytes[field::VER_IHL] >> 4 != 4
            || self.header_len() < MIN_HEADER_LEN
            || self.total_len() < self.header_len()
        {
            return Err(Error::Malformed);
        }
        if self.header_len() > bytes.len() {
            return Err(Error::Truncated);
        }
        Ok(())
    }

    /// Consumes the view and returns the underlying buffer, padding included
    #[must_use]
    pub fn into_inner(self) -> T {
        self.buffer
    }

    /// Copies the bytes of one field out of the buffer
    fn read<const N: usize>(&self, field: Range<usize>) -> [u8; N] {
        let mut bytes = [0u8; N];
        bytes.copy_from_slice(&self.buffer.as_ref()[field]);
        bytes
    }

    /// Returns the length of the header in bytes, options included
    #[must_use]
    pub fn header_len(&self) -> usize {
        usize::from(self.buffer.as_ref()[field::VER_IHL] & 0x0f) * 4
    }

    /// Returns the length of the packet in bytes, header included
    ///
    /// This is what the header says, even if the packet was cut short.
    #[must_use]
    pub fn total_len(&self) -> usize {
        usize::from(u16::from_be_bytes(self.read(field::TOTAL_LEN)))
    }

    /// Returns the differentiated services code point (RFC 2474), the upper
    /// 6 bits of the second byte
    #[must_use]
    pub fn dscp(&self) -> u8 {
        self.buffer.as_ref()[field::DSCP_ECN] >> 2
    }

    /// Returns the explicit congestion notification (RFC 3168), the lower 2
    /// bits of the second byte
    #[must_use]
    pub fn ecn(&self) -> u8 {
        self.buffer.as_ref()[field::DSCP_ECN] & 0x03
    }

    /// Returns the identification, shared by the fragments of a datagram
    #[must_use]
    pub fn identification(&self) -> u16 {
        u16::from_be_bytes(self.read(field::IDENT))
    }

    /// Reads the flags and fragment offset field as a big-endian `u16`
    fn flags_frag(&self) -> u16 {
        u16::from_be_bytes(self.read(field::FLAGS_FRAG))
    }

    /// Returns `true` if the don't fragment flag is set
    #[must_use]
    pub fn dont_fragment(&self) -> bool {
        self.flags_frag() & DONT_FRAGMENT != 0
    }

    /// Returns `true` if the more fragments flag is set: other fragments of
    /// the datagram follow this one
    #[must_use]
    pub fn more_fragments(&self) -> bool {
        self.flags_frag() & MORE_FRAGMENTS != 0
    }

    /// Returns where this fragment's payload goes in the datagram, in bytes
    ///
    /// Always a multiple of 8, the unit the header counts in
    #[must_use]
    pub fn fragment_offset(&self) -> u16 {
        (self.flags_frag() & FRAGMENT_OFFSET) * 8
    }

    /// Returns the time to live: the hops the packet can still take
    #[must_use]
    pub fn ttl(&self) -> u8 {
        self.buffer.as_ref()[field::TTL]
    }

    /// Returns the [`IpProtocol`] carried in the payload
    #[must_use]
    pub fn protocol(&self) -> IpProtocol {
        IpProtocol(self.buffer.as_ref()[field::PROTOCOL])
    }

    /// Returns the header checksum as stored, without verifying it
    #[must_use]
    pub fn checksum(&self) -> u16 {
        u16::from_be_bytes(self.read(field::CHECKSUM))
    }

    /// Returns the source address
    #[must_use]
    pub fn source(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.read::<4>(field::SOURCE))
    }

    /// Returns the destination address
    #[must_use]
    pub fn destination(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.read::<4>(field::DESTINATION))
    }

    /// Returns the options: the header's bytes past [`MIN_HEADER_LEN`], not
    /// interpreted
    #[must_use]
    pub fn options(&self) -> &[u8] {
        &self.buffer.as_ref()[MIN_HEADER_LEN..self.header_len()]
    }

    /// Returns where the payload is in the buffer
    fn payload_range(&self) -> Range<usize> {
        self.header_len()..self.total_len().min(self.buffer.as_ref().len())
    }

    /// Returns the payload: from the end of the header to the total length,
    /// so without any Ethernet padding, or to where the packet was cut short
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.buffer.as_ref()[self.payload_range()]
    }

    /// Returns `true` if the stored checksum matches the header, options
    /// included
    #[must_use]
    pub fn verify_checksum(&self) -> bool {
        checksum(&self.buffer.as_ref()[..self.header_len()]) == 0
    }
}

impl<T: AsRef<[u8]> + AsMut<[u8]>> Packet<T> {
    /// Writes a fresh header at the start of the buffer and wraps it
    ///
    /// The header has version 4, no options, the buffer's length as its
    /// total length, and every other field zero, the TTL and the checksum
    /// included: before sending, set a TTL above zero and call
    /// [`fill_checksum`](Self::fill_checksum). The payload, the bytes past
    /// [`MIN_HEADER_LEN`], is left as it was. Cut the buffer to the length
    /// of the packet first.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Truncated`] if the buffer is shorter than
    /// [`MIN_HEADER_LEN`], and [`Error::TooLong`] if it is longer than
    /// 65 535 bytes, the most the total length can describe.
    pub fn init(mut buffer: T) -> Result<Self, Error> {
        let len = buffer.as_ref().len();
        if len < MIN_HEADER_LEN {
            return Err(Error::Truncated);
        }
        let total_len = u16::try_from(len).map_err(|_| Error::TooLong)?;
        let header = &mut buffer.as_mut()[..MIN_HEADER_LEN];
        header.fill(0);
        header[field::VER_IHL] = 0x45; // version 4, a header of 5 × 4 bytes
        header[field::TOTAL_LEN].copy_from_slice(&total_len.to_be_bytes());
        Ok(Self { buffer })
    }

    /// Copies the bytes of one field into the buffer
    fn write<const N: usize>(&mut self, field: Range<usize>, bytes: [u8; N]) {
        self.buffer.as_mut()[field].copy_from_slice(&bytes);
    }

    /// Writes the differentiated services code point, keeping the ECN
    ///
    /// Only the lower 6 bits of `value` are used.
    pub fn set_dscp(&mut self, value: u8) {
        let byte = &mut self.buffer.as_mut()[field::DSCP_ECN];
        *byte = (value << 2) | (*byte & 0x03);
    }

    /// Writes the explicit congestion notification, keeping the DSCP
    ///
    /// Only the lower 2 bits of `value` are used.
    pub fn set_ecn(&mut self, value: u8) {
        let byte = &mut self.buffer.as_mut()[field::DSCP_ECN];
        *byte = (*byte & !0x03) | (value & 0x03);
    }

    /// Writes the identification
    pub fn set_identification(&mut self, value: u16) {
        self.write(field::IDENT, value.to_be_bytes());
    }

    /// Sets or clears one flag, keeping the rest of the flags and the
    /// fragment offset
    fn set_flag(&mut self, flag: u16, value: bool) {
        let flags_frag = if value {
            self.flags_frag() | flag
        } else {
            self.flags_frag() & !flag
        };
        self.write(field::FLAGS_FRAG, flags_frag.to_be_bytes());
    }

    /// Sets or clears the don't fragment flag
    pub fn set_dont_fragment(&mut self, value: bool) {
        self.set_flag(DONT_FRAGMENT, value);
    }

    /// Sets or clears the more fragments flag
    pub fn set_more_fragments(&mut self, value: bool) {
        self.set_flag(MORE_FRAGMENTS, value);
    }

    /// Writes the fragment offset, in bytes, keeping the flags
    ///
    /// The header counts in units of 8 bytes, so `value` is rounded down to
    /// a multiple of 8.
    pub fn set_fragment_offset(&mut self, value: u16) {
        let flags_frag = (self.flags_frag() & !FRAGMENT_OFFSET) | (value / 8);
        self.write(field::FLAGS_FRAG, flags_frag.to_be_bytes());
    }

    /// Writes the time to live
    pub fn set_ttl(&mut self, value: u8) {
        self.buffer.as_mut()[field::TTL] = value;
    }

    /// Writes the [`IpProtocol`] carried in the payload
    pub fn set_protocol(&mut self, value: IpProtocol) {
        self.buffer.as_mut()[field::PROTOCOL] = value.0;
    }

    /// Writes the header checksum as given; [`fill_checksum`](Self::fill_checksum)
    /// computes it
    pub fn set_checksum(&mut self, value: u16) {
        self.write(field::CHECKSUM, value.to_be_bytes());
    }

    /// Writes the source address
    pub fn set_source(&mut self, value: Ipv4Addr) {
        self.write(field::SOURCE, value.octets());
    }

    /// Writes the destination address
    pub fn set_destination(&mut self, value: Ipv4Addr) {
        self.write(field::DESTINATION, value.octets());
    }

    /// Returns the payload, writable: from the end of the header to the total
    /// length, or to where the packet was cut short
    #[must_use]
    pub fn payload_mut(&mut self) -> &mut [u8] {
        let range = self.payload_range();
        &mut self.buffer.as_mut()[range]
    }

    /// Computes the header checksum, options included, and writes it
    ///
    /// Whatever the field held before counts as zero. Call it after the last
    /// change to the header.
    pub fn fill_checksum(&mut self) {
        self.set_checksum(0);
        let header_len = self.header_len();
        let value = checksum(&self.buffer.as_ref()[..header_len]);
        self.set_checksum(value);
    }
}

/// Summarizes the packet the way tcpdump does: `10.77.0.1 > 10.77.0.2: ICMP,
/// ttl 64, id 4660, length 84`, followed by `, DF`, `, MF` and `, offset
/// 1480` when they apply
impl<T: AsRef<[u8]>> fmt::Display for Packet<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} > {}: {}, ttl {}, id {}, length {}",
            self.source(),
            self.destination(),
            self.protocol(),
            self.ttl(),
            self.identification(),
            self.total_len()
        )?;
        if self.dont_fragment() {
            f.write_str(", DF")?;
        }
        if self.more_fragments() {
            f.write_str(", MF")?;
        }
        if self.fragment_offset() != 0 {
            write!(f, ", offset {}", self.fragment_offset())?;
        }
        Ok(())
    }
}

/// Reuses `Display`, so packets show as a summary instead of dumping the
/// whole buffer in decimal
impl<T: AsRef<[u8]>> fmt::Debug for Packet<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Packet({self})")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A middle fragment: DSCP 46, ECN 1, id 0x1c46, MF, offset 1480, TTL 64,
    /// UDP, 10.77.0.1 > 10.77.0.2, 8 bytes of data and 18 of Ethernet padding
    #[rustfmt::skip]
    const FRAGMENT: [u8; 46] = [
        0x45, 0xb9, 0x00, 0x1c, // version 4, IHL 5, DSCP/ECN, total length 28
        0x1c, 0x46, 0x20, 0xb9, // identification, MF + offset 185 × 8
        0x40, 0x11, 0x28, 0x7d, // TTL 64, UDP, checksum
        0x0a, 0x4d, 0x00, 0x01, // source
        0x0a, 0x4d, 0x00, 0x02, // destination
        b'b', b'a', b'r', b'e', b'w', b'i', b'r', b'e', // data
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // padding (18)
    ];
    /// IGMP with a router alert option: IHL 6, TTL 1, 10.77.0.1 > 224.0.0.22,
    /// the address of IGMP version 3 routers (RFC 3376)
    #[rustfmt::skip]
    const WITH_OPTIONS: [u8; 28] = [
        0x46, 0x00, 0x00, 0x1c, // version 4, IHL 6, DSCP/ECN 0, total length 28
        0x00, 0x00, 0x00, 0x00, // identification, no flags, offset 0
        0x01, 0x02, 0x3a, 0x78, // TTL 1, IGMP, checksum
        0x0a, 0x4d, 0x00, 0x01, // source
        0xe0, 0x00, 0x00, 0x16, // destination
        0x94, 0x04, 0x00, 0x00, // option: router alert (RFC 2113)
        0xde, 0xad, 0xbe, 0xef, // payload
    ];

    // Constructors

    /// Checks that the view exists exactly when `payload_len` does, and that
    /// nothing in it panics
    fn check_view(
        view: Result<Packet<&mut [u8]>, Error>,
        payload_len: Option<usize>,
        case: (usize, u8, usize),
    ) {
        match (view, payload_len) {
            (Ok(mut packet), Some(payload_len)) => {
                let _ = (packet.dscp(), packet.ecn(), packet.identification());
                let _ = (packet.dont_fragment(), packet.more_fragments());
                let _ = (packet.fragment_offset(), packet.ttl(), packet.protocol());
                let _ = (packet.checksum(), packet.source(), packet.destination());
                let _ = (packet.options(), packet.verify_checksum());
                let _ = std::format!("{packet}");
                assert_eq!(
                    packet.payload().len(),
                    payload_len,
                    "len, IHL, total: {case:?}"
                );
                packet.set_dscp(0xff);
                packet.set_ecn(0xff);
                packet.set_identification(0xffff);
                packet.set_dont_fragment(true);
                packet.set_more_fragments(true);
                packet.set_fragment_offset(0xffff);
                packet.set_ttl(0xff);
                packet.set_protocol(IpProtocol::UDP);
                packet.set_checksum(0xffff);
                packet.set_source(Ipv4Addr::BROADCAST);
                packet.set_destination(Ipv4Addr::BROADCAST);
                packet.fill_checksum();
                assert_eq!(
                    packet.payload_mut().len(),
                    payload_len,
                    "len, IHL, total: {case:?}"
                );
            }
            (Err(_), None) => {}
            (view, _) => panic!("len, IHL, total: {case:?}, got {view:?}"),
        }
    }

    #[test]
    fn views_never_panic_at_any_length() {
        let mut buf = [0u8; 64];
        for len in 0..=buf.len() {
            for ihl in 0..=15u8 {
                let header_len = 4 * usize::from(ihl);
                for total in [0, 19, 20, header_len, len, len + 1, 0xffff] {
                    buf[0] = 0x40 | ihl;
                    buf[2..4].copy_from_slice(&u16::try_from(total).unwrap().to_be_bytes());
                    let readable =
                        MIN_HEADER_LEN <= header_len && header_len <= total && header_len <= len;
                    let payload_len = readable.then(|| total.min(len) - header_len);
                    let case = (len, ihl, total);
                    check_view(Packet::new_truncated(&mut buf[..len]), payload_len, case);
                    let payload_len = payload_len.filter(|_| total <= len);
                    check_view(Packet::new(&mut buf[..len]), payload_len, case);
                }
            }
        }
    }

    #[test]
    fn new_refuses_inconsistent_headers() {
        let changes: [(usize, &[u8], Error); 5] = [
            (0, &[0x65], Error::Malformed),       // version 6
            (0, &[0x44], Error::Malformed),       // IHL 4: a header under 20 bytes
            (0, &[0x4f], Error::Malformed),       // IHL 15: 60 bytes, past the total length
            (2, &[0x00, 0x13], Error::Malformed), // total length 19, under the header
            (2, &[0x00, 0x2f], Error::Truncated), // total length 47, past the buffer
        ];
        for (offset, value, expected) in changes {
            let mut bytes = FRAGMENT;
            bytes[offset..offset + value.len()].copy_from_slice(value);
            let err = Packet::new(&bytes[..]).unwrap_err();
            assert_eq!(err, expected, "{value:02X?} at byte {offset}");
        }
    }

    // Getters

    #[test]
    fn getters_read_a_padded_packet() {
        let packet = Packet::new(&FRAGMENT[..]).unwrap();
        assert_eq!((packet.header_len(), packet.total_len()), (20, 28));
        assert_eq!((packet.dscp(), packet.ecn()), (46, 1));
        assert_eq!(packet.identification(), 0x1c46);
        assert!(!packet.dont_fragment());
        assert!(packet.more_fragments());
        assert_eq!(packet.fragment_offset(), 1480);
        assert_eq!(packet.ttl(), 64);
        assert_eq!(packet.protocol(), IpProtocol::UDP);
        assert_eq!(packet.checksum(), 0x287d);
        assert_eq!(packet.source(), Ipv4Addr::new(10, 77, 0, 1));
        assert_eq!(packet.destination(), Ipv4Addr::new(10, 77, 0, 2));
        assert_eq!(packet.options(), []);
        assert_eq!(packet.payload(), b"barewire"); // without the padding
    }

    #[test]
    fn options_are_skipped() {
        let packet = Packet::new(&WITH_OPTIONS[..]).unwrap();
        assert_eq!(packet.header_len(), 24);
        assert_eq!(packet.options(), [0x94, 0x04, 0x00, 0x00]);
        assert_eq!(packet.payload(), [0xde, 0xad, 0xbe, 0xef]);
        assert!(packet.verify_checksum()); // the sum covers the option
        let mut bytes = WITH_OPTIONS;
        let mut packet = Packet::new(&mut bytes[..]).unwrap();
        packet.set_checksum(0x1234);
        packet.fill_checksum(); // over the 24 bytes of header, the stored value counting as zero
        assert_eq!(packet.checksum(), 0x3a78);
    }

    // Emission

    /// The header from the usual worked example of the IPv4 checksum
    #[rustfmt::skip]
    const KNOWN_HEADER: [u8; 20] = [
        0x45, 0x00, 0x00, 0x73, // version 4, IHL 5, DSCP/ECN 0, total length 115
        0x00, 0x00, 0x40, 0x00, // identification, DF, offset 0
        0x40, 0x11, 0xb8, 0x61, // TTL 64, UDP, checksum
        0xc0, 0xa8, 0x00, 0x01, // source
        0xc0, 0xa8, 0x00, 0xc7, // destination
    ];

    /// An echo request from 192.168.1.10 to 255.255.255.255, whose header
    /// sums to 0x3fffd with the checksum counted as zero: one fold leaves
    /// 0x10000, which still carries
    #[rustfmt::skip]
    const FOLDS_TWICE: [u8; 20] = [
        0x45, 0x00, 0x00, 0x54, // version 4, IHL 5, DSCP/ECN 0, total length 84
        0x78, 0xf8, 0x40, 0x00, // identification, DF, offset 0
        0x40, 0x01, 0xff, 0xfe, // TTL 64, ICMP, checksum
        0xc0, 0xa8, 0x01, 0x0a, // source
        0xff, 0xff, 0xff, 0xff, // destination
    ];

    #[test]
    fn checksum_of_a_known_header() {
        let mut bytes = [0u8; 115]; // the total length the header gives
        bytes[..20].copy_from_slice(&KNOWN_HEADER);
        let mut packet = Packet::new(&mut bytes[..]).unwrap();
        assert!(packet.verify_checksum());
        packet.set_ttl(63);
        assert!(!packet.verify_checksum());
        let mut bytes = [0u8; 84];
        bytes[..20].copy_from_slice(&FOLDS_TWICE);
        let mut packet = Packet::new(&mut bytes[..]).unwrap();
        packet.fill_checksum(); // folding the carry only once would write 0xffff
        assert_eq!(packet.checksum(), 0xfffe);
    }

    #[rustfmt::skip]
    #[test]
    fn init_writes_a_clean_header() {
        let mut buf = [0xffu8; 28];
        Packet::init(&mut buf[..]).unwrap();
        assert_eq!(buf[..20], [
            0x45, 0x00, 0x00, 0x1c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ]); // checked before any setter can hide what init left behind
        assert!(buf[20..].iter().all(|&b| b == 0xff)); // init leaves the payload alone
        let mut packet = Packet::new(&mut buf[..]).unwrap();
        packet.set_identification(0x1234);
        packet.set_dont_fragment(true);
        packet.set_ttl(64);
        packet.set_protocol(IpProtocol::UDP);
        packet.set_source(Ipv4Addr::new(10, 77, 0, 1));
        packet.set_destination(Ipv4Addr::new(10, 77, 0, 2));
        packet.fill_checksum();
        assert_eq!(buf[..20], [
            0x45, 0x00, 0x00, 0x1c, 0x12, 0x34, 0x40, 0x00, 0x40, 0x11,
            0x14, 0x01, 0x0a, 0x4d, 0x00, 0x01, 0x0a, 0x4d, 0x00, 0x02,
        ]); // the setters' bytes land where the header puts them
        assert_eq!(Packet::init(&mut [0u8; 19][..]).unwrap_err(), Error::Truncated);
        assert!(Packet::init(&mut [0u8; 20][..]).is_ok());
        assert_eq!(Packet::init(&mut std::vec![0u8; 65_536][..]).unwrap_err(), Error::TooLong);
        assert!(Packet::init(&mut std::vec![0u8; 65_535][..]).is_ok());
    }

    #[test]
    fn setters_keep_neighbouring_bits() {
        let mut bytes = FRAGMENT; // MF, offset 1480, DSCP 46, ECN 1
        let mut packet = Packet::new(&mut bytes[..]).unwrap();
        packet.set_dont_fragment(true);
        packet.set_fragment_offset(2967); // rounds down to 2960, keeping DF and MF
        let flags =
            |p: &Packet<&mut [u8]>| (p.dont_fragment(), p.more_fragments(), p.fragment_offset());
        assert_eq!(flags(&packet), (true, true, 2960));
        packet.set_more_fragments(false);
        assert_eq!(flags(&packet), (true, false, 2960));
        packet.set_ecn(0xfe); // six bits too many, which must not reach DSCP 46
        assert_eq!((packet.dscp(), packet.ecn()), (46, 2));
        packet.set_dscp(0xff); // two bits too many, which must not reach ECN
        assert_eq!((packet.dscp(), packet.ecn()), (0x3f, 2));
    }
}
