//! UDP datagrams (RFC 768)

use core::fmt;
use core::net::Ipv4Addr;
use core::ops::Range;

use crate::checksum::ipv4_transport_checksum;
use crate::{Error, IpProtocol};

/// Byte offsets of the four fields in the UDP header
mod field {
    use core::ops::Range;

    pub const SOURCE_PORT: Range<usize> = 0..2;
    pub const DESTINATION_PORT: Range<usize> = 2..4;
    pub const LENGTH: Range<usize> = 4..6;
    pub const CHECKSUM: Range<usize> = 6..8;
}

/// Length of the UDP header in bytes
pub const HEADER_LEN: usize = field::CHECKSUM.end;

/// The result of checking a UDP checksum
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChecksumStatus {
    /// The sender omitted the checksum, as IPv4 allows
    Omitted,
    /// The checksum matches the datagram and the IP pseudo-header
    Valid,
    /// The sender supplied a checksum that does not match
    Invalid,
}

/// A view over a buffer holding a UDP datagram
///
/// Use `&[u8]` to read a datagram and `&mut [u8]` or an owned array to
/// write it in place. As with the other views, `T` must give access to the
/// same bytes on every call to `as_ref` and `as_mut`
///
/// [`new`](Self::new) checks the length. Bytes past it are excluded from
/// the payload and checksum. Use [`verify_ipv4_checksum`](Self::verify_ipv4_checksum)
/// to check the checksum separately
///
/// To build a datagram, [`init`](Self::init) writes a fresh header
#[derive(Clone, Copy)]
pub struct Datagram<T> {
    buffer: T,
}

impl<T: AsRef<[u8]>> Datagram<T> {
    /// Wraps a buffer holding a complete datagram
    ///
    /// # Errors
    ///
    /// Returns [`Error::Truncated`] if the header or the declared datagram
    /// extends past the buffer, and [`Error::Malformed`] if the declared
    /// length is less than [`HEADER_LEN`]
    pub fn new(buffer: T) -> Result<Self, Error> {
        let available = buffer.as_ref().len();
        if available < HEADER_LEN {
            return Err(Error::Truncated);
        }
        let datagram = Self { buffer };
        let len = datagram.total_len();
        if len < HEADER_LEN {
            return Err(Error::Malformed);
        }
        if len > available {
            return Err(Error::Truncated);
        }
        Ok(datagram)
    }

    /// Returns the original buffer, including any trailing bytes
    #[must_use]
    pub fn into_inner(self) -> T {
        self.buffer
    }

    fn read_u16(&self, field: Range<usize>) -> u16 {
        let mut bytes = [0; 2];
        bytes.copy_from_slice(&self.buffer.as_ref()[field]);
        u16::from_be_bytes(bytes)
    }

    /// Returns the source port, or zero if the sender left it unspecified
    #[must_use]
    pub fn source_port(&self) -> u16 {
        self.read_u16(field::SOURCE_PORT)
    }

    /// Returns the destination port
    #[must_use]
    pub fn destination_port(&self) -> u16 {
        self.read_u16(field::DESTINATION_PORT)
    }

    /// Returns the length of the datagram in bytes, header included
    #[must_use]
    pub fn total_len(&self) -> usize {
        usize::from(self.read_u16(field::LENGTH))
    }

    /// Returns the checksum as stored, without verifying it
    #[must_use]
    pub fn checksum(&self) -> u16 {
        self.read_u16(field::CHECKSUM)
    }

    /// Returns the bytes between the header and the end of the datagram
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.buffer.as_ref()[HEADER_LEN..self.total_len()]
    }

    fn ipv4_checksum(&self, source: Ipv4Addr, destination: Ipv4Addr) -> u16 {
        let bytes = &self.buffer.as_ref()[..self.total_len()];
        ipv4_transport_checksum(source, destination, IpProtocol::UDP, bytes)
    }

    /// Checks the datagram against the addresses of its IPv4 packet
    ///
    /// A zero field means the sender omitted the checksum (RFC 768, page 2)
    #[must_use]
    pub fn verify_ipv4_checksum(&self, source: Ipv4Addr, destination: Ipv4Addr) -> ChecksumStatus {
        if self.checksum() == 0 {
            ChecksumStatus::Omitted
        } else if self.ipv4_checksum(source, destination) == 0 {
            ChecksumStatus::Valid
        } else {
            ChecksumStatus::Invalid
        }
    }
}

impl<T: AsRef<[u8]> + AsMut<[u8]>> Datagram<T> {
    /// Writes a fresh header with both ports and the checksum set to zero
    ///
    /// The buffer length becomes the UDP length, so slice it to the
    /// intended size first. The payload is left untouched
    ///
    /// Set the destination port and finish writing the payload before calling
    /// [`fill_ipv4_checksum`](Self::fill_ipv4_checksum). Over IPv4, leaving
    /// the checksum field at zero omits the checksum
    ///
    /// # Errors
    ///
    /// Returns [`Error::Truncated`] for a buffer shorter than [`HEADER_LEN`]
    /// and [`Error::TooLong`] for one longer than 65 535 bytes
    pub fn init(buffer: T) -> Result<Self, Error> {
        let len = buffer.as_ref().len();
        if len < HEADER_LEN {
            return Err(Error::Truncated);
        }
        let len = u16::try_from(len).map_err(|_| Error::TooLong)?;
        let mut datagram = Self { buffer };
        datagram.buffer.as_mut()[..HEADER_LEN].fill(0);
        datagram.write_u16(field::LENGTH, len);
        Ok(datagram)
    }

    fn write_u16(&mut self, field: Range<usize>, value: u16) {
        self.buffer.as_mut()[field].copy_from_slice(&value.to_be_bytes());
    }

    /// Writes the source port
    pub fn set_source_port(&mut self, value: u16) {
        self.write_u16(field::SOURCE_PORT, value);
    }

    /// Writes the destination port
    pub fn set_destination_port(&mut self, value: u16) {
        self.write_u16(field::DESTINATION_PORT, value);
    }

    /// Writes the checksum as given, including zero to omit it over IPv4
    pub fn set_checksum(&mut self, value: u16) {
        self.write_u16(field::CHECKSUM, value);
    }

    /// Returns the payload, writable
    #[must_use]
    pub fn payload_mut(&mut self) -> &mut [u8] {
        let len = self.total_len();
        &mut self.buffer.as_mut()[HEADER_LEN..len]
    }

    /// Computes and writes the checksum using the addresses of the IPv4 packet
    ///
    /// Call this after the last change to the datagram or the addresses
    pub fn fill_ipv4_checksum(&mut self, source: Ipv4Addr, destination: Ipv4Addr) {
        self.set_checksum(0);
        let value = self.ipv4_checksum(source, destination);
        // A computed zero goes on the wire as all ones (RFC 768, page 2)
        self.set_checksum(if value == 0 { 0xffff } else { value });
    }
}

/// Shows the ports and payload size
impl<T: AsRef<[u8]>> fmt::Display for Datagram<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} > {}, {} bytes",
            self.source_port(),
            self.destination_port(),
            self.payload().len()
        )
    }
}

impl<T: AsRef<[u8]>> fmt::Debug for Datagram<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Datagram({self})")
    }
}

#[cfg(test)]
mod tests {
    use super::ChecksumStatus::{Invalid, Omitted, Valid};
    use super::*;

    const SOURCE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const DESTINATION: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 2);

    /// An odd payload followed by three bytes outside the datagram
    #[rustfmt::skip]
    const PADDED: [u8; 20] = [
        0xc0, 0x00, 0x1f, 0x90, // ports 49152 and 8080
        0x00, 0x11, 0x54, 0x6e, // length 17 and checksum
        b'b', b'a', b'r', b'e', b'w', b'i', b'r', b'e', b'!',
        0xa5, 0x5a, 0xff, // padding
    ];

    #[test]
    fn rejects_truncation_and_lengths_below_the_header() {
        for len in 0..17 {
            assert_eq!(Datagram::new(&PADDED[..len]).unwrap_err(), Error::Truncated);
        }
        for len in 0..8 {
            let mut bytes = PADDED;
            bytes[5] = len;
            assert_eq!(Datagram::new(bytes).unwrap_err(), Error::Malformed);
        }
    }

    #[test]
    fn reads_only_the_declared_datagram() {
        let datagram = Datagram::new(&PADDED[..]).unwrap();
        assert_eq!(datagram.source_port(), 49152);
        assert_eq!(datagram.destination_port(), 8080);
        assert_eq!(datagram.total_len(), 17);
        assert_eq!(datagram.checksum(), 0x546e);
        assert_eq!(datagram.payload(), b"barewire!");
        assert_eq!(datagram.verify_ipv4_checksum(SOURCE, DESTINATION), Valid);

        let other = Ipv4Addr::new(192, 0, 2, 9);
        assert_eq!(datagram.verify_ipv4_checksum(other, DESTINATION), Invalid);
        assert_eq!(datagram.verify_ipv4_checksum(SOURCE, other), Invalid);
    }

    #[test]
    fn writes_in_place_without_touching_the_padding() {
        let mut bytes = [0xa5; 17];
        let mut datagram = Datagram::init(&mut bytes[..]).unwrap();
        assert_eq!(datagram.payload(), &[0xa5; 9]);
        datagram.set_source_port(49152);
        datagram.set_destination_port(8080);
        datagram.payload_mut().copy_from_slice(b"barewire!");
        datagram.fill_ipv4_checksum(SOURCE, DESTINATION);
        assert_eq!(bytes, PADDED[..17]);

        let mut padded = Datagram::new(PADDED).unwrap();
        padded.payload_mut().copy_from_slice(b"barewire?");
        assert_eq!(padded.verify_ipv4_checksum(SOURCE, DESTINATION), Invalid);
        padded.fill_ipv4_checksum(SOURCE, DESTINATION);
        assert_eq!(padded.checksum(), 0x366e);
        assert_eq!(padded.into_inner()[17..], PADDED[17..]);
    }

    #[test]
    fn empty_datagram_can_omit_the_ipv4_checksum() {
        let mut bytes = [0xff; 8];
        let mut datagram = Datagram::init(&mut bytes[..]).unwrap();
        assert_eq!(datagram.destination_port(), 0);
        assert_eq!(datagram.payload(), []);
        assert_eq!(datagram.verify_ipv4_checksum(SOURCE, DESTINATION), Omitted);
        datagram.set_destination_port(53);
        datagram.fill_ipv4_checksum(SOURCE, DESTINATION);
        assert_eq!(bytes, [0, 0, 0, 53, 0, 8, 0x13, 0x72]);
    }

    #[test]
    fn a_computed_zero_is_sent_as_all_ones() {
        let mut datagram = Datagram::new([0xc0, 0, 0x1f, 0x90, 0, 10, 0, 0, 0x34, 0x12]).unwrap();
        datagram.fill_ipv4_checksum(SOURCE, DESTINATION);
        assert_eq!(datagram.checksum(), 0xffff);
        assert_eq!(datagram.verify_ipv4_checksum(SOURCE, DESTINATION), Valid);
        datagram.set_checksum(0);
        assert_eq!(datagram.verify_ipv4_checksum(SOURCE, DESTINATION), Omitted);
    }

    #[test]
    fn init_checks_the_length_before_writing() {
        let mut bytes = std::vec![0xff; 65_536];
        assert_eq!(Datagram::init(&mut bytes[..7]).unwrap_err(), Error::Truncated);
        assert_eq!(Datagram::init(&mut bytes[..]).unwrap_err(), Error::TooLong);
        assert_eq!(bytes[..8], [0xff; 8]);
        let datagram = Datagram::init(&mut bytes[..65_535]).unwrap();
        assert_eq!(datagram.total_len(), 65_535);
        assert_eq!(datagram.payload().len(), 65_527);
    }
}
