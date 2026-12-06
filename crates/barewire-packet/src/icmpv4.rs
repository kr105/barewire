//! ICMP messages for IPv4 (RFC 792)

use core::fmt;
use core::ops::Range;

use crate::checksum::checksum;
use crate::{Error, ipv4};

/// Byte offsets of each field within the message
///
/// The last four bytes of the header hold different fields in each message
mod field {
    use core::ops::{Range, RangeFrom};

    pub const MESSAGE_TYPE: usize = 0;
    pub const CODE: usize = 1;
    pub const CHECKSUM: Range<usize> = 2..4;
    pub const ECHO_IDENTIFIER: Range<usize> = 4..6;
    pub const ECHO_SEQUENCE: Range<usize> = 6..8;
    pub const NEXT_HOP_MTU: Range<usize> = 6..8;
    pub const PROBLEM_POINTER: usize = 4;
    pub const PAYLOAD: RangeFrom<usize> = 8..;
}

/// Length of the header, the same in every message
pub const HEADER_LEN: usize = field::PAYLOAD.start;

/// Code of a destination unreachable message: the packet is larger than the
/// next hop takes, and its don't fragment flag is set
pub const FRAGMENTATION_NEEDED: u8 = 4;

/// A view over a buffer holding an ICMP message
///
/// Fields are read from and written to the buffer in place; nothing is
/// copied. `T` is the buffer: `&[u8]` gives a read-only view, while
/// `&mut [u8]` or an owned array can also be written.
///
/// A `Message` always holds at least [`HEADER_LEN`] bytes, so its accessors
/// never panic. This assumes `T` hands out the same bytes on every `as_ref`
/// and `as_mut` call, as all standard buffer types do.
///
/// Some fields exist only in some messages, and share their bytes: check the
/// [`message_type`](Self::message_type) before trusting them. The checksum is
/// not verified until [`verify_checksum`](Self::verify_checksum) is called.
///
/// To build a message, [`init`](Self::init) writes a fresh header.
#[derive(Clone, Copy)]
pub struct Message<T> {
    buffer: T,
}

impl<T: AsRef<[u8]>> Message<T> {
    /// Wraps a buffer, checking that it is long enough for the header
    ///
    /// # Errors
    ///
    /// Returns [`Error::Truncated`] if the buffer is shorter than
    /// [`HEADER_LEN`].
    pub fn new(buffer: T) -> Result<Self, Error> {
        if buffer.as_ref().len() < HEADER_LEN {
            return Err(Error::Truncated);
        }
        Ok(Self { buffer })
    }

    /// Consumes the view and returns the underlying buffer
    #[must_use]
    pub fn into_inner(self) -> T {
        self.buffer
    }

    /// Reads a field as a big-endian `u16`
    fn read_u16(&self, field: Range<usize>) -> u16 {
        let mut raw = [0u8; 2];
        raw.copy_from_slice(&self.buffer.as_ref()[field]);
        u16::from_be_bytes(raw)
    }

    /// Returns the [`MessageType`]
    #[must_use]
    pub fn message_type(&self) -> MessageType {
        MessageType(self.buffer.as_ref()[field::MESSAGE_TYPE])
    }

    /// Returns the code, whose meaning depends on the type
    #[must_use]
    pub fn code(&self) -> u8 {
        self.buffer.as_ref()[field::CODE]
    }

    /// Returns the checksum as stored, without verifying it
    #[must_use]
    pub fn checksum(&self) -> u16 {
        self.read_u16(field::CHECKSUM)
    }

    /// Returns the identifier of an echo request, which its reply repeats
    #[must_use]
    pub fn echo_identifier(&self) -> u16 {
        self.read_u16(field::ECHO_IDENTIFIER)
    }

    /// Returns the sequence number of an echo request, which its reply repeats
    #[must_use]
    pub fn echo_sequence(&self) -> u16 {
        self.read_u16(field::ECHO_SEQUENCE)
    }

    /// Returns the largest packet the next hop takes, in bytes (RFC 1191)
    ///
    /// Only in a destination unreachable message with the code
    /// [`FRAGMENTATION_NEEDED`]. Zero if the router did not report it.
    #[must_use]
    pub fn next_hop_mtu(&self) -> u16 {
        self.read_u16(field::NEXT_HOP_MTU)
    }

    /// Returns which byte of the quoted packet has the error
    ///
    /// Only in a parameter problem message with code 0.
    #[must_use]
    pub fn problem_pointer(&self) -> u8 {
        self.buffer.as_ref()[field::PROBLEM_POINTER]
    }

    /// Returns everything after the header: the data of an echo, or the packet
    /// an error quotes
    ///
    /// A quoted packet is usually cut short: read it with
    /// [`ipv4::Packet::new_truncated`].
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.buffer.as_ref()[field::PAYLOAD]
    }

    /// Returns `true` if the stored checksum matches the message
    ///
    /// The checksum covers the payload, so the buffer must hold the whole
    /// message and nothing else, as the payload of a whole, unfragmented
    /// [`ipv4::Packet`] does. A message that arrives in fragments can only be
    /// verified once it is reassembled.
    #[must_use]
    pub fn verify_checksum(&self) -> bool {
        checksum(self.buffer.as_ref()) == 0
    }
}

impl<T: AsRef<[u8]> + AsMut<[u8]>> Message<T> {
    /// Writes a fresh header at the start of the buffer and wraps it
    ///
    /// The [`HEADER_LEN`] bytes of the header are all zero: before sending,
    /// set the type and call [`fill_checksum`](Self::fill_checksum). The
    /// payload is left as it was. Cut the buffer to the length of the message
    /// first.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Truncated`] if the buffer is shorter than
    /// [`HEADER_LEN`].
    pub fn init(buffer: T) -> Result<Self, Error> {
        let mut message = Self::new(buffer)?;
        message.buffer.as_mut()[..HEADER_LEN].fill(0);
        Ok(message)
    }

    /// Writes a field as a big-endian `u16`
    fn write_u16(&mut self, field: Range<usize>, value: u16) {
        self.buffer.as_mut()[field].copy_from_slice(&value.to_be_bytes());
    }

    /// Writes the [`MessageType`]
    pub fn set_message_type(&mut self, value: MessageType) {
        self.buffer.as_mut()[field::MESSAGE_TYPE] = value.0;
    }

    /// Writes the code, whose meaning depends on the type
    pub fn set_code(&mut self, value: u8) {
        self.buffer.as_mut()[field::CODE] = value;
    }

    /// Writes the checksum as given; [`fill_checksum`](Self::fill_checksum)
    /// computes it
    pub fn set_checksum(&mut self, value: u16) {
        self.write_u16(field::CHECKSUM, value);
    }

    /// Writes the identifier of an echo request or reply
    pub fn set_echo_identifier(&mut self, value: u16) {
        self.write_u16(field::ECHO_IDENTIFIER, value);
    }

    /// Writes the sequence number of an echo request or reply
    pub fn set_echo_sequence(&mut self, value: u16) {
        self.write_u16(field::ECHO_SEQUENCE, value);
    }

    /// Writes the largest packet the next hop takes, in bytes (RFC 1191)
    ///
    /// Only in a destination unreachable message with the code
    /// [`FRAGMENTATION_NEEDED`].
    pub fn set_next_hop_mtu(&mut self, value: u16) {
        self.write_u16(field::NEXT_HOP_MTU, value);
    }

    /// Writes which byte of the quoted packet has the error
    ///
    /// Only in a parameter problem message with code 0.
    pub fn set_problem_pointer(&mut self, value: u8) {
        self.buffer.as_mut()[field::PROBLEM_POINTER] = value;
    }

    /// Returns everything after the header, writable
    #[must_use]
    pub fn payload_mut(&mut self) -> &mut [u8] {
        &mut self.buffer.as_mut()[field::PAYLOAD]
    }

    /// Computes the checksum of the message, payload included, and writes it
    ///
    /// The buffer must hold the whole message and nothing else. Whatever the
    /// field held before counts as zero. Call it after the last change to the
    /// message.
    pub fn fill_checksum(&mut self) {
        self.set_checksum(0);
        let value = checksum(self.buffer.as_ref());
        self.set_checksum(value);
    }
}

/// Summarizes the message: `echo request, id 7, seq 1`, or for an error,
/// `destination unreachable, code 4, MTU 1400: ` and the packet it quotes
impl<T: AsRef<[u8]>> fmt::Display for Message<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message_type = self.message_type();
        match message_type {
            MessageType::ECHO_REQUEST | MessageType::ECHO_REPLY => write!(
                f,
                "{message_type}, id {}, seq {}",
                self.echo_identifier(),
                self.echo_sequence()
            ),
            MessageType::DESTINATION_UNREACHABLE
            | MessageType::TIME_EXCEEDED
            | MessageType::PARAMETER_PROBLEM => {
                write!(f, "{message_type}, code {}", self.code())?;
                if message_type == MessageType::DESTINATION_UNREACHABLE
                    && self.code() == FRAGMENTATION_NEEDED
                    && self.next_hop_mtu() != 0
                {
                    write!(f, ", MTU {}", self.next_hop_mtu())?;
                }
                match ipv4::Packet::new_truncated(self.payload()) {
                    Ok(packet) => write!(f, ": {packet}"),
                    Err(err) => write!(f, ": {err}"),
                }
            }
            _ => write!(f, "{message_type}, code {}", self.code()),
        }
    }
}

/// Reuses `Display`, so messages show as a summary instead of dumping the
/// whole buffer in decimal
impl<T: AsRef<[u8]>> fmt::Debug for Message<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Message({self})")
    }
}

/// What a message is for, such as an echo request
///
/// IANA assigns the values, in the ICMP Type Numbers list of its Internet
/// Control Message Protocol (ICMP) Parameters registry. Wraps the raw value,
/// so every `u8` is representable, including types this crate does not decode
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct MessageType(pub u8);

impl MessageType {
    /// Answers an echo request, repeating its data
    pub const ECHO_REPLY: Self = Self(0);
    /// The quoted packet could not be delivered
    pub const DESTINATION_UNREACHABLE: Self = Self(3);
    /// Asks for an echo reply, as ping does
    pub const ECHO_REQUEST: Self = Self(8);
    /// The quoted packet ran out of hops, or not all its fragments arrived
    pub const TIME_EXCEEDED: Self = Self(11);
    /// The quoted packet has an error in its header
    pub const PARAMETER_PROBLEM: Self = Self(12);
}

impl fmt::Display for MessageType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::ECHO_REPLY => f.write_str("echo reply"),
            Self::DESTINATION_UNREACHABLE => f.write_str("destination unreachable"),
            Self::ECHO_REQUEST => f.write_str("echo request"),
            Self::TIME_EXCEEDED => f.write_str("time exceeded"),
            Self::PARAMETER_PROBLEM => f.write_str("parameter problem"),
            Self(raw) => write!(f, "0x{raw:02X}"),
        }
    }
}

/// Reuses `Display`, so values show as `MessageType(echo request)` instead of
/// decimal
impl fmt::Debug for MessageType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MessageType({self})")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::IpProtocol;
    use core::net::Ipv4Addr;

    /// Echo request with an odd number of data bytes
    #[rustfmt::skip]
    const ECHO_REQUEST: [u8; 17] = [
        0x08, 0x00, 0x06, 0x34, // echo request, code 0, checksum
        0x12, 0x34, 0x00, 0x02, // identifier, sequence number 2
        b'b', b'a', b'r', b'e', b'w', b'i', b'r', b'e', b'!', // data
    ];
    /// Fragmentation needed: the next hop takes 1400 bytes, so a TCP packet of
    /// 1500 was dropped, and its first 28 bytes are quoted
    #[rustfmt::skip]
    const TOO_BIG: [u8; 36] = [
        0x03, 0x04, 0x31, 0xc2, // destination unreachable, fragmentation needed, checksum
        0x00, 0x00, 0x05, 0x78, // unused, next-hop MTU 1400
        0x45, 0x00, 0x05, 0xdc, // quoted: version 4, IHL 5, DSCP/ECN 0, total length 1500
        0x1c, 0x46, 0x40, 0x00, // quoted: identification, DF, offset 0
        0x3f, 0x06, 0x4d, 0x37, // quoted: TTL 63, TCP, checksum
        0x0a, 0x4d, 0x00, 0x02, // quoted: source
        0xc0, 0x00, 0x02, 0x50, // quoted: destination
        0xc0, 0x00, 0x01, 0xbb, // quoted: TCP ports 49152 > 443
        0x01, 0x02, 0x03, 0x04, // quoted: TCP sequence number
    ];

    // Constructors

    #[test]
    fn views_never_panic_at_any_length() {
        for len in 0..=TOO_BIG.len() {
            for message_type in 0..=u8::MAX {
                let mut bytes = TOO_BIG; // an error quotes a packet cut at any point
                bytes[0] = message_type;
                match Message::new(&mut bytes[..len]) {
                    Ok(mut message) => {
                        assert!(len >= HEADER_LEN);
                        let _ = std::format!("{message}"); // before the setters change the type
                        let _ = (message.message_type(), message.code(), message.checksum());
                        let _ = (message.echo_identifier(), message.echo_sequence());
                        let _ = (message.next_hop_mtu(), message.problem_pointer());
                        let _ = (message.payload(), message.verify_checksum());
                        message.set_message_type(MessageType::ECHO_REPLY);
                        message.set_code(0);
                        message.set_checksum(0);
                        message.set_echo_identifier(0);
                        message.set_echo_sequence(0);
                        message.set_next_hop_mtu(0);
                        message.set_problem_pointer(0);
                        message.fill_checksum();
                        let _ = message.payload_mut();
                    }
                    Err(err) => {
                        assert!(len < HEADER_LEN);
                        assert_eq!(err, Error::Truncated);
                    }
                }
            }
        }
    }

    // Getters

    #[test]
    fn getters_read_an_echo_request() {
        let message = Message::new(&ECHO_REQUEST[..]).unwrap();
        assert_eq!(message.message_type(), MessageType::ECHO_REQUEST);
        assert_eq!(message.checksum(), 0x0634);
        assert_eq!(
            (message.echo_identifier(), message.echo_sequence()),
            (0x1234, 2)
        );
        assert_eq!(message.payload(), b"barewire!");
        assert!(message.verify_checksum());
        let mut corrupted = ECHO_REQUEST;
        corrupted[16] ^= 0x01; // the odd byte
        assert!(!Message::new(&corrupted[..]).unwrap().verify_checksum());
    }

    #[test]
    fn fragmentation_needed_quotes_a_truncated_packet() {
        let message = Message::new(&TOO_BIG[..]).unwrap();
        assert_eq!(message.message_type(), MessageType::DESTINATION_UNREACHABLE);
        assert_eq!(message.code(), FRAGMENTATION_NEEDED);
        assert_eq!(message.next_hop_mtu(), 1400);
        let quoted = ipv4::Packet::new_truncated(message.payload()).unwrap();
        assert_eq!(quoted.total_len(), 1500);
        assert_eq!(quoted.protocol(), IpProtocol::TCP);
        assert_eq!(quoted.source(), Ipv4Addr::new(10, 77, 0, 2));
        assert_eq!(quoted.destination(), Ipv4Addr::new(192, 0, 2, 80));
        assert_eq!(
            quoted.payload(),
            [0xc0, 0x00, 0x01, 0xbb, 0x01, 0x02, 0x03, 0x04]
        );
    }

    // Emission

    #[test]
    fn echo_request_becomes_a_reply() {
        let mut bytes = ECHO_REQUEST;
        let mut message = Message::new(&mut bytes[..]).unwrap();
        message.set_message_type(MessageType::ECHO_REPLY);
        message.fill_checksum();
        assert_eq!(bytes[..4], [0x00, 0x00, 0x0e, 0x34]);
        assert_eq!(bytes[4..], ECHO_REQUEST[4..]);
    }

    #[test]
    fn init_writes_a_clean_header() {
        let mut buf = [0xffu8; TOO_BIG.len()];
        Message::init(&mut buf[..]).unwrap();
        assert_eq!(buf[..HEADER_LEN], [0; HEADER_LEN]);
        assert!(buf[HEADER_LEN..].iter().all(|&b| b == 0xff)); // init leaves the payload alone
        let mut message = Message::new(&mut buf[..]).unwrap();
        message.set_message_type(MessageType::DESTINATION_UNREACHABLE);
        message.set_code(FRAGMENTATION_NEEDED);
        message.set_next_hop_mtu(1400);
        message
            .payload_mut()
            .copy_from_slice(&TOO_BIG[HEADER_LEN..]);
        message.fill_checksum();
        assert_eq!(buf, TOO_BIG);

        // the fields of other messages, in the same four bytes
        let mut message = Message::init(&mut buf[..]).unwrap();
        message.set_echo_identifier(0x1234);
        message.set_echo_sequence(2);
        assert_eq!(buf[4..HEADER_LEN], ECHO_REQUEST[4..HEADER_LEN]);
        let mut message = Message::init(&mut buf[..]).unwrap();
        message.set_problem_pointer(20);
        assert_eq!(message.problem_pointer(), 20);
        assert_eq!(buf[4..HEADER_LEN], [20, 0, 0, 0]);

        assert_eq!(
            Message::init(&mut [0u8; 7][..]).unwrap_err(),
            Error::Truncated
        );
        assert!(Message::init(&mut [0u8; 8][..]).is_ok());
    }
}
