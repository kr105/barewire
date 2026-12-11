//! ARP packets (RFC 826) for Ethernet and IPv4

use core::fmt;
use core::net::Ipv4Addr;
use core::ops::Range;

use crate::ethernet::EtherType;
use crate::{Error, MacAddress};

/// Byte offsets of each field within the packet
///
/// The address fields are sized for MAC addresses (6 bytes) and IPv4
/// addresses (4 bytes)
mod field {
    use core::ops::Range;

    pub const HARDWARE_TYPE: Range<usize> = 0..2;
    pub const PROTOCOL_TYPE: Range<usize> = 2..4;
    pub const HARDWARE_LEN: usize = 4;
    pub const PROTOCOL_LEN: usize = 5;
    pub const OPERATION: Range<usize> = 6..8;
    pub const SENDER_MAC: Range<usize> = 8..14;
    pub const SENDER_IP: Range<usize> = 14..18;
    pub const TARGET_MAC: Range<usize> = 18..24;
    pub const TARGET_IP: Range<usize> = 24..28;
}

/// Length of an ARP packet for Ethernet and IPv4
pub const LEN: usize = field::TARGET_IP.end;

/// Hardware address length of Ethernet, a MAC address
const MAC_LEN: u8 = 6;

/// Protocol address length of IPv4
const IPV4_LEN: u8 = 4;

/// A view over a buffer holding an ARP packet
///
/// Fields are read from and written to the buffer in place; nothing is
/// copied. A `Packet` always holds at least [`LEN`] bytes, so its accessors
/// never panic. Bytes past [`LEN`], such as Ethernet padding, are ignored.
///
/// The offsets assume Ethernet and IPv4. A packet whose header says
/// otherwise is malformed: check [`is_ethernet_ipv4`](Self::is_ethernet_ipv4)
/// before trusting its addresses.
#[derive(Clone, Copy)]
pub struct Packet<T> {
    buffer: T,
}

impl<T: AsRef<[u8]>> Packet<T> {
    /// Wraps a buffer, checking that it is long enough for an Ethernet/IPv4
    /// packet
    ///
    /// # Errors
    ///
    /// Returns [`Error::Truncated`] if the buffer is shorter than [`LEN`].
    pub fn new(buffer: T) -> Result<Self, Error> {
        if buffer.as_ref().len() < LEN {
            return Err(Error::Truncated);
        }
        Ok(Self {
            buffer,
        })
    }

    /// Consumes the view and returns the underlying buffer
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

    /// Returns the [`HardwareType`], read as a big-endian `u16`
    #[must_use]
    pub fn hardware_type(&self) -> HardwareType {
        HardwareType(u16::from_be_bytes(self.read(field::HARDWARE_TYPE)))
    }

    /// Returns the protocol type, which uses [`EtherType`] values
    #[must_use]
    pub fn protocol_type(&self) -> EtherType {
        EtherType(u16::from_be_bytes(self.read(field::PROTOCOL_TYPE)))
    }

    /// Returns the length of a hardware address, in bytes
    #[must_use]
    pub fn hardware_len(&self) -> u8 {
        self.buffer.as_ref()[field::HARDWARE_LEN]
    }

    /// Returns the length of a protocol address, in bytes
    #[must_use]
    pub fn protocol_len(&self) -> u8 {
        self.buffer.as_ref()[field::PROTOCOL_LEN]
    }

    /// Returns the [`Operation`], read as a big-endian `u16`
    #[must_use]
    pub fn operation(&self) -> Operation {
        Operation(u16::from_be_bytes(self.read(field::OPERATION)))
    }

    /// Returns the sender's MAC address
    #[must_use]
    pub fn sender_mac(&self) -> MacAddress {
        MacAddress(self.read(field::SENDER_MAC))
    }

    /// Returns the sender's IPv4 address
    #[must_use]
    pub fn sender_ip(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.read::<4>(field::SENDER_IP))
    }

    /// Returns the target's MAC address, unspecified in a request (usually
    /// all zeros)
    #[must_use]
    pub fn target_mac(&self) -> MacAddress {
        MacAddress(self.read(field::TARGET_MAC))
    }

    /// Returns the target's IPv4 address
    #[must_use]
    pub fn target_ip(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.read::<4>(field::TARGET_IP))
    }

    /// Returns `true` if the header describes ARP for Ethernet and IPv4:
    /// Ethernet hardware, IPv4 protocol and 6- and 4-byte addresses
    ///
    /// Only then do the address getters return meaningful values
    #[must_use]
    pub fn is_ethernet_ipv4(&self) -> bool {
        self.hardware_type() == HardwareType::ETHERNET
            && self.protocol_type() == EtherType::IPV4
            && self.hardware_len() == MAC_LEN
            && self.protocol_len() == IPV4_LEN
    }
}

impl<T: AsRef<[u8]> + AsMut<[u8]>> Packet<T> {
    /// Copies the bytes of one field into the buffer
    fn write<const N: usize>(&mut self, field: Range<usize>, bytes: [u8; N]) {
        self.buffer.as_mut()[field].copy_from_slice(&bytes);
    }

    /// Writes the [`HardwareType`] as a big-endian `u16`
    pub fn set_hardware_type(&mut self, value: HardwareType) {
        self.write(field::HARDWARE_TYPE, value.0.to_be_bytes());
    }

    /// Writes the protocol type as a big-endian `u16`
    pub fn set_protocol_type(&mut self, value: EtherType) {
        self.write(field::PROTOCOL_TYPE, value.0.to_be_bytes());
    }

    /// Writes the length of a hardware address, in bytes
    pub fn set_hardware_len(&mut self, value: u8) {
        self.buffer.as_mut()[field::HARDWARE_LEN] = value;
    }

    /// Writes the length of a protocol address, in bytes
    pub fn set_protocol_len(&mut self, value: u8) {
        self.buffer.as_mut()[field::PROTOCOL_LEN] = value;
    }

    /// Writes the [`Operation`] as a big-endian `u16`
    pub fn set_operation(&mut self, value: Operation) {
        self.write(field::OPERATION, value.0.to_be_bytes());
    }

    /// Writes the sender's MAC address
    pub fn set_sender_mac(&mut self, value: MacAddress) {
        self.write(field::SENDER_MAC, value.0);
    }

    /// Writes the sender's IPv4 address
    pub fn set_sender_ip(&mut self, value: Ipv4Addr) {
        self.write(field::SENDER_IP, value.octets());
    }

    /// Writes the target's MAC address
    pub fn set_target_mac(&mut self, value: MacAddress) {
        self.write(field::TARGET_MAC, value.0);
    }

    /// Writes the target's IPv4 address
    pub fn set_target_ip(&mut self, value: Ipv4Addr) {
        self.write(field::TARGET_IP, value.octets());
    }

    /// Writes the hardware and protocol types and the address lengths for
    /// Ethernet and IPv4
    ///
    /// Afterwards [`is_ethernet_ipv4`](Self::is_ethernet_ipv4) returns `true`.
    /// The operation is not written: set it with
    /// [`set_operation`](Self::set_operation).
    pub fn set_ethernet_ipv4(&mut self) {
        self.set_hardware_type(HardwareType::ETHERNET);
        self.set_protocol_type(EtherType::IPV4);
        self.set_hardware_len(MAC_LEN);
        self.set_protocol_len(IPV4_LEN);
    }
}

/// Summarizes the packet the way tcpdump does: `who-has 192.168.1.1 tell
/// 192.168.1.10` for a request, `192.168.1.1 is-at 00:1B:21:AA:BB:CC` for a
/// reply
///
/// A packet that is not for Ethernet and IPv4 shows its header instead of
/// addresses it does not hold
impl<T: AsRef<[u8]>> fmt::Display for Packet<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if !self.is_ethernet_ipv4() {
            return write!(
                f,
                "unsupported: hardware {}, protocol {}, lengths {}/{}",
                self.hardware_type(),
                self.protocol_type(),
                self.hardware_len(),
                self.protocol_len()
            );
        }
        match self.operation() {
            Operation::REQUEST => {
                write!(f, "who-has {} tell {}", self.target_ip(), self.sender_ip())
            }
            Operation::REPLY => write!(f, "{} is-at {}", self.sender_ip(), self.sender_mac()),
            other => write!(f, "{other} {} -> {}", self.sender_ip(), self.target_ip()),
        }
    }
}

/// Reuses `Display`, so packets show as a summary instead of dumping the
/// whole buffer in decimal
impl<T: AsRef<[u8]>> fmt::Debug for Packet<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Packet({self})")
    }
}

/// The link layer the packet's hardware addresses belong to
///
/// IANA assigns the values, in the Hardware Types list of its Address
/// Resolution Protocol (ARP) Parameters registry. Wraps the raw value, so
/// every `u16` is representable, including types this crate does not decode
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct HardwareType(pub u16);

impl HardwareType {
    /// Ethernet, with 6-byte MAC addresses
    pub const ETHERNET: Self = Self(1);
}

impl fmt::Display for HardwareType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::ETHERNET => f.write_str("Ethernet"),
            Self(raw) => write!(f, "0x{raw:04X}"),
        }
    }
}

/// Reuses `Display`, so values show as `HardwareType(Ethernet)` instead of
/// decimal
impl fmt::Debug for HardwareType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HardwareType({self})")
    }
}

/// The packet's operation type, such as request or reply
///
/// IANA assigns the values, in the Operation Codes list of its Address
/// Resolution Protocol (ARP) Parameters registry. Wraps the raw value, so
/// every `u16` is representable, including types this crate does not decode
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Operation(pub u16);

impl Operation {
    /// Asks which hardware address has the target protocol address
    pub const REQUEST: Self = Self(1);
    /// Answers a request with the sender's hardware address
    pub const REPLY: Self = Self(2);
}

impl fmt::Display for Operation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::REQUEST => f.write_str("request"),
            Self::REPLY => f.write_str("reply"),
            Self(raw) => write!(f, "0x{raw:04X}"),
        }
    }
}

/// Reuses `Display`, so values show as `Operation(reply)` instead of decimal
impl fmt::Debug for Operation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Operation({self})")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ARP who-has 192.168.1.1 tell 192.168.1.10, with the 18 bytes of
    /// padding Ethernet adds to reach its 60-byte minimum
    #[rustfmt::skip]
    const REQUEST: [u8; 46] = [
        0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x01, // hardware, protocol, lengths, operation
        0x00, 0x1b, 0x21, 0x3a, 0x4f, 0x5c, 0xc0, 0xa8, 0x01, 0x0a, // sender MAC, IP
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0xa8, 0x01, 0x01, // target MAC, IP
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,     // padding (18)
    ];
    /// The router's answer: 192.168.1.1 is-at 00:1B:21:AA:BB:CC, without
    /// padding, as it arrives through a TAP device
    #[rustfmt::skip]
    const REPLY: [u8; 28] = [
        0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x02, // hardware, protocol, lengths, operation
        0x00, 0x1b, 0x21, 0xaa, 0xbb, 0xcc, 0xc0, 0xa8, 0x01, 0x01, // sender MAC, IP
        0x00, 0x1b, 0x21, 0x3a, 0x4f, 0x5c, 0xc0, 0xa8, 0x01, 0x0a, // target MAC, IP
    ];
    const HOST_MAC: MacAddress = MacAddress([0x00, 0x1b, 0x21, 0x3a, 0x4f, 0x5c]);
    const HOST_IP: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 10);
    const ROUTER_MAC: MacAddress = MacAddress([0x00, 0x1b, 0x21, 0xaa, 0xbb, 0xcc]);
    const ROUTER_IP: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);

    // Constructor

    #[test]
    fn views_never_panic_at_any_length() {
        let mut buf = [0u8; LEN + 1];
        for len in 0..=buf.len() {
            match Packet::new(&mut buf[..len]) {
                Ok(mut packet) => {
                    assert!(len >= LEN);
                    let _ = packet.hardware_type();
                    let _ = packet.protocol_type();
                    let _ = packet.hardware_len();
                    let _ = packet.protocol_len();
                    let _ = packet.operation();
                    let _ = packet.sender_mac();
                    let _ = packet.sender_ip();
                    let _ = packet.target_mac();
                    let _ = packet.target_ip();
                    let _ = packet.is_ethernet_ipv4();
                    let _ = std::format!("{packet}");
                    packet.set_hardware_type(HardwareType::ETHERNET);
                    packet.set_protocol_type(EtherType::IPV4);
                    packet.set_hardware_len(6);
                    packet.set_protocol_len(4);
                    packet.set_operation(Operation::REPLY);
                    packet.set_sender_mac(HOST_MAC);
                    packet.set_sender_ip(HOST_IP);
                    packet.set_target_mac(ROUTER_MAC);
                    packet.set_target_ip(ROUTER_IP);
                    packet.set_ethernet_ipv4();
                }
                Err(err) => {
                    assert!(len < LEN);
                    assert_eq!(err, Error::Truncated);
                }
            }
        }
    }

    // Getters

    #[test]
    fn getters_read_a_padded_request() {
        let packet = Packet::new(&REQUEST[..]).unwrap();
        assert_eq!(packet.hardware_type(), HardwareType::ETHERNET);
        assert_eq!(packet.protocol_type(), EtherType::IPV4);
        assert_eq!((packet.hardware_len(), packet.protocol_len()), (6, 4));
        assert_eq!(packet.operation(), Operation::REQUEST);
        assert_eq!(packet.sender_mac(), HOST_MAC);
        assert_eq!(packet.sender_ip(), HOST_IP);
        assert_eq!(packet.target_mac(), MacAddress([0; 6]));
        assert_eq!(packet.target_ip(), ROUTER_IP);
        assert!(packet.is_ethernet_ipv4());
    }

    #[test]
    fn target_mac_reads_a_reply() {
        // REQUEST's target MAC is all zeros, so only REPLY shows the field is read
        assert_eq!(Packet::new(REPLY).unwrap().target_mac(), HOST_MAC);
    }

    #[test]
    fn is_ethernet_ipv4_checks_every_header_field() {
        // Each change alone makes it a different kind of ARP
        let changes: [(usize, &[u8]); 4] = [
            (0, &[0x00, 0x06]), // hardware: IEEE 802
            (2, &[0x86, 0xdd]), // protocol: IPv6
            (4, &[8]),          // hardware length
            (5, &[16]),         // protocol length
        ];
        for (offset, value) in changes {
            let mut bytes = REQUEST;
            bytes[offset..offset + value.len()].copy_from_slice(value);
            let packet = Packet::new(&bytes[..]).unwrap();
            assert!(!packet.is_ethernet_ipv4(), "{value:02X?} at byte {offset}");
        }
    }

    // Emission

    #[test]
    fn emit_request_from_zeroed_buffer() {
        let mut buf = [0u8; 46];
        let mut packet = Packet::new(&mut buf[..]).unwrap();
        packet.set_ethernet_ipv4();
        packet.set_operation(Operation::REQUEST);
        packet.set_sender_mac(HOST_MAC);
        packet.set_sender_ip(HOST_IP);
        packet.set_target_ip(ROUTER_IP); // the target MAC stays zero: it is what the request asks for
        assert_eq!(buf, REQUEST);
    }

    #[test]
    fn rewrite_request_into_reply_in_place() {
        let mut buf = [0u8; LEN];
        buf.copy_from_slice(&REQUEST[..LEN]);
        let mut packet = Packet::new(&mut buf[..]).unwrap();
        packet.set_operation(Operation::REPLY);
        packet.set_target_mac(packet.sender_mac());
        packet.set_target_ip(packet.sender_ip());
        packet.set_sender_mac(ROUTER_MAC);
        packet.set_sender_ip(ROUTER_IP);
        assert_eq!(buf, REPLY);
    }
}
