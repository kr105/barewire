#![doc = include_str!("../README.md")]
#![no_std]

#[cfg(test)]
extern crate std;

use core::fmt;

pub mod arp;
mod checksum;
pub mod ethernet;
pub mod icmpv4;
pub mod ipv4;
pub mod udp;

/// Errors returned when a buffer cannot be viewed as a packet
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The buffer is shorter than the packet requires
    Truncated,
    /// A header field is invalid, or contradicts another
    Malformed,
    /// The buffer is longer than the packet's length field can describe
    TooLong,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated packet"),
            Self::Malformed => f.write_str("malformed packet"),
            Self::TooLong => f.write_str("packet too long"),
        }
    }
}

impl core::error::Error for Error {}

/// A 48-bit IEEE 802 MAC address
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct MacAddress(pub [u8; 6]);

impl MacAddress {
    /// The broadcast address, `FF:FF:FF:FF:FF:FF`
    pub const BROADCAST: Self = Self([0xff; 6]);

    /// Returns `true` if this is the broadcast address
    #[must_use]
    pub const fn is_broadcast(&self) -> bool {
        matches!(self.0, [0xff, 0xff, 0xff, 0xff, 0xff, 0xff])
    }

    /// Returns `true` if the I/G bit (bit 0 of the first byte) is set
    ///
    /// Broadcast is a special case of multicast
    #[must_use]
    pub const fn is_multicast(&self) -> bool {
        self.0[0] & 0x01 != 0
    }

    /// Returns `true` if the I/G bit is clear
    #[must_use]
    pub const fn is_unicast(&self) -> bool {
        !self.is_multicast()
    }

    /// Returns `true` if the U/L bit (bit 1 of the first byte) is set,
    /// meaning the address was assigned locally rather than by the vendor
    #[must_use]
    pub const fn is_locally_administered(&self) -> bool {
        self.0[0] & 0x02 != 0
    }
}

impl fmt::Display for MacAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mac = self.0;
        write!(
            f,
            "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
        )
    }
}

/// Reuses `Display`, so values show as `MacAddress(00:1B:21:3A:4F:5C)`
/// instead of decimal bytes
impl fmt::Debug for MacAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MacAddress({self})")
    }
}

/// The protocol that follows an IP header: the protocol field of IPv4 and
/// the next header field of IPv6 (RFC 8200)
///
/// IANA assigns the numbers, in its Assigned Internet Protocol Numbers
/// registry. Wraps the raw value, so every `u8` is representable, including
/// protocols this crate does not decode
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct IpProtocol(pub u8);

impl IpProtocol {
    /// Internet Control Message Protocol
    pub const ICMP: Self = Self(1);
    /// Transmission Control Protocol
    pub const TCP: Self = Self(6);
    /// User Datagram Protocol
    pub const UDP: Self = Self(17);
}

impl fmt::Display for IpProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::ICMP => f.write_str("ICMP"),
            Self::TCP => f.write_str("TCP"),
            Self::UDP => f.write_str("UDP"),
            Self(raw) => write!(f, "0x{raw:02X}"),
        }
    }
}

/// Reuses `Display`, so values show as `IpProtocol(UDP)` instead of decimal
impl fmt::Debug for IpProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "IpProtocol({self})")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn broadcast_is_broadcast_and_multicast() {
        assert!(MacAddress::BROADCAST.is_broadcast());
        assert!(MacAddress::BROADCAST.is_multicast());
        assert!(!MacAddress::BROADCAST.is_unicast());
    }

    #[test]
    fn unicast_global_mac() {
        let mac = MacAddress([0x00, 0x1b, 0x21, 0x3a, 0x4f, 0x5c]);
        assert!(mac.is_unicast());
        assert!(!mac.is_multicast());
        assert!(!mac.is_broadcast());
        assert!(!mac.is_locally_administered());
    }

    #[test]
    fn multicast_mac_is_not_broadcast() {
        let mac = MacAddress([0x01, 0x00, 0x5e, 0x00, 0x00, 0x01]);
        assert!(mac.is_multicast());
        assert!(!mac.is_broadcast());
    }

    #[test]
    fn locally_administered_mac() {
        assert!(MacAddress([0x02, 0, 0, 0, 0, 1]).is_locally_administered());
    }
}
