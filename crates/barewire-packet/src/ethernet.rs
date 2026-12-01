//! Ethernet II frames

use core::fmt;

use crate::{Error, MacAddress};

/// Byte offsets of each field within the frame
mod field {
    use core::ops::{Range, RangeFrom};

    pub const DESTINATION: Range<usize> = 0..6;
    pub const SOURCE: Range<usize> = 6..12;
    pub const ETHERTYPE: Range<usize> = 12..14;
    pub const PAYLOAD: RangeFrom<usize> = 14..;
}

/// Length of the Ethernet II header: destination, source and [`EtherType`]
pub const HEADER_LEN: usize = field::PAYLOAD.start;

/// The protocol carried in the frame's payload
///
/// Wraps the raw value, so every `u16` is representable, including values
/// below `0x0600`, which are 802.3 length fields rather than `EtherType` values
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct EtherType(pub u16);

impl EtherType {
    /// Internet Protocol version 4
    pub const IPV4: Self = Self(0x0800);
    /// Address Resolution Protocol
    pub const ARP: Self = Self(0x0806);
    /// Internet Protocol version 6
    pub const IPV6: Self = Self(0x86DD);
}

impl fmt::Display for EtherType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::IPV4 => f.write_str("IPv4"),
            Self::ARP => f.write_str("ARP"),
            Self::IPV6 => f.write_str("IPv6"),
            Self(raw) => write!(f, "0x{raw:04X}"),
        }
    }
}

/// Reuses `Display`, so values show as `EtherType(ARP)` instead of decimal
impl fmt::Debug for EtherType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EtherType({self})")
    }
}

/// A view over a buffer holding an Ethernet II frame
///
/// Fields are read from and written to the buffer in place; nothing is
/// copied. `T` is the buffer: `&[u8]` gives a read-only view, while
/// `&mut [u8]` or an owned array such as `[u8; 60]` can also be written.
///
/// A `Frame` always holds at least [`HEADER_LEN`] bytes, so its accessors
/// never panic. This assumes `T` hands out the same bytes on every `as_ref`
/// and `as_mut` call, as all standard buffer types do.
///
/// A `Frame` is `Copy` whenever `T` is, so a read-only `Frame<&[u8]>` can
/// be passed around by value like the slice it wraps.
#[derive(Clone, Copy)]
pub struct Frame<T> {
    buffer: T,
}

impl<T: AsRef<[u8]>> Frame<T> {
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

    /// Returns the destination MAC address
    #[must_use]
    pub fn destination(&self) -> MacAddress {
        let mut mac = [0u8; 6];
        mac.copy_from_slice(&self.buffer.as_ref()[field::DESTINATION]);
        MacAddress(mac)
    }

    /// Returns the source MAC address
    #[must_use]
    pub fn source(&self) -> MacAddress {
        let mut mac = [0u8; 6];
        mac.copy_from_slice(&self.buffer.as_ref()[field::SOURCE]);
        MacAddress(mac)
    }

    /// Returns the [`EtherType`], read as a big-endian `u16`
    #[must_use]
    pub fn ethertype(&self) -> EtherType {
        let mut raw = [0u8; 2];
        raw.copy_from_slice(&self.buffer.as_ref()[field::ETHERTYPE]);
        EtherType(u16::from_be_bytes(raw))
    }

    /// Returns everything after the header
    ///
    /// The payload is not trimmed: it includes any padding added to reach
    /// the 60-byte minimum and, if the capture kept it, the trailing FCS.
    /// The upper layer knows its own length and should ignore the rest.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.buffer.as_ref()[field::PAYLOAD]
    }
}

impl<T: AsRef<[u8]> + AsMut<[u8]>> Frame<T> {
    /// Writes the destination MAC address
    pub fn set_destination(&mut self, value: MacAddress) {
        self.buffer.as_mut()[field::DESTINATION].copy_from_slice(&value.0);
    }

    /// Writes the source MAC address
    pub fn set_source(&mut self, value: MacAddress) {
        self.buffer.as_mut()[field::SOURCE].copy_from_slice(&value.0);
    }

    /// Writes the [`EtherType`] as a big-endian `u16`
    pub fn set_ethertype(&mut self, value: EtherType) {
        self.buffer.as_mut()[field::ETHERTYPE].copy_from_slice(&value.0.to_be_bytes());
    }

    /// Returns everything after the header, writable
    #[must_use]
    pub fn payload_mut(&mut self) -> &mut [u8] {
        &mut self.buffer.as_mut()[field::PAYLOAD]
    }
}

impl<T: AsRef<[u8]>> fmt::Display for Frame<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} -> {}, {}, {} bytes",
            self.source(),
            self.destination(),
            self.ethertype(),
            self.payload().len()
        )
    }
}

/// Reuses `Display`, so frames show as a summary instead of dumping the
/// whole buffer in decimal
impl<T: AsRef<[u8]>> fmt::Debug for Frame<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Frame({self})")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ARP who-has 192.168.1.1 tell 192.168.1.10, padded to 60 bytes (no FCS)
    #[rustfmt::skip]
    const ARP_REQUEST: [u8; 60] = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff,             // destination: broadcast
        0x00, 0x1b, 0x21, 0x3a, 0x4f, 0x5c,             // source
        0x08, 0x06,                                     // ethertype: ARP
        0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x01, // ARP: htype, ptype, hlen, plen, oper
        0x00, 0x1b, 0x21, 0x3a, 0x4f, 0x5c, 0xc0, 0xa8, 0x01, 0x0a, // sha, spa
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0xa8, 0x01, 0x01, // tha, tpa
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,     // padding (18)
    ];
    const SRC: MacAddress = MacAddress([0x00, 0x1b, 0x21, 0x3a, 0x4f, 0x5c]);

    // Constructors

    #[test]
    fn views_never_panic_at_any_length() {
        let mut buf = [0u8; HEADER_LEN + 1];
        for len in 0..=buf.len() {
            match Frame::new(&mut buf[..len]) {
                Ok(mut frame) => {
                    assert!(len >= HEADER_LEN);
                    let _ = frame.destination();
                    let _ = frame.source();
                    let _ = frame.ethertype();
                    let _ = frame.payload();
                    frame.set_destination(MacAddress::BROADCAST);
                    frame.set_source(SRC);
                    frame.set_ethertype(EtherType::ARP);
                    let _ = frame.payload_mut();
                    let _ = std::format!("{frame}");
                }
                Err(err) => {
                    assert!(len < HEADER_LEN);
                    assert_eq!(err, Error::Truncated);
                }
            }
        }
    }

    // Getters

    fn assert_arp_request<T: AsRef<[u8]>>(frame: &Frame<T>) {
        assert_eq!(frame.destination(), MacAddress::BROADCAST);
        assert_eq!(frame.source(), SRC);
        assert_eq!(frame.ethertype(), EtherType::ARP);
        assert_eq!(frame.payload().len(), 46); // 28 of ARP + 18 of padding: not trimmed
        assert_eq!(
            frame.payload()[..8],
            [0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x01]
        );
    }

    #[test]
    fn getters_over_slice_mut_slice_and_array() {
        assert_arp_request(&Frame::new(&ARP_REQUEST[..]).unwrap());
        let mut copy = ARP_REQUEST;
        assert_arp_request(&Frame::new(&mut copy[..]).unwrap());
        assert_arp_request(&Frame::new(ARP_REQUEST).unwrap());
    }

    #[test]
    fn read_only_view_is_copy() {
        let frame = Frame::new(&ARP_REQUEST[..]).unwrap();
        let copy = frame;
        assert_arp_request(&frame); // still usable: it was copied, not moved
        assert_arp_request(&copy);
    }

    #[test]
    fn jumbo_frame_is_accepted() {
        let buf = [0u8; 9018];
        assert_eq!(Frame::new(&buf[..]).unwrap().payload().len(), 9004);
    }

    #[test]
    fn display_and_debug_frame() {
        let frame = Frame::new(&ARP_REQUEST[..]).unwrap();
        assert_eq!(
            std::format!("{frame}"),
            "00:1B:21:3A:4F:5C -> FF:FF:FF:FF:FF:FF, ARP, 46 bytes"
        );
        assert_eq!(
            std::format!("{frame:?}"),
            "Frame(00:1B:21:3A:4F:5C -> FF:FF:FF:FF:FF:FF, ARP, 46 bytes)"
        );
    }

    // EtherType and emission

    #[test]
    fn ethertype_display_and_debug() {
        assert_eq!(std::format!("{}", EtherType::IPV6), "IPv6");
        assert_eq!(std::format!("{}", EtherType(0x88cc)), "0x88CC"); // LLDP
        assert_eq!(std::format!("{:?}", EtherType::ARP), "EtherType(ARP)");
    }

    #[test]
    fn emit_arp_request_from_zeroed_buffer() {
        let mut buf = [0u8; 60];
        let mut frame = Frame::new(&mut buf[..]).unwrap();
        frame.set_destination(MacAddress::BROADCAST);
        frame.set_source(SRC);
        frame.set_ethertype(EtherType::ARP);
        frame.payload_mut()[..28].copy_from_slice(&ARP_REQUEST[HEADER_LEN..42]);
        assert_eq!(buf, ARP_REQUEST);
    }
}
