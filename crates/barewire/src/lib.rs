#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

use core::fmt;
use core::hash::BuildHasher;

use siphasher::sip::SipHasher13;

mod counters;
mod interface;
mod neighbors;
mod replies;
mod routes;
mod stack;
mod table_list;

pub use counters::{Counters, DropReason, Drops};
pub use interface::InterfaceConfig;
pub use stack::{InterfaceId, Received, Stack, UdpDatagram, UdpReadiness, UdpSocketId};

/// The packet formats the stack reads and writes, re-exported so an
/// integrator uses the same version the stack was built with
pub use barewire_packet as packet;

/// Errors returned by the stack
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// There is not enough memory
    OutOfMemory,
    /// The stack has no such interface
    UnknownInterface,
    /// The stack has no open socket with this handle
    UnknownSocket,
    /// The local address and port overlap another socket's binding
    AddressInUse,
    /// The stack cannot open another socket
    SocketLimitReached,
    /// The operation requires a peer and the socket has none
    NotConnected,
    /// No route reaches the destination from the socket's local address
    NoRoute,
    /// The datagram would exceed the IPv4 length limit or the outgoing MTU
    DatagramTooLong,
    /// The socket cannot queue another outgoing datagram
    SendQueueFull,
    /// The shared UDP datagram or payload limit would be exceeded
    UdpBufferFull,
    /// The interface has no room to resolve another neighbor
    NeighborTableFull,
    /// The MTU is below the [IPv4 minimum](packet::ipv4::MIN_MTU)
    InvalidMtu,
    /// The address is invalid for this interface or socket operation
    InvalidAddress,
    /// The prefix is longer than the address, 0 for an address, or too short for
    /// a route's network
    InvalidPrefix,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutOfMemory => f.write_str("out of memory"),
            Self::UnknownInterface => f.write_str("unknown interface"),
            Self::UnknownSocket => f.write_str("unknown socket"),
            Self::AddressInUse => f.write_str("address in use"),
            Self::SocketLimitReached => f.write_str("socket limit reached"),
            Self::NotConnected => f.write_str("socket has no peer"),
            Self::NoRoute => f.write_str("no route to destination"),
            Self::DatagramTooLong => f.write_str("datagram too long"),
            Self::SendQueueFull => f.write_str("send queue full"),
            Self::UdpBufferFull => f.write_str("shared UDP buffer full"),
            Self::NeighborTableFull => f.write_str("neighbor table full"),
            Self::InvalidMtu => write!(f, "MTU must be at least {} bytes", packet::ipv4::MIN_MTU),
            Self::InvalidAddress => f.write_str("invalid address"),
            Self::InvalidPrefix => f.write_str("invalid prefix"),
        }
    }
}

impl core::error::Error for Error {}

/// The seed of the stack, which makes its hashes unpredictable, so that nobody
/// can pick addresses that collide
#[derive(Clone, Copy)]
pub(crate) struct Seed(pub(crate) [u8; 16]);

impl BuildHasher for Seed {
    type Hasher = SipHasher13;

    fn build_hasher(&self) -> SipHasher13 {
        SipHasher13::new_with_key(&self.0)
    }
}

#[cfg(test)]
mod tests {
    /// Generate repeatable operation sequences for the reference models
    pub(crate) fn cases(mut seed: u64) -> impl Iterator<Item = [u8; 8]> {
        core::iter::from_fn(move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            Some(seed.to_le_bytes())
        })
    }

    #[test]
    fn packet_formats_are_reexported() {
        assert!(crate::packet::MacAddress::BROADCAST.is_broadcast());
    }
}
