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

pub use counters::{Counters, DropReason, Drops};
pub use interface::InterfaceConfig;
pub use stack::{InterfaceId, Received, Stack};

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
    /// The MTU is below the [IPv4 minimum](packet::ipv4::MIN_MTU)
    InvalidMtu,
    /// The address cannot be assigned to an interface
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
    #[test]
    fn packet_formats_are_reexported() {
        assert!(crate::packet::MacAddress::BROADCAST.is_broadcast());
    }
}
