#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

mod stack;

pub use stack::Stack;

/// The packet formats the stack reads and writes, re-exported so an
/// integrator uses the same version the stack was built with
pub use barewire_packet as packet;

#[cfg(test)]
mod tests {
    #[test]
    fn packet_formats_are_reexported() {
        assert!(crate::packet::MacAddress::BROADCAST.is_broadcast());
    }
}
