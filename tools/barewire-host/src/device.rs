//! Network devices the stack sends and receives frames through
//!
//! A device lends its own buffers instead of copying into the caller's, so
//! a backend such as `AF_XDP` can hand out frames straight from the memory it
//! shares with the kernel. Only receiving exists so far: sending arrives when
//! the host starts answering, with ARP replies.

use std::io;

pub mod tap;

/// A network interface that lends its buffers to the stack
pub trait Device {
    /// A received frame, lent by the device until dropped
    type RxFrame<'a>: AsRef<[u8]>
    where
        Self: 'a;

    /// Blocks until a frame arrives
    fn receive(&mut self) -> io::Result<Self::RxFrame<'_>>;
}
