//! Network devices the stack sends and receives frames through

use std::io;

/// A network interface that lends its buffers to the stack
///
/// A device lends its own buffers instead of copying into the caller's, so
/// a backend such as `AF_XDP` can hand out frames straight from the memory it
/// shares with the kernel. Only receiving exists so far: sending arrives with
/// the stack's first replies.
pub trait Device {
    /// A received frame, lent by the device until dropped
    type RxFrame<'a>: AsRef<[u8]>
    where
        Self: 'a;

    /// Blocks until a frame arrives
    ///
    /// # Errors
    ///
    /// Returns the error of the underlying read.
    fn receive(&mut self) -> io::Result<Self::RxFrame<'_>>;
}
