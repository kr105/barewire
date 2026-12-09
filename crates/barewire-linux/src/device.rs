//! Network devices the stack sends and receives frames through

use std::io;
use std::time::Duration;

/// A network interface that receives and sends frames
///
/// A device lends the frames it receives instead of copying them into the
/// caller's buffers, so a backend such as `AF_XDP` can hand out frames straight
/// from the memory it shares with the kernel.
pub trait Device {
    /// A received frame, lent by the device until dropped
    type RxFrame<'a>: AsRef<[u8]>
    where
        Self: 'a;

    /// Blocks until a frame arrives, or `timeout` passes
    ///
    /// Returns `None` if no frame arrived. Without a `timeout` it waits for as
    /// long as it takes, but a signal can still interrupt the wait.
    ///
    /// # Errors
    ///
    /// Returns the error of the underlying wait or read.
    fn receive(&mut self, timeout: Option<Duration>) -> io::Result<Option<Self::RxFrame<'_>>>;

    /// Sends a frame
    ///
    /// # Errors
    ///
    /// Returns the error of the underlying write.
    fn send(&mut self, frame: &[u8]) -> io::Result<()>;
}
