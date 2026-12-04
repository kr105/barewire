//! A Linux TAP device, opened through `tun-tap`

use std::io;

use tun_tap::{Iface, Mode};

use super::Device;

/// Size of the receive buffer
///
/// A TAP without offloads never delivers more than its MTU plus the
/// 14-byte header; this leaves room for any MTU, so frames are never
/// truncated
pub const BUFFER_LEN: usize = 65_536;

/// A TAP device that already exists, such as the one `scripts/tap-up.sh`
/// creates
///
/// `read` copies each frame into the device's own buffer, which is then
/// lent to the stack
pub struct TapDevice {
    iface: Iface,
    buffer: Box<[u8]>,
}

impl TapDevice {
    /// Attaches to the TAP device called `name`
    ///
    /// Without root this only works on a persistent device owned by the
    /// current user
    pub fn open(name: &str) -> io::Result<Self> {
        Ok(Self {
            iface: Iface::without_packet_info(name, Mode::Tap)?,
            buffer: vec![0; BUFFER_LEN].into_boxed_slice(),
        })
    }
}

impl Device for TapDevice {
    type RxFrame<'a> = &'a [u8];

    fn receive(&mut self) -> io::Result<&[u8]> {
        let len = self.iface.recv(&mut self.buffer)?;
        Ok(&self.buffer[..len])
    }
}
