#![doc = include_str!("../README.md")]
// TAP devices, and the ioctl that opens them, exist only on Linux
#![cfg(target_os = "linux")]

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
use std::time::Duration;

use barewire_linux::Device;
use libc::{IFNAMSIZ, c_char, c_int, c_short};

/// Size of the receive buffer
///
/// A TAP without offloads never delivers more than its MTU plus the
/// 14-byte header; this leaves room for any MTU, so frames are never
/// truncated
pub const BUFFER_LEN: usize = 65_536;

/// The device through which Linux hands out TUN and TAP interfaces
const CLONE_DEVICE: &str = "/dev/net/tun";

/// Flags for `TUNSETIFF`: a TAP, whose frames come without the packet
/// information header
#[allow(clippy::cast_possible_truncation)] // 0x1002 fits in a short
const TAP_FLAGS: c_short = (libc::IFF_TAP | libc::IFF_NO_PI) as c_short;

/// A TAP device that already exists, such as the one `scripts/tap-up.sh`
/// creates
///
/// Each `read` of `/dev/net/tun` copies one frame into the device's own
/// buffer, which is then lent to the stack, and each `write` sends one frame
pub struct TapDevice {
    name: String,
    file: File,
    buffer: Box<[u8]>,
}

impl TapDevice {
    /// Attaches to the TAP device called `name`, which must already exist
    ///
    /// Without `CAP_NET_ADMIN` this only works on a persistent device owned
    /// by the current user
    ///
    /// # Errors
    ///
    /// Returns [`io::ErrorKind::InvalidInput`] if `name` is empty, longer
    /// than 15 bytes or contains NUL. Otherwise returns the error of opening
    /// `/dev/net/tun` or of attaching to the device, such as
    /// [`io::ErrorKind::PermissionDenied`] when the device belongs to another
    /// user, or does not exist and the caller lacks `CAP_NET_ADMIN`;
    /// [`io::ErrorKind::NotFound`] when it does not exist and the caller has
    /// `CAP_NET_ADMIN`; or [`io::ErrorKind::ResourceBusy`] when another
    /// process has it open.
    pub fn open(name: &str) -> io::Result<Self> {
        let field = interface_name(name)?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(CLONE_DEVICE)?;
        attach(&file, field)?;
        Ok(Self {
            name: name.to_string(),
            file,
            buffer: vec![0; BUFFER_LEN].into_boxed_slice(),
        })
    }

    /// Returns the device's MTU: the length of the longest packet it carries,
    /// without the Ethernet header
    ///
    /// # Errors
    ///
    /// Returns the error of reading it from `/sys/class/net`, or
    /// [`io::ErrorKind::InvalidData`] if what is there is not a number.
    pub fn mtu(&self) -> io::Result<usize> {
        let mtu = fs::read_to_string(format!("/sys/class/net/{}/mtu", self.name))?;
        mtu.trim_end()
            .parse()
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
    }
}

impl Device for TapDevice {
    type RxFrame<'a> = &'a [u8];

    fn receive(&mut self, timeout: Option<Duration>) -> io::Result<Option<&[u8]>> {
        if !wait_readable(self.file.as_fd(), timeout)? {
            return Ok(None);
        }
        let len = self.file.read(&mut self.buffer)?;
        Ok(Some(&self.buffer[..len]))
    }

    fn send(&mut self, frame: &[u8]) -> io::Result<()> {
        // A single write: the kernel takes the whole frame or fails
        self.file.write_all(frame)
    }
}

/// Copies `name` into the NUL-terminated field the kernel expects
///
/// Refuses what the kernel would not read back as `name`: an empty name,
/// which makes it create a new device, a name it would truncate, and a NUL
/// that would end it early
fn interface_name(name: &str) -> io::Result<[c_char; IFNAMSIZ]> {
    if name.is_empty() || name.len() >= IFNAMSIZ || name.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "an interface name has 1 to 15 bytes and no NUL",
        ));
    }
    let mut field = [0; IFNAMSIZ];
    for (dst, &byte) in field.iter_mut().zip(name.as_bytes()) {
        *dst = c_char::from_ne_bytes([byte]);
    }
    Ok(field)
}

/// Attaches `file`, an open `/dev/net/tun`, to the existing TAP device
/// `name`
#[allow(unsafe_code)] // TUNSETIFF and TUNGETIFF are ioctls, with no safe wrapper
fn attach(file: &File, name: [c_char; IFNAMSIZ]) -> io::Result<()> {
    let mut request = libc::ifreq {
        ifr_name: name,
        ifr_ifru: libc::__c_anonymous_ifr_ifru {
            ifru_flags: TAP_FLAGS,
        },
    };
    // SAFETY: the descriptor stays open for the whole call, since `file` is
    // borrowed, and TUNSETIFF reads and writes back one `ifreq`, which
    // `request` is
    let ret = unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, &raw mut request) };
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: as above; TUNGETIFF writes the device's name and flags into
    // `request`
    let ret = unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNGETIFF, &raw mut request) };
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: TUNGETIFF has just written `ifru_flags`
    require_persistent(unsafe { request.ifr_ifru.ifru_flags })
}

/// Waits until `fd` can be read, or `timeout` passes
///
/// Returns `false` if it cannot be read yet, because `timeout` passed or a
/// signal interrupted the wait. A descriptor with an error can be read: reading
/// it returns the error.
#[allow(unsafe_code)] // poll has no safe wrapper
fn wait_readable(fd: BorrowedFd<'_>, timeout: Option<Duration>) -> io::Result<bool> {
    // Rounded up, so that it does not wake up before `timeout` passes
    let millis = match timeout {
        Some(timeout) => timeout.as_nanos().div_ceil(1_000_000).try_into(),
        None => Ok(-1), // forever
    };
    let mut request = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: the descriptor stays open for the whole call, since it is
    // borrowed, and poll reads and writes back one `pollfd`, which `request` is
    let ready = unsafe { libc::poll(&raw mut request, 1, millis.unwrap_or(c_int::MAX)) };
    if ready < 0 {
        let err = io::Error::last_os_error();
        return match err.kind() {
            io::ErrorKind::Interrupted => Ok(false),
            _ => Err(err),
        };
    }
    Ok(ready > 0)
}

/// Refuses a device that is not persistent, given its flags as `TUNGETIFF`
/// returns them
///
/// A device that exists without being persistent belongs to the process
/// that created it, so attaching to it fails as busy. One that is not
/// persistent after attaching was just created: with `CAP_NET_ADMIN`, the
/// kernel creates a device for a name that does not exist. Closing the file
/// removes it.
fn require_persistent(flags: c_short) -> io::Result<()> {
    if c_int::from(flags) & libc::IFF_PERSIST == 0 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no TAP device has this name",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::os::unix::net::UnixStream;
    use std::time::Instant;

    fn bytes(name: [libc::c_char; libc::IFNAMSIZ]) -> [u8; libc::IFNAMSIZ] {
        name.map(|c| c.to_ne_bytes()[0])
    }

    #[test]
    fn name_is_copied_with_a_terminating_nul() {
        let name = bytes(interface_name("tap0").unwrap());
        assert_eq!(name[..5], *b"tap0\0");
        assert!(name[5..].iter().all(|&b| b == 0));
    }

    #[test]
    fn longest_name_fits() {
        assert!(interface_name(&"a".repeat(15)).is_ok());
    }

    #[test]
    fn name_too_long_is_refused() {
        let err = interface_name(&"a".repeat(16)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn empty_name_is_refused() {
        assert_eq!(
            interface_name("").unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn name_with_nul_is_refused() {
        assert_eq!(
            interface_name("tap\0x").unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn persistent_device_is_accepted() {
        assert!(require_persistent(TAP_FLAGS | 0x0800).is_ok()); // IFF_PERSIST
    }

    #[test]
    fn device_just_created_is_refused() {
        let err = require_persistent(TAP_FLAGS).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn waits_no_longer_than_the_timeout() {
        let (mut a, b) = UnixStream::pair().unwrap(); // any descriptor will do
        let timeout = Duration::from_micros(20_500);
        let start = Instant::now();
        assert!(!wait_readable(b.as_fd(), Some(timeout)).unwrap());
        assert!(start.elapsed() >= timeout); // waking up early, the host would spin
        a.write_all(b"x").unwrap();
        assert!(wait_readable(b.as_fd(), None).unwrap());
    }
}
