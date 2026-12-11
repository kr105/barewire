//! What the host does with the frames its device receives

use std::convert::Infallible;
use std::io::{self, Write};
use std::time::Duration;

use barewire::packet::ethernet::{self, EtherType, Frame};
use barewire::packet::{IpProtocol, arp, icmpv4, ipv4};
use barewire::{InterfaceId, Received, Stack};
use barewire_linux::Device;

/// One line describing a frame, prefixed with the seconds since the host
/// started and `direction`: `in` or `out`
///
/// For the protocols barewire decodes, the line ends with a summary of the
/// payload, such as `: who-has 10.77.0.2 tell 10.77.0.1` for an ARP request
pub fn frame_line(elapsed: Duration, direction: &str, bytes: &[u8]) -> String {
    let start = format!("{:>9.3} {direction:<3}", elapsed.as_secs_f64());
    let frame = match Frame::new(bytes) {
        Ok(frame) => frame,
        Err(err) => return format!("{start} error: {err}, {} bytes", bytes.len()),
    };
    let summary = match frame.ethertype() {
        EtherType::ARP => match arp::Packet::new(frame.payload()) {
            Ok(packet) => format!(": {packet}"),
            Err(err) => format!(": {err}"),
        },
        EtherType::IPV4 => match ipv4::Packet::new(frame.payload()) {
            Ok(packet) => ipv4_summary(&packet),
            Err(err) => format!(": {err}"),
        },
        _ => String::new(),
    };
    format!("{start} {frame}{summary}")
}

/// The summary of an IPv4 packet, and of the ICMP message in it, if any
fn ipv4_summary(packet: &ipv4::Packet<&[u8]>) -> String {
    // Only the first fragment of a message has its header
    if packet.protocol() != IpProtocol::ICMP || packet.fragment_offset() != 0 {
        return format!(": {packet}");
    }
    match icmpv4::Message::new(packet.payload()) {
        Ok(message) => format!(": {packet}: {message}"),
        Err(err) => format!(": {packet}: {err}"),
    }
}

/// Runs the stack on the device, whose MTU is `mtu` and which is `interface`
/// to the stack, and prints a line for every frame that arrives or leaves
///
/// Runs until receiving, sending or printing fails, and returns that error
pub fn run<D: Device, W: Write>(
    device: &mut D,
    mtu: usize,
    stack: &mut Stack,
    interface: InterfaceId,
    out: &mut W,
    mut clock: impl FnMut() -> Duration,
) -> io::Result<Infallible> {
    let mut buffer = vec![0; ethernet::HEADER_LEN + mtu];
    let invalid = |err| io::Error::new(io::ErrorKind::InvalidInput, err);
    loop {
        let deadline = stack.next_deadline();
        let timeout = deadline.map(|deadline| deadline.saturating_sub(clock()));
        if let Some(frame) = device.receive(timeout)? {
            let now = clock();
            let line = frame_line(now, "in", frame.as_ref());
            match stack
                .receive(now, interface, frame.as_ref())
                .map_err(invalid)?
            {
                Received::Handled => writeln!(out, "{line}")?,
                Received::Dropped(reason) => writeln!(out, "{line} (dropped: {reason:?})")?,
            }
        }

        while let Some(len) = stack
            .transmit(clock(), interface, &mut buffer)
            .map_err(invalid)?
        {
            let frame = &buffer[..len];
            device.send(frame)?;
            writeln!(out, "{}", frame_line(clock(), "out", frame))?;
        }
    }
}
