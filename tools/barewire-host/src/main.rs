//! Runs barewire on a real network interface for testing
//!
//! Only on Linux, which has TAP devices: built elsewhere, it says so and
//! exits

// Off Linux only the stub `main` is used
#![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports))]

use std::env;
use std::io;
use std::net::Ipv4Addr;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use barewire::packet::MacAddress;
use barewire::{InterfaceConfig, InterfaceId, Stack};
#[cfg(target_os = "linux")]
use barewire_tap::TapDevice;

mod host;

const USAGE: &str = "usage: barewire-host [INTERFACE] (default: tap0)";

/// The interface used when none is given
const DEFAULT_INTERFACE: &str = "tap0";

/// The host's MAC address, locally administered
const MAC: MacAddress = MacAddress([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);

/// The host's IPv4 address, in the network that `scripts/tap-up.sh` sets up
const IP: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 2);

/// The host's gateway: Linux, in the network that `scripts/tap-up.sh` sets up
const GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 1);

/// How many bits of the address are the ones of its network
const PREFIX_LEN: u8 = 24;

/// How many replies can wait to be sent
const REPLY_SLOTS: usize = 8;

/// How many neighbors the host remembers
const MAX_NEIGHBORS: usize = 256;

/// How long the host uses a neighbor without confirming its MAC address again
const CONFIRM_NEIGHBORS_AFTER: Duration = Duration::from_secs(30);

/// What the command line asks for
#[derive(Debug, PartialEq)]
enum Command {
    /// Run the host on a TAP device
    Run { interface: String },
    /// Print the usage
    Help,
}

/// Reads the arguments that follow the program name
fn parse_args(args: impl IntoIterator<Item = String>) -> Result<Command, String> {
    let args: Vec<String> = args.into_iter().collect();
    if args.iter().any(|arg| arg == "-h" || arg == "--help") {
        return Ok(Command::Help);
    }
    let mut interface = None;
    for arg in args {
        if arg.starts_with('-') || interface.is_some() {
            return Err(format!("unexpected argument '{arg}'"));
        }
        interface = Some(arg);
    }
    Ok(Command::Run {
        interface: interface.unwrap_or_else(|| DEFAULT_INTERFACE.to_string()),
    })
}

/// What to suggest when opening the device fails, for the failures that
/// have a usual cause
fn open_hint(err: &io::Error) -> Option<&'static str> {
    match err.kind() {
        io::ErrorKind::PermissionDenied => Some("create it for your user with scripts/tap-up.sh"),
        io::ErrorKind::ResourceBusy => Some("another process has it open"),
        _ => None,
    }
}

/// Creates the host's stack, with one interface
fn new_stack(seed: [u8; 16], mtu: usize) -> Result<(Stack, InterfaceId), barewire::Error> {
    let mut stack = Stack::new(seed);
    let interface = stack.add_interface(InterfaceConfig {
        mac: MAC,
        mtu,
        reply_slots: REPLY_SLOTS,
        max_neighbors: MAX_NEIGHBORS,
        confirm_neighbors_after: CONFIRM_NEIGHBORS_AFTER,
    })?;
    stack.add_address(interface, IP, PREFIX_LEN)?;
    stack.add_route(interface, Ipv4Addr::new(0, 0, 0, 0), 0, Some(GATEWAY))?; // the default route
    Ok((stack, interface))
}

#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    eprintln!("barewire-host: needs Linux, for its TAP device");
    ExitCode::FAILURE
}

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    let interface = match parse_args(env::args().skip(1)) {
        Ok(Command::Run { interface }) => interface,
        Ok(Command::Help) => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Err(msg) => {
            eprintln!("barewire-host: {msg}\n{USAGE}");
            return ExitCode::from(2);
        }
    };

    let mut device = match TapDevice::open(&interface) {
        Ok(device) => device,
        Err(err) => {
            eprintln!("barewire-host: cannot open {interface}: {err}");
            if let Some(hint) = open_hint(&err) {
                eprintln!("hint: {hint}");
            }
            return ExitCode::FAILURE;
        }
    };

    let mtu = match device.mtu() {
        Ok(mtu) => mtu,
        Err(err) => {
            eprintln!("barewire-host: cannot read the MTU of {interface}: {err}");
            return ExitCode::FAILURE;
        }
    };

    let seed = match barewire_linux::random_seed() {
        Ok(seed) => seed,
        Err(err) => {
            eprintln!("barewire-host: cannot get a random seed: {err}");
            return ExitCode::FAILURE;
        }
    };

    let (mut stack, id) = match new_stack(seed, mtu) {
        Ok(stack) => stack,
        Err(err) => {
            eprintln!("barewire-host: cannot create the stack: {err}");
            return ExitCode::FAILURE;
        }
    };

    eprintln!("listening on {interface} as {IP}, {MAC}, MTU {mtu} (Ctrl-C to stop)");

    let start = Instant::now();

    let Err(err) = host::run(
        &mut device,
        mtu,
        &mut stack,
        id,
        &mut io::stdout().lock(),
        || start.elapsed(),
    );
    if err.kind() == io::ErrorKind::BrokenPipe {
        return ExitCode::SUCCESS;
    }

    eprintln!("barewire-host: {interface}: {err}");

    ExitCode::FAILURE
}
