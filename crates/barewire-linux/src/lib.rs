#![doc = include_str!("../README.md")]

use std::fs::File;
use std::io::{self, Read};

mod device;

pub use device::Device;

/// Returns a random seed for a stack, from `/dev/urandom`
///
/// # Errors
///
/// Returns the error of opening or reading it.
pub fn random_seed() -> io::Result<[u8; 16]> {
    let mut seed = [0; 16];
    File::open("/dev/urandom")?.read_exact(&mut seed)?;
    Ok(seed)
}
