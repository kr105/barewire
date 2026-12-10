//! The routes of an interface: what each IPv4 address is to it

use alloc::vec::Vec;
use core::net::Ipv4Addr;

use hashbrown::HashMap;

use crate::{Error, Seed};

/// What an address is to an interface
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Route {
    /// One of the interface's addresses
    Own,
    /// The first or the last address of a connected network, which no host can
    /// have (RFC 1122, section 3.2.1.3)
    Reserved,
    /// In a connected network, reached directly from `source`
    Connected { source: Ipv4Addr },
    /// Reached through a gateway
    Gateway(Ipv4Addr),
}

/// The routes of an interface: its addresses, their networks, and the networks
/// it reaches through gateways
pub(crate) struct Routes {
    table: HashMap<Prefix, Entry, Seed>,
    /// How many entries each prefix length has, so that a lookup skips the
    /// lengths without any
    counts: [u32; 33],
    /// The interface's addresses, in the order they were added
    addresses: Vec<Address>,
}

/// A prefix, such as `10.77.0.0/24`: its length, 24, and the bits of its
/// network, 10.77.0.0 as a number
type Prefix = (u8, u32);

/// What the table holds under one prefix
enum Entry {
    /// A single address
    Host(Host),
    /// A connected network, and how many of the interface's addresses are in it
    Network { source: Ipv4Addr, addresses: u32 },
    /// A network reached through a gateway
    Gateway(Ipv4Addr),
}

/// What the table knows of a single address
#[derive(Clone, Copy, Default)]
struct Host {
    /// Whether it is one of the interface's addresses
    own: bool,
    /// How many connected networks have it as their first or last address
    reserved_by: u32,
}

/// An address of the interface, and the length of its network's prefix
#[derive(Clone, Copy, PartialEq, Eq)]
struct Address {
    ip: Ipv4Addr,
    prefix_len: u8,
}

impl Address {
    /// Creates an address, checking its prefix
    fn new(ip: Ipv4Addr, prefix_len: u8) -> Result<Self, Error> {
        if prefix_len == 0 || prefix_len > 32 {
            return Err(Error::InvalidPrefix);
        }
        Ok(Self { ip, prefix_len })
    }

    /// Returns the prefix of its network
    fn network(self) -> Prefix {
        (self.prefix_len, self.ip.to_bits() & mask(self.prefix_len))
    }
}

/// Returns the prefix of a route's network, checking that the network has no
/// bits past it
fn route_prefix(network: Ipv4Addr, prefix_len: u8) -> Result<Prefix, Error> {
    let bits = network.to_bits();
    if prefix_len > 32 || bits & !mask(prefix_len) != 0 {
        return Err(Error::InvalidPrefix);
    }
    Ok((prefix_len, bits))
}

/// Returns the first and the last address of a network, which a network of two
/// addresses does not reserve (RFC 3021)
fn ends((prefix_len, bits): Prefix) -> impl Iterator<Item = Ipv4Addr> {
    let first = Ipv4Addr::from_bits(bits);
    let last = Ipv4Addr::from_bits(bits | !mask(prefix_len));
    let reserved = if prefix_len < 31 { 2 } else { 0 };
    [first, last].into_iter().take(reserved)
}

/// Returns the mask of a prefix length: a one in each of its bits
fn mask(prefix_len: u8) -> u32 {
    let host_bits = 32 - u32::from(prefix_len);
    u32::MAX.checked_shl(host_bits).unwrap_or(0) // a shift by 32 would overflow
}

impl Routes {
    /// Creates a table without routes
    pub(crate) fn new(seed: Seed) -> Self {
        Self {
            table: HashMap::with_hasher(seed),
            counts: [0; 33],
            addresses: Vec::new(),
        }
    }

    /// Returns what `ip` is to the interface: one of its addresses, a reserved
    /// one, in one of its networks, or behind a gateway
    pub(crate) fn find(&self, ip: Ipv4Addr) -> Option<Route> {
        for prefix_len in (0..=32u8).rev() {
            if self.counts[usize::from(prefix_len)] == 0 {
                continue;
            }
            let prefix = (prefix_len, ip.to_bits() & mask(prefix_len));
            if let Some(entry) = self.table.get(&prefix) {
                return Some(match *entry {
                    Entry::Host(host) if host.own => Route::Own,
                    Entry::Host(_) => Route::Reserved,
                    Entry::Network { source, .. } => Route::Connected { source },
                    Entry::Gateway(gateway) => Route::Gateway(gateway),
                });
            }
        }
        None
    }

    /// Returns `true` if `ip` is one of the interface's addresses
    pub(crate) fn is_own(&self, ip: Ipv4Addr) -> bool {
        matches!(self.table.get(&(32, ip.to_bits())), Some(Entry::Host(host)) if host.own)
    }

    /// Adds an address, or changes its prefix if the table already has it
    pub(crate) fn add_address(&mut self, ip: Ipv4Addr, prefix_len: u8) -> Result<(), Error> {
        let new = Address::new(ip, prefix_len)?;
        if self.addresses.contains(&new) {
            return Ok(());
        }
        let network = new.network();
        let hosts = ends(network).chain([ip]).map(|host| (32, host.to_bits()));
        if hosts.chain([network]).any(|prefix| self.has_route(prefix)) {
            return Err(Error::RouteExists);
        }
        self.addresses
            .try_reserve(1)
            .map_err(|_| Error::OutOfMemory)?;
        // the address, its network, and the first and the last of the network
        self.table.try_reserve(4).map_err(|_| Error::OutOfMemory)?;

        self.remove_address(ip); // it had another prefix
        self.addresses.push(new);
        self.change_host(ip, |host| host.own = true);
        if prefix_len == 32 {
            return Ok(()); // a network with only the address itself
        }
        if let Some(Entry::Network { addresses, .. }) = self.table.get_mut(&network) {
            *addresses += 1;
        } else {
            self.insert(
                network,
                Entry::Network {
                    source: ip,
                    addresses: 1,
                },
            );
            self.change_ends(network, |host| host.reserved_by += 1);
        }
        Ok(())
    }

    /// Removes an address, if the table has it
    pub(crate) fn remove_address(&mut self, ip: Ipv4Addr) {
        let Some(index) = self.addresses.iter().position(|address| address.ip == ip) else {
            return;
        };
        let address = self.addresses.remove(index);
        self.change_host(ip, |host| host.own = false);
        if address.prefix_len == 32 {
            return;
        }
        let network = address.network();
        let Some(Entry::Network { source, addresses }) = self.table.get_mut(&network) else {
            return;
        };
        *addresses -= 1;
        if *addresses > 0 {
            if *source == ip {
                // the one of the network that was added first
                let next = self
                    .addresses
                    .iter()
                    .find(|other| other.network() == network);
                if let Some(next) = next {
                    *source = next.ip;
                }
            }
            return;
        }
        self.remove(network);
        self.change_ends(network, |host| host.reserved_by -= 1);
    }

    /// Adds a route through a gateway, if nothing else has its prefix
    pub(crate) fn add_route(
        &mut self,
        network: Ipv4Addr,
        prefix_len: u8,
        gateway: Ipv4Addr,
    ) -> Result<(), Error> {
        let prefix = route_prefix(network, prefix_len)?;
        if self.table.contains_key(&prefix) {
            return Err(Error::RouteExists);
        }
        self.table.try_reserve(1).map_err(|_| Error::OutOfMemory)?;
        self.insert(prefix, Entry::Gateway(gateway));
        Ok(())
    }

    /// Removes a route through a gateway, if the table has it
    pub(crate) fn remove_route(&mut self, network: Ipv4Addr, prefix_len: u8) -> Result<(), Error> {
        let prefix = route_prefix(network, prefix_len)?;
        if self.has_route(prefix) {
            self.remove(prefix);
        }
        Ok(())
    }

    /// Returns `true` if the table has a route through a gateway with a prefix
    fn has_route(&self, prefix: Prefix) -> bool {
        matches!(self.table.get(&prefix), Some(Entry::Gateway(_)))
    }

    /// Changes what the table knows of an address, and forgets it once it is
    /// neither own nor reserved
    fn change_host(&mut self, ip: Ipv4Addr, change: impl FnOnce(&mut Host)) {
        let prefix = (32, ip.to_bits());
        let mut host = match self.table.get(&prefix) {
            Some(&Entry::Host(host)) => host,
            _ => Host::default(),
        };
        change(&mut host);
        if host.own || host.reserved_by > 0 {
            self.insert(prefix, Entry::Host(host));
        } else {
            self.remove(prefix);
        }
    }

    /// Changes what the table knows of the first and the last address of a
    /// network
    fn change_ends(&mut self, network: Prefix, change: fn(&mut Host)) {
        for end in ends(network) {
            self.change_host(end, change);
        }
    }

    /// Puts an entry in the table, counting it if its prefix is new
    fn insert(&mut self, prefix: Prefix, entry: Entry) {
        if self.table.insert(prefix, entry).is_none() {
            let (prefix_len, _) = prefix;
            self.counts[usize::from(prefix_len)] += 1;
        }
    }

    /// Takes an entry out of the table, if it has it, and stops counting it
    fn remove(&mut self, prefix: Prefix) {
        if self.table.remove(&prefix).is_some() {
            let (prefix_len, _) = prefix;
            self.counts[usize::from(prefix_len)] -= 1;
        }
    }
}
