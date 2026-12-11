//! The routes and addresses of an interface

use alloc::vec::Vec;
use core::net::Ipv4Addr;

use hashbrown::HashMap;

use crate::{Error, Seed};

/// How an interface reaches an address
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Route {
    /// Reached directly on the link, from `source`
    OnLink {
        source: Ipv4Addr,
    },
    /// Reached through a gateway
    Gateway(Ipv4Addr),
}

/// The addresses and routes of an interface
pub(crate) struct Routes {
    /// The interface's addresses, in the order they were added
    addresses: Vec<Address>,
    /// Single addresses that are own or reserved by a connected network
    ips: HashMap<Ipv4Addr, IpEntry, Seed>,
    /// Connected networks and explicit routes, by prefix
    prefixes: HashMap<Prefix, PrefixEntry, Seed>,
    /// How many entries in `prefixes` each prefix length has, so that a lookup
    /// skips the lengths without any
    counts: [usize; 33],
}

/// A prefix, such as `10.77.0.0/24`: its length, 24, and the bits of its
/// network, 10.77.0.0 as a number
type Prefix = (u8, u32);

/// What the table holds under one address
#[derive(Clone, Copy, Default)]
struct IpEntry {
    /// Whether it is one of the interface's addresses
    own: bool,
    /// How many connected networks have it as their first or last address
    reserved_by: u32,
}

/// What the routing table holds under one prefix
#[derive(Default)]
struct PrefixEntry {
    /// A connected network of the interface's addresses: the one it sends from
    connected: Option<Ipv4Addr>,
    /// An explicit route added for this prefix
    explicit: Option<Explicit>,
}

/// Where an explicit route sends packets
#[derive(Clone, Copy)]
enum Explicit {
    /// Directly on the link, from the oldest of the interface's addresses
    OnLink,
    /// Through a gateway
    Gateway(Ipv4Addr),
}

/// An address of the interface, and the length of its network's prefix
#[derive(Clone, Copy, PartialEq, Eq)]
struct Address {
    ip: Ipv4Addr,
    prefix_len: u8,
}

impl Address {
    /// Creates an address, checking its prefix and that a host can have it
    fn new(ip: Ipv4Addr, prefix_len: u8) -> Result<Self, Error> {
        if prefix_len == 0 || prefix_len > 32 {
            return Err(Error::InvalidPrefix);
        }
        let address = Self {
            ip,
            prefix_len,
        };
        if is_special(ip) || ends(address.network()).any(|end| end == ip) {
            return Err(Error::InvalidAddress);
        }
        Ok(address)
    }

    /// Returns the prefix of its network
    fn network(self) -> Prefix {
        (self.prefix_len, self.ip.to_bits() & mask(self.prefix_len))
    }
}

/// Returns `true` if no host can have `ip` in any network: `0.0.0.0/8`,
/// broadcast, multicast and loopback addresses (RFC 1122, section 3.2.1.3)
fn is_special(ip: Ipv4Addr) -> bool {
    ip.octets()[0] == 0 || ip.is_broadcast() || ip.is_multicast() || ip.is_loopback()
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
    let reserved = if prefix_len < 31 {
        2
    } else {
        0
    };
    [first, last].into_iter().take(reserved)
}

/// Returns the mask of a prefix length: a one in each of its bits
fn mask(prefix_len: u8) -> u32 {
    let host_bits = 32 - u32::from(prefix_len);
    u32::MAX.checked_shl(host_bits).unwrap_or(0) // a shift by 32 would overflow
}

impl Routes {
    /// Creates an empty table
    pub(crate) fn new(seed: Seed) -> Self {
        Self {
            addresses: Vec::new(),
            ips: HashMap::with_hasher(seed),
            prefixes: HashMap::with_hasher(seed),
            counts: [0; 33],
        }
    }

    /// Returns `true` if `ip` is one of the interface's addresses
    pub(crate) fn is_own(&self, ip: Ipv4Addr) -> bool {
        self.ips.get(&ip).is_some_and(|entry| entry.own)
    }

    /// Returns `true` if `ip` can be the address of another host: one that
    /// packets come from and go to (RFC 1122, section 3.2.1.3)
    pub(crate) fn can_be_another_host(&self, ip: Ipv4Addr) -> bool {
        !is_special(ip) && !self.is_own(ip) && !self.is_reserved(ip)
    }

    /// Returns the interface's address to use when talking to `ip`, if `ip` can
    /// be a neighbor
    pub(crate) fn address_for(&self, ip: Ipv4Addr) -> Option<Ipv4Addr> {
        if !self.can_be_another_host(ip) {
            return None;
        }
        match self.find(ip) {
            Some(Route::OnLink {
                source,
            }) => Some(source),
            _ => None,
        }
    }

    /// Returns `true` if `ip` can be a neighbor: a host reached directly on the
    /// link
    pub(crate) fn is_neighbor(&self, ip: Ipv4Addr) -> bool {
        self.address_for(ip).is_some()
    }

    /// Returns the neighbor that a packet for `ip` goes to: `ip` itself if it
    /// is reached directly on the link, or else the gateway (RFC 1122, section
    /// 3.3.1.1)
    pub(crate) fn next_hop(&self, ip: Ipv4Addr) -> Option<Ipv4Addr> {
        if !self.can_be_another_host(ip) {
            return None;
        }
        match self.find(ip)? {
            Route::OnLink {
                ..
            } => Some(ip),
            Route::Gateway(gateway) if self.is_neighbor(gateway) => Some(gateway),
            Route::Gateway(_) => None,
        }
    }

    /// Returns `true` if `ip` is the first or the last address of a connected
    /// network (RFC 1122, section 3.2.1.3)
    fn is_reserved(&self, ip: Ipv4Addr) -> bool {
        self.ips.get(&ip).is_some_and(|entry| entry.reserved_by > 0)
    }

    /// Returns how the interface reaches `ip`, using the longest matching
    /// prefix (RFC 4632, section 5.1)
    ///
    /// A connected network takes precedence over an explicit route with the
    /// same prefix.
    fn find(&self, ip: Ipv4Addr) -> Option<Route> {
        for prefix_len in (0..=32u8).rev() {
            if self.counts[usize::from(prefix_len)] == 0 {
                continue;
            }
            let prefix = (prefix_len, ip.to_bits() & mask(prefix_len));
            if let Some(entry) = self.prefixes.get(&prefix) {
                if let Some(source) = entry.connected {
                    return Some(Route::OnLink {
                        source,
                    });
                }
                if let Some(explicit) = entry.explicit {
                    return match explicit {
                        Explicit::OnLink => {
                            let source = self.addresses.first()?.ip;
                            Some(Route::OnLink {
                                source,
                            })
                        }
                        Explicit::Gateway(gateway) => Some(Route::Gateway(gateway)),
                    };
                }
            }
        }
        None
    }

    /// Adds an address, or changes its prefix if the table already has it
    pub(crate) fn add_address(&mut self, ip: Ipv4Addr, prefix_len: u8) -> Result<(), Error> {
        let new = Address::new(ip, prefix_len)?;
        if self.addresses.contains(&new) {
            return Ok(());
        }
        self.addresses.try_reserve(1).map_err(|_| Error::OutOfMemory)?;
        // the address itself, and the first and the last of its network
        self.ips.try_reserve(3).map_err(|_| Error::OutOfMemory)?;
        self.prefixes.try_reserve(1).map_err(|_| Error::OutOfMemory)?;

        self.remove_address(ip); // it had another prefix
        self.addresses.push(new);
        self.change_ip(ip, |entry| entry.own = true);
        if prefix_len == 32 {
            return Ok(()); // a network with only the address itself
        }
        let network = new.network();
        let mut is_new_network = false;
        self.change_prefix(network, |entry| {
            if entry.connected.is_none() {
                entry.connected = Some(ip);
                is_new_network = true;
            }
        });
        if is_new_network {
            self.change_ends(network, |entry| entry.reserved_by += 1);
        }
        Ok(())
    }

    /// Removes an address, if the table has it
    pub(crate) fn remove_address(&mut self, ip: Ipv4Addr) {
        let Some(index) = self.addresses.iter().position(|address| address.ip == ip) else {
            return;
        };
        let address = self.addresses.remove(index);
        self.change_ip(ip, |entry| entry.own = false);
        if address.prefix_len == 32 {
            return;
        }
        let network = address.network();
        // the one of the network that was added first, if any is left
        let next_source = self.addresses.iter().find(|other| other.network() == network).map(|other| other.ip);
        self.change_prefix(network, |entry| {
            if entry.connected == Some(ip) {
                entry.connected = next_source;
            }
        });
        if next_source.is_none() {
            self.change_ends(network, |entry| entry.reserved_by -= 1);
        }
    }

    /// Adds an explicit route, or replaces the existing one for that prefix
    pub(crate) fn add_route(
        &mut self,
        network: Ipv4Addr,
        prefix_len: u8,
        gateway: Option<Ipv4Addr>,
    ) -> Result<(), Error> {
        let prefix = route_prefix(network, prefix_len)?;
        let explicit = gateway.map_or(Explicit::OnLink, Explicit::Gateway);
        if let Some(entry) = self.prefixes.get_mut(&prefix) {
            entry.explicit = Some(explicit);
            return Ok(());
        }
        self.prefixes.try_reserve(1).map_err(|_| Error::OutOfMemory)?;
        self.change_prefix(prefix, |entry| entry.explicit = Some(explicit));
        Ok(())
    }

    /// Removes an explicit route, if the table has it
    pub(crate) fn remove_route(&mut self, network: Ipv4Addr, prefix_len: u8) -> Result<(), Error> {
        let prefix = route_prefix(network, prefix_len)?;
        self.change_prefix(prefix, |entry| entry.explicit = None);
        Ok(())
    }

    /// Changes an entry in `ips`, removing it once it is neither own nor
    /// reserved
    fn change_ip(&mut self, ip: Ipv4Addr, change: impl FnOnce(&mut IpEntry)) {
        let mut entry = self.ips.get(&ip).copied().unwrap_or_default();
        change(&mut entry);
        if entry.own || entry.reserved_by > 0 {
            self.ips.insert(ip, entry);
        } else {
            self.ips.remove(&ip);
        }
    }

    /// Changes the entries in `ips` of the first and the last address of a
    /// network
    fn change_ends(&mut self, network: Prefix, change: fn(&mut IpEntry)) {
        for end in ends(network) {
            self.change_ip(end, change);
        }
    }

    /// Changes an entry in `prefixes`, updating `counts` when an entry is
    /// added or removed
    fn change_prefix(&mut self, prefix: Prefix, change: impl FnOnce(&mut PrefixEntry)) {
        let (prefix_len, _) = prefix;
        if let Some(entry) = self.prefixes.get_mut(&prefix) {
            change(entry);
            if entry.connected.is_none() && entry.explicit.is_none() {
                self.prefixes.remove(&prefix);
                self.counts[usize::from(prefix_len)] -= 1;
            }
            return;
        }
        let mut entry = PrefixEntry::default();
        change(&mut entry);
        if entry.connected.is_some() || entry.explicit.is_some() {
            self.prefixes.insert(prefix, entry);
            self.counts[usize::from(prefix_len)] += 1;
        }
    }
}
