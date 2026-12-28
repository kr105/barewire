//! The routing table: the addresses of the interfaces, and the routes through
//! them

use alloc::vec::Vec;
use core::hash::Hash;
use core::net::Ipv4Addr;

use hashbrown::HashMap;

use crate::stack::InterfaceId;
use crate::{Error, Seed};

#[cfg(test)]
mod model;

/// Where to send an IPv4 packet and which source address to put in its header
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Ipv4Route {
    pub(crate) interface: InterfaceId,
    pub(crate) source: Ipv4Addr,
    pub(crate) next_hop: Ipv4Addr,
}

/// How an interface reaches a prefix
enum Hop {
    /// Reached directly on the link, from `source`
    OnLink { source: Ipv4Addr },
    /// Reached through a gateway
    Gateway(Ipv4Addr),
}

/// The addresses and routes of every interface, in one table for the stack
///
/// A packet can leave only through an interface that owns its source
/// address (Strong ES Model, RFC 1122, section 3.3.4.2)
///
/// The stack checks interface IDs before handing them to the routing table
pub(crate) struct Routes {
    /// The addresses of each interface, by its index, oldest first
    addresses: Vec<Vec<Address>>,
    /// Single addresses that are an interface's own, or reserved by one of its
    /// connected networks
    ips: HashMap<(InterfaceId, Ipv4Addr), IpEntry, Seed>,
    /// How many interfaces have each address
    owners: HashMap<Ipv4Addr, usize, Seed>,
    /// Connected networks and explicit routes, by prefix: an entry for each
    /// interface that has the prefix, the oldest interface first
    prefixes: HashMap<Prefix, Vec<PrefixEntry>, Seed>,
    /// How many prefixes of each length `prefixes` holds, so that a lookup
    /// skips the lengths without any
    counts: [usize; 33],
}

/// The routing table as one interface sees it
#[derive(Clone, Copy)]
pub(crate) struct InterfaceRoutes<'a> {
    routes: &'a Routes,
    interface: InterfaceId,
}

/// What changed when an address was added to an interface
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum AddressChange {
    /// The interface already had this address and prefix
    Unchanged,
    /// The interface gained a shared address or changed its prefix
    InterfaceOnly,
    /// No interface had this address
    BecameLocal,
}

/// A prefix, such as `10.77.0.0/24`: its length, 24, and the bits of its
/// network, 10.77.0.0 as a number
type Prefix = (u8, u32);

/// What the table holds under one address of an interface
#[derive(Clone, Copy, Default)]
struct IpEntry {
    /// Whether it is one of the interface's addresses
    own: bool,
    /// How many connected networks have it as their first or last address
    reserved_by: u32,
}

/// What the table holds under one prefix for one interface
struct PrefixEntry {
    interface: InterfaceId,
    /// A connected network of the interface's addresses: the one it sends from
    connected: Option<Ipv4Addr>,
    /// An explicit route added for this prefix
    explicit: Option<Explicit>,
}

impl PrefixEntry {
    /// Returns `true` if the entry says nothing, and can go
    fn is_empty(&self) -> bool {
        self.connected.is_none() && self.explicit.is_none()
    }

    /// Returns the next hop, preferring a connected network to an explicit route
    fn hop(&self, routes: &Routes) -> Option<Hop> {
        if let Some(source) = self.connected {
            return Some(Hop::OnLink { source });
        }
        match self.explicit? {
            Explicit::OnLink => {
                let source = routes.addresses[self.interface.0].first()?.ip;
                Some(Hop::OnLink { source })
            }
            Explicit::Gateway(ip) => Some(Hop::Gateway(ip)),
        }
    }

    /// Chooses the source and next hop, requiring a gateway to be directly
    /// reachable on this link (RFC 1122, section 3.3.1.1)
    fn resolve(&self, routes: &Routes, source: Option<Ipv4Addr>, destination: Ipv4Addr) -> Option<Ipv4Route> {
        let (default_source, next_hop) = match self.hop(routes)? {
            Hop::OnLink { source } => (source, destination),
            Hop::Gateway(ip) => (routes.of(self.interface).address_for(ip)?, ip),
        };
        Some(Ipv4Route {
            interface: self.interface,
            source: source.unwrap_or(default_source),
            next_hop,
        })
    }
}

/// Where an explicit route sends packets
#[derive(Clone, Copy, PartialEq, Eq)]
enum Explicit {
    /// Directly on the link, from the oldest of the interface's addresses
    OnLink,
    /// Through a gateway
    Gateway(Ipv4Addr),
}

/// An address of an interface, and the length of its network's prefix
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
        let address = Self { ip, prefix_len };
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
    let reserved = if prefix_len < 31 { 2 } else { 0 };
    [first, last].into_iter().take(reserved)
}

/// Returns the mask of a prefix length: a one in each of its bits
fn mask(prefix_len: u8) -> u32 {
    let host_bits = 32 - u32::from(prefix_len);
    u32::MAX.checked_shl(host_bits).unwrap_or(0) // a shift by 32 would overflow
}

/// Finds the entry of an interface among those of a prefix, or where it goes
fn search(entries: &[PrefixEntry], interface: InterfaceId) -> Result<usize, usize> {
    entries.binary_search_by_key(&interface.0, |entry| entry.interface.0)
}

/// Changes the value of `key`, removing it once `is_empty` says so
///
/// Only a key that `map` does not have is inserted, in room reserved before:
/// `HashMap::insert` can grow the map even for a key that it has.
fn change_entry<K: Eq + Hash, V: Default>(
    map: &mut HashMap<K, V, Seed>,
    key: K,
    change: impl FnOnce(&mut V),
    is_empty: impl Fn(&V) -> bool,
) {
    if let Some(value) = map.get_mut(&key) {
        change(value);
        if is_empty(value) {
            map.remove(&key);
        }
        return;
    }
    let mut value = V::default();
    change(&mut value);
    if !is_empty(&value) {
        map.insert(key, value);
    }
}

impl Routes {
    /// Creates an empty table
    pub(crate) const fn new(seed: Seed) -> Self {
        Self {
            addresses: Vec::new(),
            ips: HashMap::with_hasher(seed),
            owners: HashMap::with_hasher(seed),
            prefixes: HashMap::with_hasher(seed),
            counts: [0; 33],
        }
    }

    /// Makes room for the addresses of one more interface, the one with the
    /// next index
    pub(crate) fn add_interface(&mut self) -> Result<(), Error> {
        self.addresses.try_reserve_exact(1).map_err(|_| Error::OutOfMemory)?;
        self.addresses.push(Vec::new());
        Ok(())
    }

    /// Returns the table as an interface sees it
    pub(crate) const fn of(&self, interface: InterfaceId) -> InterfaceRoutes<'_> {
        InterfaceRoutes {
            routes: self,
            interface,
        }
    }

    /// Returns `true` if `ip` is an address of any interface
    pub(crate) fn is_local(&self, ip: Ipv4Addr) -> bool {
        self.owners.contains_key(&ip)
    }

    /// Checks a remote address before an interface is chosen
    ///
    /// Each interface also rules out the ends of its connected networks
    pub(crate) fn can_be_remote(&self, ip: Ipv4Addr) -> bool {
        !is_special(ip) && !self.is_local(ip)
    }

    /// Selects the outgoing interface, source and next hop for a unicast packet
    ///
    /// A reply stays on its incoming interface. A specified source restricts
    /// the search to its interfaces before comparing prefix lengths. With
    /// 0.0.0.0 the route to the next hop supplies the source (RFC 1122,
    /// sections 3.3.4.2 and 3.3.4.3)
    pub(crate) fn lookup(
        &self,
        source: Ipv4Addr,
        destination: Ipv4Addr,
        interface: Option<InterfaceId>,
    ) -> Option<Ipv4Route> {
        let source = (!source.is_unspecified()).then_some(source);
        if let Some(id) = interface {
            let link = self.of(id);
            if source.is_some_and(|ip| !link.is_own(ip)) {
                return None;
            }
            let entry = link.longest_match(destination)?;
            return entry.resolve(self, source, destination);
        }

        if !self.can_be_remote(destination) {
            return None;
        }
        for entries in self.matching_prefixes(destination) {
            let mut matched = false;
            let mut explicit = None;
            for entry in entries {
                let link = self.of(entry.interface);
                if source.is_some_and(|ip| !link.is_own(ip)) {
                    continue;
                }
                matched = true;
                if link.is_reserved(destination) {
                    continue;
                }
                // A connected network supplies a source and needs no gateway,
                // so resolution cannot fail. The first connected network wins
                // over any explicit route
                if entry.connected.is_some() {
                    return entry.resolve(self, source, destination);
                }
                if explicit.is_none() {
                    explicit = entry.resolve(self, source, destination);
                }
            }
            // An unusable route still rules out shorter prefixes, even when
            // the interface has lost its last address
            if matched {
                return explicit;
            }
        }
        None
    }

    /// Yields the entries for each prefix containing `ip`, longest prefix
    /// first (RFC 4632, section 5.1)
    fn matching_prefixes(&self, ip: Ipv4Addr) -> impl Iterator<Item = &[PrefixEntry]> {
        let lengths = (0..=32u8).rev();
        let used_lengths = lengths.filter(|&len| self.counts[usize::from(len)] > 0);

        used_lengths.filter_map(move |len| {
            // Only one network of each length can match, e.g. 192.0.2.0/24 for 192.0.2.7
            let network = ip.to_bits() & mask(len);
            self.prefixes.get(&(len, network)).map(Vec::as_slice)
        })
    }

    /// Adds an address to an interface or changes its prefix
    pub(crate) fn add_address(
        &mut self,
        interface: InterfaceId,
        ip: Ipv4Addr,
        prefix_len: u8,
    ) -> Result<AddressChange, Error> {
        let new = Address::new(ip, prefix_len)?;
        let addresses = &mut self.addresses[interface.0];
        if addresses.contains(&new) {
            return Ok(AddressChange::Unchanged);
        }
        addresses.try_reserve(1).map_err(|_| Error::OutOfMemory)?;
        // the address itself, and the first and the last of its network
        self.ips.try_reserve(3).map_err(|_| Error::OutOfMemory)?;
        self.owners.try_reserve(1).map_err(|_| Error::OutOfMemory)?;
        if prefix_len < 32 {
            self.reserve_prefix(interface, new.network())?; // the last, as it adds the prefix
        }

        let change = if self.is_local(ip) {
            AddressChange::InterfaceOnly
        } else {
            AddressChange::BecameLocal
        };
        self.remove_address(interface, ip); // it had another prefix
        self.addresses[interface.0].push(new);
        self.change_ip((interface, ip), |entry| entry.own = true);
        change_entry(&mut self.owners, ip, |owners| *owners += 1, |owners| *owners == 0);
        if prefix_len == 32 {
            return Ok(change); // a network with only the address itself
        }
        let network = new.network();
        let mut is_new_network = false;
        self.change_prefix(interface, network, |entry| {
            if entry.connected.is_none() {
                entry.connected = Some(ip);
                is_new_network = true;
            }
        });
        if is_new_network {
            self.change_ends(interface, network, |entry| entry.reserved_by += 1);
        }
        Ok(change)
    }

    /// Removes an address and returns whether the interface had it
    pub(crate) fn remove_address(&mut self, interface: InterfaceId, ip: Ipv4Addr) -> bool {
        let addresses = &mut self.addresses[interface.0];
        let Some(index) = addresses.iter().position(|address| address.ip == ip) else {
            return false;
        };
        let address = addresses.remove(index);
        let network = address.network();
        // the one of the network that was added first, if any is left
        let next_source = addresses
            .iter()
            .find(|other| other.network() == network)
            .map(|other| other.ip);
        self.change_ip((interface, ip), |entry| entry.own = false);
        change_entry(&mut self.owners, ip, |owners| *owners -= 1, |owners| *owners == 0);
        if address.prefix_len == 32 {
            return true;
        }
        self.change_prefix(interface, network, |entry| {
            if entry.connected == Some(ip) {
                entry.connected = next_source;
            }
        });
        if next_source.is_none() {
            self.change_ends(interface, network, |entry| entry.reserved_by -= 1);
        }
        true
    }

    /// Sets the explicit route for this prefix and returns whether it changed
    pub(crate) fn add_route(
        &mut self,
        interface: InterfaceId,
        network: Ipv4Addr,
        prefix_len: u8,
        gateway: Option<Ipv4Addr>,
    ) -> Result<bool, Error> {
        let prefix = route_prefix(network, prefix_len)?;
        let explicit = gateway.map_or(Explicit::OnLink, Explicit::Gateway);
        self.reserve_prefix(interface, prefix)?;
        let mut changed = false;
        self.change_prefix(interface, prefix, |entry| {
            changed = entry.explicit.replace(explicit) != Some(explicit);
        });
        Ok(changed)
    }

    /// Removes an explicit route and returns whether the interface had it
    pub(crate) fn remove_route(
        &mut self,
        interface: InterfaceId,
        network: Ipv4Addr,
        prefix_len: u8,
    ) -> Result<bool, Error> {
        let prefix = route_prefix(network, prefix_len)?;
        let mut removed = false;
        self.change_prefix(interface, prefix, |entry| {
            removed = entry.explicit.take().is_some();
        });
        Ok(removed)
    }

    /// Changes an entry in `ips`, removing it once it is neither own nor
    /// reserved
    fn change_ip(&mut self, key: (InterfaceId, Ipv4Addr), change: impl FnOnce(&mut IpEntry)) {
        change_entry(&mut self.ips, key, change, |entry| !entry.own && entry.reserved_by == 0);
    }

    /// Changes the entries in `ips` of the first and the last address of a
    /// network of an interface
    fn change_ends(&mut self, interface: InterfaceId, network: Prefix, change: fn(&mut IpEntry)) {
        for end in ends(network) {
            self.change_ip((interface, end), change);
        }
    }

    /// Makes room for an entry of an interface under a prefix
    ///
    /// A prefix without entries gets an empty list, which `change_prefix` fills
    /// or removes.
    fn reserve_prefix(&mut self, interface: InterfaceId, prefix: Prefix) -> Result<(), Error> {
        if let Some(entries) = self.prefixes.get_mut(&prefix) {
            if search(entries, interface).is_ok() {
                return Ok(());
            }
            return entries.try_reserve(1).map_err(|_| Error::OutOfMemory);
        }
        let mut entries = Vec::new();
        entries.try_reserve_exact(1).map_err(|_| Error::OutOfMemory)?;
        self.prefixes.try_reserve(1).map_err(|_| Error::OutOfMemory)?;
        self.prefixes.insert(prefix, entries);
        Ok(())
    }

    /// Changes the entry of an interface under a prefix, removing it once it
    /// is empty, and the prefix with its last entry
    ///
    /// Adding an entry takes the room of `reserve_prefix`.
    fn change_prefix(&mut self, interface: InterfaceId, prefix: Prefix, change: impl FnOnce(&mut PrefixEntry)) {
        let Some(entries) = self.prefixes.get_mut(&prefix) else {
            return; // nothing to change, as adding reserves the prefix
        };
        let was_empty = entries.is_empty();
        match search(entries, interface) {
            Ok(index) => {
                change(&mut entries[index]);
                if entries[index].is_empty() {
                    entries.remove(index);
                }
            }
            Err(index) => {
                let mut entry = PrefixEntry {
                    interface,
                    connected: None,
                    explicit: None,
                };
                change(&mut entry);
                if !entry.is_empty() {
                    entries.insert(index, entry);
                }
            }
        }
        let is_empty = entries.is_empty();
        if is_empty {
            self.prefixes.remove(&prefix);
        }
        let (prefix_len, _) = prefix;
        let count = &mut self.counts[usize::from(prefix_len)];
        match (was_empty, is_empty) {
            (true, false) => *count += 1,
            (false, true) => *count -= 1,
            _ => {}
        }
    }
}

impl<'a> InterfaceRoutes<'a> {
    /// Returns `true` if `ip` is one of the interface's addresses
    pub(crate) fn is_own(self, ip: Ipv4Addr) -> bool {
        let entry = self.routes.ips.get(&(self.interface, ip));
        entry.is_some_and(|entry| entry.own)
    }

    /// Returns `true` if `ip` can be the address of another host: one that
    /// packets come from and go to (RFC 1122, section 3.2.1.3), and that no
    /// interface has
    pub(crate) fn can_be_another_host(self, ip: Ipv4Addr) -> bool {
        self.routes.can_be_remote(ip) && !self.is_reserved(ip)
    }

    /// Finds this interface's most specific route to a remote host
    fn longest_match(self, ip: Ipv4Addr) -> Option<&'a PrefixEntry> {
        if !self.can_be_another_host(ip) {
            return None;
        }
        for entries in self.routes.matching_prefixes(ip) {
            // A longer prefix may belong only to other interfaces
            if let Ok(index) = search(entries, self.interface) {
                return Some(&entries[index]);
            }
        }
        None
    }

    /// Returns the interface's address to use when talking to `ip`, if `ip` can
    /// be a neighbor
    pub(crate) fn address_for(self, ip: Ipv4Addr) -> Option<Ipv4Addr> {
        match self.longest_match(ip)?.hop(self.routes)? {
            Hop::OnLink { source } => Some(source),
            Hop::Gateway(_) => None,
        }
    }

    /// Returns `true` if `ip` can be a neighbor: a host reached directly on the
    /// link
    pub(crate) fn is_neighbor(self, ip: Ipv4Addr) -> bool {
        self.address_for(ip).is_some()
    }

    /// Returns `true` if `ip` is the first or the last address of a connected
    /// network of the interface (RFC 1122, section 3.2.1.3)
    fn is_reserved(self, ip: Ipv4Addr) -> bool {
        let entry = self.routes.ips.get(&(self.interface, ip));
        entry.is_some_and(|entry| entry.reserved_by > 0)
    }
}
