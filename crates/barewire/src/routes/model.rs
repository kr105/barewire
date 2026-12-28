//! Compare the routing indexes with a list of address ranges in insertion order

use alloc::vec::Vec;
use core::net::Ipv4Addr;
use core::ops::RangeInclusive;

use super::{AddressChange, InterfaceId, Ipv4Route, Routes};
use crate::{Error, Seed, tests::cases};

const LINKS: usize = 3;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Path {
    Connected(Ipv4Addr),
    OnLink,
    Gateway(Ipv4Addr),
}

struct Rule {
    link: InterfaceId,
    range: RangeInclusive<u32>,
    path: Path,
}

impl Rule {
    fn width(&self) -> u32 {
        self.range.end() - self.range.start()
    }

    fn address(&self) -> Option<Ipv4Addr> {
        match self.path {
            Path::Connected(ip) => Some(ip),
            _ => None,
        }
    }

    fn reserves(&self, ip: Ipv4Addr) -> bool {
        self.address().is_some()
            && self.width() > 1
            && (ip.to_bits() == *self.range.start() || ip.to_bits() == *self.range.end())
    }
}

/// Division into equal-sized blocks also handles the single block of 2^32 addresses
fn block(ip: Ipv4Addr, len: u8) -> RangeInclusive<u32> {
    let size = 1_u64 << (32 - len);
    let start = u64::from(ip.to_bits()) / size * size;
    u32::try_from(start).unwrap()..=u32::try_from(start + size - 1).unwrap()
}

#[derive(Default)]
struct Model {
    rules: Vec<Rule>,
}

impl Model {
    fn owns(&self, link: InterfaceId, ip: Ipv4Addr) -> bool {
        self.rules.iter().any(|r| r.link == link && r.address() == Some(ip))
    }

    fn local(&self, ip: Ipv4Addr) -> bool {
        self.rules.iter().any(|r| r.address() == Some(ip))
    }

    fn remote(&self, ip: Ipv4Addr) -> bool {
        !matches!(ip.octets()[0], 0 | 127 | 224..=239) && ip != Ipv4Addr::BROADCAST && !self.local(ip)
    }

    fn reserved(&self, link: InterfaceId, ip: Ipv4Addr) -> bool {
        self.rules.iter().any(|r| r.link == link && r.reserves(ip))
    }

    fn add_address(&mut self, link: InterfaceId, ip: Ipv4Addr, len: u8) -> Result<AddressChange, Error> {
        if len == 0 {
            return Err(Error::InvalidPrefix);
        }
        let rule = Rule {
            link,
            range: block(ip, len),
            path: Path::Connected(ip),
        };
        if rule.reserves(ip) {
            return Err(Error::InvalidAddress);
        }
        let change = if self.local(ip) {
            AddressChange::InterfaceOnly
        } else {
            AddressChange::BecameLocal
        };
        if let Some(i) = self.rules.iter().position(|r| r.link == link && r.path == rule.path) {
            if self.rules[i].range == rule.range {
                return Ok(AddressChange::Unchanged);
            }
            self.rules.remove(i);
        }
        self.rules.push(rule);
        Ok(change)
    }

    fn remove_address(&mut self, link: InterfaceId, ip: Ipv4Addr) -> bool {
        let before = self.rules.len();
        self.rules.retain(|r| r.link != link || r.address() != Some(ip));
        self.rules.len() != before
    }

    /// An explicit route can coexist with any number of addresses in the same block
    fn set_route(&mut self, link: InterfaceId, range: RangeInclusive<u32>, path: Option<Path>) -> bool {
        let old = self
            .rules
            .iter()
            .position(|r| r.link == link && r.range == range && r.address().is_none());
        let previous = old.map(|i| self.rules.remove(i).path);
        if let Some(path) = path {
            self.rules.push(Rule { link, range, path });
        }
        previous != path
    }

    /// An explicit on-link route takes the first address still on that interface
    fn direct_source(&self, rule: &Rule) -> Option<Ipv4Addr> {
        match rule.path {
            Path::Connected(ip) => Some(ip),
            Path::OnLink => self
                .rules
                .iter()
                .filter(|r| r.link == rule.link)
                .find_map(Rule::address),
            Path::Gateway(_) => None,
        }
    }

    /// A gateway must win its own lookup on the same link without another gateway
    fn neighbor_source(&self, link: InterfaceId, ip: Ipv4Addr) -> Option<Ipv4Addr> {
        if !self.remote(ip) || self.reserved(link, ip) {
            return None;
        }
        let best = self
            .rules
            .iter()
            .filter(|r| r.link == link && r.range.contains(&ip.to_bits()))
            .min_by_key(|r| (r.width(), r.address().is_none()))?;
        self.direct_source(best)
    }

    fn lookup(&self, source: Ipv4Addr, dst: Ipv4Addr, only: Option<InterfaceId>) -> Option<Ipv4Route> {
        if !self.remote(dst) {
            return None;
        }
        let eligible: [bool; LINKS] = core::array::from_fn(|i| {
            let link = InterfaceId(i);
            only.is_none_or(|id| id == link) && (source.is_unspecified() || self.owns(link, source))
        });
        let matches = self
            .rules
            .iter()
            .filter(|r| eligible[r.link.0] && r.range.contains(&dst.to_bits()));
        // Choose the winning block before testing reachability, so a broken
        // gateway cannot silently turn a more specific route into a default
        let width = matches.clone().map(Rule::width).min()?;
        matches
            .filter(|r| r.width() == width && !self.reserved(r.link, dst))
            .filter_map(|rule| {
                let (default, next_hop) = match rule.path {
                    Path::Gateway(ip) => (self.neighbor_source(rule.link, ip)?, ip),
                    _ => (self.direct_source(rule)?, dst),
                };
                let route = Ipv4Route {
                    interface: rule.link,
                    source: if source.is_unspecified() { default } else { source },
                    next_hop,
                };
                Some(((rule.address().is_none(), rule.link.0), route))
            })
            .min_by_key(|(priority, _)| *priority)
            .map(|(_, route)| route)
    }
}

// A small set of overlapping networks makes changes of owner and prefix frequent
fn host(n: u8) -> Ipv4Addr {
    Ipv4Addr::new(10, 77, n % 2, [0, 1, 2, 5, 6, 255][usize::from(n / 2 % 6)])
}

fn destination(n: u8) -> Ipv4Addr {
    let last = [0, 1, 2, 3, 7, 8, 254, 255][usize::from(n / 4 % 8)];
    Ipv4Addr::new(10, 77, n % 3, last)
}

fn prefix(n: u8) -> u8 {
    if n % 2 == 0 {
        n / 2 % 33
    } else {
        [0, 16, 23, 24, 29, 30, 31, 32][usize::from(n / 2 % 8)]
    }
}

#[test]
fn routing_decisions_match_the_range_scan() {
    let mut actual = Routes::new(Seed([5; 16]));
    let mut model = Model::default();
    for _ in 0..LINKS {
        actual.add_interface().unwrap();
    }
    for (step, [op, link, address, mask, via, target, origin, query]) in cases(0x53ab_2601).take(4096).enumerate() {
        let link = InterfaceId(usize::from(link) % LINKS);
        let ip = host(address);
        let len = prefix(mask);
        match op % 6 {
            0 | 1 => {
                let expected = model.add_address(link, ip, len);
                assert!(actual.add_address(link, ip, len) == expected, "step {step}");
            }
            2 | 3 => assert_eq!(
                actual.remove_address(link, ip),
                model.remove_address(link, ip),
                "step {step}"
            ),
            action => {
                let range = block(destination(address), len);
                let network = Ipv4Addr::from_bits(*range.start());
                let gateway = (via % 3 != 0).then(|| destination(via / 3));
                let (result, changed) = if action == 4 {
                    let path = gateway.map_or(Path::OnLink, Path::Gateway);
                    (
                        actual.add_route(link, network, len, gateway),
                        model.set_route(link, range, Some(path)),
                    )
                } else {
                    (
                        actual.remove_route(link, network, len),
                        model.set_route(link, range, None),
                    )
                };
                assert_eq!(result, Ok(changed), "step {step}");
            }
        }

        let dst = match target {
            0 => Ipv4Addr::UNSPECIFIED,
            1 => Ipv4Addr::LOCALHOST,
            2 => Ipv4Addr::BROADCAST,
            3 => Ipv4Addr::new(224, 0, 0, 1),
            4..=31 => Ipv4Addr::new(target, 1, 2, 3),
            _ => destination(target),
        };
        let id = InterfaceId(usize::from(query) % LINKS);
        let view = actual.of(id);
        assert_eq!(actual.is_local(ip), model.local(ip), "step {step}");
        assert_eq!(actual.of(link).is_own(ip), model.owns(link, ip), "step {step}");
        assert_eq!(actual.can_be_remote(dst), model.remote(dst), "step {step}");
        assert_eq!(view.is_reserved(dst), model.reserved(id, dst), "step {step}");
        assert_eq!(view.address_for(dst), model.neighbor_source(id, dst), "step {step}");
        let bound = host(origin);
        for (src, only) in [
            (Ipv4Addr::UNSPECIFIED, None),
            (Ipv4Addr::UNSPECIFIED, Some(id)),
            (bound, None),
            (bound, Some(id)),
        ] {
            assert_eq!(
                actual.lookup(src, dst, only),
                model.lookup(src, dst, only),
                "step {step}: {src} to {dst} on {only:?}"
            );
        }
    }
}
