//! Check the indexed ARP queues against a flat table on a virtual clock

use alloc::vec::Vec;

use super::{Confirmation, InsertError, Lookup, MacAddress, Neighbors};
use crate::{Seed, tests::cases};
use core::net::Ipv4Addr;
use core::time::Duration;

const SECOND: Duration = Duration::from_secs(1);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Usage {
    Passive,
    Active,
    Udp,
    Canceled(usize),
}

struct Entry {
    ip: Ipv4Addr,
    known: Option<(MacAddress, Duration)>,
    usage: Usage,
    due: Option<Duration>,
    attempts: u8,
    // Break ties between confirmations or requests at the same instant
    order: usize,
}

impl Entry {
    fn mac(&self) -> Option<MacAddress> {
        self.known.map(|(mac, _)| mac)
    }

    fn stale(&self, now: Duration, age: Duration) -> bool {
        self.known.is_some_and(|(_, at)| now >= at + age.max(SECOND))
    }
}

struct Model {
    entries: Vec<Entry>,
    limit: usize,
    age: Duration,
    now: Duration,
    step: usize,
}

impl Model {
    /// Rank all possible victims without using the lookup queues
    fn make_room(&mut self, outgoing: bool) -> Result<(), InsertError> {
        if self.entries.len() < self.limit {
            return Ok(());
        }
        let victim = self
            .entries
            .iter()
            .enumerate()
            .filter_map(|(index, entry)| {
                let priority = match entry.usage {
                    Usage::Canceled(at) => (0, at),
                    Usage::Udp => return None,
                    _ if entry.due.is_some() => return None,
                    _ if entry.stale(self.now, self.age) => (1, entry.order),
                    Usage::Passive if outgoing => (2, entry.order),
                    _ => return None,
                };
                Some((priority, index))
            })
            .min();
        let (_, index) = victim.ok_or(InsertError::Full)?;
        self.entries.swap_remove(index);
        Ok(())
    }

    /// Record a new use of a MAC or the start of a lookup for it
    fn find(&mut self, ip: Ipv4Addr, usage: Usage) -> Result<Option<MacAddress>, InsertError> {
        if let Some(entry) = self.entries.iter_mut().find(|e| e.ip == ip) {
            if entry.usage != Usage::Udp {
                entry.usage = usage;
            }
            if entry.due.is_none() && entry.stale(self.now, self.age) {
                entry.due = Some(self.now);
                entry.order = self.step;
            }
            return Ok(entry.mac());
        }
        self.make_room(true)?;
        self.entries.push(Entry {
            ip,
            known: None,
            usage,
            due: Some(self.now),
            attempts: 0,
            order: self.step,
        });
        Ok(None)
    }

    /// Only a request can introduce a previously unknown sender
    fn receive(&mut self, actual: &mut Neighbors, ip: Ipv4Addr, mac: MacAddress, request: bool) {
        let change = actual.confirm(self.now, ip, mac);
        if let Some(entry) = self.entries.iter_mut().find(|e| e.ip == ip) {
            if entry.known.is_some() {
                assert!(change == Confirmation::Refreshed, "step {}", self.step);
            } else {
                assert!(change == Confirmation::Resolved, "step {}", self.step);
                if entry.usage == Usage::Udp {
                    actual.pin_udp(ip);
                }
            }
            if matches!(entry.usage, Usage::Canceled(_)) {
                entry.usage = Usage::Passive;
            }
            entry.known = Some((mac, self.now));
            entry.due = None;
            entry.attempts = 0;
            entry.order = self.step;
        } else {
            assert!(change == Confirmation::Missing, "step {}", self.step);
            if request {
                let room = self.make_room(false);
                assert_eq!(actual.learn(self.now, ip, mac), room, "step {}", self.step);
                if room.is_ok() {
                    self.entries.push(Entry {
                        ip,
                        known: Some((mac, self.now)),
                        usage: Usage::Passive,
                        due: None,
                        attempts: 0,
                        order: self.step,
                    });
                }
            }
        }
    }

    /// Cancel the last user of a lookup, preserving a running rate limit
    fn drain(&mut self, ip: Ipv4Addr, echo: bool) {
        self.entries.retain_mut(|entry| {
            if entry.ip != ip {
                return true;
            }
            entry.usage = Usage::Active;
            if echo || entry.known.is_some() {
                return true;
            }
            if entry.due > Some(self.now) {
                entry.attempts = 0;
                entry.usage = Usage::Canceled(self.step);
                return true;
            }
            false
        });
    }

    /// A late wakeup only expires final attempts and unused reservations
    fn advance(&mut self, actual: &mut Neighbors, delta: Duration) {
        self.now += delta;
        let mut expired = Vec::new();
        self.entries.retain(|entry| {
            let Some(due) = entry.due else { return true };
            if due > self.now {
                return true;
            }
            if entry.attempts == 3 {
                expired.push((due, entry.order, entry.ip));
                return false;
            }
            !matches!(entry.usage, Usage::Canceled(_))
        });
        expired.sort_unstable();
        for (_, _, ip) in expired {
            assert_eq!(actual.advance_time(self.now), Some(ip), "step {}", self.step);
        }
        assert_eq!(actual.advance_time(self.now), None, "step {}", self.step);
    }

    fn ask(&mut self) -> Option<(Ipv4Addr, Option<MacAddress>)> {
        let next = self
            .entries
            .iter_mut()
            .filter(|e| e.due.is_some_and(|due| due <= self.now))
            .min_by_key(|e| (e.due, e.order))?;
        next.attempts += 1;
        next.due = Some(self.now + SECOND);
        next.order = self.step;
        Some((next.ip, next.mac()))
    }

    /// Reconfiguration discards waiting packets and keeps reconfirmations longest
    fn configure(&mut self, limit: usize, age: Duration) {
        self.limit = limit;
        self.age = age;
        self.entries.retain(|e| e.known.is_some());
        for entry in &mut self.entries {
            if entry.usage == Usage::Udp {
                entry.usage = Usage::Active;
            }
        }
        self.entries.sort_unstable_by_key(|e| {
            let rank = match e.due {
                None if e.usage == Usage::Passive => 0,
                None => 1,
                Some(at) if at > self.now => 2,
                Some(_) => 3,
            };
            (rank, e.due, e.order)
        });
        self.entries.drain(..self.entries.len().saturating_sub(limit));
    }

    /// Derive each queue from the records, including neighbors on two lists
    fn check(&self, actual: &mut Neighbors) {
        let deadline = self.entries.iter().filter_map(|e| e.due).min();
        assert_eq!(actual.next_deadline(), deadline, "step {}", self.step);
        assert_eq!(actual.table.len(), self.entries.len(), "step {}", self.step);
        for e in &self.entries {
            let neighbor = &actual.table[&e.ip];
            assert_eq!(neighbor.known, e.known, "step {}", self.step);
            let (due, attempts) = match neighbor.lookup {
                Lookup::Confirmed => (None, 0),
                Lookup::Ready { sent, at } => (Some(at), sent),
                Lookup::Waiting { sent, until } => (Some(until), sent),
            };
            assert_eq!((due, attempts), (e.due, e.attempts), "step {}", self.step);
            assert_eq!(
                neighbor.pinned_by_udp,
                e.usage == Usage::Udp && e.known.is_some(),
                "step {} for {}",
                self.step,
                e.ip
            );
            assert_eq!(
                neighbor.passive_links.is_some(),
                e.usage == Usage::Passive,
                "step {} for {}",
                self.step,
                e.ip
            );
            assert_eq!(
                neighbor.canceled_links.is_some(),
                matches!(e.usage, Usage::Canceled(_)),
                "step {} for {}",
                self.step,
                e.ip
            );
        }

        let mut ordered: Vec<_> = self.entries.iter().collect();
        ordered.sort_unstable_by_key(|e| (e.due, e.order));
        let matching = |keep: fn(&Entry) -> bool| ordered.iter().filter(move |e| keep(e)).map(|e| e.ip);
        actual
            .passive
            .assert_order(&mut actual.table, matching(|e| e.usage == Usage::Passive));
        actual
            .candidates
            .assert_order(&mut actual.table, matching(|e| e.due.is_none()));
        let pending = ordered.iter().filter(|e| e.due.is_some());
        actual.ready.assert_order(
            &mut actual.table,
            pending.clone().filter(|e| e.due <= Some(self.now)).map(|e| e.ip),
        );
        actual.waiting.assert_order(
            &mut actual.table,
            pending.filter(|e| e.due > Some(self.now)).map(|e| e.ip),
        );
        let mut canceled: Vec<_> = self
            .entries
            .iter()
            .filter_map(|e| match e.usage {
                Usage::Canceled(step) => Some((step, e.ip)),
                _ => None,
            })
            .collect();
        canceled.sort_unstable();
        actual
            .canceled
            .assert_order(&mut actual.table, canceled.into_iter().map(|(_, ip)| ip));
    }
}

#[test]
fn neighbor_queues_match_the_flat_table() {
    let mut model = Model {
        entries: Vec::new(),
        limit: 4,
        age: SECOND,
        now: Duration::ZERO,
        step: 0,
    };
    let mut actual = Neighbors::new(model.limit, model.age, Seed([3; 16]));
    for (step, [op, host, arg, mac, ..]) in cases(0xada9_1327).take(20_000).enumerate() {
        model.step = step;
        let ip = Ipv4Addr::new(192, 0, 2, 1 + host % 8);
        let mac = MacAddress([2, 0, 0, 0, host, mac]);
        match op % 32 {
            0..=9 => {
                let usage = if arg % 2 == 0 { Usage::Udp } else { Usage::Active };
                let expected = model.find(ip, usage);
                assert_eq!(actual.find(model.now, ip), expected, "step {step}");
                if usage == Usage::Udp && matches!(expected, Ok(Some(_))) {
                    actual.pin_udp(ip);
                }
            }
            10..=15 => model.receive(&mut actual, ip, mac, arg % 3 != 0),
            16..=21 => assert_eq!(actual.next_ask(model.now), model.ask(), "step {step}"),
            22..=25 => {
                let delta = [1, 999, 1000, 5000][usize::from(arg % 4)];
                model.advance(&mut actual, Duration::from_millis(delta));
            }
            26..=28 => {
                let Some(entry) = model.entries.iter().find(|e| e.ip == ip) else {
                    continue;
                };
                let echo = entry.usage == Usage::Udp && entry.known.is_none() && arg % 4 == 0;
                match entry.usage {
                    Usage::Passive | Usage::Canceled(_) => continue,
                    Usage::Udp if entry.known.is_some() => {
                        let expected = model.find(ip, Usage::Udp).unwrap();
                        assert_eq!(actual.udp_mac(model.now, ip), expected, "step {step}");
                    }
                    _ => {}
                }
                model.drain(ip, echo);
                actual.udp_drained(ip, echo);
            }
            29 => {
                let keep = |ip: Ipv4Addr| ip.octets()[3] & 3 != arg & 3;
                actual.retain(|ip, _| keep(ip));
                model.entries.retain(|e| keep(e.ip));
            }
            30 => {
                let limit = usize::from(host % 9);
                let age = Duration::from_secs(u64::from(arg % 4));
                actual.configure(limit, age);
                for e in &model.entries {
                    if e.usage == Usage::Udp {
                        actual.udp_drained(e.ip, false);
                    }
                }
                model.configure(limit, age);
            }
            _ => {
                actual.forget(ip);
                model.entries.retain(|e| e.ip != ip);
            }
        }
        model.check(&mut actual);
    }
}
