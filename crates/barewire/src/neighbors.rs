//! The neighbors of an interface: the hosts it reaches without a router

use core::net::Ipv4Addr;
use core::time::Duration;

use barewire_packet::MacAddress;
use hashbrown::HashMap;

use crate::Seed;

/// How long a neighbor has to answer before it is asked for again
///
/// RFC 1122, section 2.3.2.1, recommends asking once per second at most.
const ASK_INTERVAL: Duration = Duration::from_secs(1);

/// How many times a neighbor is asked for before giving up
///
/// RFC 1122, section 2.3.2.1, says "typically" 2 to confirm a neighbor. Linux
/// asks 3 times, whether it knew the neighbor or not.
const MAX_ASKS: u8 = 3;

/// Why a neighbor could not be added to the table
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InsertError {
    Full,
    OutOfMemory,
}

/// The neighbors that an interface knows, and the ones it asks for
pub(crate) struct Neighbors {
    table: Table,
    /// The neighbors that were never confirmed, oldest first
    unconfirmed: List,
    /// The confirmed neighbors learned from an ARP request and not used yet,
    /// oldest first
    passive: List,
    /// Confirmed neighbors with no pending request, oldest confirmation first
    candidates: List,
    /// First requests, in the order the stack needed them
    asks: List,
    /// Retries and expirations, in the order the last requests went out
    retries: List,
    /// How many neighbors fit the table
    max: usize,
    /// How long a neighbor is used without confirming it again
    confirm_after: Duration,
}

type Table = HashMap<Ipv4Addr, Neighbor, Seed>;

/// A neighbor: one that is known, one that is asked for, or both, while it is
/// confirmed
struct Neighbor {
    /// Its MAC address, and when it was last confirmed
    known: Option<(MacAddress, Duration)>,
    /// How many times it was asked for without an answer, and when to ask
    /// again, or `None` if it is not being asked for
    asked: Option<(u8, Duration)>,
    /// Its links in `unconfirmed`, where it is until it is confirmed
    unconfirmed_links: Option<Links>,
    /// Its links in `passive`, where it stays until the stack uses it
    passive_links: Option<Links>,
    /// Its links in exactly one of `candidates`, `asks` and `retries`
    queue_links: Option<Links>,
}

impl Neighbor {
    /// Returns the next neighbor in the same queue, if any
    fn next_in_queue(&self) -> Option<Ipv4Addr> {
        self.queue_links.as_ref()?.next
    }
}

impl Neighbors {
    /// Creates a table without neighbors, in which `max` fit
    pub(crate) const fn new(max: usize, confirm_after: Duration, seed: Seed) -> Self {
        Self {
            table: HashMap::with_hasher(seed),
            unconfirmed: List::new(|neighbor| &mut neighbor.unconfirmed_links),
            passive: List::new(|neighbor| &mut neighbor.passive_links),
            candidates: List::new(|neighbor| &mut neighbor.queue_links),
            asks: List::new(|neighbor| &mut neighbor.queue_links),
            retries: List::new(|neighbor| &mut neighbor.queue_links),
            max,
            confirm_after,
        }
    }

    /// Changes the configuration, and forgets the neighbors that no longer fit
    pub(crate) fn configure(&mut self, max: usize, confirm_after: Duration) {
        self.max = max;
        self.confirm_after = confirm_after;
        while self.table.len() > max {
            // the ones being reconfirmed go last
            let lists = [
                &self.unconfirmed,
                &self.passive,
                &self.candidates,
                &self.retries,
                &self.asks,
            ];
            let Some(ip) = lists.iter().find_map(|list| list.first) else {
                break;
            };
            self.forget(ip);
        }
    }

    /// Returns the MAC address, or `Ok(None)` while ARP resolution is pending
    ///
    /// A known MAC stays usable during reconfirmation. An error means the
    /// table could not start a lookup for a new neighbor
    pub(crate) fn find(&mut self, now: Duration, ip: Ipv4Addr) -> Result<Option<MacAddress>, InsertError> {
        let Some(neighbor) = self.table.get(&ip) else {
            self.insert(now, ip, None)?;
            return Ok(None);
        };
        let Some((mac, at)) = neighbor.known else {
            return Ok(None);
        };
        let should_ask = self.is_old(at, now) && neighbor.asked.is_none();
        self.passive.remove(&mut self.table, ip); // now in use
        if should_ask {
            self.ask(now, ip);
        }
        Ok(Some(mac))
    }

    /// Marks a neighbor as confirmed now, with the MAC address it sent
    ///
    /// Returns `false` if the neighbor is not in the table.
    pub(crate) fn confirm(&mut self, now: Duration, ip: Ipv4Addr, mac: MacAddress) -> bool {
        let Some(neighbor) = self.table.get_mut(&ip) else {
            return false;
        };
        let is_passive = neighbor.passive_links.is_some();
        neighbor.known = Some((mac, now));
        self.remove_from_queue(ip);
        self.unconfirmed.remove(&mut self.table, ip);
        if is_passive {
            self.passive.put_last(&mut self.table, ip);
        }
        self.candidates.put_last(&mut self.table, ip);
        true
    }

    /// Learns a new neighbor from an ARP request
    ///
    /// With the table full, only an old neighbor with no pending request
    /// makes room. This keeps a flood of ARP requests from pushing out
    /// active neighbors or interrupting a lookup
    pub(crate) fn learn(&mut self, now: Duration, ip: Ipv4Addr, mac: MacAddress) -> Result<(), InsertError> {
        self.insert(now, ip, Some(mac))
    }

    /// Forgets a neighbor
    pub(crate) fn forget(&mut self, ip: Ipv4Addr) {
        self.unconfirmed.remove(&mut self.table, ip);
        self.passive.remove(&mut self.table, ip);
        self.remove_from_queue(ip);
        self.table.remove(&ip);
    }

    /// Forgets every neighbor for which `keep` returns `false`
    pub(crate) fn retain(&mut self, mut keep: impl FnMut(Ipv4Addr) -> bool) {
        // Every neighbor is in exactly one of these queues
        for first in [self.candidates.first, self.asks.first, self.retries.first] {
            let mut next = first;
            while let Some(ip) = next {
                next = self.table.get(&ip).and_then(Neighbor::next_in_queue);
                if !keep(ip) {
                    self.forget(ip);
                }
            }
        }
    }

    /// Returns the next neighbor to ask for now, and its MAC address if it is
    /// known
    pub(crate) fn next_ask(&mut self, now: Duration) -> Option<(Ipv4Addr, Option<MacAddress>)> {
        loop {
            let (ip, at) = self.first_ask()?;
            if now < at {
                return None;
            }
            let neighbor = self.table.get_mut(&ip)?;
            let (times, _) = neighbor.asked?;
            if times < MAX_ASKS {
                neighbor.asked = Some((times + 1, now.saturating_add(ASK_INTERVAL)));
                let mac = neighbor.known.map(|(mac, _)| mac);
                if times == 0 {
                    self.asks.remove(&mut self.table, ip);
                }
                self.retries.put_last(&mut self.table, ip);
                return Some((ip, mac));
            }
            self.forget(ip);
        }
    }

    /// Returns when the next neighbor has to be asked for
    pub(crate) fn next_deadline(&self) -> Option<Duration> {
        self.first_ask().map(|(_, at)| at)
    }

    /// Both lists are in deadline order: time advances and every retry waits
    /// the same interval. A new lookup cannot jump ahead of an overdue retry
    fn first_ask(&self) -> Option<(Ipv4Addr, Duration)> {
        [self.retries.first, self.asks.first]
            .into_iter()
            .flatten()
            .filter_map(|ip| {
                let (_, at) = self.table.get(&ip)?.asked?;
                Some((ip, at))
            })
            .min_by_key(|&(_, at)| at)
    }

    /// Returns the first candidate if its confirmation is old enough to replace it
    fn old_neighbor(&self, now: Duration) -> Option<Ipv4Addr> {
        let ip = self.candidates.first?;
        let (_, at) = self.table.get(&ip)?.known?;
        if self.is_old(at, now) { Some(ip) } else { None }
    }

    /// Returns `true` if a confirmation at `at` has to be confirmed again
    fn is_old(&self, at: Duration, now: Duration) -> bool {
        let confirm_after = self.confirm_after.max(ASK_INTERVAL); // not to ask more often
        now.saturating_sub(at) >= confirm_after
    }

    /// Asks for a neighbor in the table, starting now
    fn ask(&mut self, now: Duration, ip: Ipv4Addr) {
        if let Some(neighbor) = self.table.get_mut(&ip) {
            neighbor.asked = Some((0, now));
            self.candidates.remove(&mut self.table, ip);
            self.asks.put_last(&mut self.table, ip);
        }
    }

    /// The three queues share links, so unlink only from the one that holds `ip`
    fn remove_from_queue(&mut self, ip: Ipv4Addr) {
        let Some(neighbor) = self.table.get_mut(&ip) else {
            return;
        };
        let queue = match neighbor.asked.take() {
            None => &mut self.candidates,
            Some((0, _)) => &mut self.asks,
            Some(_) => &mut self.retries,
        };
        queue.remove(&mut self.table, ip);
    }

    /// Inserts a neighbor and starts a lookup if its MAC is unknown
    ///
    /// An old neighbor with no pending request can make room. A lookup can
    /// also replace a passive neighbor. Keeping fresh neighbors in use avoids
    /// repeated ARP requests (RFC 1122, section 2.3.2.1)
    ///
    /// A failed insertion leaves all entries intact
    fn insert(&mut self, now: Duration, ip: Ipv4Addr, mac: Option<MacAddress>) -> Result<(), InsertError> {
        let full = self.table.len() >= self.max;
        let to_forget = if !full {
            None
        } else if mac.is_some() {
            self.old_neighbor(now)
        } else {
            self.old_neighbor(now).or(self.passive.first)
        };
        if full && to_forget.is_none() {
            return Err(InsertError::Full);
        }
        self.table.try_reserve(1).map_err(|_| InsertError::OutOfMemory)?;
        if let Some(other) = to_forget {
            self.forget(other);
        }
        let neighbor = Neighbor {
            known: mac.map(|mac| (mac, now)),
            asked: None,
            unconfirmed_links: None,
            passive_links: None,
            queue_links: None,
        };
        self.table.insert(ip, neighbor);
        if mac.is_some() {
            self.passive.put_last(&mut self.table, ip);
            self.candidates.put_last(&mut self.table, ip);
        } else {
            self.unconfirmed.put_last(&mut self.table, ip);
            self.ask(now, ip);
        }
        Ok(())
    }
}

/// A doubly linked list of neighbors in the table
///
/// Each neighbor knows the one before it and the one after it in the list. So
/// adding or removing one touches only those two, and the list takes no memory
/// of its own.
struct List {
    first: Option<Ipv4Addr>,
    last: Option<Ipv4Addr>,
    /// Selects the neighbor's links used by this list
    links: fn(&mut Neighbor) -> &mut Option<Links>,
}

/// The neighbors before and after another in a list
#[derive(Default)]
struct Links {
    previous: Option<Ipv4Addr>,
    next: Option<Ipv4Addr>,
}

impl List {
    /// Creates an empty list
    const fn new(links: fn(&mut Neighbor) -> &mut Option<Links>) -> Self {
        Self {
            first: None,
            last: None,
            links,
        }
    }

    /// Puts a neighbor last, wherever it was
    fn put_last(&mut self, table: &mut Table, ip: Ipv4Addr) {
        self.remove(table, ip);
        self.join(table, self.last, Some(ip));
        self.join(table, Some(ip), None);
    }

    /// Removes a neighbor, if it is in the list
    fn remove(&mut self, table: &mut Table, ip: Ipv4Addr) {
        let neighbor = table.get_mut(&ip);
        let links = neighbor.and_then(|neighbor| (self.links)(neighbor).take());
        if let Some(Links { previous, next }) = links {
            self.join(table, previous, next);
        }
    }

    /// Puts `next` right after `previous`
    ///
    /// If `previous` is `None`, `next` becomes the first of the list. If `next`
    /// is `None`, `previous` becomes the last.
    fn join(&mut self, table: &mut Table, previous: Option<Ipv4Addr>, next: Option<Ipv4Addr>) {
        match previous.and_then(|ip| table.get_mut(&ip)) {
            Some(neighbor) => (self.links)(neighbor).get_or_insert_default().next = next,
            None => self.first = next,
        }
        match next.and_then(|ip| table.get_mut(&ip)) {
            Some(neighbor) => (self.links)(neighbor).get_or_insert_default().previous = previous,
            None => self.last = previous,
        }
    }
}
