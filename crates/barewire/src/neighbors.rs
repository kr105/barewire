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

/// The neighbors that an interface knows, and the ones it asks for
pub(crate) struct Neighbors {
    table: Table,
    /// All the neighbors: first the ones that were never confirmed, and then
    /// the others, the one confirmed the longest ago first
    by_age: List,
    /// The neighbors to ask for, the next one first
    asks: List,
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
    /// Its links in `by_age`
    age_links: Option<Links>,
    /// Its links in `asks`, where it is while its `asked` is `Some`
    ask_links: Option<Links>,
}

impl Neighbors {
    /// Creates a table without neighbors, in which `max` fit
    pub(crate) const fn new(max: usize, confirm_after: Duration, seed: Seed) -> Self {
        Self {
            table: HashMap::with_hasher(seed),
            by_age: List::new(|neighbor| &mut neighbor.age_links),
            asks: List::new(|neighbor| &mut neighbor.ask_links),
            max,
            confirm_after,
        }
    }

    /// Changes the configuration, and forgets the neighbors that no longer fit
    pub(crate) fn configure(&mut self, max: usize, confirm_after: Duration) {
        self.max = max;
        self.confirm_after = confirm_after;
        while self.table.len() > max {
            self.forget_oldest();
        }
    }

    /// Returns the MAC address of a neighbor, if it is known
    ///
    /// If it is unknown, or its MAC address is due to be confirmed, asks for it
    /// with ARP.
    pub(crate) fn find(&mut self, now: Duration, ip: Ipv4Addr) -> Option<MacAddress> {
        let Some(neighbor) = self.table.get(&ip) else {
            if self.can_ask_for_another(now) && self.insert(ip, None) {
                self.ask(now, ip);
            }
            return None;
        };
        let (mac, _) = neighbor.known?;
        if self.is_old(neighbor, now) && neighbor.asked.is_none() {
            self.ask(now, ip);
        }
        Some(mac)
    }

    /// Marks a neighbor as confirmed now, with the MAC address it sent
    ///
    /// Returns `false` if the neighbor is not in the table.
    pub(crate) fn confirm(&mut self, now: Duration, ip: Ipv4Addr, mac: MacAddress) -> bool {
        let Some(neighbor) = self.table.get_mut(&ip) else {
            return false;
        };
        neighbor.known = Some((mac, now));
        neighbor.asked = None;
        self.asks.remove(&mut self.table, ip);
        self.by_age.put_last(&mut self.table, ip);
        true
    }

    /// Adds a neighbor that is not in the table, if there is room
    ///
    /// With the table full, only a neighbor that was never confirmed, or one
    /// that has to be confirmed again, makes room. Otherwise, a flood of ARP
    /// requests could push active neighbors out.
    pub(crate) fn add(&mut self, now: Duration, ip: Ipv4Addr, mac: MacAddress) {
        if self.can_add_another(now) {
            self.insert(ip, Some((mac, now)));
        }
    }

    /// Forgets a neighbor
    pub(crate) fn forget(&mut self, ip: Ipv4Addr) {
        self.asks.remove(&mut self.table, ip);
        self.by_age.remove(&mut self.table, ip);
        self.table.remove(&ip);
    }

    /// Returns the next neighbor to ask for now, and its MAC address if it is
    /// known
    pub(crate) fn next_ask(&mut self, now: Duration) -> Option<(Ipv4Addr, Option<MacAddress>)> {
        loop {
            let ip = self.asks.first?;
            let neighbor = self.table.get_mut(&ip)?;
            let (times, at) = neighbor.asked?;
            if now < at {
                return None;
            }
            if times < MAX_ASKS {
                neighbor.asked = Some((times + 1, now.saturating_add(ASK_INTERVAL)));
                let mac = neighbor.known.map(|(mac, _)| mac);
                self.asks.put_last(&mut self.table, ip); // all the others are due before
                return Some((ip, mac));
            }
            self.forget(ip);
        }
    }

    /// Returns when the next neighbor has to be asked for
    pub(crate) fn next_deadline(&self) -> Option<Duration> {
        let neighbor = self.table.get(&self.asks.first?)?;
        neighbor.asked.map(|(_, at)| at)
    }

    /// Returns `true` if there is room to ask for a neighbor not in the table
    ///
    /// With the table full, only a neighbor that has to be confirmed again
    /// makes room. Otherwise, the ones in use would push each other out,
    /// flooding with ARP (RFC 1122, section 2.3.2.1).
    fn can_ask_for_another(&self, now: Duration) -> bool {
        self.table.len() < self.max || self.oldest().is_some_and(|oldest| self.is_old(oldest, now))
    }

    /// Returns `true` if there is room to add a confirmed neighbor not in the
    /// table
    fn can_add_another(&self, now: Duration) -> bool {
        self.table.len() < self.max
            || self
                .oldest()
                .is_some_and(|oldest| oldest.known.is_none() || self.is_old(oldest, now))
    }

    /// Returns the first neighbor in `by_age`, the one to forget first
    fn oldest(&self) -> Option<&Neighbor> {
        self.table.get(&self.by_age.first?)
    }

    /// Returns `true` if a neighbor is known, but has to be confirmed again
    fn is_old(&self, neighbor: &Neighbor, now: Duration) -> bool {
        let confirm_after = self.confirm_after.max(ASK_INTERVAL); // not to ask more often
        neighbor
            .known
            .is_some_and(|(_, at)| now.saturating_sub(at) >= confirm_after)
    }

    /// Asks for a neighbor in the table, starting now
    fn ask(&mut self, now: Duration, ip: Ipv4Addr) {
        if let Some(neighbor) = self.table.get_mut(&ip) {
            neighbor.asked = Some((0, now));
            self.asks.put_first(&mut self.table, ip);
        }
    }

    /// Inserts a neighbor in the table, forgetting another if it is full
    ///
    /// Returns `false` if it does not fit, or there is not enough memory.
    fn insert(&mut self, ip: Ipv4Addr, known: Option<(MacAddress, Duration)>) -> bool {
        if self.max == 0 || self.table.try_reserve(1).is_err() {
            return false;
        }
        if self.table.len() >= self.max {
            self.forget_oldest();
        }
        let neighbor = Neighbor {
            known,
            asked: None,
            age_links: None,
            ask_links: None,
        };
        self.table.insert(ip, neighbor);
        if known.is_some() {
            self.by_age.put_last(&mut self.table, ip);
        } else {
            self.by_age.put_first(&mut self.table, ip);
        }
        true
    }

    /// Forgets the oldest neighbor
    fn forget_oldest(&mut self) {
        if let Some(ip) = self.by_age.first {
            self.forget(ip);
        }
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
    /// Returns the links of a neighbor in this list, or `None` if it is not here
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

    /// Puts a neighbor first, wherever it was
    fn put_first(&mut self, table: &mut Table, ip: Ipv4Addr) {
        self.remove(table, ip);
        self.join(table, Some(ip), self.first);
        self.join(table, None, Some(ip));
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
