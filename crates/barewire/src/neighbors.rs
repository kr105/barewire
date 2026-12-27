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

/// What changed when an ARP packet confirmed its sender
#[derive(PartialEq, Eq)]
pub(crate) enum Confirmation {
    Missing,
    Resolved,
    Refreshed,
}

/// The neighbors that an interface knows, and the ones it asks for
pub(crate) struct Neighbors {
    table: Table,
    /// Canceled lookups still inside the ARP rate limit, reusable first
    canceled: List,
    /// Confirmed neighbors with no traffic using them yet, oldest first
    passive: List,
    /// Confirmed neighbors with no pending request, oldest confirmation first
    candidates: List,
    /// Requests ready to send, oldest deadline first
    ready: List,
    /// Outstanding requests in send order, all with the same timeout
    waiting: List,
    /// Neighbors with a usable MAC and queued UDP sends
    udp_ready: List,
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
    /// A known neighbor can also be waiting for reconfirmation
    lookup: Lookup,
    /// Links in `canceled` until the request interval ends or another
    /// neighbor needs the space
    canceled_links: Option<Links>,
    /// Its links in `passive`, where it stays until the stack uses it
    passive_links: Option<Links>,
    /// Its links in the queue selected by `lookup`
    queue_links: Option<Links>,
    /// Independent of ARP retries because a MAC stays usable during reconfirmation
    udp_links: Option<Links>,
}

/// Which queue holds a neighbor and how many requests have gone out
#[derive(Clone, Copy)]
enum Lookup {
    Confirmed,
    Ready { sent: u8, at: Duration },
    Waiting { sent: u8, until: Duration },
}

impl Neighbors {
    /// Creates a table without neighbors, in which `max` fit
    pub(crate) const fn new(max: usize, confirm_after: Duration, seed: Seed) -> Self {
        Self {
            table: HashMap::with_hasher(seed),
            canceled: List::new(|neighbor| &mut neighbor.canceled_links),
            passive: List::new(|neighbor| &mut neighbor.passive_links),
            candidates: List::new(|neighbor| &mut neighbor.queue_links),
            ready: List::new(|neighbor| &mut neighbor.queue_links),
            waiting: List::new(|neighbor| &mut neighbor.queue_links),
            udp_ready: List::new(|neighbor| &mut neighbor.udp_links),
            max,
            confirm_after,
        }
    }

    /// Cancels lookups for the discarded packets and keeps as many
    /// confirmed neighbors as the new configuration allows
    pub(crate) fn configure(&mut self, max: usize, confirm_after: Duration) {
        self.max = max;
        self.confirm_after = confirm_after;
        self.retain(|_, known| known);
        while self.table.len() > max {
            // The ones being reconfirmed go last
            let lists = [&self.passive, &self.candidates, &self.waiting, &self.ready];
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
            self.canceled.remove(&mut self.table, ip);
            return Ok(None);
        };
        self.passive.remove(&mut self.table, ip); // now in use
        self.reconfirm_if_old(now, ip, at);
        Ok(Some(mac))
    }

    /// Starts a single reconfirmation even if several packets use an old MAC
    fn reconfirm_if_old(&mut self, now: Duration, ip: Ipv4Addr, at: Duration) {
        if self.is_old(at, now) && matches!(self.table[&ip].lookup, Lookup::Confirmed) {
            self.move_to(ip, Lookup::Ready { sent: 0, at: now });
        }
    }

    /// Gives a resolved hop a turn without delaying sends already waiting there
    pub(crate) fn schedule_udp(&mut self, ip: Ipv4Addr) {
        if self.table[&ip].udp_links.is_none() {
            self.udp_ready.put_last(&mut self.table, ip);
        }
    }

    /// Removes a drained hop and reports whether it was ready to transmit
    pub(crate) fn unschedule_udp(&mut self, ip: Ipv4Addr) -> bool {
        self.udp_ready.remove(&mut self.table, ip)
    }

    pub(crate) fn has_ready_udp(&self) -> bool {
        self.udp_ready.first.is_some()
    }

    /// Selects the next hop in turn and checks its MAC at transmission time
    pub(crate) fn next_udp(&mut self, now: Duration) -> Option<(Ipv4Addr, MacAddress)> {
        let ip = self.udp_ready.first?;
        let (mac, at) = self.table.get(&ip)?.known?;
        self.reconfirm_if_old(now, ip, at);
        if self.udp_ready.last != Some(ip) {
            self.udp_ready.put_last(&mut self.table, ip);
        }
        Some((ip, mac))
    }

    /// Updates a neighbor's MAC and reports whether packets can now leave
    pub(crate) fn confirm(&mut self, now: Duration, ip: Ipv4Addr, mac: MacAddress) -> Confirmation {
        let Some(neighbor) = self.table.get_mut(&ip) else {
            return Confirmation::Missing;
        };
        let is_passive = neighbor.passive_links.is_some() || neighbor.canceled_links.is_some();
        let change = match neighbor.known.replace((mac, now)) {
            None => Confirmation::Resolved,
            Some(_) => Confirmation::Refreshed,
        };
        self.canceled.remove(&mut self.table, ip);
        self.move_to(ip, Lookup::Confirmed);
        if is_passive {
            self.passive.put_last(&mut self.table, ip);
        }
        change
    }

    /// Learns a new neighbor from an ARP request
    ///
    /// A canceled lookup or an old neighbor with no pending request
    /// can make room. This keeps ARP requests from pushing out active
    /// neighbors or interrupting a lookup
    pub(crate) fn learn(&mut self, now: Duration, ip: Ipv4Addr, mac: MacAddress) -> Result<(), InsertError> {
        self.insert(now, ip, Some(mac))
    }

    /// Stops an unused lookup without losing a known MAC or its reconfirmation
    pub(crate) fn cancel_lookup(&mut self, ip: Ipv4Addr) {
        let Some(neighbor) = self.table.get_mut(&ip) else {
            return;
        };
        if neighbor.known.is_some() {
            return;
        }
        if let Lookup::Waiting { sent, .. } = &mut neighbor.lookup {
            // A new send gets fresh attempts but still respects the last
            // request's interval (RFC 1122, section 2.3.2.1)
            *sent = 0;
            self.canceled.put_last(&mut self.table, ip);
        } else {
            self.forget(ip);
        }
    }

    /// Forgets a neighbor
    pub(crate) fn forget(&mut self, ip: Ipv4Addr) {
        self.canceled.remove(&mut self.table, ip);
        self.passive.remove(&mut self.table, ip);
        self.udp_ready.remove(&mut self.table, ip);
        self.remove_from_queue(ip);
        self.table.remove(&ip);
    }

    /// Keeps neighbors selected by address and whether their MAC is known
    pub(crate) fn retain(&mut self, mut keep: impl FnMut(Ipv4Addr, bool) -> bool) {
        for first in [self.candidates.first, self.ready.first, self.waiting.first] {
            let mut next = first;
            while let Some(ip) = next {
                let neighbor = &self.table[&ip];
                next = neighbor.queue_links.as_ref().and_then(|links| links.next);
                if !keep(ip, neighbor.known.is_some()) {
                    self.forget(ip);
                }
            }
        }
    }

    /// Moves due retries to the ready queue and returns one expired lookup
    /// at a time so its packets can be released before accepting new ones
    pub(crate) fn advance_time(&mut self, now: Duration) -> Option<Ipv4Addr> {
        loop {
            let ip = self.waiting.first?;
            let neighbor = self.table.get(&ip)?;
            let Lookup::Waiting { sent, until } = neighbor.lookup else {
                return None;
            };
            if now < until {
                return None;
            }
            if neighbor.canceled_links.is_some() {
                self.forget(ip);
            } else if sent == MAX_ASKS {
                self.forget(ip);
                return Some(ip);
            } else {
                self.move_to(ip, Lookup::Ready { sent, at: until });
            }
        }
    }

    /// Starts the response interval for the oldest ready request
    pub(crate) fn next_ask(&mut self, now: Duration) -> Option<(Ipv4Addr, Option<MacAddress>)> {
        let ip = self.ready.first?;
        let neighbor = self.table.get(&ip)?;
        let Lookup::Ready { sent, .. } = neighbor.lookup else {
            return None;
        };
        let mac = neighbor.known.map(|(mac, _)| mac);
        self.move_to(
            ip,
            Lookup::Waiting {
                sent: sent + 1,
                until: now.saturating_add(ASK_INTERVAL),
            },
        );
        Some((ip, mac))
    }

    /// Returns when the next request or expiration is due
    pub(crate) fn next_deadline(&self) -> Option<Duration> {
        [self.ready.first, self.waiting.first]
            .into_iter()
            .flatten()
            .filter_map(|ip| match self.table.get(&ip)?.lookup {
                Lookup::Ready { at, .. } => Some(at),
                Lookup::Waiting { until, .. } => Some(until),
                Lookup::Confirmed => None,
            })
            .min()
    }

    /// Finds the oldest replaceable MAC, retaining those needed by queued sends
    fn old_neighbor(&self, now: Duration) -> Option<Ipv4Addr> {
        let mut next = self.candidates.first;
        while let Some(ip) = next {
            let neighbor = self.table.get(&ip)?;
            let (_, at) = neighbor.known?;
            if !self.is_old(at, now) {
                break;
            }
            if neighbor.udp_links.is_none() {
                return Some(ip);
            }
            next = neighbor.queue_links.as_ref()?.next;
        }
        None
    }

    /// Returns `true` if a confirmation at `at` has to be confirmed again
    fn is_old(&self, at: Duration, now: Duration) -> bool {
        let confirm_after = self.confirm_after.max(ASK_INTERVAL); // not to ask more often
        now.saturating_sub(at) >= confirm_after
    }

    /// Moves a neighbor to the queue for its new lookup state
    fn move_to(&mut self, ip: Ipv4Addr, lookup: Lookup) {
        self.remove_from_queue(ip);
        let Some(neighbor) = self.table.get_mut(&ip) else {
            return;
        };
        neighbor.lookup = lookup;
        let queue = match lookup {
            Lookup::Confirmed => &mut self.candidates,
            Lookup::Ready { .. } => &mut self.ready,
            Lookup::Waiting { .. } => &mut self.waiting,
        };
        queue.put_last(&mut self.table, ip);
    }

    /// The queues share links, so unlink only from the one that holds `ip`
    fn remove_from_queue(&mut self, ip: Ipv4Addr) {
        let Some(neighbor) = self.table.get(&ip) else {
            return;
        };
        let queue = match neighbor.lookup {
            Lookup::Confirmed => &mut self.candidates,
            Lookup::Ready { .. } => &mut self.ready,
            Lookup::Waiting { .. } => &mut self.waiting,
        };
        queue.remove(&mut self.table, ip);
    }

    /// Inserts a neighbor and starts a lookup if its MAC is unknown
    ///
    /// Reuse canceled lookups first, then old neighbors with no pending
    /// request. A lookup can also replace a passive neighbor. Keeping fresh
    /// neighbors in use avoids repeated ARP requests (RFC 1122, section 2.3.2.1)
    ///
    /// A failed insertion leaves all entries intact
    fn insert(&mut self, now: Duration, ip: Ipv4Addr, mac: Option<MacAddress>) -> Result<(), InsertError> {
        let full = self.table.len() >= self.max;
        let to_forget = if !full {
            None
        } else if self.canceled.first.is_some() {
            self.canceled.first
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
        let lookup = if mac.is_some() {
            Lookup::Confirmed
        } else {
            Lookup::Ready { sent: 0, at: now }
        };
        let neighbor = Neighbor {
            known: mac.map(|mac| (mac, now)),
            lookup,
            canceled_links: None,
            passive_links: None,
            queue_links: None,
            udp_links: None,
        };
        self.table.insert(ip, neighbor);
        if mac.is_some() {
            self.passive.put_last(&mut self.table, ip);
            self.candidates.put_last(&mut self.table, ip);
        } else {
            self.ready.put_last(&mut self.table, ip);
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

    /// Removes a neighbor and reports whether it was in the list
    fn remove(&mut self, table: &mut Table, ip: Ipv4Addr) -> bool {
        let neighbor = table.get_mut(&ip);
        let links = neighbor.and_then(|neighbor| (self.links)(neighbor).take());
        let Some(Links { previous, next }) = links else {
            return false;
        };
        self.join(table, previous, next);
        true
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
