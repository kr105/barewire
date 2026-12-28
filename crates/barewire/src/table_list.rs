//! Doubly linked lists of entries in a hash table

use core::hash::Hash;

use hashbrown::HashMap;

use crate::Seed;

/// Links live in the entries so removal touches only the two adjacent keys
pub(crate) struct List<K, V> {
    pub(crate) first: Option<K>,
    last: Option<K>,
    /// Entries can belong to several lists through separate sets of links
    links: fn(&mut V) -> &mut Option<Links<K>>,
}

pub(crate) struct Links<K> {
    previous: Option<K>,
    pub(crate) next: Option<K>,
}

impl<K: Copy + Eq + Hash, V> List<K, V> {
    pub(crate) const fn new(links: fn(&mut V) -> &mut Option<Links<K>>) -> Self {
        Self {
            first: None,
            last: None,
            links,
        }
    }

    /// Appends an entry or moves it to the back of this list
    pub(crate) fn put_last(&mut self, table: &mut HashMap<K, V, Seed>, key: K) {
        if self.last == Some(key) {
            return;
        }
        self.remove(table, key);
        let Some(entry) = table.get_mut(&key) else { return };
        *(self.links)(entry) = Some(Links {
            previous: self.last,
            next: None,
        });
        if let Some(tail) = self.last.and_then(|k| table.get_mut(&k)) {
            if let Some(links) = (self.links)(tail) {
                links.next = Some(key);
            }
        } else {
            self.first = Some(key);
        }
        self.last = Some(key);
    }

    /// Unlinks an entry and reports whether it was on the list
    pub(crate) fn remove(&mut self, table: &mut HashMap<K, V, Seed>, key: K) -> bool {
        let links = table.get_mut(&key).and_then(|entry| (self.links)(entry).take());
        let Some(Links { previous, next }) = links else {
            return false;
        };
        if let Some(before) = previous.and_then(|k| table.get_mut(&k)) {
            if let Some(links) = (self.links)(before) {
                links.next = next;
            }
        } else {
            self.first = next;
        }
        if let Some(after) = next.and_then(|k| table.get_mut(&k)) {
            if let Some(links) = (self.links)(after) {
                links.previous = previous;
            }
        } else {
            self.last = previous;
        }
        true
    }

    /// Checks both directions and both ends in a bounded walk, even if the list has a cycle
    #[cfg(test)]
    pub(crate) fn assert_order(&self, table: &mut HashMap<K, V, Seed>, keys: impl Iterator<Item = K>)
    where
        K: core::fmt::Debug,
    {
        let mut previous = None;
        let mut next = self.first;
        for key in keys {
            assert_eq!(next, Some(key));
            let links = (self.links)(table.get_mut(&key).unwrap()).as_ref().unwrap();
            assert_eq!(links.previous, previous);
            previous = Some(key);
            next = links.next;
        }
        assert_eq!(next, None);
        assert_eq!(self.last, previous);
    }
}
