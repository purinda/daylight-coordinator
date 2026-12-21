//! Values that live for one step of sign-in: the state Apple returns with
//! the browser, and the ticket the app redeems. Each is random, keyed by its
//! digest, used at most once and held only in memory. A restart forgets
//! them, so an interrupted sign-in fails closed.
use std::{
    collections::{BTreeSet, HashMap},
    time::{Duration, Instant},
};

/// A bounded map whose entries expire after a fixed lifetime. When full,
/// the oldest entry makes way, so a flood of new entries cannot lock out
/// later ones.
pub struct Expiring<T> {
    lifetime: Duration,
    capacity: usize,
    entries: HashMap<[u8; 32], (T, Instant)>,
    /// Expiry order. Equal lifetimes make this insertion order.
    order: BTreeSet<(Instant, [u8; 32])>,
}

impl<T> Expiring<T> {
    pub fn new(lifetime: Duration, capacity: usize) -> Self {
        assert!(capacity > 0);
        Self {
            lifetime,
            capacity,
            entries: HashMap::new(),
            order: BTreeSet::new(),
        }
    }

    pub fn insert(&mut self, key: [u8; 32], value: T, now: Instant) {
        self.expire(now);
        if let Some((_, expires)) = self.entries.remove(&key) {
            self.order.remove(&(expires, key));
        }
        while self.entries.len() >= self.capacity {
            let Some((_, oldest)) = self.order.pop_first() else {
                break;
            };
            self.entries.remove(&oldest);
        }
        let expires = now + self.lifetime;
        self.entries.insert(key, (value, expires));
        self.order.insert((expires, key));
    }

    /// Removes the entry, returning it only if it has not expired.
    pub fn take(&mut self, key: &[u8; 32], now: Instant) -> Option<T> {
        let (value, expires) = self.entries.remove(key)?;
        self.order.remove(&(expires, *key));
        (expires > now).then_some(value)
    }

    pub fn expire(&mut self, now: Instant) {
        while let Some(&(expires, key)) = self.order.first() {
            if expires > now {
                break;
            }
            self.order.pop_first();
            self.entries.remove(&key);
        }
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: u8) -> [u8; 32] {
        [n; 32]
    }

    #[test]
    fn entries_are_taken_once_and_only_before_they_expire() {
        let now = Instant::now();
        let mut map = Expiring::new(Duration::from_secs(60), 8);
        map.insert(key(1), "first", now);
        map.insert(key(2), "second", now);
        assert_eq!(map.take(&key(1), now), Some("first"));
        assert_eq!(map.take(&key(1), now), None);
        assert_eq!(map.take(&key(3), now), None);
        // Expired entries are refused even before a sweep removes them.
        assert_eq!(map.take(&key(2), now + Duration::from_secs(60)), None);
        assert_eq!(map.len(), 0);

        map.insert(key(4), "fourth", now);
        map.insert(key(5), "fifth", now + Duration::from_secs(30));
        map.expire(now + Duration::from_secs(60));
        assert_eq!(map.len(), 1);
        assert_eq!(
            map.take(&key(5), now + Duration::from_secs(89)),
            Some("fifth")
        );
    }

    #[test]
    fn a_full_map_drops_its_oldest_entries() {
        let now = Instant::now();
        let mut map = Expiring::new(Duration::from_secs(60), 3);
        for n in 0..10u8 {
            map.insert(key(n), n, now + Duration::from_millis(u64::from(n)));
        }
        assert_eq!(map.len(), 3);
        let later = now + Duration::from_millis(20);
        assert_eq!(map.take(&key(6), later), None);
        for n in 7..10u8 {
            assert_eq!(map.take(&key(n), later), Some(n));
        }
        // Reinserting a key replaces its value and lifetime.
        map.insert(key(1), 1, now);
        map.insert(key(1), 2, now + Duration::from_secs(30));
        assert_eq!(map.len(), 1);
        assert_eq!(map.take(&key(1), now + Duration::from_secs(70)), Some(2));
    }
}
