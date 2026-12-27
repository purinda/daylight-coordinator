use crate::Clock;
use crate::discovery::Activity;
use crate::wire::{Claim, Cookies, Frame, PairId, SessionId};
use serde::Serialize;
use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::net::{Ipv4Addr, SocketAddrV4};

const LEASE_MS: u64 = 30_000;
const MAX_REGISTRATIONS: usize = 8192;
const MAX_MATCHES: usize = 32_768;
const SOURCE_BUCKETS: usize = 4096;

#[derive(Serialize)]
pub struct Stats {
    active_registrations: usize,
    active_pairs: usize,
    rejected_packets: u64,
    uptime_seconds: u64,
    as_of: u64,
    matches_last_hour: Vec<u64>,
    matches_last_day: Vec<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub daily_usage: Option<Vec<crate::usage::Day>>,
}

// Fixed-size rings. Absolute bucket numbers avoid retaining or replaying
// previous counts when no events arrive for a long time.
struct History<const N: usize>([(u64, u64); N]);

impl<const N: usize> History<N> {
    fn record(&mut self, number: u64, count: u64) {
        let slot = &mut self.0[number as usize % N];
        if slot.0 != number {
            *slot = (number, 0);
        }
        slot.1 = slot.1.saturating_add(count);
    }

    fn values(&self, now: u64) -> Vec<u64> {
        (0..N)
            .rev()
            .map(|age| {
                let Some(number) = now.checked_sub(age as u64) else {
                    return 0;
                };
                let slot = self.0[number as usize % N];
                if slot.0 == number { slot.1 } else { 0 }
            })
            .collect()
    }
}

#[derive(Clone, Copy)]
struct Budget {
    at: u64,
    credit: u64,
}

impl Budget {
    fn new(per_second: u64) -> Self {
        Self {
            at: 0,
            credit: per_second * 2000,
        }
    }

    // Millitokens, with up to two seconds of burst capacity.
    fn allow(&mut self, ms: u64, per_second: u64) -> bool {
        let refill = ms.saturating_sub(self.at).min(2000) * per_second;
        self.at = ms;
        self.credit = (self.credit + refill).min(per_second * 2000);
        if self.credit < 1000 {
            return false;
        }
        self.credit -= 1000;
        true
    }
}

struct Limits {
    hasher: RandomState,
    sources: Vec<Budget>,
    global: Budget,
}

impl Limits {
    const PER_IP: u64 = 128;
    const GLOBAL: u64 = 4096;

    fn new() -> Self {
        Self {
            hasher: RandomState::new(),
            sources: vec![Budget::new(Self::PER_IP); SOURCE_BUCKETS],
            global: Budget::new(Self::GLOBAL),
        }
    }

    // Unknown senders can't allocate an unbounded rate-limit table. On a
    // hash collision the two sources share a budget.
    fn allow(&mut self, sender: Ipv4Addr, ms: u64) -> bool {
        let slot = self.hasher.hash_one(sender) as usize % SOURCE_BUCKETS;
        self.sources[slot].allow(ms, Self::PER_IP) && self.global.allow(ms, Self::GLOBAL)
    }
}

struct Lease {
    claim: Claim,
    since: u64,
}

impl Lease {
    fn active(&self, clock: Clock) -> bool {
        clock.ms.saturating_sub(self.since) < LEASE_MS && self.claim.fresh(clock.unix)
    }
}

type Match = (PairId, SessionId, SessionId);

pub struct Coordinator {
    cookies: Cookies,
    limits: Limits,
    peers: HashMap<(PairId, usize), Lease>,
    // A repeated poll, NAT rebinding or a delayed duplicate must not count
    // as a fresh connection attempt.
    recent: HashMap<Match, u64>,
    minutes: History<60>,
    hours: History<24>,
    rejected: u64,
}

impl Coordinator {
    pub fn new(key: &[u8; 32]) -> Self {
        Self {
            cookies: Cookies::new(key),
            limits: Limits::new(),
            peers: HashMap::new(),
            recent: HashMap::new(),
            minutes: History([(0, 0); 60]),
            hours: History([(0, 0); 24]),
            rejected: 0,
        }
    }

    pub fn expire(&mut self, clock: Clock) {
        self.peers.retain(|_, lease| lease.active(clock));
        self.recent
            .retain(|_, ms| clock.ms.saturating_sub(*ms) < LEASE_MS);
    }

    pub fn receive(&mut self, bytes: &[u8], sender: SocketAddrV4, clock: Clock) -> Option<Frame> {
        let reply = self.handle(bytes, sender, clock);
        if reply.is_none() {
            self.rejected = self.rejected.saturating_add(1);
        }
        reply
    }

    fn handle(&mut self, bytes: &[u8], sender: SocketAddrV4, clock: Clock) -> Option<Frame> {
        if !self.limits.allow(*sender.ip(), clock.ms) {
            return None;
        }
        let request = self.cookies.parse(bytes, sender, clock)?;
        let Some(claim) = request.claim else {
            return Some(request.answer(None));
        };
        let (pair, role) = (request.pair(), request.role());
        let key = (pair, role);
        match self.peers.get(&key) {
            Some(old) if old.active(clock) && old.claim.issued() > claim.issued() => return None,
            None if self.peers.len() >= MAX_REGISTRATIONS => return None,
            _ => {}
        }
        let other = self
            .peers
            .get(&(pair, 1 - role))
            .filter(|lease| lease.active(clock))
            .map(|lease| lease.claim);
        if let Some(peer) = other {
            let attempt = if role == 0 {
                (pair, claim.session(), peer.session())
            } else {
                (pair, peer.session(), claim.session())
            };
            if self.recent.len() >= MAX_MATCHES && !self.recent.contains_key(&attempt) {
                return None;
            }
            if self.recent.insert(attempt, clock.ms).is_none() {
                self.count_matches(1, clock);
            }
        }
        self.peers.insert(
            key,
            Lease {
                claim,
                since: clock.ms,
            },
        );
        Some(request.answer(other))
    }

    /// Adds connection attempts whose two devices were given each other's
    /// addresses, over UDP or through the directory.
    pub fn count_matches(&mut self, count: u64, clock: Clock) {
        self.minutes.record(clock.unix / 60, count);
        self.hours.record(clock.unix / 3600, count);
    }

    /// The aggregates the owner sees. `directory` adds the attempts whose
    /// devices swap addresses there. Each request registers one device, and
    /// its answer the other.
    pub fn stats(&self, directory: Activity, clock: Clock) -> Stats {
        let mut active_registrations = directory.requests + directory.answered;
        let mut active_pairs = directory.answered;
        for ((pair, role), lease) in &self.peers {
            if lease.active(clock) {
                active_registrations += 1;
                if *role == 0 && self.peers.get(&(*pair, 1)).is_some_and(|l| l.active(clock)) {
                    active_pairs += 1;
                }
            }
        }
        Stats {
            active_registrations,
            active_pairs,
            rejected_packets: self.rejected,
            uptime_seconds: clock.ms / 1000,
            as_of: clock.unix,
            matches_last_hour: self.minutes.values(clock.unix / 60),
            matches_last_day: self.hours.values(clock.unix / 3600),
            daily_usage: None,
        }
    }
}

#[cfg(test)]
mod tests;
