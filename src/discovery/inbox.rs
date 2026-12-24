//! Wake requests waiting for one host listing, and the host's answers to
//! them. The directory keeps each payload as opaque bytes and never interprets
//! it. Only the two devices can verify a request or an answer, against their
//! own pairing records, so relaying one grants nothing.
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Serialize;
use std::{
    fmt,
    ops::RangeInclusive,
    time::{Duration, Instant},
};
use tokio::sync::oneshot;
use uuid::Uuid;

/// How long a request waits for its host, and how long a retry of it gets
/// the original id.
pub const LIFETIME: Duration = Duration::from_secs(30);
pub const PAYLOAD: RangeInclusive<usize> = 1..=512;
pub const LONGEST_WAIT: Duration = Duration::from_secs(25);
const BATCH: usize = 16;
/// Per device and listing, so one device cannot fill a listing's queue.
const PER_SENDER: usize = 8;
const PER_LISTING: usize = 32;

struct Request {
    id: Uuid,
    /// Queue order. A cursor acknowledges by it.
    number: u64,
    sender: usize,
    payload: Box<[u8]>,
    expires: Instant,
    delivered: bool,
    /// Acknowledged by the host or withdrawn by its sender. Kept until it
    /// expires so that a retry still gets the original id, but never
    /// delivered again.
    settled: bool,
    /// Its sender gave up, so nobody may answer it or read an answer.
    withdrawn: bool,
    /// The host's first answer. Kept until the request expires, so that a
    /// sender whose poll was cut off can read it again.
    answer: Option<Box<[u8]>>,
    /// The sender's poll for the answer.
    listener: Option<oneshot::Sender<Wake>>,
}

impl Request {
    fn listened(&self) -> bool {
        self.listener.as_ref().is_some_and(|poll| !poll.is_closed())
    }
}

/// Why a waiting poll should look again.
#[derive(Debug, PartialEq, Eq)]
pub enum Wake {
    Arrived,
    /// A newer poll for the same listing or answer took over.
    Replaced,
}

/// What became of a host's answer.
#[derive(Debug, PartialEq, Eq)]
pub enum Answered {
    First,
    /// The answer already kept, sent again.
    Repeated,
    /// Another answer is already kept. It stands.
    Conflicting,
    /// No request that the host collected and its sender still wants.
    Unknown,
}

/// Requests that could still lead to a connection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Activity {
    pub requests: usize,
    pub answered: usize,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Receipt {
    pub id: String,
    pub expires_in: u64,
}

impl Receipt {
    fn new(id: Uuid, remaining: Duration) -> Self {
        Self {
            id: id.to_string(),
            expires_in: whole_seconds(remaining),
        }
    }
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Delivery {
    pub id: String,
    pub request: String,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Batch {
    pub requests: Vec<Delivery>,
    pub cursor: String,
}

/// Where a batch ends, in the inbox that issued it. The epoch keeps a cursor
/// from an earlier lease or process from acknowledging anything here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cursor {
    epoch: u64,
    position: u64,
}

impl Cursor {
    /// Exactly 32 lowercase hexadecimal digits.
    pub fn parse(value: &str) -> Option<Self> {
        if value.len() != 32
            || !value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return None;
        }
        Some(Self {
            epoch: u64::from_str_radix(&value[..16], 16).ok()?,
            position: u64::from_str_radix(&value[16..], 16).ok()?,
        })
    }
}

impl fmt::Display for Cursor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:016x}{:016x}", self.epoch, self.position)
    }
}

/// Rounds up, so a request is gone by the time its advertised lifetime ends.
pub fn whole_seconds(duration: Duration) -> u64 {
    (duration.as_secs() + u64::from(duration.subsec_nanos() > 0)).max(1)
}

pub struct Inbox {
    epoch: u64,
    /// The most recently assigned request number.
    last: u64,
    /// In number order.
    requests: Vec<Request>,
    waiter: Option<oneshot::Sender<Wake>>,
}

impl Inbox {
    pub fn new(epoch: u64) -> Self {
        Self {
            epoch,
            last: 0,
            requests: Vec::new(),
            waiter: None,
        }
    }

    pub fn expire(&mut self, now: Instant) {
        self.requests.retain(|request| request.expires > now);
    }

    /// Requests held, including settled ones kept for retries.
    pub fn held(&self) -> usize {
        self.requests.len()
    }

    /// The receipt already issued for this payload from this sender, if any.
    /// It stands whether the request has since been collected or withdrawn.
    pub fn receipt(&self, sender: usize, payload: &[u8], now: Instant) -> Option<Receipt> {
        self.requests
            .iter()
            .find(|request| request.sender == sender && *request.payload == *payload)
            .map(|request| Receipt::new(request.id, request.expires.saturating_duration_since(now)))
    }

    /// Whether `sender` may queue another request. If not, how long until
    /// trying again could succeed. A full listing reports the full lifetime
    /// rather than reveal when other devices' requests expire.
    pub fn admit(&self, sender: usize, now: Instant) -> Result<(), Duration> {
        let mut own = self
            .requests
            .iter()
            .filter(|request| request.sender == sender);
        if let Some(oldest) = own.next() {
            if 1 + own.count() >= PER_SENDER {
                return Err(oldest.expires.saturating_duration_since(now));
            }
        }
        if self.requests.len() >= PER_LISTING {
            return Err(LIFETIME);
        }
        Ok(())
    }

    /// Queues a request that `admit` allowed and wakes a waiting poll.
    pub fn push(&mut self, id: Uuid, sender: usize, payload: Box<[u8]>, now: Instant) -> Receipt {
        self.last += 1;
        self.requests.push(Request {
            id,
            number: self.last,
            sender,
            payload,
            expires: now + LIFETIME,
            delivered: false,
            settled: false,
            withdrawn: false,
            answer: None,
            listener: None,
        });
        if let Some(waiter) = self.waiter.take() {
            let _ = waiter.send(Wake::Arrived);
        }
        Receipt::new(id, LIFETIME)
    }

    /// Stops further delivery of `sender`'s own request, and forgets any
    /// answer to it. Anything else is left alone.
    pub fn withdraw(&mut self, sender: usize, id: Uuid) {
        if let Some(request) = self
            .requests
            .iter_mut()
            .find(|request| request.id == id && request.sender == sender)
        {
            request.settled = true;
            request.withdrawn = true;
            request.answer = None;
            request.listener = None;
        }
    }

    /// Keeps the host's answer to a request it collected, and wakes the
    /// sender's waiting poll. The first answer stands, so a request leads to
    /// at most one meeting.
    pub fn answer(&mut self, id: Uuid, payload: Box<[u8]>) -> Answered {
        let Some(request) = self
            .requests
            .iter_mut()
            .find(|request| request.id == id && request.delivered && !request.withdrawn)
        else {
            return Answered::Unknown;
        };
        match &request.answer {
            Some(first) if *first == payload => Answered::Repeated,
            Some(_) => Answered::Conflicting,
            None => {
                request.answer = Some(payload);
                if let Some(listener) = request.listener.take() {
                    let _ = listener.send(Wake::Arrived);
                }
                Answered::First
            }
        }
    }

    /// The answer so far to `sender`'s own request, or nothing if it has no
    /// such request here: it expired, was withdrawn or is someone else's.
    pub fn heard(&self, sender: usize, id: Uuid) -> Option<Option<&[u8]>> {
        self.requests
            .iter()
            .find(|request| request.id == id && request.sender == sender && !request.withdrawn)
            .map(|request| request.answer.as_deref())
    }

    /// Registers the one poll that waits for the answer to `sender`'s own
    /// request. A poll already waiting for it is told it has been replaced.
    pub fn listen(&mut self, sender: usize, id: Uuid) -> Option<oneshot::Receiver<Wake>> {
        let request = self
            .requests
            .iter_mut()
            .find(|request| request.id == id && request.sender == sender && !request.withdrawn)?;
        let (poll, receiver) = oneshot::channel();
        if let Some(previous) = request.listener.replace(poll) {
            let _ = previous.send(Wake::Replaced);
        }
        Some(receiver)
    }

    /// The requests whose senders are waiting for an answer now, with those
    /// senders. A poll that ended or disconnected no longer counts.
    pub fn listeners(&self) -> impl Iterator<Item = (Uuid, usize)> {
        self.requests
            .iter()
            .filter(|request| request.listened())
            .map(|request| (request.id, request.sender))
    }

    pub fn activity(&self) -> Activity {
        let live = self.requests.iter().filter(|request| !request.withdrawn);
        Activity {
            requests: live.clone().count(),
            answered: live.filter(|request| request.answer.is_some()).count(),
        }
    }

    /// Drops every request from `sender`, whose credential was revoked.
    /// None of them is delivered afterwards, and none counts against a limit.
    pub fn forget(&mut self, sender: usize) {
        self.requests.retain(|request| request.sender != sender);
    }

    /// Settles the requests a batch with this cursor carried. A cursor from
    /// another inbox acknowledges nothing, and none can settle a request that
    /// has not yet been delivered.
    pub fn acknowledge(&mut self, cursor: Cursor) {
        if cursor.epoch != self.epoch {
            return;
        }
        for request in &mut self.requests {
            if request.delivered && request.number <= cursor.position {
                request.settled = true;
            }
        }
    }

    /// Whether any request awaits acknowledgment.
    pub fn pending(&self) -> bool {
        self.requests.iter().any(|request| !request.settled)
    }

    /// The oldest unacknowledged requests, which repeat in later batches
    /// until a poll passes back this batch's cursor.
    pub fn batch(&mut self) -> Batch {
        // An empty batch can cover everything numbered so far: all of it
        // is already settled.
        let mut position = self.last;
        let requests = self
            .requests
            .iter_mut()
            .filter(|request| !request.settled)
            .take(BATCH)
            .map(|request| {
                request.delivered = true;
                position = request.number;
                Delivery {
                    id: request.id.to_string(),
                    request: STANDARD.encode(&request.payload),
                }
            })
            .collect();
        Batch {
            requests,
            cursor: Cursor {
                epoch: self.epoch,
                position,
            }
            .to_string(),
        }
    }

    /// Registers the one poll that waits for this listing. A poll that was
    /// already waiting is told it has been replaced.
    pub fn wait(&mut self) -> oneshot::Receiver<Wake> {
        let (sender, receiver) = oneshot::channel();
        if let Some(previous) = self.waiter.replace(sender) {
            let _ = previous.send(Wake::Replaced);
        }
        receiver
    }

    /// Whether a poll is still waiting. One that ended or disconnected no
    /// longer counts.
    pub fn waiting(&self) -> bool {
        self.waiter
            .as_ref()
            .is_some_and(|waiter| !waiter.is_closed())
    }
}

#[cfg(test)]
mod tests;
