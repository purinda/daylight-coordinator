//! Optional loopback API. A device credential authorizes presence, and
//! opaque wake requests between devices on the same account, with their
//! answers. None grants access to a host. The account and device numbers
//! come from the credentials: local to this process for the test account
//! file, stored with each session for Sign in with Apple.
mod inbox;

use crate::usage::{self, Usage};

use axum::{
    Extension, Json, Router,
    extract::{DefaultBodyLimit, Path, RawQuery, Request, State, rejection::JsonRejection},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, put},
};
use base64::{Engine, engine::general_purpose::STANDARD};
pub use inbox::Activity;
use inbox::{Answered, Batch, Cursor, Inbox, Receipt, Wake};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs::File,
    hash::{BuildHasher, RandomState},
    io::{self, Read},
    path::Path as FilePath,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{sync::oneshot, time};
use uuid::Uuid;

const MAX_FILE: usize = 1024 * 1024;
const MAX_DEVICES: usize = 4096;
const MAX_HOSTS: usize = 2048;
const PER_ACCOUNT: usize = 32;
const LEASE: Duration = Duration::from_secs(30);
/// Wake requests held across all listings, including settled ones kept
/// until they expire so that retries get their original ids.
const MAX_REQUESTS: usize = 8192;
/// Polls held open at once across all listings. Each holds a connection,
/// so this keeps room for ordinary directory requests.
const MAX_WAITING: usize = 256;
/// Polls for answers held open at once, apart from those above so that
/// neither kind can crowd out the other.
const MAX_LISTENING: usize = 256;
/// A device connects to one host at a time. This leaves room for polls it
/// abandoned that the server has yet to notice.
const LISTENING_PER_DEVICE: usize = 4;
/// Suggested pause for a poll that found every waiting place taken.
const WAITING_RETRY: Duration = Duration::from_secs(5);
/// How long a revoked device stays refused after revocation. A request
/// that authenticated just before revocation cannot publish or queue
/// anything afterwards. Owner numbers are never reused.
const REVOKED: Duration = Duration::from_secs(60);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Credential {
    token: String,
    account: String,
}

/// A credential's account, and the device that holds it. Owner numbers
/// identify one device credential and are never reused for another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Device {
    pub account: usize,
    pub owner: usize,
}

/// Resolves the SHA-256 digest of a bearer token to the device it
/// currently authorizes.
pub trait Credentials: Send + Sync {
    fn device(&self, digest: &[u8; 32]) -> Option<Device>;
}

impl Credentials for HashMap<[u8; 32], Device> {
    fn device(&self, digest: &[u8; 32]) -> Option<Device> {
        self.get(digest).copied()
    }
}

struct Presence {
    name: String,
    owner: usize,
    expires: Instant,
    /// Wake requests for this lease. They end with it, so they never reach
    /// a later publisher of the same ID.
    inbox: Inbox,
}

/// A refused request and, if trying again later can succeed, when.
#[derive(Debug, PartialEq, Eq)]
struct Refusal {
    status: StatusCode,
    retry_after: Option<Duration>,
}

impl Refusal {
    fn busy(retry_after: Duration) -> Self {
        Self {
            status: StatusCode::TOO_MANY_REQUESTS,
            retry_after: Some(retry_after),
        }
    }
}

impl From<StatusCode> for Refusal {
    fn from(status: StatusCode) -> Self {
        Self {
            status,
            retry_after: None,
        }
    }
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        let mut response = self.status.into_response();
        if let Some(delay) = self.retry_after {
            response.headers_mut().insert(
                header::RETRY_AFTER,
                HeaderValue::from(inbox::whole_seconds(delay)),
            );
        }
        response
    }
}

/// What a poll found: a batch to return now, or a wait for news.
enum Collected {
    Batch(Batch),
    Wait(oneshot::Receiver<Wake>),
}

/// What a poll for an answer found.
enum Heard {
    Answer(Reply),
    Nothing,
    Wait(oneshot::Receiver<Wake>),
}

#[derive(Debug, PartialEq, Eq, Serialize)]
struct Reply {
    answer: String,
}

#[derive(Serialize)]
struct Host {
    id: String,
    name: String,
}

#[derive(Serialize)]
struct List {
    hosts: Vec<Host>,
}

#[derive(Default)]
struct Directory {
    listings: HashMap<(usize, Uuid), Presence>,
    /// Keys each lease's cursor epoch, so epochs are unpredictable and say
    /// nothing about other accounts' activity.
    epochs: RandomState,
    leases: u64,
    /// Recently revoked owners, and when each may be forgotten.
    revoked: HashMap<usize, Instant>,
    /// Requests answered since the count was last taken.
    answered: u64,
    // Only enabled for the loopback owner service.
    usage: Option<Usage>,
}

impl Directory {
    fn expire(&mut self, now: Instant) {
        self.listings.retain(|_, presence| {
            presence.inbox.expire(now);
            presence.expires > now
        });
        self.revoked.retain(|_, until| *until > now);
    }

    /// Withdraws everything a device published or sent: its listings, with
    /// their queued requests and any waiting poll, and its requests for
    /// other listings. It cannot publish or send again.
    fn revoke(&mut self, owner: usize, now: Instant) {
        self.expire(now);
        self.listings.retain(|_, presence| presence.owner != owner);
        for presence in self.listings.values_mut() {
            presence.inbox.forget(owner);
        }
        self.revoked.insert(owner, now + REVOKED);
    }

    fn admit(&self, caller: Device) -> Result<(), StatusCode> {
        if self.revoked.contains_key(&caller.owner) {
            return Err(StatusCode::UNAUTHORIZED);
        }
        Ok(())
    }

    fn publish(
        &mut self,
        caller: Device,
        id: Uuid,
        name: String,
        now: Instant,
    ) -> Result<(), StatusCode> {
        self.expire(now);
        self.admit(caller)?;
        let key = (caller.account, id);
        if let Some(existing) = self.listings.get_mut(&key) {
            if existing.owner != caller.owner {
                return Err(StatusCode::FORBIDDEN);
            }
            // A refresh renews the same lease rather than starting another.
            existing.name = name;
            existing.expires = now + LEASE;
            return Ok(());
        }
        if self.listings.len() >= MAX_HOSTS
            || self
                .listings
                .keys()
                .filter(|(account, _)| *account == caller.account)
                .count()
                >= PER_ACCOUNT
        {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        self.leases += 1;
        self.listings.insert(
            key,
            Presence {
                name,
                owner: caller.owner,
                expires: now + LEASE,
                inbox: Inbox::new(self.epochs.hash_one(self.leases)),
            },
        );
        Ok(())
    }

    fn remove(&mut self, caller: Device, id: Uuid, now: Instant) -> Result<(), StatusCode> {
        self.expire(now);
        let key = (caller.account, id);
        if self
            .listings
            .get(&key)
            .is_some_and(|old| old.owner != caller.owner)
        {
            return Err(StatusCode::FORBIDDEN);
        }
        // Idempotent, including a delayed withdrawal after expiry. The
        // lease's requests go with it, and a waiting poll ends.
        self.listings.remove(&key);
        Ok(())
    }

    fn list(&mut self, caller: Device, now: Instant) -> List {
        self.expire(now);
        let mut hosts: Vec<_> = self
            .listings
            .iter()
            .filter(|((account, _), _)| *account == caller.account)
            .map(|((_, id), row)| Host {
                id: id.to_string(),
                name: row.name.clone(),
            })
            .collect();
        hosts.sort_unstable_by(|a, b| a.id.cmp(&b.id));
        List { hosts }
    }

    /// Queues `payload` for a listing on the caller's account. Until the
    /// request expires, the same payload from the same device gets the
    /// original receipt without being queued again, even after the host
    /// collected it or the sender withdrew it.
    fn submit(
        &mut self,
        caller: Device,
        host: Uuid,
        payload: Box<[u8]>,
        id: Uuid,
        now: Instant,
        country: &'static str,
    ) -> Result<Receipt, Refusal> {
        self.expire(now);
        self.admit(caller)?;
        let held: usize = self.listings.values().map(|l| l.inbox.held()).sum();
        let listing = self
            .listings
            .get_mut(&(caller.account, host))
            .ok_or(StatusCode::NOT_FOUND)?;
        if let Some(receipt) = listing.inbox.receipt(caller.owner, &payload, now) {
            return Ok(receipt);
        }
        listing
            .inbox
            .admit(caller.owner, now)
            .map_err(Refusal::busy)?;
        if held >= MAX_REQUESTS {
            // A fixed hint reveals nothing about other accounts' requests.
            return Err(Refusal::busy(inbox::LIFETIME));
        }
        let receipt = listing.inbox.push(id, caller.owner, payload, now);
        // The existing receipt path above excludes retries, even when the
        // caller's network changed. Only the initiating account counts.
        if let Some(usage) = &mut self.usage {
            usage.record(crate::auth::unix_now(), caller.account, country);
        }
        Ok(receipt)
    }

    /// Only the sending device can withdraw a request. Anything else
    /// succeeds without effect, so the answer reveals nothing about other
    /// devices' requests.
    fn cancel(&mut self, caller: Device, host: Uuid, id: Uuid, now: Instant) {
        self.expire(now);
        if let Some(listing) = self.listings.get_mut(&(caller.account, host)) {
            listing.inbox.withdraw(caller.owner, id);
        }
    }

    /// One look at a listing's requests by its publisher. The cursor first
    /// acknowledges the batch it came with. With `wait` and nothing pending,
    /// the poll registers to hear of the next arrival instead.
    fn collect(
        &mut self,
        caller: Device,
        host: Uuid,
        cursor: Option<Cursor>,
        now: Instant,
        wait: bool,
    ) -> Result<Collected, Refusal> {
        self.expire(now);
        let key = (caller.account, host);
        // A poll that replaces this listing's waiting one takes its place.
        let waiting = self
            .listings
            .iter()
            .filter(|(other, listing)| **other != key && listing.inbox.waiting())
            .count();
        let listing = self.listings.get_mut(&key).ok_or(StatusCode::NOT_FOUND)?;
        if listing.owner != caller.owner {
            return Err(StatusCode::FORBIDDEN.into());
        }
        if let Some(cursor) = cursor {
            listing.inbox.acknowledge(cursor);
        }
        if !wait || listing.inbox.pending() {
            return Ok(Collected::Batch(listing.inbox.batch()));
        }
        if waiting >= MAX_WAITING {
            return Err(Refusal::busy(WAITING_RETRY));
        }
        Ok(Collected::Wait(listing.inbox.wait()))
    }

    /// Keeps a publisher's answer to a request that it collected from its own
    /// listing, for the device that sent the request.
    fn answer(
        &mut self,
        caller: Device,
        host: Uuid,
        id: Uuid,
        payload: Box<[u8]>,
        now: Instant,
    ) -> Result<(), StatusCode> {
        self.expire(now);
        self.admit(caller)?;
        let listing = self
            .listings
            .get_mut(&(caller.account, host))
            .ok_or(StatusCode::NOT_FOUND)?;
        if listing.owner != caller.owner {
            return Err(StatusCode::FORBIDDEN);
        }
        match listing.inbox.answer(id, payload) {
            Answered::First => self.answered += 1,
            Answered::Repeated => {}
            Answered::Conflicting => return Err(StatusCode::CONFLICT),
            Answered::Unknown => return Err(StatusCode::NOT_FOUND),
        }
        Ok(())
    }

    /// One look at the answer to the caller's own request. With `wait` and
    /// none yet, the poll registers to hear of it instead. A request that
    /// ended, or never was the caller's, is not found.
    fn hear(
        &mut self,
        caller: Device,
        host: Uuid,
        id: Uuid,
        now: Instant,
        wait: bool,
    ) -> Result<Heard, Refusal> {
        self.expire(now);
        // A poll that replaces this request's waiting one takes its place.
        let listening: Vec<usize> = self
            .listings
            .values()
            .flat_map(|listing| listing.inbox.listeners())
            .filter(|(request, _)| *request != id)
            .map(|(_, sender)| sender)
            .collect();
        let listing = self
            .listings
            .get_mut(&(caller.account, host))
            .ok_or(StatusCode::NOT_FOUND)?;
        let answer = listing
            .inbox
            .heard(caller.owner, id)
            .ok_or(StatusCode::NOT_FOUND)?;
        if let Some(answer) = answer {
            return Ok(Heard::Answer(Reply {
                answer: STANDARD.encode(answer),
            }));
        }
        if !wait {
            return Ok(Heard::Nothing);
        }
        let own = listening.iter().filter(|s| **s == caller.owner).count();
        if own >= LISTENING_PER_DEVICE || listening.len() >= MAX_LISTENING {
            return Err(Refusal::busy(WAITING_RETRY));
        }
        let waiting = listing.inbox.listen(caller.owner, id);
        Ok(Heard::Wait(waiting.ok_or(StatusCode::NOT_FOUND)?))
    }

    fn activity(&self) -> Activity {
        self.listings
            .values()
            .map(|listing| listing.inbox.activity())
            .fold(Activity::default(), |sum, one| Activity {
                requests: sum.requests + one.requests,
                answered: sum.answered + one.answered,
            })
    }
}

pub struct Discovery {
    credentials: Arc<dyn Credentials>,
    directory: Mutex<Directory>,
}

/// The SHA-256 digest of a token's ASCII form. Only digests are kept.
pub fn digest(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

/// Exactly 64 lowercase hexadecimal digits, the form of every token.
pub fn valid_token(token: &str) -> bool {
    token.len() == 64
        && token
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The digest of the request's bearer token. Requires exactly one
/// Authorization field, the Bearer scheme and a well-formed token.
pub fn bearer(headers: &HeaderMap) -> Option<[u8; 32]> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let (scheme, token) = values.next()?.to_str().ok()?.split_once(' ')?;
    if values.next().is_some() || !scheme.eq_ignore_ascii_case("Bearer") || !valid_token(token) {
        return None;
    }
    Some(digest(token))
}

impl Discovery {
    pub fn load(path: &FilePath, admin: Option<&str>) -> io::Result<Arc<Self>> {
        let file = File::open(path)?;
        if !file.metadata()?.is_file() {
            return Err(io::Error::other("expected a regular account file"));
        }
        let mut bytes = Vec::new();
        file.take((MAX_FILE + 1) as u64).read_to_end(&mut bytes)?;
        Self::parse(&bytes, admin).map(Arc::new).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid account file or duplicate credential",
            )
        })
    }

    // Credentials and account labels are not logged or kept in the HTTP state.
    fn parse(bytes: &[u8], admin: Option<&str>) -> Option<Self> {
        if bytes.len() > MAX_FILE {
            return None;
        }
        let rows = serde_json::from_slice::<Vec<Credential>>(bytes).ok()?;
        if !(1..=MAX_DEVICES).contains(&rows.len()) {
            return None;
        }
        let mut tokens = HashMap::new();
        let mut accounts = HashMap::new();
        for (owner, row) in rows.into_iter().enumerate() {
            if !valid_token(&row.token)
                || admin.is_some_and(|token| token.eq_ignore_ascii_case(&row.token))
                || !(1..=64).contains(&row.account.len())
                || !row
                    .account
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            {
                return None;
            }
            let next = accounts.len();
            let account = *accounts.entry(row.account).or_insert(next);
            if tokens
                .insert(digest(&row.token), Device { account, owner })
                .is_some()
            {
                return None;
            }
        }
        Some(Self::new(Arc::new(tokens)))
    }

    /// A directory whose callers are resolved by `credentials`.
    pub fn new(credentials: Arc<dyn Credentials>) -> Self {
        Self {
            credentials,
            directory: Mutex::new(Directory::default()),
        }
    }

    pub fn enable_usage(&self) {
        self.directory.lock().unwrap().usage = Some(Usage::new(crate::auth::unix_now()));
    }

    pub fn expire(&self) {
        let mut directory = self.directory.lock().unwrap();
        directory.expire(Instant::now());
        if let Some(usage) = &mut directory.usage {
            usage.advance(crate::auth::unix_now());
        }
    }

    /// Withdraws the listings and requests of a device whose credential
    /// was revoked. Call it after the credential stops authenticating.
    pub fn revoke(&self, owner: usize) {
        self.directory.lock().unwrap().revoke(owner, Instant::now());
    }

    /// Requests that could still lead to a connection, across every account.
    pub fn activity(&self, unix: u64) -> (Activity, Option<Vec<usage::Day>>) {
        let mut directory = self.directory.lock().unwrap();
        directory.expire(Instant::now());
        let usage = directory.usage.as_mut().map(|usage| usage.snapshot(unix));
        (directory.activity(), usage)
    }

    /// How many requests were answered since the last call.
    pub fn take_answered(&self) -> u64 {
        std::mem::take(&mut self.directory.lock().unwrap().answered)
    }

    fn authenticate(&self, headers: &HeaderMap) -> Option<Device> {
        self.credentials.device(&bearer(headers)?)
    }

    fn routes() -> Router<Arc<Self>> {
        Router::new()
            .route("/v1/hosts", get(list))
            .route("/v1/hosts/{id}", put(register).delete(remove))
            .route("/v1/hosts/{id}/requests", get(collect).post(submit))
            .route("/v1/hosts/{id}/requests/{request}", delete(cancel))
            .route(
                "/v1/hosts/{id}/requests/{request}/answer",
                get(hear).put(answer),
            )
    }

    /// The whole listener for the test account file. Every path requires a
    /// device credential.
    pub fn router(self: &Arc<Self>) -> Router {
        Self::routes()
            .layer(DefaultBodyLimit::max(1024))
            .layer(middleware::from_fn_with_state(self.clone(), authenticate))
            .with_state(self.clone())
    }

    /// Only the directory's own paths, each requiring a device credential,
    /// to share a listener with other routes.
    pub fn directory_routes(self: &Arc<Self>) -> Router {
        Self::routes()
            .route_layer(DefaultBodyLimit::max(1024))
            .route_layer(middleware::from_fn_with_state(self.clone(), authenticate))
            .with_state(self.clone())
    }
}

async fn authenticate(
    State(api): State<Arc<Discovery>>,
    mut request: Request,
    next: Next,
) -> Response {
    let mut response = if let Some(device) = api.authenticate(request.headers()) {
        request.extensions_mut().insert(device);
        next.run(request).await
    } else {
        (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer")],
        )
            .into_response()
    };
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// A host or request ID: hyphenated, and never the reserved nil or max UUID.
fn path_id(value: &str) -> Result<Uuid, StatusCode> {
    let id = Uuid::try_parse(value).map_err(|_| StatusCode::BAD_REQUEST)?;
    if value.len() != 36 || id.is_nil() || id.is_max() {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(id)
}

/// Requires `wait`, in whole seconds from 0 to 25 without signs or leading
/// zeros, and allows one `cursor`. Anything else is refused, never ignored.
fn poll_query(query: Option<&str>) -> Result<(Duration, Option<Cursor>), StatusCode> {
    let (mut wait, mut cursor) = (None, None);
    for field in query.unwrap_or_default().split('&') {
        match field.split_once('=') {
            Some(("wait", value)) if wait.is_none() => {
                wait = Some(wait_seconds(value).ok_or(StatusCode::BAD_REQUEST)?);
            }
            Some(("cursor", value)) if cursor.is_none() => {
                cursor = Some(Cursor::parse(value).ok_or(StatusCode::BAD_REQUEST)?);
            }
            _ => return Err(StatusCode::BAD_REQUEST),
        }
    }
    Ok((wait.ok_or(StatusCode::BAD_REQUEST)?, cursor))
}

fn wait_seconds(value: &str) -> Option<Duration> {
    let canonical = value == "0"
        || ((1..=2).contains(&value.len())
            && !value.starts_with('0')
            && value.bytes().all(|b| b.is_ascii_digit()));
    let wait = Duration::from_secs(value.parse().ok().filter(|_| canonical)?);
    (wait <= inbox::LONGEST_WAIT).then_some(wait)
}

/// A random version 4 UUID, so ids reveal nothing about the sender or how
/// many requests the directory has handled.
fn random_id() -> Option<Uuid> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).ok()?;
    Some(uuid::Builder::from_random_bytes(bytes).into_uuid())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Update {
    name: String,
}

async fn list(
    State(api): State<Arc<Discovery>>,
    Extension(caller): Extension<Device>,
) -> Json<List> {
    Json(api.directory.lock().unwrap().list(caller, Instant::now()))
}

async fn register(
    State(api): State<Arc<Discovery>>,
    Extension(caller): Extension<Device>,
    Path(id): Path<String>,
    body: Result<Json<Update>, JsonRejection>,
) -> Result<StatusCode, StatusCode> {
    let name = body.map_err(|rejection| rejection.status())?.0.name;
    if name.trim() != name
        || !(1..=128).contains(&name.len())
        || name.chars().any(|c| {
            c.is_control() || matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    api.directory
        .lock()
        .unwrap()
        .publish(caller, path_id(&id)?, name, Instant::now())?;
    Ok(StatusCode::NO_CONTENT)
}

async fn remove(
    State(api): State<Arc<Discovery>>,
    Extension(caller): Extension<Device>,
    Path(id): Path<String>,
) -> Result<StatusCode, StatusCode> {
    api.directory
        .lock()
        .unwrap()
        .remove(caller, path_id(&id)?, Instant::now())?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Submission {
    request: String,
}

async fn submit(
    State(api): State<Arc<Discovery>>,
    Extension(caller): Extension<Device>,
    Path(host): Path<String>,
    headers: HeaderMap,
    body: Result<Json<Submission>, JsonRejection>,
) -> Result<(StatusCode, Json<Receipt>), Refusal> {
    let host = path_id(&host)?;
    let encoded = body.map_err(|rejection| rejection.status())?.0.request;
    let payload = payload(&encoded)?;
    let id = random_id().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let country = usage::country(&headers);
    let receipt =
        api.directory
            .lock()
            .unwrap()
            .submit(caller, host, payload, id, Instant::now(), country)?;
    Ok((StatusCode::ACCEPTED, Json(receipt)))
}

/// Canonical, padded standard base64 only.
fn payload(encoded: &str) -> Result<Box<[u8]>, StatusCode> {
    STANDARD
        .decode(encoded)
        .ok()
        .filter(|bytes| inbox::PAYLOAD.contains(&bytes.len()))
        .map(Into::into)
        .ok_or(StatusCode::BAD_REQUEST)
}

async fn cancel(
    State(api): State<Arc<Discovery>>,
    Extension(caller): Extension<Device>,
    Path((host, id)): Path<(String, String)>,
) -> Result<StatusCode, StatusCode> {
    let (host, id) = (path_id(&host)?, path_id(&id)?);
    api.directory
        .lock()
        .unwrap()
        .cancel(caller, host, id, Instant::now());
    Ok(StatusCode::NO_CONTENT)
}

/// Long polls until a request arrives or `wait` passes. The directory lock
/// is never held while waiting, so a waiting poll never delays ordinary
/// requests.
async fn collect(
    State(api): State<Arc<Discovery>>,
    Extension(caller): Extension<Device>,
    Path(host): Path<String>,
    RawQuery(query): RawQuery,
) -> Result<Json<Batch>, Refusal> {
    let host = path_id(&host)?;
    let (wait, mut cursor) = poll_query(query.as_deref())?;
    let deadline = Instant::now() + wait;
    loop {
        let now = Instant::now();
        let collected = api.directory.lock().unwrap().collect(
            caller,
            host,
            cursor.take(),
            now,
            now < deadline,
        )?;
        let woken = match collected {
            Collected::Batch(batch) => return Ok(Json(batch)),
            Collected::Wait(woken) => woken,
        };
        tokio::select! {
            // An arrival, or the listing ending, means look again.
            wake = woken => if wake == Ok(Wake::Replaced) {
                return Err(StatusCode::CONFLICT.into());
            },
            () = time::sleep_until(deadline.into()) => {}
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Answer {
    answer: String,
}

async fn answer(
    State(api): State<Arc<Discovery>>,
    Extension(caller): Extension<Device>,
    Path((host, id)): Path<(String, String)>,
    body: Result<Json<Answer>, JsonRejection>,
) -> Result<StatusCode, StatusCode> {
    let (host, id) = (path_id(&host)?, path_id(&id)?);
    let payload = payload(&body.map_err(|rejection| rejection.status())?.0.answer)?;
    api.directory
        .lock()
        .unwrap()
        .answer(caller, host, id, payload, Instant::now())?;
    Ok(StatusCode::NO_CONTENT)
}

/// Long polls until the host answers or `wait` passes, which ends with 204.
/// A request that expires, is withdrawn or loses its listing ends the poll at
/// once, as nobody can answer it any more.
async fn hear(
    State(api): State<Arc<Discovery>>,
    Extension(caller): Extension<Device>,
    Path((host, id)): Path<(String, String)>,
    RawQuery(query): RawQuery,
) -> Result<Response, Refusal> {
    let (host, id) = (path_id(&host)?, path_id(&id)?);
    let (wait, None) = poll_query(query.as_deref())? else {
        return Err(StatusCode::BAD_REQUEST.into());
    };
    let deadline = Instant::now() + wait;
    loop {
        let now = Instant::now();
        let heard = api
            .directory
            .lock()
            .unwrap()
            .hear(caller, host, id, now, now < deadline)?;
        let woken = match heard {
            Heard::Answer(reply) => return Ok(Json(reply).into_response()),
            Heard::Nothing => return Ok(StatusCode::NO_CONTENT.into_response()),
            Heard::Wait(woken) => woken,
        };
        tokio::select! {
            // An answer, or the request ending, means look again.
            wake = woken => if wake == Ok(Wake::Replaced) {
                return Err(StatusCode::CONFLICT.into());
            },
            () = time::sleep_until(deadline.into()) => {}
        }
    }
}

#[cfg(test)]
mod tests;
