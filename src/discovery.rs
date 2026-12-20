//! Optional loopback API. A device credential authorizes presence only.
//! The account and device numbers are local to this process.
use axum::{
    Extension, Json, Router,
    extract::{DefaultBodyLimit, Path, Request, State, rejection::JsonRejection},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, put},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs::File,
    io::{self, Read},
    path::Path as FilePath,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use uuid::Uuid;

const MAX_FILE: usize = 1024 * 1024;
const MAX_DEVICES: usize = 4096;
const MAX_HOSTS: usize = 2048;
const PER_ACCOUNT: usize = 32;
const LEASE: Duration = Duration::from_secs(30);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Credential {
    token: String,
    account: String,
}

#[derive(Clone, Copy)]
struct Device {
    account: usize,
    owner: usize,
}

struct Presence {
    name: String,
    owner: usize,
    expires: Instant,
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
}

impl Directory {
    fn expire(&mut self, now: Instant) {
        self.listings.retain(|_, presence| presence.expires > now);
    }

    fn publish(
        &mut self,
        caller: Device,
        id: Uuid,
        name: String,
        now: Instant,
    ) -> Result<(), StatusCode> {
        self.expire(now);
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
        self.listings.insert(
            key,
            Presence {
                name,
                owner: caller.owner,
                expires: now + LEASE,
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
        // Idempotent, including a delayed withdrawal after expiry.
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
}

pub struct Discovery {
    tokens: HashMap<[u8; 32], Device>,
    directory: Mutex<Directory>,
}

fn digest(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

fn valid_token(token: &str) -> bool {
    token.len() == 64
        && token
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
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
        Some(Self {
            tokens,
            directory: Mutex::new(Directory::default()),
        })
    }

    pub fn expire(&self) {
        self.directory.lock().unwrap().expire(Instant::now());
    }

    fn authenticate(&self, headers: &HeaderMap) -> Option<Device> {
        let mut values = headers.get_all(header::AUTHORIZATION).iter();
        let (scheme, token) = values.next()?.to_str().ok()?.split_once(' ')?;
        if values.next().is_some() || !scheme.eq_ignore_ascii_case("Bearer") || !valid_token(token)
        {
            return None;
        }
        self.tokens.get(&digest(token)).copied()
    }

    pub fn router(self: &Arc<Self>) -> Router {
        Router::new()
            .route("/v1/hosts", get(list))
            .route("/v1/hosts/{id}", put(register).delete(remove))
            .layer(DefaultBodyLimit::max(1024))
            .layer(middleware::from_fn_with_state(self.clone(), authenticate))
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

fn host_id(value: &str) -> Result<Uuid, StatusCode> {
    let id = Uuid::try_parse(value).map_err(|_| StatusCode::BAD_REQUEST)?;
    if value.len() != 36 || id.is_nil() || id.is_max() {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(id)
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
        .publish(caller, host_id(&id)?, name, Instant::now())?;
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
        .remove(caller, host_id(&id)?, Instant::now())?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests;
