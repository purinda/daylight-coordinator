//! Sign in with Apple for the device directory.
//!
//! The Mac app opens Apple's page in a browser sheet. Apple posts an
//! authorization code back to the callback, and the coordinator redeems it
//! and verifies the identity token. The browser then returns to the app with
//! a one-use ticket bound to the app's challenge. The app exchanges the
//! ticket and its verifier for a session token, which authorizes the
//! directory as a test device credential does.
//!
//! The iPhone app uses Apple's own sheet, so no browser is involved. It asks
//! for a one-use nonce, signs in with it and sends the authorization code
//! straight here for the same kind of session token.
//!
//! Signing in only lets a Mac find the hosts on its own account. It never
//! grants access to a host: pairing and device permissions decide that.
mod apple;
pub mod config;
mod flow;
mod store;

use crate::discovery::{self, Discovery, valid_token};
use apple::{Apple, SignIn};
use axum::{
    Form, Json, Router,
    extract::{
        DefaultBodyLimit, State,
        rejection::{FormRejection, JsonRejection},
    },
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use config::Config;
use flow::Expiring;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fmt::Write,
    io,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use store::{Ended, Sessions, Store};
use subtle::ConstantTimeEq;

/// The app's callback. The browser sheet returns here with a ticket or an
/// error, never with a credential.
const APP: &str = "app.daylight.mac://auth/apple";
/// How long a user has to finish signing in on Apple's page or sheet.
const STATE_LIFETIME: Duration = Duration::from_secs(10 * 60);
const MAX_PENDING: usize = 16_384;
/// How long the app has to exchange a ticket.
const TICKET_LIFETIME: Duration = Duration::from_secs(60);
const MAX_TICKETS: usize = 1024;
/// Sessions held across the service. Sign-in fails beyond this.
const MAX_SESSIONS: usize = 262_144;
const MAX_JSON: usize = 1024;
/// Apple's form post carries a state and a code, or an error.
const MAX_CALLBACK: usize = 16 * 1024;
const MAX_CODE: usize = 512;
/// How often expired sessions are removed from memory and disk. They stop
/// authenticating at once regardless.
const PURGE_EVERY: Duration = Duration::from_secs(10 * 60);

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

/// 32 random bytes as 64 lowercase hexadecimal digits.
fn random_hex() -> Option<String> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).ok()?;
    Some(hex(&bytes))
}

/// Whether this could be an authorization code from Apple.
fn valid_code(code: &str) -> bool {
    (1..=MAX_CODE).contains(&code.len()) && code.bytes().all(|b| b.is_ascii_graphic())
}

/// A sign-in waiting for Apple's callback.
struct Pending {
    challenge: String,
    nonce: String,
}

/// A verified sign-in waiting for the app that started it.
struct Ticket {
    challenge: String,
    subject: [u8; 32],
}

pub struct Auth {
    apple: Apple,
    team_id: String,
    pending: Mutex<Expiring<Pending>>,
    tickets: Mutex<Expiring<Ticket>>,
    /// Nonces given to the iPhone app and not used yet.
    nonces: Mutex<Expiring<()>>,
    store: Store,
    // Keep the order of cache changes identical to committed transactions.
    // Reads and long polls never wait for the database.
    mutations: tokio::sync::Mutex<()>,
    sessions: Arc<Sessions>,
    discovery: Arc<Discovery>,
    purged: Mutex<Instant>,
}

impl Auth {
    /// Opens the session database and prepares the Apple client. Nothing is
    /// sent to Apple until a sign-in needs it.
    pub async fn open(config: Config) -> io::Result<Arc<Self>> {
        let apple = Apple::new(&config)?;
        Self::with(config, apple).await
    }

    async fn with(config: Config, apple: Apple) -> io::Result<Arc<Self>> {
        let path = config.database.clone();
        let (store, rows) = tokio::task::spawn_blocking(move || {
            let store = Store::open(&path)?;
            let rows = store.load(unix_now())?;
            Ok::<_, io::Error>((store, rows))
        })
        .await
        .map_err(|_| io::Error::other("could not open the session database"))??;
        let sessions = Arc::new(Sessions::new(rows));
        let discovery = Arc::new(Discovery::new(sessions.clone()));
        Ok(Arc::new(Self {
            apple,
            team_id: config.team_id,
            pending: Mutex::new(Expiring::new(STATE_LIFETIME, MAX_PENDING)),
            tickets: Mutex::new(Expiring::new(TICKET_LIFETIME, MAX_TICKETS)),
            nonces: Mutex::new(Expiring::new(STATE_LIFETIME, MAX_PENDING)),
            store,
            mutations: tokio::sync::Mutex::new(()),
            sessions,
            discovery,
            purged: Mutex::new(Instant::now()),
        }))
    }

    /// The listener behind the TLS proxy: readiness, sign-in, sessions and
    /// the directory. Every response is marked `no-store`.
    pub fn router(self: &Arc<Self>) -> Router {
        let mut json = Router::new()
            .route("/v1/auth/apple/start", post(start))
            .route("/v1/auth/apple/exchange", post(exchange))
            .route("/v1/auth/session", get(session).delete(logout));
        if self.apple.serves_app() {
            json = json
                .route("/v1/auth/apple/native/start", post(native_start))
                .route("/v1/auth/apple/native/exchange", post(native_exchange))
                .route("/v1/auth/account/delete", post(delete_account));
        }
        let json = json.route_layer(DefaultBodyLimit::max(MAX_JSON));
        let callback = Router::new()
            .route(config::CALLBACK, post(callback))
            .route_layer(DefaultBodyLimit::max(MAX_CALLBACK));
        Router::new()
            .route("/v1/health", get(async || StatusCode::NO_CONTENT))
            .merge(json)
            .merge(callback)
            .with_state(self.clone())
            .merge(self.discovery.directory_routes())
            .fallback(async || StatusCode::NOT_FOUND)
            .layer(middleware::map_response(protect))
    }

    pub fn discovery(&self) -> &Discovery {
        &self.discovery
    }

    /// Expires listings, unfinished sign-ins and, now and then, sessions.
    pub fn tick(&self) {
        let now = Instant::now();
        self.discovery.expire();
        self.pending.lock().unwrap().expire(now);
        self.tickets.lock().unwrap().expire(now);
        self.nonces.lock().unwrap().expire(now);
        let mut purged = self.purged.lock().unwrap();
        if now.duration_since(*purged) >= PURGE_EVERY {
            *purged = now;
            let unix = unix_now();
            self.sessions.purge(unix);
            let store = self.store.clone();
            tokio::spawn(async move {
                let _ = store.purge(unix).await;
            });
        }
    }

    /// The pseudonymous account key for an Apple subject: SHA-256 over a
    /// fixed label, the team ID and the subject. The subject is never stored.
    fn account_key(&self, subject: &str) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"daylight.apple.account.v1\0");
        hash.update(self.team_id.as_bytes());
        hash.update(b"\0");
        hash.update(subject.as_bytes());
        hash.finalize().into()
    }

    async fn complete(&self, callback: Callback) -> Outcome {
        let Some(state) = callback.state.filter(|state| valid_token(state)) else {
            return Outcome::Failed;
        };
        // Spent by its first use, whatever the outcome.
        let Some(pending) = self
            .pending
            .lock()
            .unwrap()
            .take(&discovery::digest(&state), Instant::now())
        else {
            return Outcome::Failed;
        };
        if let Some(error) = callback.error {
            return if error == "user_cancelled_authorize" {
                Outcome::Cancelled
            } else {
                Outcome::Failed
            };
        }
        let Some(code) = callback.code.filter(|code| valid_code(code)) else {
            return Outcome::Failed;
        };
        let Ok(sign_in) = self.apple.verify(&code, &pending.nonce).await else {
            return Outcome::Failed;
        };
        let Some(ticket) = random_hex() else {
            return Outcome::Failed;
        };
        let held = Ticket {
            challenge: pending.challenge,
            subject: self.account_key(&sign_in.subject),
        };
        self.tickets
            .lock()
            .unwrap()
            .insert(discovery::digest(&ticket), held, Instant::now());
        Outcome::Ticket(ticket)
    }

    /// Checks a sign-in with Apple's sheet in the iPhone app. Any
    /// well-formed attempt spends the nonce.
    async fn confirm(&self, proof: AppleProof) -> Result<SignIn, StatusCode> {
        if !valid_token(&proof.nonce) || !valid_code(&proof.code) {
            return Err(StatusCode::BAD_REQUEST);
        }
        self.nonces
            .lock()
            .unwrap()
            .take(&discovery::digest(&proof.nonce), Instant::now())
            .ok_or(StatusCode::BAD_REQUEST)?;
        self.apple
            .verify_app(&proof.code, &proof.nonce)
            .await
            .map_err(|_| StatusCode::BAD_REQUEST)
    }

    /// Starts a session for the account. Sessions beyond the account's
    /// allowance end, withdrawing their listings and requests.
    async fn login(&self, subject: [u8; 32]) -> Result<Issued, StatusCode> {
        if self.sessions.len() >= MAX_SESSIONS {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        let token = random_hex().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let digest = discovery::digest(&token);
        let login = self
            .store
            .login(subject, digest, unix_now())
            .await
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        self.sessions.insert(digest, login.session);
        self.end(login.ended);
        Ok(Issued {
            token,
            expires_at: login.session.expires_at,
        })
    }

    /// Stops ended sessions authenticating, then withdraws their listings
    /// and requests.
    fn end(&self, ended: Ended) {
        for (digest, owner) in ended {
            self.sessions.remove(&digest);
            self.discovery.revoke(owner);
        }
    }

    /// Deletes the account a session is on, once the person has signed in
    /// again with the same Apple Account.
    async fn delete(&self, account: usize, proof: AppleProof) -> Result<(), StatusCode> {
        let unavailable = StatusCode::SERVICE_UNAVAILABLE;
        let sign_in = self.confirm(proof).await?;
        let subject = self.store.subject(account).await.map_err(|_| unavailable)?;
        // Another device may have just deleted it.
        let subject = subject.ok_or(StatusCode::UNAUTHORIZED)?;
        if subject != self.account_key(&sign_in.subject) {
            return Err(StatusCode::FORBIDDEN);
        }
        // Apple first. If it can't be asked, nothing has changed and the
        // person can try again, which needs the session.
        self.apple
            .revoke_app(&sign_in)
            .await
            .map_err(|_| unavailable)?;
        let _writer = self.mutations.lock().await;
        let ended = self.store.delete(account).await.map_err(|_| unavailable)?;
        self.end(ended);
        Ok(())
    }
}

/// Headers for every response on the public listener.
async fn protect(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    response
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, "Bearer")],
    )
        .into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Start {
    challenge: String,
}

#[derive(Serialize)]
struct Authorization {
    authorization_url: String,
}

/// Begins a sign-in for the app holding the verifier behind `challenge`.
async fn start(
    State(auth): State<Arc<Auth>>,
    body: Result<Json<Start>, JsonRejection>,
) -> Result<Json<Authorization>, StatusCode> {
    let challenge = body.map_err(|rejection| rejection.status())?.0.challenge;
    if !valid_token(&challenge) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let state = random_hex().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let nonce = random_hex().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let authorization_url = auth.apple.authorization_url(&state, &nonce);
    auth.pending.lock().unwrap().insert(
        discovery::digest(&state),
        Pending { challenge, nonce },
        Instant::now(),
    );
    Ok(Json(Authorization { authorization_url }))
}

/// Apple's form post. Other fields are ignored: Apple may add some.
#[derive(Deserialize)]
struct Callback {
    state: Option<String>,
    code: Option<String>,
    error: Option<String>,
}

enum Outcome {
    Ticket(String),
    Cancelled,
    Failed,
}

/// Always sends the browser back to the app, with a ticket or an error
/// that carries no detail.
async fn callback(
    State(auth): State<Arc<Auth>>,
    form: Result<Form<Callback>, FormRejection>,
) -> Response {
    let outcome = match form {
        Ok(Form(callback)) => auth.complete(callback).await,
        Err(_) => Outcome::Failed,
    };
    let location = match outcome {
        Outcome::Ticket(ticket) => format!("{APP}?ticket={ticket}"),
        Outcome::Cancelled => format!("{APP}?error=cancelled"),
        Outcome::Failed => format!("{APP}?error=failed"),
    };
    (StatusCode::SEE_OTHER, [(header::LOCATION, location)]).into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Exchange {
    ticket: String,
    verifier: String,
}

#[derive(Serialize)]
struct Issued {
    token: String,
    expires_at: u64,
}

async fn exchange(
    State(auth): State<Arc<Auth>>,
    body: Result<Json<Exchange>, JsonRejection>,
) -> Result<Json<Issued>, StatusCode> {
    let Exchange { ticket, verifier } = body.map_err(|rejection| rejection.status())?.0;
    if !valid_token(&ticket) || !valid_token(&verifier) {
        return Err(StatusCode::BAD_REQUEST);
    }
    // Any attempt spends the ticket, so a wrong verifier cannot be retried.
    let ticket = auth
        .tickets
        .lock()
        .unwrap()
        .take(&discovery::digest(&ticket), Instant::now())
        .ok_or(StatusCode::BAD_REQUEST)?;
    let challenge = hex(&Sha256::digest(verifier.as_bytes()));
    if !bool::from(challenge.as_bytes().ct_eq(ticket.challenge.as_bytes())) {
        return Err(StatusCode::BAD_REQUEST);
    }
    issue(auth, ticket.subject).await
}

/// Starts a session for the account and returns its token.
async fn issue(auth: Arc<Auth>, subject: [u8; 32]) -> Result<Json<Issued>, StatusCode> {
    // SQLite work runs on the blocking pool and outlives the HTTP request.
    // Finish applying any evictions even if the client has gone away.
    tokio::spawn(async move {
        let _writer = auth.mutations.lock().await;
        auth.login(subject).await.map(Json)
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
}

#[derive(Serialize)]
struct Nonce {
    nonce: String,
}

/// Begins a sign-in with Apple's sheet in the iPhone app. Apple repeats the
/// nonce in the identity token, which ties the token to this sign-in.
async fn native_start(State(auth): State<Arc<Auth>>) -> Result<Json<Nonce>, StatusCode> {
    let nonce = random_hex().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    auth.nonces
        .lock()
        .unwrap()
        .insert(discovery::digest(&nonce), (), Instant::now());
    Ok(Json(Nonce { nonce }))
}

/// What Apple's sheet gave the iPhone app, and the nonce it was shown with.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AppleProof {
    nonce: String,
    code: String,
}

async fn native_exchange(
    State(auth): State<Arc<Auth>>,
    body: Result<Json<AppleProof>, JsonRejection>,
) -> Result<Json<Issued>, StatusCode> {
    let proof = body.map_err(|rejection| rejection.status())?.0;
    let sign_in = auth.confirm(proof).await?;
    let subject = auth.account_key(&sign_in.subject);
    issue(auth, subject).await
}

/// Deletes the caller's account for every device: its sessions, their
/// listings and requests, and Daylight's authorization at Apple.
async fn delete_account(
    State(auth): State<Arc<Auth>>,
    headers: HeaderMap,
    body: Result<Json<AppleProof>, JsonRejection>,
) -> Response {
    let Some(session) =
        discovery::bearer(&headers).and_then(|digest| auth.sessions.get(&digest, unix_now()))
    else {
        return unauthorized();
    };
    let proof = match body {
        Ok(Json(proof)) => proof,
        Err(rejection) => return rejection.status().into_response(),
    };
    // Once Apple has revoked the sign-in, the account must go too, even if
    // the client has gone away.
    let deletion = tokio::spawn(async move { auth.delete(session.device.account, proof).await });
    match deletion.await {
        Ok(Ok(())) => StatusCode::NO_CONTENT.into_response(),
        Ok(Err(StatusCode::UNAUTHORIZED)) => unauthorized(),
        // A proxy in front may answer 503 while a deletion goes on, so say
        // when this service means it.
        Ok(Err(status @ StatusCode::SERVICE_UNAVAILABLE)) => {
            (status, [("daylight-account", "kept")]).into_response()
        }
        Ok(Err(status)) => status.into_response(),
        // The deletion stopped without saying how far it had got.
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

#[derive(Serialize)]
struct Expiry {
    expires_at: u64,
}

async fn session(State(auth): State<Arc<Auth>>, headers: HeaderMap) -> Response {
    match discovery::bearer(&headers).and_then(|digest| auth.sessions.get(&digest, unix_now())) {
        Some(session) => Json(Expiry {
            expires_at: session.expires_at,
        })
        .into_response(),
        None => unauthorized(),
    }
}

/// Ends the session at once and withdraws its listings and requests.
async fn logout(State(auth): State<Arc<Auth>>, headers: HeaderMap) -> Response {
    let Some(digest) = discovery::bearer(&headers)
        .filter(|digest| auth.sessions.get(digest, unix_now()).is_some())
    else {
        return unauthorized();
    };
    // A disconnect must not leave a deleted credential usable in memory.
    tokio::spawn(async move {
        let _writer = auth.mutations.lock().await;
        revoke(&auth, digest).await
    })
    .await
    .unwrap_or_else(|_| StatusCode::SERVICE_UNAVAILABLE.into_response())
}

async fn revoke(auth: &Auth, digest: [u8; 32]) -> Response {
    match auth.store.logout(digest).await {
        Ok(Some(owner)) => {
            auth.sessions.remove(&digest);
            auth.discovery.revoke(owner);
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(None) => {
            auth.sessions.remove(&digest);
            unauthorized()
        }
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

#[cfg(test)]
mod tests;
