//! Full sign-in flows against a local stand-in for Apple. Keys are made for
//! each run and subjects are synthetic. Nothing leaves the loopback
//! interface.
use super::*;
use crate::auth::{
    apple::{Endpoints, ISSUER},
    config::tests::config,
    store::{LIFETIME, PER_ACCOUNT, tests::Scratch},
};
use aws_lc_rs::{
    rand::SystemRandom,
    rsa::{KeyPair as RsaKeyPair, KeySize},
    signature::{KeyPair as _, RSA_PKCS1_SHA256},
};
use axum::{extract::State as Shared, response::Redirect};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use reqwest::{Client, Method, Url, redirect};
use serde_json::{Value, json};
use std::{collections::HashMap, fs, net::SocketAddr, sync::OnceLock};
use tokio::{net::TcpListener, sync::oneshot, task::JoinHandle};

const SERVICE: &str = "app.daylight.test.signin";
/// The iPhone app's own client ID.
const APP_ID: &str = "app.daylight.test.ios";
const REDIRECT_URI: &str = "https://connect.example.com/v1/auth/apple/callback";
const KID: &str = "test-key-1";
const SUBJECT: &str = "000001.0123456789abcdef0123456789abcdef.0001";
const OTHER_SUBJECT: &str = "000002.fedcba9876543210fedcba9876543210.0002";
const HOST: &str = "cf6dd78d-5022-4a67-87c6-1ec5a0614c5c";
const FAILED: &str = "app.daylight.mac://auth/apple?error=failed";
const CANCELLED: &str = "app.daylight.mac://auth/apple?error=cancelled";

/// Apple's signing key, and one Apple never published.
fn apple_key() -> &'static RsaKeyPair {
    static KEY: OnceLock<RsaKeyPair> = OnceLock::new();
    KEY.get_or_init(|| RsaKeyPair::generate(KeySize::Rsa2048).unwrap())
}

fn rogue_key() -> &'static RsaKeyPair {
    static KEY: OnceLock<RsaKeyPair> = OnceLock::new();
    KEY.get_or_init(|| RsaKeyPair::generate(KeySize::Rsa2048).unwrap())
}

fn encode(value: &Value) -> String {
    URL_SAFE_NO_PAD.encode(value.to_string())
}

fn sign(key: &RsaKeyPair, header: &Value, claims: &Value) -> String {
    let input = format!("{}.{}", encode(header), encode(claims));
    let mut signature = vec![0; key.public_modulus_len()];
    key.sign(
        &RSA_PKCS1_SHA256,
        &SystemRandom::new(),
        input.as_bytes(),
        &mut signature,
    )
    .unwrap();
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature))
}

fn jwk(key: &RsaKeyPair, kid: &str) -> Value {
    let public = key.public_key();
    json!({
        "kty": "RSA",
        "kid": kid,
        "use": "sig",
        "alg": "RS256",
        "n": URL_SAFE_NO_PAD.encode(public.modulus().big_endian_without_leading_zero()),
        "e": URL_SAFE_NO_PAD.encode(public.exponent().big_endian_without_leading_zero()),
    })
}

/// Identity token claims as Apple issues them without scopes.
fn claims(nonce: &str, subject: &str) -> Value {
    let now = unix_now();
    json!({
        "iss": ISSUER,
        "aud": SERVICE,
        "exp": now + 600,
        "iat": now,
        "sub": subject,
        "nonce": nonce,
        "nonce_supported": true,
        "auth_time": now,
    })
}

fn header() -> Value {
    json!({"alg": "RS256", "kid": KID})
}

/// Apple's answer for a code from its sheet in the iPhone app.
fn app_token(nonce: &str, subject: &str) -> Grant {
    let mut claims = claims(nonce, subject);
    claims["aud"] = json!(APP_ID);
    Grant::IdToken(sign(apple_key(), &header(), &claims))
}

/// What Apple's token endpoint answers for one authorization code.
enum Grant {
    IdToken(String),
    Body(&'static str),
    Status(u16),
    Redirect,
    Oversized,
    Slow,
}

struct Mock {
    /// The public half of the coordinator's throwaway client key.
    client_key: Vec<u8>,
    /// By client ID and code. Apple refuses a code redeemed as any client
    /// but the one it was issued to.
    grants: HashMap<(String, String), Grant>,
    keys: Value,
    token_requests: usize,
    key_requests: usize,
    /// Requests that followed a redirect. There must be none.
    redirected: usize,
    /// The client ID and refresh token of each revocation Apple accepted.
    revoked: Vec<(String, String)>,
    /// How Apple answers a revocation.
    revocation: StatusCode,
}

type Apple = Arc<Mutex<Mock>>;

/// Apple's checks on a request to redeem a code: the client, grant type and
/// the redirect URI used to start the sign-in, which only the browser's has.
fn valid_redemption(mock: &Mock, form: &HashMap<String, String>) -> bool {
    let field = |name: &str| form.get(name).map(String::as_str);
    let redirect_uri = match field("client_id") {
        Some(SERVICE) => Some(REDIRECT_URI),
        _ => None,
    };
    valid_client(mock, form)
        && field("grant_type") == Some("authorization_code")
        && field("redirect_uri") == redirect_uri
}

/// Apple's checks on every request: the client's ID and its secret.
fn valid_client(mock: &Mock, form: &HashMap<String, String>) -> bool {
    let field = |name: &str| form.get(name).map(String::as_str);
    let Some(secret) = field("client_secret") else {
        return false;
    };
    let Ok(header) = jsonwebtoken::decode_header(secret) else {
        return false;
    };
    let mut validation = Validation::new(Algorithm::ES256);
    validation.set_issuer(&["TEAM000001"]);
    validation.set_audience(&[ISSUER]);
    validation.sub = form.get("client_id").cloned();
    let signed = jsonwebtoken::decode::<Value>(
        secret,
        &DecodingKey::from_ec_der(&mock.client_key),
        &validation,
    );
    header.kid.as_deref() == Some("KEY0000001")
        && signed.is_ok_and(|token| {
            token.claims["exp"].as_u64().unwrap() - token.claims["iat"].as_u64().unwrap() <= 300
        })
        && [Some(SERVICE), Some(APP_ID)].contains(&field("client_id"))
}

async fn revoke_endpoint(
    Shared(apple): Shared<Apple>,
    Form(form): Form<HashMap<String, String>>,
) -> StatusCode {
    let mut mock = apple.lock().unwrap();
    if !valid_client(&mock, &form) || form["token_type_hint"] != "refresh_token" {
        return StatusCode::BAD_REQUEST;
    }
    if mock.revocation == StatusCode::OK {
        let revoked = (form["client_id"].clone(), form["token"].clone());
        mock.revoked.push(revoked);
    }
    mock.revocation
}

async fn token_endpoint(
    Shared(apple): Shared<Apple>,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let grant = {
        let mut mock = apple.lock().unwrap();
        mock.token_requests += 1;
        if !valid_redemption(&mock, &form) {
            return (StatusCode::BAD_REQUEST, r#"{"error":"invalid_client"}"#).into_response();
        }
        // Codes are single use at Apple too.
        mock.grants
            .remove(&(form["client_id"].clone(), form["code"].clone()))
    };
    let json = [(header::CONTENT_TYPE, "application/json")];
    match grant {
        None => (StatusCode::BAD_REQUEST, r#"{"error":"invalid_grant"}"#).into_response(),
        Some(Grant::IdToken(id_token)) => (
            json,
            json!({
                "access_token": "test-access",
                "token_type": "Bearer",
                "expires_in": 3600,
                "refresh_token": format!("refresh-{}", form["code"]),
                "id_token": id_token,
            })
            .to_string(),
        )
            .into_response(),
        Some(Grant::Body(body)) => (json, body).into_response(),
        Some(Grant::Status(status)) => StatusCode::from_u16(status).unwrap().into_response(),
        Some(Grant::Redirect) => Redirect::temporary("/auth/elsewhere").into_response(),
        Some(Grant::Oversized) => (json, " ".repeat(65 * 1024)).into_response(),
        Some(Grant::Slow) => {
            tokio::time::sleep(Duration::from_secs(3)).await;
            StatusCode::BAD_REQUEST.into_response()
        }
    }
}

async fn keys_endpoint(Shared(apple): Shared<Apple>) -> Response {
    let mut mock = apple.lock().unwrap();
    mock.key_requests += 1;
    Json(mock.keys.clone()).into_response()
}

async fn redirected(Shared(apple): Shared<Apple>) -> StatusCode {
    apple.lock().unwrap().redirected += 1;
    StatusCode::OK
}

struct Server {
    address: SocketAddr,
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

async fn serve(router: Router) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                let _ = stopped.await;
            })
            .await
            .unwrap();
    });
    Server {
        address,
        stop,
        task,
    }
}

struct Harness {
    scratch: Scratch,
    apple: Apple,
    /// Dropping it would stop the stand-in.
    apple_server: Server,
    auth: Arc<Auth>,
    server: Server,
    http: Client,
}

/// The coordinator, using the stand-in's plain-HTTP endpoints with the
/// production client's redirect, proxy and size policies. Only tests can
/// build [`Endpoints`] other than Apple's. Each call makes a new client key
/// and tells the stand-in its public half.
async fn open(scratch: &Scratch, apple: &Apple, address: SocketAddr) -> Arc<Auth> {
    let (mut settings, public) = config("https://connect.example.com");
    settings.database = scratch.path("sessions.sqlite3");
    settings.app_id = Some(APP_ID.into());
    apple.lock().unwrap().client_key = public;
    let endpoint = |name| Url::parse(&format!("http://{address}/auth/{name}")).unwrap();
    let endpoints = Endpoints {
        token: endpoint("token"),
        keys: endpoint("keys"),
        revoke: endpoint("revoke"),
    };
    let client = apple::local_client(Duration::from_secs(1));
    let apple = apple::Apple::with(&settings, client, endpoints);
    Auth::with(settings, apple).await.unwrap()
}

/// A client for the coordinator's API that, like the app, follows nothing.
fn browser() -> Client {
    Client::builder()
        .redirect(redirect::Policy::none())
        .no_proxy()
        .build()
        .unwrap()
}

impl Harness {
    async fn new() -> Self {
        let scratch = Scratch::new();
        let mock = Arc::new(Mutex::new(Mock {
            client_key: Vec::new(),
            grants: HashMap::new(),
            keys: json!({"keys": [
                {"kty": "EC", "kid": "other", "crv": "P-256", "x": "AA", "y": "AA"},
                jwk(apple_key(), KID),
                {"kty": "RSA", "kid": "broken", "n": 5},
            ]}),
            token_requests: 0,
            key_requests: 0,
            redirected: 0,
            revoked: Vec::new(),
            revocation: StatusCode::OK,
        }));
        let apple_server = serve(
            Router::new()
                .route("/auth/token", post(token_endpoint))
                .route("/auth/keys", get(keys_endpoint))
                .route("/auth/revoke", post(revoke_endpoint))
                .route("/auth/elsewhere", axum::routing::any(redirected))
                .with_state(mock.clone()),
        )
        .await;
        let auth = open(&scratch, &mock, apple_server.address).await;
        let server = serve(auth.router()).await;
        Self {
            scratch,
            apple: mock,
            apple_server,
            auth,
            server,
            http: browser(),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.server.address)
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> reqwest::Response {
        let mut request = self.http.request(method, self.url(path));
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        if let Some(body) = body {
            request = request
                .header(header::CONTENT_TYPE, "application/json")
                .body(body.to_string());
        }
        request.send().await.unwrap()
    }

    /// Starts a sign-in, returning the state and nonce Apple would receive.
    async fn begin(&self, verifier: &str) -> (String, String) {
        let reply = self
            .send(
                Method::POST,
                "/v1/auth/apple/start",
                None,
                Some(json!({"challenge": challenge(verifier)})),
            )
            .await;
        assert_eq!(reply.status(), 200);
        let body = read(reply).await;
        assert_eq!(body.as_object().unwrap().len(), 1);
        let url = Url::parse(body["authorization_url"].as_str().unwrap()).unwrap();
        let field = |name: &str| {
            url.query_pairs()
                .find(|(key, _)| key == name)
                .unwrap()
                .1
                .into_owned()
        };
        (field("state"), field("nonce"))
    }

    /// Apple issues `code` to the Mac app's browser sheet.
    fn grant(&self, code: &str, grant: Grant) {
        self.issue(SERVICE, code, grant);
    }

    fn issue(&self, client: &str, code: &str, grant: Grant) {
        let key = (client.to_owned(), code.to_owned());
        self.apple.lock().unwrap().grants.insert(key, grant);
    }

    /// The nonce for a sign-in with Apple's sheet in the iPhone app.
    async fn native_nonce(&self) -> String {
        let reply = self
            .send(Method::POST, "/v1/auth/apple/native/start", None, None)
            .await;
        assert_eq!(reply.status(), 200);
        assert_eq!(reply.headers()[header::CACHE_CONTROL], "no-store");
        let body = read(reply).await;
        assert_eq!(body.as_object().unwrap().len(), 1);
        let nonce = body["nonce"].as_str().unwrap().to_owned();
        assert!(valid_token(&nonce));
        nonce
    }

    async fn native_exchange(&self, nonce: &str, code: &str) -> reqwest::Response {
        self.send(
            Method::POST,
            "/v1/auth/apple/native/exchange",
            None,
            Some(json!({"nonce": nonce, "code": code})),
        )
        .await
    }

    /// The nonce and code from a completed sheet for `subject`.
    async fn sheet(&self, subject: &str) -> (String, String) {
        let nonce = self.native_nonce().await;
        let code = random_hex().unwrap();
        self.issue(APP_ID, &code, app_token(&nonce, subject));
        (nonce, code)
    }

    async fn delete_account(&self, token: &str, nonce: &str, code: &str) -> reqwest::Response {
        self.send(
            Method::POST,
            "/v1/auth/account/delete",
            Some(token),
            Some(json!({"nonce": nonce, "code": code})),
        )
        .await
    }

    /// Whether the session still authenticates.
    async fn is_live(&self, token: &str) -> bool {
        let reply = self
            .send(Method::GET, "/v1/auth/session", Some(token), None)
            .await;
        reply.status() == 200
    }

    /// A complete sign-in on an iPhone, returning the session token.
    async fn sign_in_on_iphone(&self, subject: &str) -> (String, u64) {
        let (nonce, code) = self.sheet(subject).await;
        let reply = self.native_exchange(&nonce, &code).await;
        assert_eq!(reply.status(), 200);
        assert_eq!(reply.headers()[header::CACHE_CONTROL], "no-store");
        let body = read(reply).await;
        assert_eq!(body.as_object().unwrap().len(), 2);
        let token = body["token"].as_str().unwrap().to_owned();
        assert!(valid_token(&token));
        (token, body["expires_at"].as_u64().unwrap())
    }

    /// Apple's form post, returning where the browser is sent.
    async fn callback(&self, fields: &[(&str, &str)]) -> String {
        let reply = self
            .http
            .post(self.url("/v1/auth/apple/callback"))
            .form(fields)
            .send()
            .await
            .unwrap();
        assert_eq!(reply.status(), 303);
        reply.headers()[header::LOCATION]
            .to_str()
            .unwrap()
            .to_owned()
    }

    async fn exchange(&self, ticket: &str, verifier: &str) -> reqwest::Response {
        self.send(
            Method::POST,
            "/v1/auth/apple/exchange",
            None,
            Some(json!({"ticket": ticket, "verifier": verifier})),
        )
        .await
    }

    /// A complete sign-in for `subject`, returning the session token.
    async fn sign_in(&self, subject: &str) -> (String, u64) {
        let verifier = random_hex().unwrap();
        let (state, nonce) = self.begin(&verifier).await;
        let code = random_hex().unwrap();
        self.grant(
            &code,
            Grant::IdToken(sign(apple_key(), &header(), &claims(&nonce, subject))),
        );
        let location = self.callback(&[("state", &state), ("code", &code)]).await;
        let ticket = location
            .strip_prefix("app.daylight.mac://auth/apple?ticket=")
            .unwrap();
        assert!(valid_token(ticket));
        let reply = self.exchange(ticket, &verifier).await;
        assert_eq!(reply.status(), 200);
        assert_eq!(reply.headers()[header::CACHE_CONTROL], "no-store");
        let body = read(reply).await;
        assert_eq!(body.as_object().unwrap().len(), 2);
        let token = body["token"].as_str().unwrap().to_owned();
        assert!(valid_token(&token));
        (token, body["expires_at"].as_u64().unwrap())
    }

    async fn hosts(&self, token: &str) -> Value {
        let reply = self.send(Method::GET, "/v1/hosts", Some(token), None).await;
        assert_eq!(reply.status(), 200);
        read(reply).await
    }

    async fn publish(&self, token: &str) -> u16 {
        self.send(
            Method::PUT,
            &format!("/v1/hosts/{HOST}"),
            Some(token),
            Some(json!({"name": "Mac Studio"})),
        )
        .await
        .status()
        .as_u16()
    }

    /// Stops the listener and closes the database, as a restart would.
    async fn restart(self) -> Self {
        let Self {
            scratch,
            apple,
            apple_server,
            auth,
            server,
            http,
        } = self;
        drop(http);
        let _ = server.stop.send(());
        server.task.await.unwrap();
        drop(auth);
        let auth = open(&scratch, &apple, apple_server.address).await;
        let server = serve(auth.router()).await;
        Self {
            scratch,
            apple,
            apple_server,
            auth,
            server,
            http: browser(),
        }
    }
}

fn challenge(verifier: &str) -> String {
    hex(&Sha256::digest(verifier.as_bytes()))
}

async fn read(reply: reqwest::Response) -> Value {
    serde_json::from_slice(&reply.bytes().await.unwrap()).unwrap()
}

#[tokio::test]
async fn a_session_authorizes_only_its_own_account_until_it_signs_out() {
    let harness = Harness::new().await;
    let started = unix_now();
    let (studio, expires_at) = harness.sign_in(SUBJECT).await;
    let (laptop, _) = harness.sign_in(SUBJECT).await;
    let (stranger, _) = harness.sign_in(OTHER_SUBJECT).await;
    assert!((started + LIFETIME..=unix_now() + LIFETIME).contains(&expires_at));
    // Keys were fetched once for three sign-ins.
    assert_eq!(harness.apple.lock().unwrap().key_requests, 1);

    let reply = harness
        .send(Method::GET, "/v1/auth/session", Some(&studio), None)
        .await;
    assert_eq!(reply.status(), 200);
    assert_eq!(reply.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(read(reply).await, json!({"expires_at": expires_at}));

    // The session token works as a device credential, scoped to its account.
    assert_eq!(harness.publish(&studio).await, 204);
    assert_eq!(
        harness.hosts(&laptop).await,
        json!({"hosts": [{"id": HOST, "name": "Mac Studio"}]})
    );
    assert_eq!(harness.hosts(&stranger).await, json!({"hosts": []}));
    assert_eq!(harness.publish(&laptop).await, 403);
    assert_eq!(harness.publish(&stranger).await, 204);
    let requests = format!("/v1/hosts/{HOST}/requests");
    let wake = json!({"request": "AAAA"});
    let queued = harness
        .send(Method::POST, &requests, Some(&laptop), Some(wake))
        .await;
    assert_eq!(queued.status(), 202);

    // Signing out ends the session at once and withdraws its listing.
    let ended = harness
        .send(Method::DELETE, "/v1/auth/session", Some(&studio), None)
        .await;
    assert_eq!(ended.status(), 204);
    for method in [Method::GET, Method::DELETE] {
        let reply = harness
            .send(method, "/v1/auth/session", Some(&studio), None)
            .await;
        assert_eq!(reply.status(), 401);
        assert_eq!(reply.headers()[header::WWW_AUTHENTICATE], "Bearer");
    }
    assert_eq!(harness.hosts(&laptop).await, json!({"hosts": []}));
    let refused = harness
        .send(Method::GET, "/v1/hosts", Some(&studio), None)
        .await;
    assert_eq!(refused.status(), 401);
    assert_eq!(harness.publish(&studio).await, 401);
    // The other account's listing with the same ID stays.
    assert_eq!(harness.hosts(&stranger).await["hosts"][0]["id"], HOST);

    // The database holds neither the subject nor any session token.
    let stored = fs::read(harness.scratch.path("sessions.sqlite3")).unwrap();
    let text = String::from_utf8_lossy(&stored);
    for secret in [SUBJECT, &studio, &laptop, &stranger] {
        assert!(!text.contains(secret));
    }
}

#[tokio::test]
async fn sessions_survive_a_restart_and_sign_out_is_permanent() {
    let harness = Harness::new().await;
    let (kept, expires_at) = harness.sign_in(SUBJECT).await;
    let (ended, _) = harness.sign_in(SUBJECT).await;
    let reply = harness
        .send(Method::DELETE, "/v1/auth/session", Some(&ended), None)
        .await;
    assert_eq!(reply.status(), 204);

    let harness = harness.restart().await;
    let reply = harness
        .send(Method::GET, "/v1/auth/session", Some(&kept), None)
        .await;
    assert_eq!(read(reply).await, json!({"expires_at": expires_at}));
    assert_eq!(harness.publish(&kept).await, 204);
    let gone = harness
        .send(Method::GET, "/v1/auth/session", Some(&ended), None)
        .await;
    assert_eq!(gone.status(), 401);
    assert_eq!(harness.publish(&ended).await, 401);
}

#[tokio::test]
async fn a_new_session_beyond_the_allowance_ends_the_oldest_and_its_listing() {
    let harness = Harness::new().await;
    let (oldest, _) = harness.sign_in(SUBJECT).await;
    assert_eq!(harness.publish(&oldest).await, 204);
    let mut newest = String::new();
    for _ in 1..PER_ACCOUNT {
        newest = harness.sign_in(SUBJECT).await.0;
    }
    assert_eq!(harness.hosts(&newest).await["hosts"][0]["id"], HOST);
    let (latest, _) = harness.sign_in(SUBJECT).await;
    let reply = harness
        .send(Method::GET, "/v1/auth/session", Some(&oldest), None)
        .await;
    assert_eq!(reply.status(), 401);
    assert_eq!(harness.hosts(&latest).await, json!({"hosts": []}));
    assert_eq!(harness.publish(&latest).await, 204);
}

#[tokio::test]
async fn an_iphone_signs_in_to_the_same_account_as_its_owners_macs() {
    let harness = Harness::new().await;
    let started = unix_now();
    let (studio, _) = harness.sign_in(SUBJECT).await;
    let (iphone, expires_at) = harness.sign_in_on_iphone(SUBJECT).await;
    let (stranger, _) = harness.sign_in_on_iphone(OTHER_SUBJECT).await;
    assert!((started + LIFETIME..=unix_now() + LIFETIME).contains(&expires_at));

    assert_eq!(harness.publish(&studio).await, 204);
    assert_eq!(
        harness.hosts(&iphone).await,
        json!({"hosts": [{"id": HOST, "name": "Mac Studio"}]})
    );
    assert_eq!(harness.hosts(&stranger).await, json!({"hosts": []}));

    // It reports its expiry and signs out as a Mac's session does.
    let reply = harness
        .send(Method::GET, "/v1/auth/session", Some(&iphone), None)
        .await;
    assert_eq!(read(reply).await, json!({"expires_at": expires_at}));
    let ended = harness
        .send(Method::DELETE, "/v1/auth/session", Some(&iphone), None)
        .await;
    assert_eq!(ended.status(), 204);
    let refused = harness
        .send(Method::GET, "/v1/hosts", Some(&iphone), None)
        .await;
    assert_eq!(refused.status(), 401);
    assert_eq!(harness.hosts(&studio).await["hosts"][0]["id"], HOST);
}

#[tokio::test]
async fn an_iphones_nonce_works_once_and_only_with_its_own_sheet() {
    let harness = Harness::new().await;
    let (nonce, code) = harness.sheet(SUBJECT).await;
    assert_eq!(harness.native_exchange(&nonce, &code).await.status(), 200);
    // Replayed, even if Apple would take the code again.
    harness.issue(APP_ID, &code, app_token(&nonce, SUBJECT));
    assert_eq!(harness.native_exchange(&nonce, &code).await.status(), 400);

    // Another sheet's code carries another nonce, and spends this one.
    let (nonce, code) = harness.sheet(SUBJECT).await;
    let (other, _) = harness.sheet(SUBJECT).await;
    assert_eq!(harness.native_exchange(&other, &code).await.status(), 400);
    harness.issue(APP_ID, &code, app_token(&other, SUBJECT));
    assert_eq!(harness.native_exchange(&other, &code).await.status(), 400);
    harness.issue(APP_ID, &code, app_token(&nonce, SUBJECT));
    assert_eq!(harness.native_exchange(&nonce, &code).await.status(), 200);

    // One this service never gave out, and one that lapsed, never reach Apple.
    let requests = harness.apple.lock().unwrap().token_requests;
    let unknown = random_hex().unwrap();
    harness.issue(APP_ID, "code-1", app_token(&unknown, SUBJECT));
    let refused = harness.native_exchange(&unknown, "code-1").await;
    assert_eq!(refused.status(), 400);
    let (nonce, code) = harness.sheet(SUBJECT).await;
    let later = Instant::now() + STATE_LIFETIME;
    harness.auth.nonces.lock().unwrap().expire(later);
    assert_eq!(harness.native_exchange(&nonce, &code).await.status(), 400);
    assert_eq!(harness.apple.lock().unwrap().token_requests, requests);
}

#[tokio::test]
async fn the_browser_and_iphone_sign_ins_never_stand_in_for_each_other() {
    let harness = Harness::new().await;
    let browser_token =
        |nonce: &str| Grant::IdToken(sign(apple_key(), &header(), &claims(nonce, SUBJECT)));
    // The browser's nonce and code aren't the app's.
    let (state, nonce) = harness.begin(&random_hex().unwrap()).await;
    harness.grant("code-1", browser_token(&nonce));
    let refused = harness.native_exchange(&nonce, "code-1").await;
    assert_eq!(refused.status(), 400);
    let native = harness.native_nonce().await;
    let refused = harness.native_exchange(&native, "code-1").await;
    assert_eq!(refused.status(), 400);
    // Nor is an identity token issued to the browser, even for this nonce.
    let native = harness.native_nonce().await;
    harness.issue(APP_ID, "code-2", browser_token(&native));
    let refused = harness.native_exchange(&native, "code-2").await;
    assert_eq!(refused.status(), 400);
    // Nor do the app's work in the browser.
    harness.grant("code-3", app_token(&nonce, SUBJECT));
    let location = harness
        .callback(&[("state", &state), ("code", "code-3")])
        .await;
    assert_eq!(location, FAILED);
    let native = harness.native_nonce().await;
    let location = harness
        .callback(&[("state", &native), ("code", "code-1")])
        .await;
    assert_eq!(location, FAILED);
}

#[tokio::test]
async fn an_iphone_sign_in_apple_refuses_starts_no_session() {
    let harness = Harness::new().await;
    for (code, grant) in [
        ("error", Grant::Status(500)),
        ("redirect", Grant::Redirect),
        ("oversized", Grant::Oversized),
        ("slow", Grant::Slow),
        ("no-token", Grant::Body(r#"{"access_token":"x"}"#)),
    ] {
        let nonce = harness.native_nonce().await;
        harness.issue(APP_ID, code, grant);
        let refused = harness.native_exchange(&nonce, code).await;
        assert_eq!(refused.status(), 400, "{code}");
        assert!(refused.bytes().await.unwrap().is_empty());
    }
    let nonce = harness.native_nonce().await;
    let forged = sign(rogue_key(), &header(), &{
        let mut claims = claims(&nonce, SUBJECT);
        claims["aud"] = json!(APP_ID);
        claims
    });
    harness.issue(APP_ID, "forged", Grant::IdToken(forged));
    let refused = harness.native_exchange(&nonce, "forged").await;
    assert_eq!(refused.status(), 400);
    let unknown = harness
        .native_exchange(&harness.native_nonce().await, "never-issued")
        .await;
    assert_eq!(unknown.status(), 400);
    assert_eq!(harness.auth.sessions.len(), 0);
    assert_eq!(harness.apple.lock().unwrap().redirected, 0);
    // Codes no longer than Apple's can be are asked about. Others aren't.
    let requests = harness.apple.lock().unwrap().token_requests;
    for code in ["", "a b", "é", &"c".repeat(MAX_CODE + 1)] {
        let nonce = harness.native_nonce().await;
        let refused = harness.native_exchange(&nonce, code).await;
        assert_eq!(refused.status(), 400, "{code}");
    }
    assert_eq!(harness.apple.lock().unwrap().token_requests, requests);
}

#[tokio::test]
async fn deleting_an_account_signs_out_its_devices_and_revokes_it_at_apple() {
    let harness = Harness::new().await;
    let (studio, _) = harness.sign_in(SUBJECT).await;
    let (iphone, _) = harness.sign_in_on_iphone(SUBJECT).await;
    let (stranger, _) = harness.sign_in(OTHER_SUBJECT).await;
    assert_eq!(harness.publish(&studio).await, 204);
    assert_eq!(harness.publish(&stranger).await, 204);
    let requests = format!("/v1/hosts/{HOST}/requests");
    let wait = format!("{requests}?wait=25");
    let poll = harness.send(Method::GET, &wait, Some(&studio), None);
    let deletion = async {
        // Let the poll start waiting.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let (nonce, code) = harness.sheet(SUBJECT).await;
        let reply = harness.delete_account(&iphone, &nonce, &code).await;
        (reply, code)
    };
    let (poll, (deleted, code)) = tokio::join!(poll, deletion);
    assert_eq!(deleted.status(), 204);
    assert_eq!(deleted.headers()[header::CACHE_CONTROL], "no-store");
    // The Mac's listing went with its session, so its poll ended at once.
    assert_eq!(poll.status(), 404);

    for token in [&studio, &iphone] {
        assert!(!harness.is_live(token).await);
        assert_eq!(harness.publish(token).await, 401);
    }
    assert_eq!(
        harness.apple.lock().unwrap().revoked,
        [(APP_ID.to_owned(), format!("refresh-{code}"))]
    );
    // Nobody else is affected.
    assert_eq!(harness.hosts(&stranger).await["hosts"][0]["id"], HOST);

    // It's gone from the disk too, and signing in again starts afresh.
    let harness = harness.restart().await;
    assert!(!harness.is_live(&studio).await);
    assert!(!harness.is_live(&iphone).await);
    assert!(harness.is_live(&stranger).await);
    let stored = fs::read(harness.scratch.path("sessions.sqlite3")).unwrap();
    let key = harness.auth.account_key(SUBJECT);
    assert!(!stored.windows(32).any(|bytes| bytes == key));
    let kept = harness.auth.account_key(OTHER_SUBJECT);
    assert!(stored.windows(32).any(|bytes| bytes == kept));
    assert!(!String::from_utf8_lossy(&stored).contains("refresh-"));
    let (again, _) = harness.sign_in_on_iphone(SUBJECT).await;
    assert_eq!(harness.hosts(&again).await, json!({"hosts": []}));
}

#[tokio::test]
async fn only_the_accounts_own_fresh_apple_sign_in_deletes_it() {
    let harness = Harness::new().await;
    let (iphone, _) = harness.sign_in_on_iphone(SUBJECT).await;
    let (stranger, _) = harness.sign_in_on_iphone(OTHER_SUBJECT).await;

    // The sheet may be signed in to a different Apple Account.
    let (nonce, code) = harness.sheet(OTHER_SUBJECT).await;
    let other = harness.delete_account(&iphone, &nonce, &code).await;
    assert_eq!(other.status(), 403);
    // A spent sign-in proves nothing now.
    let (nonce, code) = harness.sheet(SUBJECT).await;
    assert_eq!(harness.native_exchange(&nonce, &code).await.status(), 200);
    let spent = harness.delete_account(&iphone, &nonce, &code).await;
    assert_eq!(spent.status(), 400);
    // Nor does one Apple refuses.
    let nonce = harness.native_nonce().await;
    let refused = harness
        .delete_account(&iphone, &nonce, "never-issued")
        .await;
    assert_eq!(refused.status(), 400);

    // Without a session, the sign-in isn't spent or shown to Apple.
    let (nonce, code) = harness.sheet(SUBJECT).await;
    let requests = harness.apple.lock().unwrap().token_requests;
    let unknown = random_hex().unwrap();
    let signed_out = harness.delete_account(&unknown, &nonce, &code).await;
    assert_eq!(signed_out.status(), 401);
    assert_eq!(signed_out.headers()[header::WWW_AUTHENTICATE], "Bearer");
    assert_eq!(harness.apple.lock().unwrap().token_requests, requests);

    // So far nothing was deleted or revoked. The same sign-in still works.
    assert!(harness.is_live(&iphone).await);
    assert!(harness.is_live(&stranger).await);
    assert!(harness.apple.lock().unwrap().revoked.is_empty());
    let deleted = harness.delete_account(&iphone, &nonce, &code).await;
    assert_eq!(deleted.status(), 204);
    assert!(!harness.is_live(&iphone).await);
    assert!(harness.is_live(&stranger).await);
}

#[tokio::test]
async fn an_account_apple_did_not_revoke_stays_so_the_person_can_try_again() {
    let harness = Harness::new().await;
    let (studio, _) = harness.sign_in(SUBJECT).await;
    let (iphone, _) = harness.sign_in_on_iphone(SUBJECT).await;
    assert_eq!(harness.publish(&studio).await, 204);
    for status in [
        StatusCode::BAD_REQUEST,
        StatusCode::TEMPORARY_REDIRECT,
        StatusCode::INTERNAL_SERVER_ERROR,
    ] {
        harness.apple.lock().unwrap().revocation = status;
        let (nonce, code) = harness.sheet(SUBJECT).await;
        let failed = harness.delete_account(&iphone, &nonce, &code).await;
        assert_eq!(failed.status(), 503, "{status}");
        assert_eq!(failed.headers()["daylight-account"], "kept", "{status}");
    }
    harness.apple.lock().unwrap().revocation = StatusCode::OK;
    // Apple always gives a refresh token. Without one, nothing can be revoked.
    let nonce = harness.native_nonce().await;
    let Grant::IdToken(token) = app_token(&nonce, SUBJECT) else {
        unreachable!()
    };
    let body = json!({"id_token": token}).to_string();
    harness.issue(APP_ID, "no-refresh", Grant::Body(body.leak()));
    let failed = harness.delete_account(&iphone, &nonce, "no-refresh").await;
    assert_eq!(failed.status(), 503);
    assert_eq!(failed.headers()["daylight-account"], "kept");

    assert!(harness.apple.lock().unwrap().revoked.is_empty());
    assert!(harness.is_live(&studio).await);
    assert_eq!(harness.hosts(&iphone).await["hosts"][0]["id"], HOST);
    let (nonce, code) = harness.sheet(SUBJECT).await;
    let deleted = harness.delete_account(&iphone, &nonce, &code).await;
    assert_eq!(deleted.status(), 204);
    assert!(!harness.is_live(&studio).await);
}

#[tokio::test]
async fn a_deletion_finishes_after_the_http_client_disconnects() {
    let harness = Harness::new().await;
    let (studio, _) = harness.sign_in(SUBJECT).await;
    let (iphone, _) = harness.sign_in_on_iphone(SUBJECT).await;
    let (nonce, code) = harness.sheet(SUBJECT).await;
    let mut headers = HeaderMap::new();
    headers.insert(
        header::AUTHORIZATION,
        format!("Bearer {iphone}").parse().unwrap(),
    );

    // Drop the HTTP handler at its first suspension point, before Apple has
    // been asked anything.
    let body = Ok(Json(AppleProof { nonce, code }));
    let mut request = Box::pin(delete_account(State(harness.auth.clone()), headers, body));
    std::future::poll_fn(|cx| {
        let _ = request.as_mut().poll(cx);
        std::task::Poll::Ready(())
    })
    .await;
    drop(request);

    tokio::time::timeout(Duration::from_secs(5), async {
        while harness.is_live(&studio).await || harness.is_live(&iphone).await {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the account outlived the disconnection");
    assert_eq!(harness.apple.lock().unwrap().revoked.len(), 1);
}

#[tokio::test]
async fn states_and_tickets_work_once_and_only_with_the_matching_verifier() {
    let harness = Harness::new().await;
    let verifier = random_hex().unwrap();
    let (state, nonce) = harness.begin(&verifier).await;
    harness.grant(
        "code-1",
        Grant::IdToken(sign(apple_key(), &header(), &claims(&nonce, SUBJECT))),
    );
    // Apple may post other fields. They are ignored.
    let location = harness
        .callback(&[
            ("state", &state),
            ("code", "code-1"),
            ("user", "{}"),
            ("id_token", "ignored"),
        ])
        .await;
    let ticket = location.rsplit_once('=').unwrap().1.to_owned();
    // Replaying Apple's post finds the state spent.
    harness.grant(
        "code-1",
        Grant::IdToken(sign(apple_key(), &header(), &claims(&nonce, SUBJECT))),
    );
    let replay = harness
        .callback(&[("state", &state), ("code", "code-1")])
        .await;
    assert_eq!(replay, FAILED);

    // A wrong verifier spends the ticket.
    let wrong = random_hex().unwrap();
    assert_eq!(harness.exchange(&ticket, &wrong).await.status(), 400);
    assert_eq!(harness.exchange(&ticket, &verifier).await.status(), 400);

    // A ticket redeemed once cannot be redeemed again.
    let verifier = random_hex().unwrap();
    let (state, nonce) = harness.begin(&verifier).await;
    harness.grant(
        "code-2",
        Grant::IdToken(sign(apple_key(), &header(), &claims(&nonce, SUBJECT))),
    );
    let location = harness
        .callback(&[("state", &state), ("code", "code-2")])
        .await;
    let ticket = location.rsplit_once('=').unwrap().1.to_owned();
    assert_eq!(harness.exchange(&ticket, &verifier).await.status(), 200);
    assert_eq!(harness.exchange(&ticket, &verifier).await.status(), 400);
    // A state's nonce belongs to that state only.
    let (other_state, _) = harness.begin(&verifier).await;
    harness.grant(
        "code-3",
        Grant::IdToken(sign(apple_key(), &header(), &claims(&nonce, SUBJECT))),
    );
    let mixed = harness
        .callback(&[("state", &other_state), ("code", "code-3")])
        .await;
    assert_eq!(mixed, FAILED);
}

#[tokio::test]
async fn cancelled_unknown_and_malformed_callbacks_carry_no_ticket() {
    let harness = Harness::new().await;
    let (state, _) = harness.begin(&random_hex().unwrap()).await;
    let cancelled = [
        ("state", state.as_str()),
        ("error", "user_cancelled_authorize"),
    ];
    assert_eq!(harness.callback(&cancelled).await, CANCELLED);
    assert_eq!(harness.callback(&cancelled).await, FAILED);

    let (state, _) = harness.begin(&random_hex().unwrap()).await;
    let failed = [("state", state.as_str()), ("error", "invalid_request")];
    assert_eq!(harness.callback(&failed).await, FAILED);

    let unknown = random_hex().unwrap();
    let uppercase = random_hex().unwrap().to_uppercase();
    let (state, _) = harness.begin(&random_hex().unwrap()).await;
    for fields in [
        vec![("state", unknown.as_str()), ("code", "code")],
        vec![("state", uppercase.as_str()), ("code", "code")],
        vec![("code", "code")],
        vec![],
        vec![("state", state.as_str())],
    ] {
        assert_eq!(harness.callback(&fields).await, FAILED);
    }
    let (state, _) = harness.begin(&random_hex().unwrap()).await;
    let long = "c".repeat(MAX_CODE + 1);
    let fields = [("state", state.as_str()), ("code", long.as_str())];
    assert_eq!(harness.callback(&fields).await, FAILED);
    let (state, _) = harness.begin(&random_hex().unwrap()).await;
    let duplicated = [("state", state.as_str()), ("state", state.as_str())];
    assert_eq!(harness.callback(&duplicated).await, FAILED);

    // Not a form, or too large: still back to the app.
    for (kind, body) in [
        ("application/json", "{}".to_owned()),
        (
            "application/x-www-form-urlencoded",
            format!("state={}", "a".repeat(MAX_CALLBACK)),
        ),
    ] {
        let reply = harness
            .http
            .post(harness.url("/v1/auth/apple/callback"))
            .header(header::CONTENT_TYPE, kind)
            .body(body)
            .send()
            .await
            .unwrap();
        assert_eq!(reply.status(), 303);
        assert_eq!(reply.headers()[header::LOCATION], FAILED);
    }
    let get = harness
        .send(Method::GET, "/v1/auth/apple/callback", None, None)
        .await;
    assert_eq!(get.status(), 405);
    // None of this reached Apple.
    assert_eq!(harness.apple.lock().unwrap().token_requests, 0);
}

#[tokio::test]
async fn every_apple_refusal_or_untrusted_token_fails_the_sign_in() {
    let harness = Harness::new().await;
    let now = unix_now();
    let tamper = |change: fn(&mut Value)| {
        move |nonce: &str| {
            let mut claims = claims(nonce, SUBJECT);
            change(&mut claims);
            Grant::IdToken(sign(apple_key(), &header(), &claims))
        }
    };
    type Case = Box<dyn Fn(&str) -> Grant>;
    let cases: Vec<(&str, Case)> = vec![
        (
            "wrong nonce",
            Box::new(tamper(|c| c["nonce"] = json!("0".repeat(64)))),
        ),
        (
            "no nonce",
            Box::new(tamper(|c| {
                c.as_object_mut().unwrap().remove("nonce");
            })),
        ),
        (
            "audience",
            Box::new(tamper(|c| c["aud"] = json!("app.daylight.other"))),
        ),
        (
            "issuer",
            Box::new(tamper(|c| c["iss"] = json!("https://appleid.example.com"))),
        ),
        (
            "expired",
            Box::new(tamper(|c| c["exp"] = json!(unix_now() - 120))),
        ),
        (
            "future",
            Box::new(tamper(|c| c["iat"] = json!(unix_now() + 600))),
        ),
        (
            "not yet valid",
            Box::new(tamper(|c| c["nbf"] = json!(unix_now() + 600))),
        ),
        (
            "no subject",
            Box::new(tamper(|c| {
                c.as_object_mut().unwrap().remove("sub");
            })),
        ),
        ("empty subject", Box::new(tamper(|c| c["sub"] = json!("")))),
        (
            "spaced subject",
            Box::new(tamper(|c| c["sub"] = json!("a b"))),
        ),
        (
            "long subject",
            Box::new(tamper(|c| c["sub"] = json!("s".repeat(256)))),
        ),
        (
            "unknown key",
            Box::new(|nonce: &str| {
                let header = json!({"alg": "RS256", "kid": "test-key-2"});
                Grant::IdToken(sign(rogue_key(), &header, &claims(nonce, SUBJECT)))
            }),
        ),
        (
            "forged signature",
            Box::new(|nonce: &str| {
                Grant::IdToken(sign(rogue_key(), &header(), &claims(nonce, SUBJECT)))
            }),
        ),
        (
            "no key ID",
            Box::new(|nonce: &str| {
                let header = json!({"alg": "RS256"});
                Grant::IdToken(sign(apple_key(), &header, &claims(nonce, SUBJECT)))
            }),
        ),
        (
            "unsigned",
            Box::new(|nonce: &str| {
                let header = json!({"alg": "none", "kid": KID});
                Grant::IdToken(format!(
                    "{}.{}.",
                    encode(&header),
                    encode(&claims(nonce, SUBJECT))
                ))
            }),
        ),
        (
            "symmetric",
            Box::new(|nonce: &str| {
                let header = jsonwebtoken::Header {
                    kid: Some(KID.into()),
                    ..jsonwebtoken::Header::new(Algorithm::HS256)
                };
                let key = jsonwebtoken::EncodingKey::from_secret(apple_key().public_key().as_ref());
                Grant::IdToken(
                    jsonwebtoken::encode(&header, &claims(nonce, SUBJECT), &key).unwrap(),
                )
            }),
        ),
        (
            "garbage token",
            Box::new(|_: &str| Grant::IdToken("a.b.c".into())),
        ),
        (
            "oversized token",
            Box::new(|_: &str| Grant::IdToken("a".repeat(17 * 1024))),
        ),
        (
            "missing token",
            Box::new(|_: &str| Grant::Body(r#"{"access_token":"x"}"#)),
        ),
        ("not JSON", Box::new(|_: &str| Grant::Body("<html></html>"))),
        ("server error", Box::new(|_: &str| Grant::Status(500))),
        ("redirect", Box::new(|_: &str| Grant::Redirect)),
        ("oversized response", Box::new(|_: &str| Grant::Oversized)),
        ("timeout", Box::new(|_: &str| Grant::Slow)),
    ];
    for (name, grant) in &cases {
        let verifier = random_hex().unwrap();
        let (state, nonce) = harness.begin(&verifier).await;
        let code = format!("code-{name}").replace(' ', "-");
        harness.grant(&code, grant(&nonce));
        let location = harness
            .callback(&[("state", &state), ("code", &code)])
            .await;
        assert_eq!(location, FAILED, "{name}");
    }
    // An unknown code is refused by Apple.
    let (state, _) = harness.begin(&random_hex().unwrap()).await;
    let unknown = harness
        .callback(&[("state", &state), ("code", "never-issued")])
        .await;
    assert_eq!(unknown, FAILED);

    {
        let mock = harness.apple.lock().unwrap();
        assert_eq!(mock.token_requests, cases.len() + 1);
        assert_eq!(mock.redirected, 0);
        // Unknown key IDs within the retry interval do not refetch keys.
        assert_eq!(mock.key_requests, 1);
    }
    assert!(unix_now() - now < 30);
    // A valid sign-in still succeeds afterwards.
    harness.sign_in(SUBJECT).await;
}

#[tokio::test]
async fn requests_are_validated_bounded_and_never_cached() {
    let harness = Harness::new().await;
    let health = harness.send(Method::GET, "/v1/health", None, None).await;
    assert_eq!(health.status(), 204);
    assert_eq!(health.headers()[header::CACHE_CONTROL], "no-store");
    let missing = harness.send(Method::GET, "/v1/missing", None, None).await;
    assert_eq!(missing.status(), 404);
    assert_eq!(missing.headers()[header::CACHE_CONTROL], "no-store");
    // The owner dashboard is never on this listener.
    let dashboard = harness.send(Method::GET, "/api/stats", None, None).await;
    assert_eq!(dashboard.status(), 404);

    let valid = random_hex().unwrap();
    // Only deleting the account needs one. The others ignore it.
    let (session, _) = harness.sign_in(SUBJECT).await;
    for (path, field) in [
        ("/v1/auth/apple/start", "challenge"),
        ("/v1/auth/apple/exchange", "ticket"),
        ("/v1/auth/apple/native/exchange", "nonce"),
        ("/v1/auth/account/delete", "nonce"),
    ] {
        let complete = |value: &str| match field {
            "challenge" => json!({"challenge": value}),
            "nonce" => json!({"nonce": value, "code": "code"}),
            _ => json!({"ticket": value, "verifier": valid}),
        };
        let uppercase = valid.to_uppercase();
        for value in ["", "abc", &uppercase, &valid[1..], &format!("{valid}0")] {
            let reply = harness
                .send(Method::POST, path, Some(&session), Some(complete(value)))
                .await;
            assert_eq!(reply.status(), 400, "{path} {value}");
        }
        let mut extra = complete(&valid);
        extra["account"] = json!("other");
        for (body, status) in [(json!({}), 422), (extra, 422), (json!({field: 5}), 422)] {
            let reply = harness
                .send(Method::POST, path, Some(&session), Some(body))
                .await;
            assert_eq!(reply.status(), status, "{path}");
        }
        for (kind, body, status) in [
            ("application/json", "{".to_owned(), 400),
            ("text/plain", complete(&valid).to_string(), 415),
            ("application/json", " ".repeat(MAX_JSON + 1), 413),
        ] {
            let reply = harness
                .http
                .post(harness.url(path))
                .bearer_auth(&session)
                .header(header::CONTENT_TYPE, kind)
                .body(body)
                .send()
                .await
                .unwrap();
            assert_eq!(reply.status(), status, "{path} {kind}");
            assert_eq!(reply.headers()[header::CACHE_CONTROL], "no-store");
        }
    }

    let token = random_hex().unwrap();
    for headers in [
        vec![],
        vec![format!("Bearer {}", token.to_uppercase())],
        vec![format!("Basic {token}")],
        vec![format!("Bearer {token}")],
        vec![format!("Bearer {token}"), format!("Bearer {token}")],
    ] {
        for method in [Method::GET, Method::DELETE] {
            let mut request = harness
                .http
                .request(method.clone(), harness.url("/v1/auth/session"));
            for value in &headers {
                request = request.header(header::AUTHORIZATION, value);
            }
            let reply = request.send().await.unwrap();
            assert_eq!(reply.status(), 401, "{method} {headers:?}");
            assert_eq!(reply.headers()[header::WWW_AUTHENTICATE], "Bearer");
        }
    }
    let hosts = harness
        .send(Method::GET, "/v1/hosts", Some(&token), None)
        .await;
    assert_eq!(hosts.status(), 401);
}

#[tokio::test]
async fn unfinished_sign_ins_expire_and_ticks_purge_ended_sessions() {
    let harness = Harness::new().await;
    let verifier = random_hex().unwrap();
    let (state, nonce) = harness.begin(&verifier).await;
    harness.begin(&verifier).await;
    assert_eq!(harness.auth.pending.lock().unwrap().len(), 2);
    harness.grant(
        "code",
        Grant::IdToken(sign(apple_key(), &header(), &claims(&nonce, SUBJECT))),
    );
    let location = harness
        .callback(&[("state", &state), ("code", "code")])
        .await;
    let ticket = location.rsplit_once('=').unwrap().1.to_owned();
    assert_eq!(harness.auth.pending.lock().unwrap().len(), 1);
    // An unredeemed ticket lapses.
    let later = Instant::now() + TICKET_LIFETIME;
    harness.auth.tickets.lock().unwrap().expire(later);
    assert_eq!(harness.exchange(&ticket, &verifier).await.status(), 400);
    harness
        .auth
        .pending
        .lock()
        .unwrap()
        .expire(Instant::now() + STATE_LIFETIME);
    assert_eq!(harness.auth.pending.lock().unwrap().len(), 0);

    // A tick past the purge interval drops expired sessions from memory.
    let (token, _) = harness.sign_in(SUBJECT).await;
    let digest = discovery::digest(&token);
    let session = harness.auth.sessions.get(&digest, unix_now()).unwrap();
    harness.auth.sessions.insert(
        digest,
        store::Session {
            expires_at: unix_now(),
            ..session
        },
    );
    if let Some(long_ago) = Instant::now().checked_sub(PURGE_EVERY) {
        *harness.auth.purged.lock().unwrap() = long_ago;
        harness.auth.tick();
        assert_eq!(harness.auth.sessions.len(), 0);
    }
    let reply = harness
        .send(Method::GET, "/v1/auth/session", Some(&token), None)
        .await;
    assert_eq!(reply.status(), 401);
}

#[tokio::test]
async fn logout_continues_after_the_http_client_disconnects() {
    let harness = Harness::new().await;
    let (studio, _) = harness.sign_in(SUBJECT).await;
    let (laptop, _) = harness.sign_in(SUBJECT).await;
    assert_eq!(harness.publish(&studio).await, 204);
    let mut headers = HeaderMap::new();
    headers.insert(
        header::AUTHORIZATION,
        format!("Bearer {studio}").parse().unwrap(),
    );

    // Drop the HTTP handler at its first suspension point, after it has
    // accepted a valid logout but before it can process the database reply.
    let mut request = Box::pin(logout(State(harness.auth.clone()), headers));
    std::future::poll_fn(|cx| {
        let _ = request.as_mut().poll(cx);
        std::task::Poll::Ready(())
    })
    .await;
    drop(request);

    let digest = discovery::digest(&studio);
    tokio::time::timeout(Duration::from_secs(2), async {
        while harness.auth.sessions.get(&digest, unix_now()).is_some() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the in-memory session remained live after disconnection");
    assert_eq!(harness.hosts(&laptop).await, json!({"hosts": []}));
    let harness = harness.restart().await;
    assert_eq!(harness.publish(&studio).await, 401);
}
