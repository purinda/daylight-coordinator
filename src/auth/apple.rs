//! Apple's side of Sign in with Apple: the authorization URL, the client
//! secret, redeeming an authorization code and checking the identity token
//! that comes back. Requests go only to Apple's fixed HTTPS origin, never
//! follow redirects or proxies, and read bounded bodies within timeouts.
use super::{config::Config, unix_now};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use reqwest::{Client, ClientBuilder, StatusCode, Url, header, redirect};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    io,
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use tokio::sync::{Mutex, Semaphore, SemaphorePermit};

/// The identity token issuer and the client secret audience.
pub const ISSUER: &str = "https://appleid.apple.com";
const AUTHORIZE: &str = "https://appleid.apple.com/auth/authorize";
const TOKEN: &str = "https://appleid.apple.com/auth/token";
const KEYS: &str = "https://appleid.apple.com/auth/keys";
const REVOKE: &str = "https://appleid.apple.com/auth/revoke";

/// Largest token or key set response read from Apple.
const MAX_BODY: usize = 64 * 1024;
const MAX_ID_TOKEN: usize = 16 * 1024;
const MAX_KEYS: usize = 32;
/// Allowed clock difference with Apple.
const LEEWAY: u64 = 60;
/// The client secret is made for each request and expires soon after.
const SECRET_LIFETIME: u64 = 300;
/// Apple's keys are refreshed after this, or sooner for an unknown key ID.
const KEYS_FRESH: Duration = Duration::from_secs(6 * 60 * 60);
/// Minimum time between key set requests.
const KEYS_RETRY: Duration = Duration::from_secs(30);
/// Requests to Apple at once, and how long another may wait for a turn.
const CONCURRENT: usize = 16;
const QUEUE: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Apple refused the sign-in, or could not be asked. The reason is
/// deliberately not kept: no detail reaches the browser, app or logs.
#[derive(Debug, PartialEq, Eq)]
pub struct Rejected;

/// Where requests go. Production always uses Apple's.
pub struct Endpoints {
    pub token: Url,
    pub keys: Url,
    pub revoke: Url,
}

impl Endpoints {
    fn apple() -> Self {
        Self {
            token: Url::parse(TOKEN).expect("fixed URL"),
            keys: Url::parse(KEYS).expect("fixed URL"),
            revoke: Url::parse(REVOKE).expect("fixed URL"),
        }
    }
}

#[derive(Default)]
struct KeySet {
    keys: HashMap<String, DecodingKey>,
    fetched: Option<Instant>,
    attempted: Option<Instant>,
}

/// One of Daylight's identifiers at Apple. A code can be redeemed only as
/// the identifier it was issued to, which is also the audience of the
/// identity token.
struct Registration {
    client_id: String,
    /// The return URL of a sign-in on Apple's page. Apple's sheet in the app
    /// has none, and Apple asks for one only if the sign-in named it.
    redirect_uri: Option<String>,
}

pub struct Apple {
    client: Client,
    endpoints: Endpoints,
    /// The Services ID, for the Mac app's browser sheet.
    web: Registration,
    /// The App ID, for Apple's own sheet in the iPhone app.
    app: Option<Registration>,
    team_id: String,
    key_id: String,
    key: EncodingKey,
    keys: Mutex<KeySet>,
    permits: Semaphore,
}

/// Never follows a redirect, uses no proxy and bounds every request.
fn builder() -> ClientBuilder {
    Client::builder()
        .redirect(redirect::Policy::none())
        .no_proxy()
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .user_agent("daylight-coordinator")
}

/// An HTTPS-only client trusting the bundled Mozilla root certificates,
/// so it does not depend on the container's certificate store.
fn client() -> io::Result<Client> {
    let roots = webpki_root_certs::TLS_SERVER_ROOT_CERTS
        .iter()
        .filter_map(|root| reqwest::Certificate::from_der(root).ok());
    builder()
        .tls_certs_only(roots)
        .https_only(true)
        .build()
        .map_err(|_| io::Error::other("could not initialise the HTTPS client"))
}

/// The production client's policies over plain HTTP, for a local stand-in.
#[cfg(test)]
pub fn local_client(timeout: Duration) -> Client {
    builder().timeout(timeout).build().unwrap()
}

#[derive(Serialize)]
struct ClientSecret<'a> {
    iss: &'a str,
    iat: u64,
    exp: u64,
    aud: &'a str,
    sub: &'a str,
}

/// Apple's access token is discarded unread.
#[derive(Deserialize)]
struct TokenResponse {
    id_token: String,
    refresh_token: Option<String>,
}

/// A verified sign-in.
pub struct SignIn {
    /// Apple's identifier for the person, the same for every Daylight app.
    pub subject: String,
    /// Lets this sign-in be revoked, and nothing else here. It is dropped
    /// with this value: never stored, returned or logged.
    refresh_token: Option<String>,
}

/// The identity token claims checked here. The issuer, audience and
/// expiry are checked by `jsonwebtoken`. Any email claims are ignored.
#[derive(Deserialize)]
struct Claims {
    sub: String,
    iat: u64,
    nonce: Option<String>,
}

#[derive(Deserialize)]
struct KeyList {
    keys: Vec<serde_json::Value>,
}

#[derive(Deserialize)]
struct Jwk {
    kty: String,
    kid: String,
    #[serde(rename = "use")]
    usage: Option<String>,
    alg: Option<String>,
    n: String,
    e: String,
}

impl Apple {
    pub fn new(config: &Config) -> io::Result<Self> {
        Ok(Self::with(config, client()?, Endpoints::apple()))
    }

    pub fn with(config: &Config, client: Client, endpoints: Endpoints) -> Self {
        Self {
            client,
            endpoints,
            web: Registration {
                client_id: config.service_id.clone(),
                redirect_uri: Some(config.redirect_uri.clone()),
            },
            app: config.app_id.clone().map(|client_id| Registration {
                client_id,
                redirect_uri: None,
            }),
            team_id: config.team_id.clone(),
            key_id: config.key_id.clone(),
            key: config.key.clone(),
            keys: Mutex::new(KeySet::default()),
            permits: Semaphore::new(CONCURRENT),
        }
    }

    /// Where the app sends the browser. Apple posts the code back to the
    /// callback. No scopes are requested, so Apple shares no name or email.
    pub fn authorization_url(&self, state: &str, nonce: &str) -> String {
        let mut url = Url::parse(AUTHORIZE).expect("fixed URL");
        let mut query = url.query_pairs_mut();
        query.append_pair("client_id", &self.web.client_id);
        if let Some(redirect_uri) = &self.web.redirect_uri {
            query.append_pair("redirect_uri", redirect_uri);
        }
        query
            .append_pair("response_type", "code")
            .append_pair("response_mode", "form_post")
            .append_pair("state", state)
            .append_pair("nonce", nonce);
        drop(query);
        url.into()
    }

    /// Whether the iPhone app can sign in.
    pub fn serves_app(&self) -> bool {
        self.app.is_some()
    }

    /// Redeems an authorization code from Apple's page and verifies the
    /// identity token Apple issues for it.
    pub async fn verify(&self, code: &str, nonce: &str) -> Result<SignIn, Rejected> {
        self.sign_in(&self.web, code, nonce).await
    }

    /// Does the same for a code from Apple's sheet in the iPhone app.
    pub async fn verify_app(&self, code: &str, nonce: &str) -> Result<SignIn, Rejected> {
        let app = self.app.as_ref().ok_or(Rejected)?;
        self.sign_in(app, code, nonce).await
    }

    /// Ends the person's authorization of Daylight at Apple, given a sign-in
    /// from the iPhone app. Apple also accepts one that already ended.
    pub async fn revoke_app(&self, sign_in: &SignIn) -> Result<(), Rejected> {
        let app = self.app.as_ref().ok_or(Rejected)?;
        let token = sign_in.refresh_token.as_deref().ok_or(Rejected)?;
        let _permit = self.permit().await?;
        let secret = self.client_secret(app, unix_now())?;
        let response = self
            .client
            .post(self.endpoints.revoke.clone())
            .header(header::ACCEPT, "application/json")
            .form(&[
                ("client_id", app.client_id.as_str()),
                ("client_secret", &secret),
                ("token", token),
                ("token_type_hint", "refresh_token"),
            ])
            .send()
            .await
            .map_err(|_| Rejected)?;
        read(response).await.map(drop)
    }

    /// A turn to ask Apple.
    async fn permit(&self) -> Result<SemaphorePermit<'_>, Rejected> {
        tokio::time::timeout(QUEUE, self.permits.acquire())
            .await
            .map_err(|_| Rejected)?
            .map_err(|_| Rejected)
    }

    async fn sign_in(
        &self,
        registration: &Registration,
        code: &str,
        nonce: &str,
    ) -> Result<SignIn, Rejected> {
        let _permit = self.permit().await?;
        let tokens = self.redeem(registration, code).await?;
        let subject = self.identity(registration, &tokens.id_token, nonce).await?;
        Ok(SignIn {
            subject,
            refresh_token: tokens.refresh_token,
        })
    }

    fn client_secret(&self, registration: &Registration, now: u64) -> Result<String, Rejected> {
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(self.key_id.clone());
        let claims = ClientSecret {
            iss: &self.team_id,
            iat: now,
            exp: now + SECRET_LIFETIME,
            aud: ISSUER,
            sub: &registration.client_id,
        };
        jsonwebtoken::encode(&header, &claims, &self.key).map_err(|_| Rejected)
    }

    async fn redeem(
        &self,
        registration: &Registration,
        code: &str,
    ) -> Result<TokenResponse, Rejected> {
        let secret = self.client_secret(registration, unix_now())?;
        let mut form = vec![
            ("client_id", registration.client_id.as_str()),
            ("client_secret", &secret),
            ("code", code),
            ("grant_type", "authorization_code"),
        ];
        if let Some(redirect_uri) = &registration.redirect_uri {
            form.push(("redirect_uri", redirect_uri));
        }
        let response = self
            .client
            .post(self.endpoints.token.clone())
            .header(header::ACCEPT, "application/json")
            .form(&form)
            .send()
            .await
            .map_err(|_| Rejected)?;
        let body = read(response).await?;
        serde_json::from_slice(&body).map_err(|_| Rejected)
    }

    async fn identity(
        &self,
        registration: &Registration,
        id_token: &str,
        nonce: &str,
    ) -> Result<String, Rejected> {
        if id_token.len() > MAX_ID_TOKEN {
            return Err(Rejected);
        }
        let header = jsonwebtoken::decode_header(id_token).map_err(|_| Rejected)?;
        if header.alg != Algorithm::RS256 {
            return Err(Rejected);
        }
        let kid = header.kid.ok_or(Rejected)?;
        let key = self.key(&kid).await?;
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_issuer(&[ISSUER]);
        validation.set_audience(&[&registration.client_id]);
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        validation.leeway = LEEWAY;
        validation.validate_nbf = true;
        let claims = jsonwebtoken::decode::<Claims>(id_token, &key, &validation)
            .map_err(|_| Rejected)?
            .claims;
        let expected = claims
            .nonce
            .as_deref()
            .is_some_and(|value| bool::from(value.as_bytes().ct_eq(nonce.as_bytes())));
        if !expected
            || claims.iat > unix_now() + LEEWAY
            || !(1..=255).contains(&claims.sub.len())
            || !claims.sub.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(Rejected);
        }
        Ok(claims.sub)
    }

    /// Apple's current key with this ID. The key set is fetched when stale
    /// or missing the ID, at most once per [`KEYS_RETRY`].
    async fn key(&self, kid: &str) -> Result<DecodingKey, Rejected> {
        let mut set = self.keys.lock().await;
        let now = Instant::now();
        let stale = set
            .fetched
            .is_none_or(|at| now.duration_since(at) >= KEYS_FRESH);
        let allowed = set
            .attempted
            .is_none_or(|at| now.duration_since(at) >= KEYS_RETRY);
        if (stale || !set.keys.contains_key(kid)) && allowed {
            set.attempted = Some(now);
            if let Ok(keys) = self.fetch_keys().await {
                set.keys = keys;
                set.fetched = Some(now);
            }
        }
        set.keys.get(kid).cloned().ok_or(Rejected)
    }

    async fn fetch_keys(&self) -> Result<HashMap<String, DecodingKey>, Rejected> {
        let response = self
            .client
            .get(self.endpoints.keys.clone())
            .header(header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|_| Rejected)?;
        let body = read(response).await?;
        let list: KeyList = serde_json::from_slice(&body).map_err(|_| Rejected)?;
        // Keys of other types or uses are skipped, not fatal.
        let keys: HashMap<_, _> = list
            .keys
            .into_iter()
            .filter_map(|value| serde_json::from_value::<Jwk>(value).ok())
            .filter(|jwk| {
                jwk.kty == "RSA"
                    && jwk.usage.as_deref().is_none_or(|usage| usage == "sig")
                    && jwk.alg.as_deref().is_none_or(|alg| alg == "RS256")
                    && (1..=128).contains(&jwk.kid.len())
            })
            .filter_map(|jwk| {
                let key = DecodingKey::from_rsa_components(&jwk.n, &jwk.e).ok()?;
                Some((jwk.kid, key))
            })
            .take(MAX_KEYS)
            .collect();
        if keys.is_empty() {
            return Err(Rejected);
        }
        Ok(keys)
    }
}

/// A successful response's body, up to [`MAX_BODY`] bytes. Redirects and
/// every other status are refusals.
async fn read(mut response: reqwest::Response) -> Result<Vec<u8>, Rejected> {
    if response.status() != StatusCode::OK
        || response
            .content_length()
            .is_some_and(|length| length > MAX_BODY as u64)
    {
        return Err(Rejected);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| Rejected)? {
        if body.len() + chunk.len() > MAX_BODY {
            return Err(Rejected);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::config::tests::config;

    #[test]
    fn the_authorization_url_asks_apple_for_a_code_only() {
        let (config, _) = config("https://connect.example.com");
        let apple = Apple::new(&config).unwrap();
        let url = Url::parse(&apple.authorization_url(&"a".repeat(64), &"b".repeat(64))).unwrap();
        assert_eq!(url.origin().ascii_serialization(), ISSUER);
        assert_eq!(url.path(), "/auth/authorize");
        let pairs: Vec<(String, String)> = url.query_pairs().into_owned().collect();
        let expected = [
            ("client_id", "app.daylight.test.signin"),
            (
                "redirect_uri",
                "https://connect.example.com/v1/auth/apple/callback",
            ),
            ("response_type", "code"),
            ("response_mode", "form_post"),
            ("state", &"a".repeat(64)),
            ("nonce", &"b".repeat(64)),
        ]
        .map(|(k, v)| (k.to_owned(), v.to_owned()));
        assert_eq!(pairs, expected);
        assert!(!url.as_str().contains("scope"));
    }

    #[tokio::test]
    async fn the_production_client_refuses_plain_http_before_connecting() {
        let client = client().unwrap();
        let error = client.get("http://127.0.0.1:9/").send().await.unwrap_err();
        assert!(error.is_builder(), "{error}");
        assert_eq!(Url::parse(TOKEN).unwrap().scheme(), "https");
        for url in [KEYS, REVOKE] {
            let origin = Url::parse(url).unwrap().origin();
            assert_eq!(origin.ascii_serialization(), ISSUER);
        }
    }

    #[test]
    fn the_client_secret_is_a_short_lived_es256_token_for_apple() {
        let (config, public) = config("https://connect.example.com");
        let apple = Apple::new(&config).unwrap();
        let now = unix_now();
        let secret = apple.client_secret(&apple.web, now).unwrap();
        let header = jsonwebtoken::decode_header(&secret).unwrap();
        assert_eq!(header.alg, Algorithm::ES256);
        assert_eq!(header.kid.as_deref(), Some("KEY0000001"));
        let mut validation = Validation::new(Algorithm::ES256);
        validation.set_issuer(&["TEAM000001"]);
        validation.set_audience(&[ISSUER]);
        validation.sub = Some("app.daylight.test.signin".into());
        let claims = jsonwebtoken::decode::<serde_json::Value>(
            &secret,
            &DecodingKey::from_ec_der(&public),
            &validation,
        )
        .unwrap()
        .claims;
        assert_eq!(claims["iat"], now);
        assert_eq!(claims["exp"], now + SECRET_LIFETIME);
    }
}
