//! The Sign in with Apple configuration file. It names the private key file
//! rather than holding the key, so the two can be mounted separately.
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde::Deserialize;
use std::{
    fs::File,
    io::{self, Read},
    path::{Path, PathBuf},
};
use url::Url;

const MAX_CONFIG: u64 = 16 * 1024;
/// An Apple `.p8` key is about 250 bytes.
const MAX_KEY: u64 = 8 * 1024;
/// Where Apple posts the browser back to, under the public origin.
pub const CALLBACK: &str = "/v1/auth/apple/callback";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fields {
    service_id: String,
    app_id: Option<String>,
    team_id: String,
    key_id: String,
    private_key_path: PathBuf,
    public_origin: String,
    database_path: PathBuf,
}

pub struct Config {
    /// The Services ID, Apple's client ID and the identity token audience.
    pub service_id: String,
    /// The iPhone app's App ID, which is its own client ID and audience.
    /// Without one, the routes for Apple's sheet in the app don't exist.
    pub app_id: Option<String>,
    pub team_id: String,
    pub key_id: String,
    /// Signs the client secret. Never logged or returned.
    pub key: EncodingKey,
    /// The public origin followed by [`CALLBACK`].
    pub redirect_uri: String,
    pub database: PathBuf,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

impl Config {
    /// Reads and checks the configuration and the private key it names.
    /// Errors name the problem, never a value from either file.
    pub fn load(path: &Path) -> io::Result<Self> {
        let bytes = read_small(path, MAX_CONFIG)
            .map_err(|_| invalid("could not read the Apple configuration file"))?;
        let fields: Fields = serde_json::from_slice(&bytes).map_err(|_| {
            invalid(
                "the Apple configuration must be a JSON object with exactly the documented fields",
            )
        })?;
        let pem = read_small(&fields.private_key_path, MAX_KEY)
            .map_err(|_| invalid("could not read the Apple private key file"))?;
        Self::parse(fields, &pem)
    }

    fn parse(fields: Fields, pem: &[u8]) -> io::Result<Self> {
        if !identifier(&fields.service_id) {
            return Err(invalid(
                "service_id must be 1 to 128 ASCII letters, digits, dots or hyphens",
            ));
        }
        if let Some(app_id) = &fields.app_id {
            if !identifier(app_id) || *app_id == fields.service_id {
                return Err(invalid(
                    "app_id must be 1 to 128 ASCII letters, digits, dots or hyphens, and not the service_id",
                ));
            }
        }
        if !apple_id(&fields.team_id) || !apple_id(&fields.key_id) {
            return Err(invalid(
                "team_id and key_id must each be 10 uppercase letters or digits",
            ));
        }
        if !fields.private_key_path.is_absolute() || !fields.database_path.is_absolute() {
            return Err(invalid(
                "private_key_path and database_path must be absolute",
            ));
        }
        let origin = origin(&fields.public_origin).ok_or_else(|| {
            invalid("public_origin must be an HTTPS origin without a path, such as https://connect.example.com")
        })?;
        let key = signing_key(pem)
            .ok_or_else(|| invalid("the Apple private key must be a PEM PKCS #8 P-256 key"))?;
        Ok(Self {
            service_id: fields.service_id,
            app_id: fields.app_id,
            team_id: fields.team_id,
            key_id: fields.key_id,
            key,
            redirect_uri: format!("{origin}{CALLBACK}"),
            database: fields.database_path,
        })
    }
}

/// Reads a regular file of at most `limit` bytes.
fn read_small(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(invalid("expected a regular file"));
    }
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(invalid("file too large"));
    }
    Ok(bytes)
}

/// A reverse-DNS style Services ID or App ID.
fn identifier(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

/// Apple team and key IDs: 10 uppercase letters or digits.
fn apple_id(value: &str) -> bool {
    value.len() == 10
        && value
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

/// The canonical origin, exactly as written: `https://host[:port]`. Plain
/// HTTP is accepted only for 127.0.0.1, for local tests that never reach
/// Apple.
fn origin(value: &str) -> Option<String> {
    let url = Url::parse(value).ok()?;
    let canonical = url.origin().ascii_serialization();
    let secure =
        url.scheme() == "https" || (url.scheme() == "http" && url.host_str() == Some("127.0.0.1"));
    (secure && canonical == value).then_some(canonical)
}

/// The P-256 key from a PEM `PRIVATE KEY` block, checked by signing once.
fn signing_key(pem: &[u8]) -> Option<EncodingKey> {
    let block = pem::parse(pem).ok()?;
    if block.tag() != "PRIVATE KEY" {
        return None;
    }
    let key = EncodingKey::from_ec_der(block.contents());
    let probe = serde_json::json!({ "probe": true });
    jsonwebtoken::encode(&Header::new(Algorithm::ES256), &probe, &key).ok()?;
    Some(key)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use aws_lc_rs::{
        rand::SystemRandom,
        signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair},
    };

    /// A throwaway P-256 key as a PEM `.p8` file and its public point.
    pub fn test_key() -> (String, Vec<u8>) {
        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
                .unwrap();
        let pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref()).unwrap();
        let pem = pem::encode(&pem::Pem::new("PRIVATE KEY", pkcs8.as_ref().to_vec()));
        (pem, pair.public_key().as_ref().to_vec())
    }

    fn fields(origin: &str) -> Fields {
        Fields {
            service_id: "app.daylight.test.signin".into(),
            app_id: None,
            team_id: "TEAM000001".into(),
            key_id: "KEY0000001".into(),
            private_key_path: "/etc/daylight/apple/AuthKey.p8".into(),
            public_origin: origin.into(),
            database_path: "/var/lib/daylight/sessions.sqlite3".into(),
        }
    }

    pub fn config(origin: &str) -> (Config, Vec<u8>) {
        let (pem, public) = test_key();
        (
            Config::parse(fields(origin), pem.as_bytes()).unwrap(),
            public,
        )
    }

    #[test]
    fn accepts_a_complete_configuration() {
        let (public, _) = config("https://connect.example.com");
        assert_eq!(
            public.redirect_uri,
            "https://connect.example.com/v1/auth/apple/callback"
        );
        let (local, _) = config("http://127.0.0.1:8443");
        assert_eq!(
            local.redirect_uri,
            "http://127.0.0.1:8443/v1/auth/apple/callback"
        );
    }

    #[test]
    fn origins_must_be_canonical_and_https_except_loopback() {
        for value in [
            "https://connect.example.com",
            "https://connect.example.com:8443",
            "http://127.0.0.1",
            "http://127.0.0.1:47992",
        ] {
            assert_eq!(origin(value).as_deref(), Some(value));
        }
        for value in [
            "http://connect.example.com",
            "http://localhost:8080",
            "http://127.0.0.2",
            "https://connect.example.com/",
            "https://connect.example.com/daylight",
            "https://connect.example.com?x=1",
            "https://connect.example.com#x",
            "https://user@connect.example.com",
            "https://CONNECT.example.com",
            "https://connect.example.com:443",
            "connect.example.com",
            "ftp://connect.example.com",
            "",
        ] {
            assert_eq!(origin(value), None, "{value}");
        }
    }

    #[test]
    fn rejects_malformed_identifiers_paths_and_keys() {
        let (pem, _) = test_key();
        let cases: [fn(&mut Fields); 13] = [
            |f| f.service_id = String::new(),
            |f| f.service_id = "app daylight".into(),
            |f| f.service_id = "a".repeat(129),
            |f| f.app_id = Some(String::new()),
            |f| f.app_id = Some("app daylight".into()),
            |f| f.app_id = Some("a".repeat(129)),
            // Apple gives each identifier to one App ID or Services ID.
            |f| f.app_id = Some(f.service_id.clone()),
            |f| f.team_id = "team000001".into(),
            |f| f.team_id = "TEAM00001".into(),
            |f| f.key_id = "KEY00000011".into(),
            |f| f.private_key_path = "AuthKey.p8".into(),
            |f| f.database_path = "sessions.sqlite3".into(),
            |f| f.public_origin = "http://connect.example.com".into(),
        ];
        for (n, change) in cases.iter().enumerate() {
            let mut fields = fields("https://connect.example.com");
            change(&mut fields);
            assert!(Config::parse(fields, pem.as_bytes()).is_err(), "case {n}");
        }

        let rsa = aws_lc_rs::rsa::KeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap();
        let rsa_pem = pem::encode(&pem::Pem::new(
            "PRIVATE KEY",
            aws_lc_rs::encoding::AsDer::<aws_lc_rs::encoding::Pkcs8V1Der>::as_der(&rsa)
                .unwrap()
                .as_ref()
                .to_vec(),
        ));
        let (valid, _) = test_key();
        let wrong_tag = valid.replace("PRIVATE KEY", "EC PRIVATE KEY");
        for key in [
            "",
            "not a key",
            "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
            &wrong_tag,
            &rsa_pem,
        ] {
            let fields = fields("https://connect.example.com");
            assert!(Config::parse(fields, key.as_bytes()).is_err());
        }
    }

    #[test]
    fn errors_never_repeat_configured_values() {
        let (pem, _) = test_key();
        let mut fields = fields("https://secret-host.example.com/path");
        fields.service_id = "app.daylight.secret".into();
        let error = Config::parse(fields, pem.as_bytes()).err().unwrap();
        let message = error.to_string();
        assert!(!message.contains("secret"));
        assert!(!message.contains(&pem[30..60]));
    }
}
