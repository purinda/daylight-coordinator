//! The shipping binary with Sign in with Apple configured, on ephemeral
//! loopback ports. Keys are made for each run and nothing reaches Apple.
use aws_lc_rs::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair},
};
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};
use url::Url;

const BIN: &str = env!("CARGO_BIN_EXE_daylight-coordinator");
const TIMEOUT: Duration = Duration::from_secs(5);
const ORIGIN: &str = "https://connect.example.com";

/// A private directory removed after the test.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let mut unique = [0; 16];
        getrandom::fill(&mut unique).unwrap();
        let path = std::env::temp_dir().join(format!(
            "daylight-apple-{:032x}",
            u128::from_be_bytes(unique)
        ));
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&path).unwrap();
        Self(path)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write_private(path: &Path, bytes: &[u8]) {
    let mut options = fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path).unwrap().write_all(bytes).unwrap();
}

/// A configuration naming a throwaway key, and that key's PEM text.
struct Setup {
    scratch: Scratch,
    config: PathBuf,
    key: String,
}

fn fields(scratch: &Scratch) -> Value {
    json!({
        "service_id": "app.daylight.test.signin",
        "team_id": "TEAM000001",
        "key_id": "KEY0000001",
        "private_key_path": scratch.path("AuthKey.p8"),
        "public_origin": ORIGIN,
        "database_path": scratch.path("sessions.sqlite3"),
    })
}

fn configure(change: impl FnOnce(&mut Value)) -> Setup {
    let scratch = Scratch::new();
    let pkcs8 =
        EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
            .unwrap();
    let key = pem::encode(&pem::Pem::new("PRIVATE KEY", pkcs8.as_ref().to_vec()));
    write_private(&scratch.path("AuthKey.p8"), key.as_bytes());
    let mut config = fields(&scratch);
    change(&mut config);
    let path = scratch.path("config.json");
    write_private(&path, config.to_string().as_bytes());
    Setup {
        scratch,
        config: path,
        key,
    }
}

fn command(config: &Path) -> Command {
    let mut process = Command::new(BIN);
    process
        .args([
            "--bind",
            "127.0.0.1:0",
            "--admin",
            "127.0.0.1:0",
            "--discovery",
            "127.0.0.1:0",
            "--apple-config",
        ])
        .arg(config)
        .env_remove("DAYLIGHT_ADMIN_TOKEN");
    process
}

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start(config: &Path) -> (Server, SocketAddr) {
    let mut server = Server(command(config).stdout(Stdio::piped()).spawn().unwrap());
    let mut output = BufReader::new(server.0.stdout.take().unwrap()).lines();
    let first = output.next().unwrap().unwrap();
    assert!(first.ends_with(" admin=disabled"), "{first}");
    let second = output.next().unwrap().unwrap();
    let address = second.strip_prefix("discovery=").unwrap().parse().unwrap();
    (server, address)
}

/// Waits for the process to exit, failing the test if it takes too long.
fn exited(server: &mut Server) -> std::process::ExitStatus {
    let deadline = Instant::now() + TIMEOUT;
    loop {
        if let Some(status) = server.0.try_wait().unwrap() {
            return status;
        }
        assert!(Instant::now() < deadline, "the coordinator did not exit");
        thread::sleep(Duration::from_millis(20));
    }
}

/// A response with its header block in lowercase.
struct Reply {
    status: u16,
    head: String,
    body: String,
}

impl Reply {
    fn header(&self, name: &str) -> Option<&str> {
        self.head
            .lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix(": "))
    }
}

fn request(address: SocketAddr, method: &str, path: &str, fields: &str, body: &str) -> Reply {
    let mut stream = TcpStream::connect_timeout(&address, TIMEOUT).unwrap();
    stream.set_read_timeout(Some(TIMEOUT)).unwrap();
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nHost: {address}\r\n{fields}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    let (head, body) = response.split_once("\r\n\r\n").unwrap();
    Reply {
        status: head.split_whitespace().nth(1).unwrap().parse().unwrap(),
        head: head.to_ascii_lowercase(),
        body: body.to_owned(),
    }
}

const JSON: &str = "Content-Type: application/json\r\n";

#[test]
fn serves_readiness_and_sign_in_without_the_dashboard() {
    let setup = configure(|_| {});
    let (_server, api) = start(&setup.config);

    let health = request(api, "GET", "/v1/health", "", "");
    assert_eq!(health.status, 204);
    assert_eq!(health.header("cache-control"), Some("no-store"));

    let challenge = "c".repeat(64);
    let body = json!({"challenge": challenge}).to_string();
    let started = request(api, "POST", "/v1/auth/apple/start", JSON, &body);
    assert_eq!(started.status, 200);
    assert_eq!(started.header("cache-control"), Some("no-store"));
    let reply: Value = serde_json::from_str(&started.body).unwrap();
    let url = Url::parse(reply["authorization_url"].as_str().unwrap()).unwrap();
    assert_eq!(
        url.origin().ascii_serialization(),
        "https://appleid.apple.com"
    );
    assert_eq!(url.path(), "/auth/authorize");
    let query: Vec<(String, String)> = url.query_pairs().into_owned().collect();
    let names: Vec<&str> = query.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(
        names,
        [
            "client_id",
            "redirect_uri",
            "response_type",
            "response_mode",
            "state",
            "nonce"
        ]
    );
    let value = |name: &str| &query.iter().find(|(key, _)| key == name).unwrap().1;
    assert_eq!(value("client_id"), "app.daylight.test.signin");
    assert_eq!(
        value("redirect_uri"),
        "https://connect.example.com/v1/auth/apple/callback"
    );
    assert_eq!(value("response_type"), "code");
    assert_eq!(value("response_mode"), "form_post");
    // The challenge never travels to Apple.
    assert!(!url.as_str().contains(&challenge));

    // A post from Apple that matches no sign-in returns the browser to the
    // app with no ticket.
    let form = "Content-Type: application/x-www-form-urlencoded\r\n";
    let callback = request(
        api,
        "POST",
        "/v1/auth/apple/callback",
        form,
        &format!("state={}&code=code", "d".repeat(64)),
    );
    assert_eq!(callback.status, 303);
    assert_eq!(
        callback.header("location"),
        Some("app.daylight.mac://auth/apple?error=failed")
    );
    let exchange = json!({"ticket": "e".repeat(64), "verifier": "f".repeat(64)}).to_string();
    let refused = request(api, "POST", "/v1/auth/apple/exchange", JSON, &exchange);
    assert_eq!(refused.status, 400);
    assert!(refused.body.is_empty());

    let bearer = format!("Authorization: Bearer {}\r\n", "a".repeat(64));
    for (method, path, fields) in [
        ("GET", "/v1/auth/session", ""),
        ("GET", "/v1/auth/session", bearer.as_str()),
        ("DELETE", "/v1/auth/session", bearer.as_str()),
        ("GET", "/v1/hosts", bearer.as_str()),
    ] {
        let reply = request(api, method, path, fields, "");
        assert_eq!(reply.status, 401, "{method} {path}");
        assert_eq!(reply.header("www-authenticate"), Some("bearer"));
        assert_eq!(reply.header("cache-control"), Some("no-store"));
    }
    for path in ["/", "/api/stats", "/dashboard.js"] {
        assert_eq!(request(api, "GET", path, "", "").status, 404, "{path}");
    }

    let database = setup.scratch.path("sessions.sqlite3");
    assert!(database.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&database).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[test]
fn the_iphone_routes_exist_only_with_its_app_id() {
    let begin = "/v1/auth/apple/native/start";
    let exchange = "/v1/auth/apple/native/exchange";
    let delete = "/v1/auth/account/delete";
    let setup = configure(|_| {});
    let (_mac_only, api) = start(&setup.config);
    for path in [begin, exchange, delete] {
        let reply = request(api, "POST", path, JSON, "{}");
        assert_eq!(reply.status, 404, "{path}");
    }

    let setup = configure(|c| c["app_id"] = json!("app.daylight.test.ios"));
    let (_server, api) = start(&setup.config);
    let first = request(api, "POST", begin, "", "");
    assert_eq!(first.status, 200);
    assert_eq!(first.header("cache-control"), Some("no-store"));
    let nonce = |reply: &Reply| {
        let body: Value = serde_json::from_str(&reply.body).unwrap();
        body["nonce"].as_str().unwrap().to_owned()
    };
    assert_eq!(nonce(&first).len(), 64);
    let second = request(api, "POST", begin, "", "");
    assert_ne!(nonce(&first), nonce(&second));
    assert_eq!(request(api, "GET", begin, "", "").status, 405);

    // A nonce it never gave out is refused without asking Apple.
    let body = json!({"nonce": "d".repeat(64), "code": "code"}).to_string();
    let refused = request(api, "POST", exchange, JSON, &body);
    assert_eq!(refused.status, 400);
    assert!(refused.body.is_empty());
    // Only a signed-in device can delete its account.
    let refused = request(api, "POST", delete, JSON, &body);
    assert_eq!(refused.status, 401);
    assert_eq!(refused.header("www-authenticate"), Some("bearer"));
}

#[cfg(unix)]
#[test]
fn one_process_holds_the_database_and_a_restart_reopens_it() {
    let setup = configure(|_| {});
    let (mut first, _) = start(&setup.config);
    // A second coordinator on the same database refuses to start.
    let second = command(&setup.config).output().unwrap();
    assert!(!second.status.success());
    assert!(second.stdout.is_empty());

    let signal = Command::new("kill")
        .args(["-TERM", &first.0.id().to_string()])
        .status()
        .unwrap();
    assert!(signal.success());
    assert!(exited(&mut first).success());
    let (_restarted, api) = start(&setup.config);
    assert_eq!(request(api, "GET", "/v1/health", "", "").status, 204);
}

fn refused(output: &Output, setup: &Setup) {
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let error = String::from_utf8_lossy(&output.stderr);
    let key_body: String = setup.key.lines().nth(1).unwrap().to_owned();
    assert!(!error.contains(&key_body), "{error}");
    assert!(!error.contains("TEAM000001"), "{error}");
    assert!(!error.contains("KEY0000001"), "{error}");
}

#[test]
fn invalid_configuration_stops_startup_without_disclosing_it() {
    let setup = configure(|_| {});
    let both = Command::new(BIN)
        .args(["--bind", "127.0.0.1:0", "--apple-config"])
        .arg(&setup.config)
        .arg("--accounts")
        .arg(setup.scratch.path("accounts.json"))
        .output()
        .unwrap();
    refused(&both, &setup);
    let twice = Command::new(BIN)
        .args(["--bind", "127.0.0.1:0", "--apple-config"])
        .arg(&setup.config)
        .arg("--apple-config")
        .arg(&setup.config)
        .output()
        .unwrap();
    refused(&twice, &setup);
    let missing = command(&setup.scratch.path("absent.json"))
        .output()
        .unwrap();
    refused(&missing, &setup);

    let changes: [fn(&mut Value); 11] = [
        |c| c["extra"] = json!(true),
        |c| drop(c.as_object_mut().unwrap().remove("key_id")),
        |c| c["public_origin"] = json!("http://connect.example.com"),
        |c| c["public_origin"] = json!("https://connect.example.com/"),
        |c| c["team_id"] = json!("team"),
        |c| c["database_path"] = json!("sessions.sqlite3"),
        |c| c["private_key_path"] = json!("/nonexistent/AuthKey.p8"),
        |c| c["database_path"] = json!("/nonexistent/daylight/sessions.sqlite3"),
        |c| c["service_id"] = json!("app daylight"),
        |c| c["app_id"] = json!("app daylight"),
        |c| c["app_id"] = c["service_id"].clone(),
    ];
    for change in changes {
        let setup = configure(change);
        let output = command(&setup.config).output().unwrap();
        refused(&output, &setup);
    }

    // A key that is not a P-256 private key.
    let setup = configure(|_| {});
    let key = setup.scratch.path("AuthKey.p8");
    fs::write(&key, setup.key.replace("PRIVATE KEY", "PUBLIC KEY")).unwrap();
    refused(&command(&setup.config).output().unwrap(), &setup);
    fs::write(&key, b"").unwrap();
    refused(&command(&setup.config).output().unwrap(), &setup);
    // Nothing was created for a configuration that failed.
    assert!(!setup.scratch.path("sessions.sqlite3").exists());
}
