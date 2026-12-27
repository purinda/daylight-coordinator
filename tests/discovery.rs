//! The discovery API uses test-only, synthetic credentials on loopback.
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::{
    fs::OpenOptions,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    path::PathBuf,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const BIN: &str = env!("CARGO_BIN_EXE_daylight-coordinator");
const ID: &str = "cf6dd78d-5022-4a67-87c6-1ec5a0614c5c";
const TIMEOUT: Duration = Duration::from_secs(3);
/// Long enough for the coordinator to register a poll sent just before.
const SETTLE: Duration = Duration::from_millis(300);

struct File(PathBuf);

impl File {
    fn new(bytes: &[u8]) -> Self {
        let mut unique = [0; 16];
        getrandom::fill(&mut unique).unwrap();
        let path = std::env::temp_dir().join(format!(
            "daylight-accounts-{:x}.json",
            u128::from_be_bytes(unique)
        ));
        let mut options = OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options.open(&path).unwrap().write_all(bytes).unwrap();
        Self(path)
    }
}

impl Drop for File {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn command(accounts: &File) -> Command {
    let mut process = Command::new(BIN);
    process
        .args([
            "--bind",
            "127.0.0.1:0",
            "--admin",
            "127.0.0.1:0",
            "--discovery",
            "127.0.0.1:0",
            "--accounts",
        ])
        .arg(&accounts.0)
        .env("DAYLIGHT_ADMIN_TOKEN", "a".repeat(64));
    process
}

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start() -> (Server, SocketAddr, SocketAddr) {
    let config = File::new(
        &serde_json::to_vec(&json!([
            {"account":"alpha","token":"b".repeat(64)},
            {"account":"alpha","token":"c".repeat(64)},
            {"account":"beta","token":"d".repeat(64)},
            {"account":"alpha","token":"e".repeat(64)}
        ]))
        .unwrap(),
    );
    let mut server = Server(command(&config).stdout(Stdio::piped()).spawn().unwrap());
    let mut output = BufReader::new(server.0.stdout.take().unwrap()).lines();
    let first = output.next().unwrap().unwrap();
    let admin = first.split_once(" admin=").unwrap().1.parse().unwrap();
    let second = output.next().unwrap().unwrap();
    (
        server,
        second.strip_prefix("discovery=").unwrap().parse().unwrap(),
        admin,
    )
}

/// A response with its header block in lowercase.
struct Reply {
    status: u16,
    head: String,
    body: String,
}

impl Reply {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap()
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.head
            .lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix(": "))
    }
}

fn raw(address: SocketAddr, text: &str) -> TcpStream {
    let mut stream = TcpStream::connect_timeout(&address, TIMEOUT).unwrap();
    stream.write_all(text.as_bytes()).unwrap();
    stream
}

/// Sends a request without waiting for its reply.
fn send(address: SocketAddr, method: &str, path: &str, token: &str, data: &str) -> TcpStream {
    let auth = if token.is_empty() {
        String::new()
    } else {
        format!("Authorization: Bearer {}\r\n", token.repeat(64))
    };
    raw(
        address,
        &format!(
            "{method} {path} HTTP/1.1\r\nHost: {address}\r\n{auth}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{data}",
            data.len()
        ),
    )
}

fn receive(mut stream: TcpStream, within: Duration) -> Reply {
    stream.set_read_timeout(Some(within)).unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    let (head, body) = response.split_once("\r\n\r\n").unwrap();
    Reply {
        status: head.split_whitespace().nth(1).unwrap().parse().unwrap(),
        head: head.to_ascii_lowercase(),
        body: body.to_string(),
    }
}

fn request(
    address: SocketAddr,
    method: &str,
    path: &str,
    token: &str,
    data: &str,
) -> (u16, String) {
    let reply = receive(send(address, method, path, token, data), TIMEOUT);
    (reply.status, reply.body)
}

fn list(address: SocketAddr, token: &str) -> Value {
    let (status, body) = request(address, "GET", "/v1/hosts", token, "");
    assert_eq!(status, 200);
    serde_json::from_str(&body).unwrap()
}

#[test]
fn credentials_scope_presences_and_cannot_authorise_admin_or_another_owner() {
    let (_server, discovery, admin) = start();
    let resource = format!("/v1/hosts/{ID}");
    let name = r#"{"name":"Mac Studio"}"#;
    for token in ["", "0", "a"] {
        assert_eq!(request(discovery, "GET", "/v1/hosts", token, "").0, 401);
        assert_eq!(request(discovery, "PUT", &resource, token, name).0, 401);
        assert_eq!(request(discovery, "DELETE", &resource, token, "").0, 401);
    }
    assert_eq!(request(admin, "GET", "/api/stats", "b", "").0, 401);
    assert_eq!(request(discovery, "GET", "/api/stats", "b", "").0, 404);
    assert_eq!(request(discovery, "PUT", &resource, "b", name).0, 204);
    assert_eq!(
        list(discovery, "c"),
        json!({"hosts":[{"id":ID,"name":"Mac Studio"}]})
    );
    assert_eq!(list(discovery, "d"), json!({"hosts":[]}));
    assert_eq!(request(discovery, "PUT", &resource, "c", name).0, 403);
    assert_eq!(request(discovery, "DELETE", &resource, "c", "").0, 403);
    assert_eq!(
        request(discovery, "PUT", &resource, "b", r#"{"name":"Mac Mini"}"#).0,
        204
    );
    assert_eq!(
        list(discovery, "c"),
        json!({"hosts":[{"id":ID,"name":"Mac Mini"}]})
    );
    assert_eq!(request(discovery, "DELETE", &resource, "b", "").0, 204);
    assert_eq!(list(discovery, "c"), json!({"hosts":[]}));
}

#[test]
fn discovery_rejects_invalid_ids_names_and_untrusted_account_fields() {
    let (_server, discovery, _) = start();
    for id in [
        "broken",
        "00000000-0000-0000-0000-000000000000",
        "aa74bc842efb4d2eade1ca1025bd214f",
    ] {
        assert_eq!(
            request(
                discovery,
                "PUT",
                &format!("/v1/hosts/{id}"),
                "b",
                r#"{"name":"Mac"}"#
            )
            .0,
            400
        );
    }
    let path = format!("/v1/hosts/{ID}");
    for body in [
        json!({"name":""}),
        json!({"name":"\n"}),
        json!({"name":"x".repeat(129)}),
        json!({"name":"Mac","account":"beta"}),
        json!({"name":"Mac","allow":true}),
    ] {
        let status = request(discovery, "PUT", &path, "b", &body.to_string()).0;
        assert!(matches!(status, 400 | 422));
    }
    assert_eq!(
        request(discovery, "PUT", &path, "b", &"x".repeat(1025)).0,
        413
    );
    assert_eq!(list(discovery, "b"), json!({"hosts":[]}));
}

#[test]
fn reused_admin_credential_fails_at_start_without_disclosure() {
    let config = File::new(
        &serde_json::to_vec(&json!([{"account":"alpha","token":"a".repeat(64)}])).unwrap(),
    );
    let result = command(&config).output().unwrap();
    assert!(!result.status.success());
    assert!(result.stdout.is_empty());
    let error = String::from_utf8_lossy(&result.stderr);
    assert!(!error.contains(&"a".repeat(64)));
    assert!(!error.contains("alpha"));
}

fn requests() -> String {
    format!("/v1/hosts/{ID}/requests")
}

fn publish(address: SocketAddr, token: &str) {
    let name = r#"{"name":"Mac Studio"}"#;
    let path = format!("/v1/hosts/{ID}");
    assert_eq!(request(address, "PUT", &path, token, name).0, 204);
}

fn wake(address: SocketAddr, token: &str, payload: &[u8]) -> Reply {
    let body = json!({"request": STANDARD.encode(payload)}).to_string();
    receive(send(address, "POST", &requests(), token, &body), TIMEOUT)
}

fn poll(address: SocketAddr, token: &str, query: &str) -> Reply {
    let path = format!("{}?{query}", requests());
    receive(send(address, "GET", &path, token, ""), TIMEOUT)
}

fn withdraw(address: SocketAddr, token: &str, id: &str) -> u16 {
    let path = format!("{}/{id}", requests());
    request(address, "DELETE", &path, token, "").0
}

#[test]
fn wake_requests_reach_only_the_publisher_until_it_acknowledges_them() {
    let (_server, discovery, _) = start();
    let payload: Vec<u8> = (0..356u32).map(|n| (n * 7) as u8).collect();
    assert_eq!(wake(discovery, "c", &payload).status, 404);
    publish(discovery, "b");

    let accepted = wake(discovery, "c", &payload);
    assert_eq!(accepted.status, 202);
    assert_eq!(accepted.header("content-type"), Some("application/json"));
    assert_eq!(accepted.header("cache-control"), Some("no-store"));
    let id = accepted.json()["id"].as_str().unwrap().to_owned();
    assert_eq!(accepted.json(), json!({"id": id, "expires_in": 30}));
    assert_eq!(id.len(), 36);
    assert_eq!(id, id.to_ascii_lowercase());
    // A retry names the same request.
    assert_eq!(wake(discovery, "c", &payload).json()["id"], id);
    // Another account cannot reach the listing. Only its publisher collects.
    assert_eq!(wake(discovery, "d", &payload).status, 404);
    assert_eq!(poll(discovery, "d", "wait=0").status, 404);
    assert_eq!(poll(discovery, "c", "wait=0").status, 403);

    let first = poll(discovery, "b", "wait=0");
    assert_eq!(first.status, 200);
    assert_eq!(first.header("content-type"), Some("application/json"));
    let batch = first.json();
    let cursor = batch["cursor"].as_str().unwrap().to_owned();
    let delivery = json!({"id": id, "request": STANDARD.encode(&payload)});
    assert_eq!(batch, json!({"requests": [delivery], "cursor": cursor}));
    assert_eq!(cursor.len(), 32);
    assert!(
        cursor
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    );
    // The batch repeats until a poll passes back its cursor.
    assert_eq!(poll(discovery, "b", "wait=0").json(), batch);
    let empty = poll(discovery, "b", &format!("wait=0&cursor={cursor}")).json();
    assert_eq!(empty["requests"], json!([]));
    // A late retry still names the request, which is never delivered twice.
    assert_eq!(wake(discovery, "c", &payload).json()["id"], id);
    let next = format!("wait=0&cursor={}", empty["cursor"].as_str().unwrap());
    assert_eq!(poll(discovery, "b", &next).json()["requests"], json!([]));
}

#[test]
fn a_waiting_poll_returns_on_arrival_and_a_newer_poll_replaces_it() {
    let (_server, discovery, _) = start();
    publish(discovery, "b");
    let path = format!("{}?wait=25", requests());
    let started = Instant::now();
    let older = send(discovery, "GET", &path, "b", "");
    thread::sleep(SETTLE);
    let newer = send(discovery, "GET", &path, "b", "");
    assert_eq!(receive(older, TIMEOUT).status, 409);
    // Ordinary directory requests proceed while a poll waits.
    publish(discovery, "b");
    assert_eq!(list(discovery, "c")["hosts"][0]["id"], ID);
    assert!(started.elapsed() < TIMEOUT);

    let arrived = Instant::now();
    let id = wake(discovery, "c", &[9; 64]).json()["id"].clone();
    let woken = receive(newer, TIMEOUT);
    assert_eq!(woken.status, 200);
    assert_eq!(woken.json()["requests"][0]["id"], id);
    assert!(arrived.elapsed() < TIMEOUT);
}

#[test]
fn an_idle_poll_ends_empty_and_requests_end_with_their_listing() {
    let (_server, discovery, _) = start();
    publish(discovery, "b");
    let started = Instant::now();
    let idle = poll(discovery, "b", "wait=1");
    assert!(started.elapsed() >= Duration::from_secs(1));
    assert_eq!(idle.status, 200);
    assert_eq!(idle.json()["requests"], json!([]));

    // Stopping hosting ends a waiting poll at once.
    let waiting = send(
        discovery,
        "GET",
        &format!("{}?wait=25", requests()),
        "b",
        "",
    );
    thread::sleep(SETTLE);
    let stopped = Instant::now();
    let listing = format!("/v1/hosts/{ID}");
    assert_eq!(request(discovery, "DELETE", &listing, "b", "").0, 204);
    assert_eq!(receive(waiting, TIMEOUT).status, 404);
    assert!(stopped.elapsed() < TIMEOUT);

    // Uncollected requests go with the lease that received them.
    publish(discovery, "b");
    assert_eq!(wake(discovery, "c", &[4; 64]).status, 202);
    assert_eq!(request(discovery, "DELETE", &listing, "b", "").0, 204);
    assert_eq!(wake(discovery, "c", &[5; 64]).status, 404);
    publish(discovery, "b");
    assert_eq!(poll(discovery, "b", "wait=0").json()["requests"], json!([]));
}

#[test]
fn only_the_sender_withdraws_a_request_and_every_withdrawal_succeeds() {
    let (_server, discovery, _) = start();
    publish(discovery, "b");
    let id = wake(discovery, "c", &[5; 64]).json()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    // Another account, the publisher and another device on the account.
    for token in ["d", "b", "e"] {
        assert_eq!(withdraw(discovery, token, &id), 204);
    }
    assert_eq!(
        poll(discovery, "b", "wait=0").json()["requests"][0]["id"],
        id
    );
    for _ in 0..2 {
        assert_eq!(withdraw(discovery, "c", &id), 204);
    }
    assert_eq!(poll(discovery, "b", "wait=0").json()["requests"], json!([]));
    // Unknown requests and unlisted hosts reveal nothing either.
    assert_eq!(
        withdraw(discovery, "c", "5f0c8c33-55ab-4d6e-9a4f-3f1c9c7e2b10"),
        204
    );
    let elsewhere = format!("/v1/hosts/aa74bc84-2efb-4d2e-ade1-ca1025bd214f/requests/{id}");
    assert_eq!(request(discovery, "DELETE", &elsewhere, "c", "").0, 204);
}

#[test]
fn wake_requests_refuse_malformed_input_and_unknown_credentials() {
    let (_server, discovery, _) = start();
    publish(discovery, "b");
    let id = "5f0c8c33-55ab-4d6e-9a4f-3f1c9c7e2b10";
    let body = json!({"request": "AAAA"}).to_string();
    let waiting = format!("{}?wait=0", requests());
    for token in ["", "0", "a"] {
        assert_eq!(request(discovery, "POST", &requests(), token, &body).0, 401);
        assert_eq!(request(discovery, "GET", &waiting, token, "").0, 401);
        assert_eq!(withdraw(discovery, token, id), 401);
    }
    for value in [
        "broken",
        "00000000-0000-0000-0000-000000000000",
        "ffffffff-ffff-ffff-ffff-ffffffffffff",
        "cf6dd78d50224a6787c61ec5a0614c5c",
    ] {
        let path = format!("/v1/hosts/{value}/requests");
        assert_eq!(request(discovery, "POST", &path, "c", &body).0, 400);
        let query = format!("{path}?wait=0");
        assert_eq!(request(discovery, "GET", &query, "b", "").0, 400);
        let cancel = format!("{path}/{id}");
        assert_eq!(request(discovery, "DELETE", &cancel, "c", "").0, 400);
        assert_eq!(withdraw(discovery, "c", value), 400);
    }

    let oversized = STANDARD.encode([1; 513]);
    for value in ["", "AA", "AB==", "AAAA\n", "-_8=", "%%%%", &oversized] {
        let body = json!({"request": value}).to_string();
        let status = request(discovery, "POST", &requests(), "c", &body).0;
        assert_eq!(status, 400, "{value:?}");
    }
    for body in [
        json!({"request": 5}),
        json!({}),
        json!({"request": "AAAA", "account": "beta"}),
        json!({"request": "AAAA", "sender": "c"}),
    ] {
        let status = request(discovery, "POST", &requests(), "c", &body.to_string()).0;
        assert_eq!(status, 422, "{body}");
    }
    assert_eq!(request(discovery, "POST", &requests(), "c", "{").0, 400);
    let large = "x".repeat(1025);
    assert_eq!(request(discovery, "POST", &requests(), "c", &large).0, 413);
    let untyped = raw(
        discovery,
        &format!(
            "POST {} HTTP/1.1\r\nHost: {discovery}\r\nAuthorization: Bearer {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            requests(),
            "c".repeat(64),
            body.len()
        ),
    );
    assert_eq!(receive(untyped, TIMEOUT).status, 415);

    let zeros = "0".repeat(32);
    for query in [
        "".to_owned(),
        "?".to_owned(),
        "?wait".to_owned(),
        "?wait=".to_owned(),
        "?wait=26".to_owned(),
        "?wait=-1".to_owned(),
        "?wait=+5".to_owned(),
        "?wait=05".to_owned(),
        "?wait=1.0".to_owned(),
        "?WAIT=1".to_owned(),
        "?wait=1&wait=1".to_owned(),
        "?wait=1&".to_owned(),
        "?wait=1&other=1".to_owned(),
        format!("?cursor={zeros}"),
        format!("?wait=1&cursor={}", "A".repeat(32)),
        format!("?wait=1&cursor={}", &zeros[1..]),
        format!("?wait=1&cursor={zeros}&cursor={zeros}"),
    ] {
        let path = format!("{}{query}", requests());
        assert_eq!(request(discovery, "GET", &path, "b", "").0, 400, "{query}");
    }
    // None of it queued anything.
    assert_eq!(poll(discovery, "b", "wait=0").json()["requests"], json!([]));
}

#[test]
fn each_device_has_a_limited_number_of_requests_for_a_listing() {
    let (_server, discovery, _) = start();
    publish(discovery, "b");
    let first = wake(discovery, "c", &[0; 64]).json()["id"].clone();
    for n in 1..8 {
        assert_eq!(wake(discovery, "c", &[n; 64]).status, 202);
    }
    let refused = wake(discovery, "c", &[8; 64]);
    assert_eq!(refused.status, 429);
    let hint: u64 = refused.header("retry-after").unwrap().parse().unwrap();
    assert!((1..=30).contains(&hint), "{hint}");
    // Retries still succeed, and each device has its own allowance.
    assert_eq!(wake(discovery, "c", &[0; 64]).json()["id"], first);
    assert_eq!(wake(discovery, "e", &[8; 64]).status, 202);
    let collected = poll(discovery, "b", "wait=0").json();
    assert_eq!(collected["requests"].as_array().unwrap().len(), 9);
}

#[cfg(unix)]
fn answer(address: SocketAddr, token: &str, id: &str, payload: &[u8]) -> u16 {
    let path = format!("{}/{id}/answer", requests());
    let body = json!({"answer": STANDARD.encode(payload)}).to_string();
    request(address, "PUT", &path, token, &body).0
}

fn hear(address: SocketAddr, token: &str, id: &str, query: &str) -> TcpStream {
    let path = format!("{}/{id}/answer{query}", requests());
    send(address, "GET", &path, token, "")
}

#[test]
fn an_answer_reaches_only_the_waiting_sender_and_counts_for_the_owner() {
    let (_server, discovery, admin) = start();
    publish(discovery, "b");
    let sent = wake(discovery, "c", b"request").json();
    let id = sent["id"].as_str().unwrap();
    let nothing = receive(hear(discovery, "c", id, "?wait=0"), TIMEOUT);
    assert_eq!((nothing.status, nothing.body.as_str()), (204, ""));

    let started = Instant::now();
    let waiting = hear(discovery, "c", id, "?wait=25");
    thread::sleep(SETTLE);
    // The host answers only what it collected.
    let payload: Vec<u8> = (0..356u32).map(|n| (n * 5) as u8).collect();
    assert_eq!(answer(discovery, "b", id, &payload), 404);
    assert_eq!(poll(discovery, "b", "wait=0").status, 200);
    assert_eq!(answer(discovery, "c", id, &payload), 403);
    assert_eq!(answer(discovery, "d", id, &payload), 404);
    assert_eq!(answer(discovery, "b", id, &payload), 204);
    let heard = receive(waiting, TIMEOUT);
    assert_eq!(heard.status, 200);
    assert_eq!(heard.header("content-type"), Some("application/json"));
    assert_eq!(heard.header("cache-control"), Some("no-store"));
    assert_eq!(heard.json(), json!({"answer": STANDARD.encode(&payload)}));
    assert!(started.elapsed() < Duration::from_secs(5));

    // A retry changes nothing, and another answer is refused.
    assert_eq!(answer(discovery, "b", id, &payload), 204);
    assert_eq!(answer(discovery, "b", id, b"other"), 409);
    let again = receive(hear(discovery, "c", id, "?wait=0"), TIMEOUT);
    assert_eq!(again.json(), heard.json());
    for token in ["b", "d", "e"] {
        let reply = receive(hear(discovery, token, id, "?wait=25"), TIMEOUT);
        assert_eq!(reply.status, 404);
    }

    let stats = owner_stats(admin);
    assert_eq!(stats["active_registrations"], 2);
    assert_eq!(stats["active_pairs"], 1);
    let hour = stats["matches_last_hour"].as_array().unwrap();
    assert_eq!(hour.iter().filter_map(Value::as_u64).sum::<u64>(), 1);
}

#[test]
fn a_poll_for_an_answer_ends_when_replaced_withdrawn_or_out_of_time() {
    let (_server, discovery, _) = start();
    publish(discovery, "b");
    let sent = wake(discovery, "c", b"request").json();
    let id = sent["id"].as_str().unwrap();
    let older = hear(discovery, "c", id, "?wait=25");
    thread::sleep(SETTLE);
    let newer = hear(discovery, "c", id, "?wait=25");
    assert_eq!(receive(older, TIMEOUT).status, 409);
    assert_eq!(withdraw(discovery, "c", id), 204);
    assert_eq!(receive(newer, TIMEOUT).status, 404);

    let sent = wake(discovery, "c", b"another").json();
    let id = sent["id"].as_str().unwrap();
    let started = Instant::now();
    let idle = receive(hear(discovery, "c", id, "?wait=1"), TIMEOUT);
    assert_eq!(idle.status, 204);
    assert!(started.elapsed() >= Duration::from_secs(1));
}

#[test]
fn answers_refuse_malformed_input_and_unknown_credentials() {
    let (_server, discovery, _) = start();
    publish(discovery, "b");
    let sent = wake(discovery, "c", b"request").json();
    let id = sent["id"].as_str().unwrap();
    assert_eq!(poll(discovery, "b", "wait=0").status, 200);
    let path = format!("{}/{id}/answer", requests());
    for (body, status) in [
        (json!({"answer": ""}).to_string(), 400),
        (json!({"answer": "x"}).to_string(), 400),
        (json!({"answer": "aGk"}).to_string(), 400),
        (
            json!({"answer": STANDARD.encode([1; 513])}).to_string(),
            400,
        ),
        (json!({"answer": 1}).to_string(), 422),
        (json!({"request": "aGk="}).to_string(), 422),
        (json!({"answer": "aGk=", "host": ID}).to_string(), 422),
        ("{".to_owned(), 400),
        ("x".repeat(1025), 413),
    ] {
        assert_eq!(
            request(discovery, "PUT", &path, "b", &body).0,
            status,
            "{body}"
        );
    }
    for query in [
        "",
        "?wait=26",
        "?wait=-1",
        "?wait=0&wait=0",
        "?wait=0&x=1",
        "?wait=0&cursor=00000000000000000000000000000000",
    ] {
        let reply = receive(hear(discovery, "c", id, query), TIMEOUT);
        assert_eq!(reply.status, 400, "{query}");
    }
    let nil = "00000000-0000-0000-0000-000000000000";
    assert_eq!(answer(discovery, "b", nil, b"hi"), 400);
    assert_eq!(
        receive(hear(discovery, "c", nil, "?wait=0"), TIMEOUT).status,
        400
    );
    for token in ["", "0", "a"] {
        assert_eq!(answer(discovery, token, id, b"hi"), 401);
        assert_eq!(
            receive(hear(discovery, token, id, "?wait=0"), TIMEOUT).status,
            401
        );
    }
}

#[test]
fn termination_is_not_held_up_by_a_waiting_poll() {
    let (mut server, discovery, _) = start();
    publish(discovery, "b");
    let _waiting = send(
        discovery,
        "GET",
        &format!("{}?wait=25", requests()),
        "b",
        "",
    );
    thread::sleep(SETTLE);
    let signal = Command::new("kill")
        .args(["-TERM", &server.0.id().to_string()])
        .status()
        .unwrap();
    assert!(signal.success());
    let deadline = Instant::now() + TIMEOUT;
    loop {
        if let Some(status) = server.0.try_wait().unwrap() {
            assert!(status.success());
            break;
        }
        assert!(Instant::now() < deadline, "a waiting poll delayed shutdown");
        thread::sleep(Duration::from_millis(20));
    }
}

fn owner_stats(admin: SocketAddr) -> Value {
    let credentials = STANDARD.encode(format!("owner:{}", "a".repeat(64)));
    receive(
        raw(
            admin,
            &format!(
                "GET /api/stats HTTP/1.1\r\nHost: {admin}\r\nAuthorization: Basic {credentials}\r\nConnection: close\r\n\r\n"
            ),
        ),
        TIMEOUT,
    )
    .json()
}

#[test]
fn daily_usage_counts_attempts_by_origin_and_accounts_across_devices() {
    let (_server, discovery, admin) = start();
    publish(discovery, "b");
    let post = |token: &str, request: &str, headers: &str| {
        let body = json!({"request": STANDARD.encode(request)}).to_string();
        let text = format!(
            "POST {} HTTP/1.1\r\nHost: {discovery}\r\nAuthorization: Bearer {}\r\n{headers}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            requests(),
            token.repeat(64),
            body.len()
        );
        receive(raw(discovery, &text), TIMEOUT)
    };
    let au = "X-Daylight-Country: AU\r\nX-Real-IP: 192.0.2.31\r\n";
    assert_eq!(post("f", "denied", au).status, 401);
    assert_eq!(post("d", "another account", au).status, 404);
    assert_eq!(poll(discovery, "b", "wait=0").status, 200);
    assert_eq!(request(discovery, "GET", "/v1/hosts", "c", "").0, 200);
    let first = post("c", "one", au);
    assert_eq!(first.status, 202);
    // Same queued request retried on another network retains its original origin.
    assert_eq!(
        post("c", "one", "X-Daylight-Country: US\r\n").json()["id"],
        first.json()["id"]
    );
    assert_eq!(post("e", "two", "X-Daylight-Country: RO\r\n").status, 202);
    assert_eq!(
        post(
            "c",
            "three",
            "CF-IPCountry: FR\r\nX-Forwarded-For: 192.0.2.9\r\n"
        )
        .status,
        202
    );
    assert_eq!(
        post(
            "c",
            "four",
            "X-Daylight-Country: US\r\nX-Daylight-Country: AU\r\n"
        )
        .status,
        202
    );
    let stats = owner_stats(admin);
    let days = stats["daily_usage"].as_array().unwrap();
    let day = days.last().unwrap();
    let start = stats["as_of"].as_u64().unwrap() / 86400 * 86400;
    assert_eq!(
        *day,
        json!({
            "day_start":start, "estimated_accounts":1, "connection_requests":4,
            "requests_by_country":{"AU":1,"RO":1,"unknown":2}
        })
    );
    let output = stats.to_string();
    for private in [
        "192.0.2.",
        "alpha",
        ID,
        "Mac Studio",
        first.json()["id"].as_str().unwrap(),
    ] {
        assert!(!output.contains(private));
    }
    assert_eq!(request(discovery, "GET", "/api/stats", "c", "").0, 404);
    assert_eq!(request(admin, "GET", "/api/stats", "c", "").0, 401);
}
