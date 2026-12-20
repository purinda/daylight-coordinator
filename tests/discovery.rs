//! The discovery API uses test-only, synthetic credentials on loopback.
use serde_json::{Value, json};
use std::{
    fs::OpenOptions,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::Duration,
};

const BIN: &str = env!("CARGO_BIN_EXE_daylight-coordinator");
const ID: &str = "cf6dd78d-5022-4a67-87c6-1ec5a0614c5c";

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
            {"account":"beta","token":"d".repeat(64)}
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

fn request(
    address: SocketAddr,
    method: &str,
    path: &str,
    token: &str,
    data: &str,
) -> (u16, String) {
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(3)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let auth = if token.is_empty() {
        String::new()
    } else {
        format!("Authorization: Bearer {}\r\n", token.repeat(64))
    };
    write!(stream, "{method} {path} HTTP/1.1\r\nHost: {address}\r\n{auth}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{data}",data.len()).unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    let (head, body) = response.split_once("\r\n\r\n").unwrap();
    let status = head.split_whitespace().nth(1).unwrap().parse().unwrap();
    (status, body.to_string())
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
