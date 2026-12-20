//! Exercises the shipping binary on ephemeral loopback ports only.
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::Value;
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddrV4, TcpListener, TcpStream, UdpSocket},
    process::{Child, Command, Stdio},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const TIMEOUT: Duration = Duration::from_secs(3);
const OWNER: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const BIN: &str = env!("CARGO_BIN_EXE_daylight-coordinator");
type Frame = [u8; 408];

struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start() -> (Process, SocketAddrV4, SocketAddrV4) {
    let mut server = Process(
        Command::new(BIN)
            .env("DAYLIGHT_ADMIN_TOKEN", OWNER)
            .args(["--bind", "127.0.0.1:0", "--admin", "127.0.0.1:0"])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut line = String::new();
    BufReader::new(server.0.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let (udp, admin) = line
        .trim()
        .strip_prefix("udp=")
        .unwrap()
        .split_once(" admin=")
        .unwrap();
    (server, udp.parse().unwrap(), admin.parse().unwrap())
}

fn exchange(socket: &UdpSocket, message: &Frame) -> Frame {
    socket.send(message).unwrap();
    let mut buf = [0; 409];
    assert_eq!(socket.recv(&mut buf).unwrap(), 408);
    assert_eq!(buf[5..56], message[5..56]);
    buf[..408].try_into().unwrap()
}

fn peer(address: SocketAddrV4, role: u8) -> (UdpSocket, Frame) {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_read_timeout(Some(TIMEOUT)).unwrap();
    socket.connect(address).unwrap();
    let mut packet = [0; 408];
    packet[..4].copy_from_slice(b"DLR1");
    packet[4] = 1;
    packet[5] = role;
    packet[8..24].fill(role);
    packet[24..56].fill(81);
    let mut claim = exchange(&socket, &packet);
    assert_eq!(claim[4], 2);
    assert_eq!(claim[88..92], [127, 0, 0, 1]);
    assert_eq!(
        claim[92..94],
        socket.local_addr().unwrap().port().to_be_bytes()
    );
    claim[4] = 3;
    claim[8..24].fill(role + 3);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    claim[96..104].copy_from_slice(&now.to_be_bytes());
    // Dummy values stand in for opaque peer-verified fields.
    claim[104..].fill(role);
    (socket, claim)
}

fn get(address: SocketAddrV4, host: &str) -> String {
    let mut stream = TcpStream::connect_timeout(&address.into(), TIMEOUT).unwrap();
    stream.set_read_timeout(Some(TIMEOUT)).unwrap();
    write!(
        stream,
        "GET /api/stats HTTP/1.1\r\nHost: {host}\r\nAuthorization: Basic {}\r\nConnection: close\r\n\r\n", STANDARD.encode(format!("owner:{OWNER}"))
    )
    .unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    raw
}

#[test]
fn exchange_claims_without_relay_and_expose_only_totals() {
    let (_process, udp, admin) = start();
    let (host, h) = peer(udp, 1);
    let (client, c) = peer(udp, 2);
    assert_eq!(exchange(&host, &h)[4], 5);
    let first = exchange(&client, &c);
    assert_eq!(first[4], 4);
    assert_eq!(first[88..], h[88..]);
    assert_eq!(exchange(&host, &h)[88..], c[88..]);
    assert_eq!(exchange(&client, &c), first);

    // A datagram with a valid header plus trailing bytes must not be accepted.
    let mut garbage = c.to_vec();
    garbage.push(5);
    client.send(&garbage).unwrap();
    let mut newer = c;
    newer[8] = 121;
    exchange(&client, &newer);
    let raw = get(admin, &admin.to_string());
    let (headers, body) = raw.split_once("\r\n\r\n").unwrap();
    assert!(headers.starts_with("HTTP/1.1 200"));
    assert!(
        headers
            .to_ascii_lowercase()
            .contains("cache-control: no-store")
    );
    let stats: Value = serde_json::from_str(body).unwrap();
    assert_eq!(stats.as_object().unwrap().len(), 7);
    assert_eq!(stats["active_registrations"], 2);
    assert_eq!(stats["active_pairs"], 1);
    assert_eq!(stats["rejected_packets"], 1);
    assert!(stats["uptime_seconds"].is_u64());
    assert!(stats["as_of"].is_u64());
    for (name, len) in [("matches_last_hour", 60), ("matches_last_day", 24)] {
        let series = stats[name].as_array().unwrap();
        assert_eq!(series.len(), len);
        assert_eq!(series.iter().map(|b| b.as_u64().unwrap()).sum::<u64>(), 1);
    }
    assert!(get(admin, "elsewhere.invalid").starts_with("HTTP/1.1 403"));
    assert!(get(admin, "localhost\r\nSec-Fetch-Site: cross-site").starts_with("HTTP/1.1 403"));
}

#[cfg(unix)]
#[test]
fn termination_releases_both_listeners() {
    let (mut process, udp, admin) = start();
    let _ = get(admin, "localhost");
    let signal = Command::new("kill")
        .args(["-TERM", &process.0.id().to_string()])
        .status()
        .unwrap();
    assert!(signal.success());
    let deadline = std::time::Instant::now() + TIMEOUT;
    loop {
        if let Some(status) = process.0.try_wait().unwrap() {
            assert!(status.success());
            break;
        }
        assert!(std::time::Instant::now() < deadline, "shutdown timed out");
        std::thread::sleep(Duration::from_millis(20));
    }
    let _udp = UdpSocket::bind(udp).unwrap();
    let _tcp = TcpListener::bind(admin).unwrap();
}

#[test]
fn refuses_nonlocal_admin_and_unknown_arguments() {
    for args in [
        vec!["--admin", "0.0.0.0:0"],
        vec!["--discovery", "0.0.0.0:0"],
        vec!["--bad"],
        vec!["--bind"],
        vec!["--bind", "127.0.0.1:0", "--bind", "127.0.0.1:0"],
    ] {
        let output = Command::new(BIN).args(args).output().unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
    }
}

#[test]
fn unconfigured_http_listeners_stay_closed() {
    for token in [None, Some("")] {
        let held = TcpListener::bind("127.0.0.1:0").unwrap();
        let unused = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut command = Command::new(BIN);
        command.args(["--discovery", &unused.local_addr().unwrap().to_string()]);
        command.env_remove("DAYLIGHT_ADMIN_TOKEN");
        if let Some(value) = token {
            command.env("DAYLIGHT_ADMIN_TOKEN", value);
        }
        let mut process = Process(
            command
                .args([
                    "--bind",
                    "127.0.0.1:0",
                    "--admin",
                    &held.local_addr().unwrap().to_string(),
                ])
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let mut line = String::new();
        BufReader::new(process.0.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        assert!(line.trim().ends_with(" admin=disabled"));
        let udp = line
            .split_whitespace()
            .next()
            .unwrap()
            .strip_prefix("udp=")
            .unwrap();
        let (_, _) = peer(udp.parse().unwrap(), 1);
    }
}

#[test]
fn malformed_admin_token_never_opens_a_listener_or_prints_the_value() {
    for token in [
        "TEST-SENSITIVE-VALUE".to_string(),
        "x".repeat(64),
        "1".repeat(63),
    ] {
        let output = Command::new(BIN)
            .env("DAYLIGHT_ADMIN_TOKEN", &token)
            .args(["--bind", "127.0.0.1:0", "--admin", "127.0.0.1:0"])
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains(&token));
    }
}
