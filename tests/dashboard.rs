//! Verify the real HTTP challenge and embedded assets on an ephemeral loopback port.
use base64::{Engine, engine::general_purpose::STANDARD};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddrV4, TcpStream},
    process::{Child, Command, Stdio},
    time::Duration,
};

struct Server {
    process: Child,
    address: SocketAddrV4,
    token: String,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

impl Server {
    fn start() -> Self {
        let mut secret = [0u8; 32];
        getrandom::fill(&mut secret).unwrap();
        let token: String = secret.iter().map(|b| format!("{b:02x}")).collect();
        let mut process = Command::new(env!("CARGO_BIN_EXE_daylight-coordinator"))
            .args(["--bind", "127.0.0.1:0", "--admin", "127.0.0.1:0"])
            .env("DAYLIGHT_ADMIN_TOKEN", &token)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        BufReader::new(process.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        assert!(!line.contains(&token));
        let address = line
            .trim()
            .split_once(" admin=")
            .unwrap()
            .1
            .parse()
            .unwrap();
        Self {
            process,
            address,
            token,
        }
    }

    fn owner(&self) -> String {
        format!(
            "Authorization: Basic {}\r\n",
            STANDARD.encode(format!("owner:{}", self.token))
        )
    }

    fn get(&self, path: &str, headers: &str, status: u16) -> Vec<u8> {
        let timeout = Duration::from_secs(3);
        let mut stream = TcpStream::connect_timeout(&self.address.into(), timeout).unwrap();
        stream.set_read_timeout(Some(timeout)).unwrap();
        write!(
            stream,
            "GET {path} HTTP/1.1\r\nHost: {}\r\n{headers}Connection: close\r\n\r\n",
            self.address
        )
        .unwrap();
        let mut buffer = Vec::new();
        stream.read_to_end(&mut buffer).unwrap();
        let end = buffer.windows(4).position(|v| v == b"\r\n\r\n").unwrap();
        let head = std::str::from_utf8(&buffer[..end])
            .unwrap()
            .to_ascii_lowercase();
        assert!(head.starts_with(&format!("http/1.1 {status} ")));
        assert!(head.contains("cache-control: no-store"));
        assert!(head.contains("x-content-type-options: nosniff"));
        assert!(head.contains("frame-ancestors 'none'"));
        assert!(!head.contains("access-control-allow-origin"));
        assert_eq!(
            head.contains("www-authenticate: basic realm=\"daylight coordinator\""),
            status == 401
        );
        let raw = String::from_utf8_lossy(&buffer);
        assert!(!raw.contains(&self.token));
        assert!(!raw.contains(&STANDARD.encode(format!("owner:{}", self.token))));
        buffer.split_off(end + 4)
    }
}

#[test]
fn all_assets_and_stats_require_the_owner() {
    let server = Server::start();
    for path in [
        "/",
        "/dashboard.css",
        "/dashboard.js",
        "/daylight.png",
        "/api/stats",
    ] {
        assert!(server.get(path, "", 401).is_empty());
    }
    let wrong_user = STANDARD.encode(format!("guest:{}", server.token));
    let wrong_password = STANDARD.encode(format!("owner:{}", "f".repeat(64)));
    for fields in [
        format!("Authorization: Basic {wrong_user}\r\n"),
        format!("Authorization: Basic {wrong_password}\r\n"),
        format!("Authorization: Bearer {}\r\n", server.token),
        "Authorization: Basic invalid!\r\n".to_owned(),
        server.owner().repeat(2),
    ] {
        assert!(server.get("/api/stats", &fields, 401).is_empty());
    }
    for field in [
        "Origin: https://elsewhere.invalid",
        "Sec-Fetch-Site: cross-site",
    ] {
        let headers = format!("{}{field}\r\n", server.owner());
        assert!(server.get("/", &headers, 403).is_empty());
    }
}

#[test]
fn serves_the_embedded_dashboard_and_live_counters_without_demo_data() {
    let server = Server::start();
    let headers = format!(
        "{}Sec-Fetch-Site: same-origin\r\nOrigin: http://{}\r\n",
        server.owner(),
        server.address
    );
    for (path, content) in [
        ("/", include_bytes!("../web/index.html").as_slice()),
        (
            "/dashboard.js",
            include_bytes!("../web/dashboard.js").as_slice(),
        ),
        (
            "/dashboard.css",
            include_bytes!("../web/dashboard.css").as_slice(),
        ),
        (
            "/daylight.png",
            include_bytes!("../web/daylight.png").as_slice(),
        ),
    ] {
        let bytes = server.get(path, &headers, 200);
        assert!(bytes == content);
        assert!(!String::from_utf8_lossy(&bytes).contains("samples.js"));
    }
    let stats: serde_json::Value =
        serde_json::from_slice(&server.get("/api/stats", &headers, 200)).unwrap();
    assert_eq!(stats["active_registrations"], 0);
    assert_eq!(stats["active_pairs"], 0);
    assert_eq!(stats["matches_last_hour"].as_array().unwrap().len(), 60);
    assert_eq!(stats["matches_last_day"].as_array().unwrap().len(), 24);
    server.get("/v1/hosts", &headers, 404);
    // Wake requests stay on the device directory's own listener.
    let requests = "/v1/hosts/cf6dd78d-5022-4a67-87c6-1ec5a0614c5c/requests";
    server.get(&format!("{requests}?wait=0"), &headers, 404);
    server.get("/samples.js", &headers, 404);
}
