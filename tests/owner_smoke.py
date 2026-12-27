"""Check the optional owner TLS listener against a local release image.

Run on a Linux Docker host with a normal IPv4 bridge. Use a disposable
owner password and verify that the public listener cannot reach the UI.
"""
import base64
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import sys
import tempfile
import time

from https_smoke import BASE, DEPLOY, container, fixtures, run

HOST = "stats.home.arpa"
ROUTES = ("/", "/dashboard.js", "/dashboard.css", "/daylight.png", "/api/stats")


def password(token):
    return "Basic " + base64.b64encode(("owner:" + token).encode()).decode()


def exercise(directory_port, owner_port, tls, token, allowed):
    context = ssl.create_default_context(cafile=str(tls / "tls.crt"))

    def check(path, expected, *, port=owner_port, method="GET", auth=False, **headers):
        headers.setdefault("Host", HOST)
        if auth:
            headers["Authorization"] = password(token)
        for attempt in range(30):
            conn = http.client.HTTPSConnection("127.0.0.1", port, timeout=3, context=context)
            try:
                conn.request(method, path, headers=headers)
                response = conn.getresponse()
                body = response.read()
                break
            except ConnectionError:
                if attempt == 29:
                    raise
                time.sleep(0.1)
            finally:
                conn.close()
        if response.status != expected:
            raise AssertionError(f"{method} {path} on {port} expected {expected}, got {response.status}")
        if expected == 401 and not response.getheader("WWW-Authenticate", "").startswith("Basic "):
            raise AssertionError("missing owner authentication challenge")
        if expected in (200, 401) and response.getheader("Cache-Control") != "no-store":
            raise AssertionError("owner response can be cached")
        return body

    for path in ROUTES:
        check(path, 404, port=directory_port, auth=True)
    if not allowed:
        check("/api/stats", 403, auth=True, **{"X-Real-IP": "10.20.0.2"})
        return

    check("/", 401)
    check("/api/stats", 401, Authorization=password("wrong"))
    check("/", 403, auth=True, Host="other.home.arpa")
    check("/", 403, auth=True, Origin="https://other.home.arpa")
    check("/", 403, auth=True, **{"Sec-Fetch-Site": "cross-site"})
    check("/", 405, auth=True, method="POST")
    check("/api/stats?example=1", 404, auth=True)
    check("/v1/health", 404, auth=True)
    check("/api/stats", 200, auth=True, **{"X-Real-IP": "192.0.2.7"})
    check("/", 200, auth=True, method="HEAD")
    for path in ROUTES:
        body = check(path, 200, auth=True, Origin="https://" + HOST,
                     **{"Sec-Fetch-Site": "same-origin"})
        if not body or (path == "/api/stats" and "daily_usage" not in json.loads(body)):
            raise AssertionError(f"unexpected response at {path}")


def smoke(root, image):
    proxy = re.search(r"image: (\S*nginx\S+)", (BASE / "deployment.yaml").read_text())[1]
    apple, tls, _ = fixtures(root, "com.example.daylight.ios")
    token = secrets.token_hex(32)
    # Pass the generated value via the environment, not a process argument.
    os.environ["DAYLIGHT_ADMIN_TOKEN"] = token
    with container("--publish", "127.0.0.1::8443", "--publish", "127.0.0.1::8444",
                   "--tmpfs", "/var/lib/daylight:uid=65532,gid=65532,mode=0700",
                   "--env", "DAYLIGHT_ADMIN_TOKEN", "-v", f"{apple}:/etc/daylight/apple:ro",
                   image, "--bind", "0.0.0.0:47990", "--discovery", "127.0.0.1:47992",
                   "--apple-config", "/etc/daylight/apple/config.json") as app:
        ports = [int(run("docker", "port", app, port).rsplit(":", 1)[1])
                 for port in ("8443/tcp", "8444/tcp")]
        peer = run("docker", "inspect", "-f",
                   "{{.NetworkSettings.Networks.bridge.Gateway}}", app)
        if not peer or peer == "10.20.0.2":
            raise AssertionError("expected a default bridge with a distinct gateway")
        template = (DEPLOY / "overlays/microk8s/owner.conf.in").read_text()
        for allowed, gateway in [(False, "10.20.0.2"), (True, peer)]:
            config = root / ("trusted" if allowed else "other")
            config.mkdir(mode=0o755)
            (config / "nginx.conf").write_text((BASE / "tls-proxy.conf").read_text())
            (config / "gateway-owner.conf").write_text(
                template.replace("@GATEWAY@", gateway).replace("@OWNER_HOST@", HOST))
            (config / "gateway-trusted.conf").write_text(
                f"set_real_ip_from {gateway}/32; real_ip_header X-Real-IP;")
            with container("--network", f"container:{app}", "--user", "101:101",
                           "-v", f"{config}:/etc/daylight/proxy:ro",
                           "-v", f"{tls}:/etc/daylight/tls:ro", "--entrypoint", "nginx", proxy,
                           "-c", "/etc/daylight/proxy/nginx.conf", "-e", "stderr") as sidecar:
                exercise(*ports, tls, token, allowed)
                logs = run("docker", "logs", app) + run("docker", "logs", sidecar)
                if token in logs or password(token) in logs:
                    raise AssertionError("owner credentials in container logs")
    print("Passed gateway, TLS, owner authentication, origin and public isolation checks")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder:
        smoke(Path(folder), sys.argv[1] if len(sys.argv) > 1 else "daylight-coordinator:dev")
