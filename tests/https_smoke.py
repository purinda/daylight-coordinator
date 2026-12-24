"""Run the shipped coordinator and TLS sidecar locally without an Apple account."""
import http.client
import json
from pathlib import Path
import re
import secrets
import ssl
import subprocess
import sys
import tempfile
import time
import uuid
from contextlib import contextmanager
from urllib.parse import parse_qs, urlencode, urlsplit

DEPLOY = Path(__file__).resolve().parents[1] / "deploy/kubernetes"
BASE = DEPLOY / "base"


def run(*args):
    return subprocess.check_output(args, text=True, stderr=subprocess.STDOUT).strip()


@contextmanager
def container(*args):
    cid = run("docker", "run", "-d", "--read-only", "--cap-drop", "ALL",
              "--security-opt", "no-new-privileges", "--tmpfs", "/tmp:rw,nosuid,mode=1777",
              *args).splitlines()[-1]
    if not re.fullmatch("[a-f0-9]{64}", cid):
        raise RuntimeError("Docker did not return a container ID")
    try:
        yield cid
    finally:
        run("docker", "rm", "-f", cid)


def fixtures(root, app_id):
    apple = root / "apple"
    tls = root / "tls"
    apple.mkdir()
    tls.mkdir()
    config = json.loads((DEPLOY / "examples/apple-config.example.json").read_text())
    if app_id:
        config["app_id"] = app_id
    (apple / "config.json").write_text(json.dumps(config))
    run("openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256",
        "-out", apple / "AuthKey.p8")
    run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
        "-keyout", tls / "tls.key", "-out", tls / "tls.crt")
    # Container users can read the disposable fixtures through their
    # individual mounts. The parent directory remains private on the Mac.
    for folder in (apple, tls):
        folder.chmod(0o755)
        for path in folder.iterdir():
            path.chmod(0o444)
    return apple, tls, config


def check(port, tls, config):
    context = ssl.create_default_context(cafile=str(tls / "tls.crt"))

    def request(path, expected, data=None, mime="application/json"):
        conn = http.client.HTTPSConnection("127.0.0.1", port, timeout=3, context=context)
        try:
            conn.request("GET" if data is None else "POST", path, data, {"Content-Type": mime})
            response = conn.getresponse()
            body = response.read()
            if response.status != expected:
                raise AssertionError(f"{path} expected {expected}, got {response.status}")
            if path.startswith("/v1/") and "no-store" not in response.getheader("Cache-Control", ""):
                raise AssertionError("response may be cached")
            return response, body
        finally:
            conn.close()

    for attempt in range(50):
        try:
            request("/v1/health", 204)
            break
        except (OSError, http.client.HTTPException):
            if attempt == 49:
                raise
            time.sleep(.1)
    request("/", 404)
    request("/admin", 404)
    request("/v1/hosts", 401)
    # Reaches the coordinator, which asks for a session. The proxy alone says 404.
    listing = f"/v1/hosts/{uuid.uuid4()}/requests"
    for path in (f"{listing}?wait=0", f"{listing}/{uuid.uuid4()}/answer?wait=0"):
        request(path, 401)
    request("/v1/auth/session", 401)
    challenge = secrets.token_hex(32)
    _, data = request("/v1/auth/apple/start", 200, json.dumps({"challenge": challenge}))
    apple = urlsplit(json.loads(data)["authorization_url"])
    fields = parse_qs(apple.query)
    callback = "/v1/auth/apple/callback"
    if (apple.scheme, apple.netloc, apple.path) != ("https", "appleid.apple.com", "/auth/authorize"):
        raise AssertionError("unexpected Apple destination")
    if (fields["redirect_uri"] != [config["public_origin"] + callback]
            or fields["client_id"] != [config["service_id"]]
            or fields["response_mode"] != ["form_post"] or "scope" in fields):
        raise AssertionError("unexpected Apple request")
    state = fields["state"][0]
    form = urlencode({"state": state, "error": "user_cancelled_authorize"})
    for result in ("cancelled", "failed"):
        response, _ = request(callback, 303, form, "application/x-www-form-urlencoded")
        if response.getheader("Location") != "app.daylight.mac://auth/apple?error=" + result:
            raise AssertionError("unexpected cancellation or replay response")
    return challenge, state, fields["nonce"][0], *check_iphone(request, "app_id" in config)


def check_iphone(request, served):
    """The iPhone app's sign-in, up to where the coordinator would ask Apple."""
    start, exchange = (f"/v1/auth/apple/native/{step}" for step in ("start", "exchange"))
    # Never given out, so it is refused before Apple is asked.
    unknown = json.dumps({"nonce": secrets.token_hex(32), "code": "unused"})
    if not served:
        request(start, 404, "")
        request(exchange, 404, unknown)
        return ()
    _, data = request(start, 200, "")
    nonce = json.loads(data)["nonce"]
    if not re.fullmatch("[a-f0-9]{64}", nonce):
        raise AssertionError("unexpected nonce")
    request(exchange, 400, unknown)
    return (nonce,)


def smoke(root, image, app_id=None):
    proxy = re.search(r"image: (\S*nginx\S+)", (BASE / "deployment.yaml").read_text())[1]
    apple, tls, config = fixtures(root, app_id)
    with container("--publish", "127.0.0.1::8443",
                   "--tmpfs", "/var/lib/daylight:uid=65532,gid=65532,mode=0700",
                   "-v", f"{apple}:/etc/daylight/apple:ro", image,
                   "--bind", "0.0.0.0:47990", "--discovery", "127.0.0.1:47992",
                   "--apple-config", "/etc/daylight/apple/config.json") as coordinator:
        port = int(run("docker", "port", coordinator, "8443/tcp").rsplit(":", 1)[1])
        with container("--network", f"container:{coordinator}", "--user", "101:101",
                       "-v", f"{BASE}/tls-proxy.conf:/etc/daylight/proxy/nginx.conf:ro",
                       "-v", f"{tls}:/etc/daylight/tls:ro", "--entrypoint", "nginx", proxy,
                       "-c", "/etc/daylight/proxy/nginx.conf", "-e", "stderr") as sidecar:
            markers = check(port, tls, config)
            logs = run("docker", "logs", coordinator) + run("docker", "logs", sidecar)
            if any(value in logs for value in markers):
                raise AssertionError("sign-in material in container logs")
    print("Passed TLS, health, private dashboard, Apple start, cancellation, replay and log checks",
          "with iPhone sign-in" if app_id else "without iPhone sign-in")


if __name__ == "__main__":
    for app_id in (None, "com.example.daylight.ios"):
        with tempfile.TemporaryDirectory() as path:
            smoke(Path(path), sys.argv[1] if len(sys.argv) > 1 else "daylight-coordinator:dev", app_id)
