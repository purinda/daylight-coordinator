# Daylight coordinator

[How a client device finds and connects to a Mac](docs/architecture.md) explains
what the coordinator can see, how pairing protects access and what works today.

An optional Rust server for Daylight. It lists a person's own Macs that are
hosting, and passes short signed messages between two devices that already know
each other, so that each learns the other's address. Once they connect, the
devices communicate directly. The server has no desktop session keys, media
relay, host authorisation endpoint or access to the devices’ pairing stores.

## Run locally

Use Rust and Cargo 1.85 or later. From this directory run

```sh
cargo run --locked -- --bind 127.0.0.1:47990
```

The default starts only the IPv4 UDP listener. Press Control-C to stop. On Unix
the process also handles SIGTERM. Set any port to 0 to choose an available
port. The first output line reports the bound addresses, for example
`udp=127.0.0.1:47990 admin=disabled`. An enabled discovery service prints
a second line such as `discovery=127.0.0.1:47992`.

| Interface | Default address | Activation |
| --- | --- | --- |
| [UDP rendezvous](#udp-rendezvous) | `127.0.0.1:47990` | Always on, for earlier builds of the app. Override with `--bind IPv4:port`. |
| [Owner dashboard](docs/dashboard.md) | `127.0.0.1:47991` | Set `DAYLIGHT_ADMIN_TOKEN` to an independent 64-digit hexadecimal secret. Override the address with `--admin IPv4:port`. |
| Device directory | `127.0.0.1:47992` | Supply `--apple-config PATH` or, for tests, `--accounts PATH`. Override the address with `--discovery IPv4:port`. |

The two HTTP listeners require loopback and use separate credentials. Keep
them local. Never expose the dashboard through a public proxy. The public API uses
[Sign in with Apple](docs/apple-auth.md) through an HTTPS proxy. See the
[Kubernetes guide](docs/kubernetes.md) for deployment, the private gateway
option for MicroK8s and a local HTTPS smoke test. Keep the test account
file off public servers.

## Device directory

Use a different random 32-byte token for each test device. Map multiple
devices to the same case-sensitive account label to let them see the same
hosts. Keep the JSON credentials file private, outside source control. This
example creates a new file without overwriting an existing one.

```sh
python3 - <<'PY'
import json, os, pathlib, secrets
path = pathlib.Path.home() / ".daylight-test-accounts.json"
with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as f:
    json.dump([{"token": secrets.token_hex(32), "account": name}
               for name in ("alice", "alice", "bob")], f)
PY
cargo run --locked -- --accounts "$HOME/.daylight-test-accounts.json"
```

Each entry requires exactly `token` (64 lowercase hex digits) and `account`
(1 to 64 ASCII letters, digits, dots, hyphens or underscores). Startup rejects
duplicate tokens, reuse of the admin secret, invalid records, more than
4,096 devices or files over 1 MiB. Restart after editing the file. In memory,
the directory stores token digests and local account and owner numbers. It
also holds each [connection request](#connection-requests) and its answer for
at most 30 seconds.

Every request uses `Authorization: Bearer <device-token>`. The server derives
the account from the token. No query, URL or body field can select an account.

| Method | Path | Behaviour |
| --- | --- | --- |
| GET | `/v1/hosts` | Returns only active hosts in the caller's account, in UUID order. |
| PUT | `/v1/hosts/{id}` | Send `{"name":"Mac Studio"}` as JSON. Registers or refreshes the host for 30 seconds. Returns 204. |
| DELETE | `/v1/hosts/{id}` | Withdraws the host. Already absent entries also return 204. |

Example response

```json
{"hosts":[{"id":"cf6dd78d-5022-4a67-87c6-1ec5a0614c5c","name":"Mac Studio"}]}
```

The UUID uses its hyphenated representation. Names are trimmed, control-free
UTF-8 strings up to 128 bytes. Request bodies are limited to 1 KiB. A token
can refresh or withdraw only the entries it owns. Expired UUIDs become
available again. Each account can have 32 active hosts, with a limit of
2,048 across the process. Missing or unknown tokens receive 401. Attempts
to change another owner's active entry within the same account receive 403.
Exceeding the directory capacity returns 429.

A listing is a discovery hint. A matching account, name or UUID never grants
remote access or authenticates the peer. Clients must check their existing
local pairing and device permissions independently.

### Connection requests

A device can ask a host listed on its account to meet it, and the host can
answer. The directory holds both in memory. It never interprets either
payload, and relaying one grants nothing. Each device must verify what it
receives against its own pairing records.

In Daylight the request is the client's signed invitation and the answer is
the host's signed acceptance. Each carries the sender's public address, which
the device learned from a public STUN server, and the fingerprint of its
certificate for this attempt. The Daylight repository documents both formats
beside `DirectInvitation`.

| Method | Path | Behaviour |
| --- | --- | --- |
| POST | `/v1/hosts/{id}/requests` | Send `{"request":"<base64>"}` as JSON. Queues the payload and returns 202 with `{"id":"<request-id>","expires_in":30}`. |
| GET | `/v1/hosts/{id}/requests?wait=25&cursor=<cursor>` | Publisher only. Returns `{"requests":[{"id":"<request-id>","request":"<base64>"}],"cursor":"<cursor>"}`. The cursor is optional. |
| PUT | `/v1/hosts/{id}/requests/{request-id}/answer` | Publisher only. Send `{"answer":"<base64>"}` as JSON. Keeps the answer for the request's sender and returns 204. |
| GET | `/v1/hosts/{id}/requests/{request-id}/answer?wait=25` | Sender only. Returns `{"answer":"<base64>"}`, or 204 if there is none yet. |
| DELETE | `/v1/hosts/{id}/requests/{request-id}` | Withdraws the caller's own request. Every other withdrawal also returns 204. |

**Sending.** Payloads are 1 to 512 bytes in padded standard base64. A
request waits for 30 seconds or until its listing expires or is withdrawn,
whichever comes first. A refresh keeps the listing's requests, but they never
pass to a later lease, even for the same UUID. Retries are idempotent. Until
a request expires, the same payload from the same device for the same
listing returns the original id and its remaining seconds, rounded up. The
request is not queued again, even after the host acknowledges it or the
sender withdraws it. Hosts not listed on the caller's account return 404.

**Collecting.** Only the device that publishes the listing can poll. Other
devices on the account receive 403, and other accounts receive 404. A poll
returns up to 16 unacknowledged requests, oldest first, with a cursor of 32
lowercase hexadecimal digits. The batch repeats until a later poll passes
its cursor back, which acknowledges the requests that batch carried. A poll
without a cursor starts again from the oldest unacknowledged request. A
cursor from an earlier lease or process acknowledges nothing.

`wait` is required, from 0 to 25 whole seconds. If nothing is pending, the
directory holds the poll until a request arrives or `wait` passes. It then
returns the batch, which may be empty. Each listing has one waiting poll.
A newer poll answers the older one with 409. Withdrawing the listing, or
letting it expire, answers it with 404.

**Answering.** The publisher can answer a request once it has collected it.
Answers have the same size and encoding as requests. The first one stands.
Sending the same answer again also returns 204, and a different one returns
409. Another device on the account receives 403. A request that is unknown, not
yet collected, withdrawn or expired returns 404.

**Waiting for the answer.** Only the device that sent the request can read its
answer, as often as it likes until the request expires. `wait` works as above.
Each request has one waiting poll, and a newer one answers the older one with
409. A request that expires or is withdrawn, or whose listing ends, answers the
poll with 404 at once. So does a request that the caller didn't send.

**Withdrawing.** Withdrawal stops further delivery and discards any answer. A
host that already collected the request keeps its copy. Unknown or expired requests, and other
devices' requests, also return 204, so the answer reveals nothing about them.

**Limits.** Each device can hold 8 requests per listing. Each listing can
hold 32 requests and the process 8,192. Collected and withdrawn requests count
until they expire. A device over its allowance receives 429 with
`Retry-After` set to the seconds until its oldest request expires. The
listing and process limits return 429 with `Retry-After: 30`, which reveals
nothing about whose requests fill them. At most 256 polls wait at once
across the process. A poll that would wait beyond that receives 429 with
`Retry-After: 5`. Pending requests are still returned immediately. Polls for
answers have a separate limit of 256, and 4 for each device, with the same
reply. An answer that is already there is still returned.

Invalid IDs, payloads, query fields and cursors return 400. Malformed JSON
returns 400, unknown, missing or mistyped fields return 422, a missing JSON
content type returns 415, and bodies over 1 KiB return 413. Responses
contain only request IDs, payloads, answers, cursors and lifetimes. They never
identify the sender, the account or a credential. Request IDs are random.

## UDP rendezvous

Current versions of the app don't use this. They ask a public STUN server for
their addresses and swap them as [connection requests](#connection-requests),
so they reach the coordinator over HTTPS only. The listener stays for earlier
builds and can go once none are left.

1. A peer sends a probe from the UDP socket it will use for direct traffic.
   The coordinator echoes the observed endpoint and a cookie to that socket.
2. The peer signs its own advertised claim. A register packet carries the
   cookie and claim. The coordinator checks the cookie, source address,
   framing and freshness before retaining a lease.
3. The server replies to the sender with **waiting** or the opposite role's
   current claim for that pair. Both peers poll until they receive a match.
   Use fresh transaction IDs. Refresh the probe and signed claim before
   30 seconds if waiting longer.
4. Peers validate the claim against their pinned identities, including the
   peer role, pair identifier, timestamp, endpoint and transport certificate.
   They must independently authenticate the direct connection. Stop polling
   after the connection succeeds. If the network prevents a direct connection,
   this service supplies no fallback relay.

All packets are exactly 408 bytes in network byte order. Byte ranges below
exclude the upper bound. All reserved and unused bytes are zero.

| Range | Field |
| --- | --- |
| 0..4 | ASCII `DLR1` |
| 4 | Probe 1, observed 2, register 3, matched 4, waiting 5 |
| 5 | Requesting host 1 or client 2 |
| 6..8 | Reserved |
| 8..24 | Nonzero transaction ID |
| 24..56 | Nonzero opaque pair ID |
| 56..88 | Opaque cookie for observed and register only |
| 88..408 | Observed uses the first six bytes for IPv4 and port. Register supplies the sender's claim. Matched supplies the opposite peer's claim. |

Replies echo the requesting role, transaction and pair ID. Peer claims
contain IPv4 and port (0..6), two reserved bytes, Unix seconds (8..16),
a nonzero session ID (16..32), transport certificate SHA-256 (32..64) and
the opaque 256-byte signature (64..320). Peers must check signatures.
The coordinator has no trusted public-key directory.

A cookie is valid for 30 seconds on the issuing process and binds the
observed IP, port, pair ID and sender role with HMAC-SHA256. A signed
claim must be within 30 seconds of the server clock. Registrations expire
at the earlier of 30 seconds after the last poll or stale claim time.
Malformed, stale, rate-limited or excess packets are silently dropped.
The process caps registrations at 8,192 and recent attempts at 32,768.
Rate limits allow 4,096 packets per second overall and 128 per second
per source bucket, with a two-second burst. A keyed hash spreads sources
across 4,096 fixed buckets. Sources sharing a bucket also share its budget.

### Privacy and limits

Connection requests and answers are signed but not encrypted. The coordinator
and its HTTPS proxy can see the two devices' addresses, opaque identifiers and
timing. UDP discovery is also visible to the network. Cookies prove address
reachability only. An observer or a dishonest coordinator could disrupt
matching or supply false hints. Device keys and local trust decisions must
remain outside the coordinator.

All leases, connection requests, answers and counters are in memory. The
program logs its own listening addresses on startup. It does not log incoming
addresses, tokens, claims, names, identifiers, requests or answers. The admin
API reports aggregate registrations, active pairs, rejected packets, uptime and
matched attempts in 60 one-minute and 24 one-hour buckets, oldest first.
An answered request counts as one matched attempt. Retries do not increase
that count.

When the directory and owner API are enabled, [daily usage](docs/dashboard.md#daily-internet-usage)
also reports estimated accounts initiating internet connections and accepted
requests by country for up to seven UTC days. Country forwarding is optional
and off by default. Direct session traffic bypasses the server, so these
counts cannot confirm a successful connection, a live stream or its bandwidth.
A restart clears the history and any queued requests.

## Checks

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo test --locked --release
```

On macOS, if rustup’s `rust-objcopy` cannot load `libLLVM.dylib` during a
release build, include the active Rust sysroot in the library path for that
command.

```sh
DYLD_LIBRARY_PATH="$(rustc --print sysroot)/lib${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}" cargo test --locked --release
```

Tests use synthetic claims, test credentials and ephemeral loopback listeners.
They exercise the protocol, lease expiry, throttling, account isolation,
owner-only access, connection request delivery, acknowledgement and limits, long
polls and shutdown. They do not test a public network or NAT.
