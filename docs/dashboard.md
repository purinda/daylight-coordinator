# Owner dashboard

The read-only dashboard is disabled by default. Set `DAYLIGHT_ADMIN_TOKEN`
to a unique, randomly generated 32-byte secret encoded as 64 hexadecimal
characters. Use a password manager or service secret store. Never reuse a
device token, put the password in a URL or pass it as a command-line argument.
An unset or empty variable leaves the admin port closed. A malformed value
stops startup.

## Start locally

From the project directory, enter your generated secret at the hidden prompt
in Bash or Zsh. The subshell keeps the environment change local to this run.

```sh
(
  printf 'Owner password (64 hex characters) '
  IFS= read -rs DAYLIGHT_ADMIN_TOKEN
  printf '\n'
  export DAYLIGHT_ADMIN_TOKEN
  ./target/release/daylight-coordinator --admin 127.0.0.1:47991
)
```

Build the binary first with `cargo build --release --locked`. The dashboard,
scripts, styles and icon are embedded at compile time. Open
[the local dashboard](http://127.0.0.1:47991/) and enter `owner` as the username
and the exact token as the password. The browser handles HTTP Basic
authentication. Use a private window on a trusted machine and close it when
finished to avoid leaving cached credentials available to another user.

To rotate access, replace the environment secret and restart the coordinator.
The previous password stops working. Restarting clears the in-memory history
and all current registrations.

## View a Kubernetes deployment

The default is a [loopback-only port forward](kubernetes.md#private-owner-dashboard).
Keep the terminal running while viewing the dashboard or querying the API.

If your operator enabled the [private MicroK8s gateway](kubernetes.md#optional-lan-dashboard-on-microk8s),
connect to the trusted LAN and open the internal HTTPS address directly.
Check the name and certificate before entering the password. Use that
origin instead of `http://127.0.0.1:47991` in the API examples below.
No local forward is needed with the gateway.

Both routes use one shared owner credential. Anyone with that credential
and network access can read the statistics. Signing in to the Daylight
app with Apple grants no dashboard permissions.

## View an AWS instance over SSH

Keep the coordinator’s admin listener bound to `127.0.0.1`. Leave TCP port
47991 closed in the security group. Keep this listener separate from any
public discovery reverse proxy or load balancer. HTTP Basic requires an
encrypted tunnel for remote access.

On the owner’s Mac, replace the SSH destination with the instance’s SSH
account and hostname. Verify its host key before connecting.

```sh
ssh -NT -o ExitOnForwardFailure=yes \
  -L 127.0.0.1:47991:127.0.0.1:47991 ec2-user@your-instance.example
```

Keep the SSH connection open while using the local URL. If TCP port 47991
is already in use locally, change the first port in the forwarding rule and
the local URL together. Close the tunnel with Control-C.

## Verify access and read the counters

On the Mac, first confirm that the local process or your tunnel is listening.
Check for `401 Unauthorized` and a Basic challenge before requesting the
JSON counters. Enter the owner token at curl's password prompt to keep it
out of the URL, command history and process arguments.

```sh
curl --noproxy '*' --head http://127.0.0.1:47991/api/stats
curl --noproxy '*' --fail --user owner http://127.0.0.1:47991/api/stats
```

The dashboard refreshes every five seconds while visible. If a request fails,
the dashboard clears stale numbers. Choose **Retry** once the service is
available again.

- **Registrations** counts devices trying to connect in the past 30 seconds.
  A connection request registers the client, and the host's answer registers
  the host. Earlier builds of the app register over UDP and count the same way.
  A device can have more than one registration.
- **Matched pairs** counts attempts with both sides registered. The
  coordinator cannot observe whether the devices established a direct stream.
- **Rejected packets** and **Uptime** are totals since this process started.
- **Matched connection attempts** counts attempts whose two devices were given
  each other's address. Repeated polls for the same attempt contribute once. The last hour shows 60 minute
  buckets and the last 24 hours shows 24 hour buckets. Both include the
  current partial bucket. Times use the browser’s local time zone.

## Daily internet usage

With both the directory and owner listener enabled, the JSON API adds
`daily_usage`. **Daily active accounts** lists the estimated counts for
each UTC day, most recent first. Choose a day to see **Requests by country**
for that day. Percentages use all accepted requests that day, including
those with an unknown country. The current day updates as requests arrive.
The matched attempts chart below uses local time and has its own range.
To read the newest day with `jq`, use the same owner password prompt.

```sh
curl --noproxy '*' --fail --silent --show-error --user owner \
  http://127.0.0.1:47991/api/stats | jq '.daily_usage[-1]'
```

The array contains up to seven UTC days, oldest first. Today is partial.
The first day starts counting when the process starts. A restart clears
the history. Each entry contains four fields.

| Field | Meaning |
| --- | --- |
| `day_start` | Midnight UTC in Unix seconds. |
| `estimated_accounts` | Approximate number of accounts that initiated at least one accepted internet connection request that day. A full counting bitmap yields `null`. |
| `connection_requests` | Number of newly queued requests. A retry that receives the original receipt adds nothing. |
| `requests_by_country` | Counts of those requests by the initiating client's network country. Missing, invalid or unverified values fall under `unknown`. [Country forwarding](kubernetes.md#optional-country-totals-on-microk8s) is off by default. |

Two devices on one account can make two requests from different countries
and still count as one account. A VPN or mobile gateway can affect the
country. An accepted request may never become a stream. Host refreshes,
polls, rejected requests, legacy UDP traffic and LAN-only sessions add
nothing to these daily totals.

The estimate uses a fixed 128 KiB bitmap. The coordinator replaces it and
its random mapping each UTC day. Only daily totals survive that rotation.
The owner API returns no IP addresses, account or device identifiers,
credentials, request payloads or individual session records.

## Check the dashboard locally

With Node.js and Playwright’s Chromium and WebKit engines installed, run
`node --test tests/dashboard.cjs` from the project root. The test uses
local assets and synthetic counters with no owner token or running service.
Set `DAYLIGHT_RENDER_DIR` to a local output directory to save desktop and
mobile screenshots.
