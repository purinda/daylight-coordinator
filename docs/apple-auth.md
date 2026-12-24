# Sign in with Apple

Signing in lets a Mac or iPhone find the Macs on the same account over the
internet. It is optional and covers discovery only. Pairing and each host's
device permissions still decide who can connect, exactly as on a local
network. A session never grants access to a host.

Apple is the only public sign-in provider. The coordinator asks Apple for no
scopes, so it never receives a name or email address, and it offers no
passwords. Downloadable macOS releases sign in through
`ASWebAuthenticationSession`, because the native Sign in with Apple
entitlement is not available to Developer ID apps. The iPhone app uses
Apple's own sheet.

The test account file (`--accounts`) is unchanged and remains for local
integration tests only. The two options cannot be combined.

## How sign-in works on a Mac

1. The app makes a random 32-byte **verifier**, written as 64 lowercase
   hexadecimal characters. Its **challenge** is the lowercase hexadecimal
   SHA-256 of those 64 ASCII characters.
2. The app sends the challenge to `POST /v1/auth/apple/start` and opens the
   returned Apple URL in an `ASWebAuthenticationSession` with the callback
   scheme `app.daylight.mac`.
3. Apple posts an authorization code to the coordinator's callback. The
   coordinator redeems it at Apple's token endpoint and verifies the
   identity token. The browser is then sent to
   `app.daylight.mac://auth/apple` with a one-use ticket, or with an error.
4. The app sends the ticket and its verifier to
   `POST /v1/auth/apple/exchange` and receives a session token.
5. The session token is a bearer credential for the
   [device directory and connection requests](../README.md#device-directory),
   used exactly as a test device token is.

The app sends the verifier only to the HTTPS exchange endpoint. The browser never sees it.
Another app that intercepts the callback URL therefore cannot redeem it.

## How sign-in works on an iPhone

1. The app asks `POST /v1/auth/apple/native/start` for a one-use **nonce**.
2. It shows Apple's sheet with that nonce, and Apple gives the app an
   authorization code.
3. The app sends the nonce and the code to
   `POST /v1/auth/apple/native/exchange`. The coordinator redeems the code
   at Apple's token endpoint, verifies the identity token as it does for a
   Mac, and returns the same kind of session token.

No browser, ticket or verifier is involved, because Apple hands the code
straight to the app that asked for it. Apple identifies an account the same
way to every app from one team, so an iPhone and a Mac signed in with the
same Apple Account share a Daylight account.

These routes, and the one that deletes an account, exist only when the
configuration has an `app_id`.

## Before enabling public sign-in

Apple requires a primary App ID with the capability enabled. Its
[web configuration guide](https://developer.apple.com/documentation/signinwithapple/configuring-your-environment-for-sign-in-with-apple)
also lists an existing App Store app that uses Sign in with Apple as a
prerequisite. Registering the identifier alone does not establish eligibility.
Check this before promising a release date. Follow the
[Services ID procedure](https://developer.apple.com/help/account/capabilities/configure-sign-in-with-apple-for-the-web/)
and register the exact HTTPS domain and return URL. Keep the private key in
the coordinator's secret store. See [Kubernetes deployment](kubernetes.md).

## API contract

The coordinator listens on loopback only. A TLS reverse proxy in the same
pod exposes this API over HTTPS. The proxy must never expose the owner
dashboard. The configured public origin must use HTTPS, except
`http://127.0.0.1` for local tests.

Every response carries `Cache-Control: no-store`,
`X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer`. Error
responses have no body. API clients must not follow redirects. Only the
browser callback below redirects.

| Method | Path | Behaviour |
| --- | --- | --- |
| GET | `/v1/health` | 204 while the process serves requests. For readiness probes. |
| POST | `/v1/auth/apple/start` | Starts a sign-in. |
| POST | `/v1/auth/apple/callback` | Receives Apple's form post. Browser only. |
| POST | `/v1/auth/apple/exchange` | Redeems a ticket for a session token. |
| POST | `/v1/auth/apple/native/start` | Gives the iPhone app a nonce. Needs `app_id`. |
| POST | `/v1/auth/apple/native/exchange` | Redeems the iPhone app's code for a session token. Needs `app_id`. |
| POST | `/v1/auth/account/delete` | Deletes the caller's account for every device. Needs `app_id`. |
| GET | `/v1/auth/session` | Reports the session's expiry. |
| DELETE | `/v1/auth/session` | Signs out. |

Tokens, tickets, verifiers, challenges and nonces are exactly 64 lowercase
hexadecimal characters. Times are Unix seconds as JSON integers.

### Start

Send `{"challenge":"<64 hex>"}` as JSON. The response is 200 with

```json
{"authorization_url":"https://appleid.apple.com/auth/authorize?client_id=...&redirect_uri=https%3A%2F%2Fconnect.example.com%2Fv1%2Fauth%2Fapple%2Fcallback&response_type=code&response_mode=form_post&state=...&nonce=..."}
```

The URL asks Apple for `response_type=code` and `response_mode=form_post`
with no `scope`. Its opaque `state` and `nonce` are random and used once.
The redirect URI is the configured public origin followed by
`/v1/auth/apple/callback`. The challenge itself is never sent to Apple.

### Callback

Only Apple's `POST` form post is accepted. Other methods receive 405. The
callback always answers `303 See Other` with one of these locations.

| Location | Meaning |
| --- | --- |
| `app.daylight.mac://auth/apple?ticket=<64 hex>` | Signed in. Exchange the ticket within 60 seconds. |
| `app.daylight.mac://auth/apple?error=cancelled` | The user cancelled on Apple's page. |
| `app.daylight.mac://auth/apple?error=failed` | Anything else. |

`failed` covers an unknown, expired or reused state, a malformed post,
Apple refusing the code, an identity token that fails any check, and Apple
being unreachable. No detail reaches the browser, app or logs.

Before issuing a ticket, the coordinator posts the code, the Services ID,
an ES256 client secret and the same redirect URI to Apple's token endpoint.
It then checks the identity token's RS256 signature against Apple's
published keys, its issuer `https://appleid.apple.com`, its audience (the
Services ID), its expiry and issue time with 60 seconds' leeway, and that
its nonce matches the one this sign-in sent.

### Exchange

Send `{"ticket":"<64 hex>","verifier":"<64 hex>"}` as JSON. The response is
200 with

```json
{"token":"<64 hex>","expires_at":1798761600}
```

Each successful exchange creates a new session, which lasts 30 days from
that moment however often it is used. An exchange with a well-formed ticket
and verifier spends the ticket whatever the outcome, so a wrong verifier
cannot be retried. An unknown, expired or spent ticket, or a verifier whose
challenge does not match, returns 400.

### iPhone sign-in

`POST /v1/auth/apple/native/start` takes no body. The response is 200 with

```json
{"nonce":"<64 hex>"}
```

Give Apple's sheet that nonce exactly as it is, with no scopes. Then send
`{"nonce":"<64 hex>","code":"<authorization code>"}` as JSON to
`POST /v1/auth/apple/native/exchange`. The response is 200 with a session,
exactly as for a ticket.

An exchange with a well-formed nonce and code spends the nonce whatever the
outcome, so start again from a new one. It returns 400 for an unknown,
expired or spent nonce, for Apple refusing the code, for an identity token
that fails any check, and for Apple being unreachable. The checks are those
of the callback, with the App ID as the client ID and audience and no
redirect URI. Apple accepts a code for five minutes.

### Session

Send `Authorization: Bearer <token>`. `GET` returns 200 with
`{"expires_at":<the same time>}`. `DELETE` returns 204 and signs out at
once. A missing, malformed, unknown, expired or ended token returns 401 with
`WWW-Authenticate: Bearer`, including a second `DELETE`. If `DELETE`
returns 503, the session has not ended, so retry.

Signing out, or a session ending to make room as described under limits,
also

- withdraws every listing the session published, with the connection requests
  queued for it and any waiting poll, which receives 404,
- withdraws every connection request the session sent to other listings, and
- stops a request from that session that is already in progress from
  publishing a listing or sending a connection request.

An expired session stops authenticating at its expiry time. Its listings
lapse within 30 seconds because it can no longer renew them, and
connection requests it sent expire within 30 seconds.

### Delete the account

The person confirms with a new Sign in with Apple on their iPhone. Get a
nonce and a code as for signing in, then send them to
`POST /v1/auth/account/delete` as the same JSON, with
`Authorization: Bearer <token>`. In order, the coordinator

1. checks the session, then the sign-in, exactly as an exchange does,
2. checks that both belong to the same account,
3. revokes the sign-in's refresh token at Apple, which ends the person's
   authorization of Daylight there, and
4. deletes the account and every session on it. Each session's listings and
   connection requests are withdrawn as they are on signing out.

| Status | Meaning |
| --- | --- |
| 204 | Deleted. Every device on the account is signed out. |
| 400 | The nonce or sign-in was refused, as for an exchange. Nothing changed. |
| 401 | The session isn't valid, or the account is already gone. |
| 403 | The person signed in with a different Apple Account. Nothing changed. |
| 503 with `Daylight-Account: kept` | Apple couldn't be asked to revoke the sign-in, or storage failed. The account remains, so try again with a new sign-in. |

A deletion that has started finishes even if the client disconnects. A 502,
a 504 or a 503 without that header says nothing about it, as a proxy in
front can send one while the deletion goes on. After a lost or unclear
answer, `GET /v1/auth/session` returns 401 if the account was deleted.

Pairings and device permissions live on the devices and stay as they are.
Apple's tokens from earlier sign-ins were never kept, so there is nothing
else for the coordinator to revoke. Signing in again starts a new, empty
account.

### Request errors

For the sign-in, session and account endpoints, malformed values and malformed JSON
return 400. Unknown, missing or mistyped JSON fields return 422, a missing
JSON content type returns 415 and bodies over 1 KiB return 413. A storage
failure, or a full service, returns 503. Unknown paths return 404 and
unsupported methods 405. The directory's own errors are described in the
[README](../README.md#device-directory).

## For the Mac app

- Generate a fresh verifier for every sign-in and keep it in memory only.
- Accept a callback only as the completion of the session the app started.
- Exchange the ticket immediately. Treat `error=cancelled` as a quiet
  cancellation and `error=failed` as a failure the user can retry.
- Store only the token and its expiry, bound to the coordinator's HTTPS
  origin, in the local, non-synchronised Keychain. Never put either in a
  URL, a log or `UserDefaults`.
- Send the token only to that origin, over HTTPS, and never follow
  redirects from the API.
- Treat any 401 as signed out. Sign out with `DELETE /v1/auth/session` and
  delete the Keychain item even if the request fails.

## For the iPhone app

- Ask for a new nonce each time the sheet is shown, and keep it in memory
  only.
- Request no scopes. Send the code, never the identity token.
- Treat closing the sheet as a quiet cancellation, and any failure as one
  the person can retry from the start.
- Keep, send and end the session as the Mac app does.
- Allow a minute for deleting the account, which asks Apple twice.

## Configuration

Start the coordinator with `--apple-config /etc/daylight/apple/config.json`.
The file is JSON with exactly these fields. Only `app_id` is optional.

```json
{
  "service_id": "com.example.daylight.signin",
  "app_id": "com.example.daylight.ios",
  "team_id": "ABCDE12345",
  "key_id": "FGHIJ67890",
  "private_key_path": "/etc/daylight/apple/AuthKey.p8",
  "public_origin": "https://connect.example.com",
  "database_path": "/var/lib/daylight/sessions.sqlite3"
}
```

| Field | Requirement |
| --- | --- |
| `service_id` | The Services ID, 1 to 128 ASCII letters, digits, dots or hyphens. It is Apple's client ID and the identity token audience. |
| `app_id` | The iPhone app's App ID, its bundle identifier, in the same form and different from `service_id`. It is the client ID and audience for sign-ins on an iPhone. Leave it out to serve only the Mac app. |
| `team_id`, `key_id` | 10 uppercase letters or digits each. |
| `private_key_path` | Absolute path to the Sign in with Apple key, a PEM PKCS #8 P-256 `.p8` file of at most 8 KiB. |
| `public_origin` | `https://host` or `https://host:port` in canonical form: a lowercase host, no default port, and no trailing slash, path, query or user name. |
| `database_path` | Absolute path of the session database. Its directory must exist and be writable by the service, because SQLite keeps a journal beside the database. |

In the Apple Developer account, enable Sign in with Apple for the Services
ID with the public origin's domain and the return URL
`<public_origin>/v1/auth/apple/callback`, and create a Sign in with Apple
key for the same primary App ID. For the iPhone app, enable Sign in with
Apple for its App ID and group it with that primary App ID, so the one key
serves both.

Startup fails before opening any listener if

- the file is missing, larger than 16 KiB, or has unknown or missing fields
  or invalid values,
- the key cannot sign, or
- the database cannot be opened, has a schema this build does not
  recognise, or is held by another process.

Errors name the problem and never print a value from either file. Keep the
configuration and key files readable only by the service.

The coordinator needs outbound HTTPS to `appleid.apple.com` only. It trusts
the Mozilla root certificates built into the binary, so the container needs
no certificate store. It ignores proxy environment variables. Building
needs a C compiler for the bundled SQLite and cryptography libraries.

## What is stored

The SQLite database holds

- an account row per Apple account: a pseudonymous 32-byte key, the
  SHA-256 of a fixed label, the team ID and Apple's subject identifier,
  and when the row was created,
- a session row per sign-in: the account, a number identifying the device
  session that is never reused, the SHA-256 digest of the token, and its
  creation and expiry times.

It never holds Apple's subject identifier, an email address, a name, a
session token, or any Apple access, refresh or identity token. The access
token in Apple's response is ignored. The refresh token is used only to
revoke the sign-in that confirms an account's deletion, and is dropped from
memory after the request. Unfinished sign-ins, nonces and tickets are held
in memory only. A copy of the database cannot
be used to sign in, because it holds only token digests.

The account key is pseudonymous, not anonymous. Anyone holding both the
database and an account's Apple subject identifier for this team can link
them. Account rows are deleted with their last session, whether it ends by
sign-out or by expiring, or when the person deletes the account.

The database is created with mode 0600 and holds an exclusive lock while
the process runs. A second coordinator on the same file fails to start, so
run a single replica and replace it with a stop-then-start (`Recreate`)
rollout. Keep the volume private to the service user. An operator cannot
open the live database with another SQLite client.

### Upgrades and recovery

The schema version is recorded in the database. A new database is created
with version 1. A database with a version this build does not recognise
stops startup rather than being changed, so roll back to the matching
build. A build from before `app_id` refuses a configuration that has it, so
remove the field before rolling back to one.

Nothing else depends on the database. If it is lost or corrupt, stop the
coordinator, delete the database and its `-journal` file, and start it
again. It creates an empty database, and every device must sign in again.
Pairing, device permissions and local connections are unaffected.

## Limits and lifetimes

| Item | Limit |
| --- | --- |
| Unfinished sign-ins | 10 minutes each, at most 16,384. The oldest is dropped when full. |
| Unused iPhone nonces | 10 minutes each, at most 16,384. The oldest is dropped when full. |
| Tickets | 60 seconds each, used once, at most 1,024. The oldest is dropped when full. |
| Sessions | 30 days from sign-in. 64 per account: signing in beyond that ends the oldest session. 262,144 across the service, beyond which exchange returns 503. |
| Sign-in request bodies | 1 KiB for JSON, 16 KiB for Apple's callback. Codes up to 512 characters. |
| Requests to Apple | 16 at once, waiting up to 10 seconds for a turn. 5 seconds to connect and 10 seconds per request. Responses up to 64 KiB and identity tokens up to 16 KiB. |
| Apple's keys | Refreshed after 6 hours or for an unknown key ID, at most once every 30 seconds. |
| Client secret | Made for each request and valid for 5 minutes. |

Expired sessions stop authenticating at once and are removed from memory
and disk every 10 minutes and at startup.

The coordinator sees no client addresses behind the proxy, so these limits
are service-wide. Rate-limit `/v1/auth/` per client address at the proxy so
that one client cannot exhaust them. Directory polls hold a connection for
up to 25 seconds, so the proxy's upstream read timeout must be longer.

## Logging and privacy

The coordinator prints only its listening addresses at startup, and the
reason if it stops with an error. It never logs requests, codes, states,
nonces, tickets, verifiers, tokens, Apple's responses or any account data.

## Current limitations

- Only deleting the account ends the person's authorization of Daylight at
  Apple. Signing out can't, because no refresh token is stored. The
  coordinator also doesn't notice when someone stops using their Apple
  Account with Daylight, because Apple's server-to-server notifications
  are not handled. Sessions then stay valid until sign-out or expiry, so
  sign out on each device to end them at once.
- An account can be deleted only in the iPhone and iPad app, where `app_id` is
  set. On Macs, signing out of every one deletes the account's data, and
  expired sessions are deleted within 10 minutes.
- A restart forgets unfinished sign-ins, which then fail, and all listings
  and connection requests. Hosts publish their listings again when they next
  renew them.
- One replica serves all sessions.
- If Apple starts using a new signing key within 30 seconds of the
  coordinator's last key fetch, sign-ins fail for the rest of those 30
  seconds.
