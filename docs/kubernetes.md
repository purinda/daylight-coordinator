# Run the coordinator on Kubernetes

This guide packages the coordinator for a small, single-pod launch on GKE
or MicroK8s. Everything here can be built and validated offline. Creating
secrets, pushing images and applying manifests are operator steps that
change a registry or cluster.

## What gets deployed

One pod in the `daylight` namespace runs two containers.

| Container | Listens on | Purpose |
| --- | --- | --- |
| `coordinator` | UDP `0.0.0.0:47990` | Rendezvous for [earlier builds of the app](../README.md#udp-rendezvous). Published by the `daylight-rendezvous` UDP load balancer. |
| | TCP `127.0.0.1:47992` | Device directory and Apple sign-in. Loopback only. |
| | TCP `127.0.0.1:47991` | Owner dashboard. Off unless the `daylight-admin` Secret exists. Loopback only. |
| `tls-proxy` | TCP `8443` (TLS) | nginx. Published as port 443 by the `daylight-api` load balancer. Forwards `/v1/health`, `/v1/hosts`, `/v1/hosts/*` and `/v1/auth/*` to `127.0.0.1:47992`. Every other path returns 404. |
| | TCP `8444` (TLS), optional | [MicroK8s LAN dashboard](#optional-lan-dashboard-on-microk8s). Accepts the trusted HTTPS gateway only. |

The pod has no plaintext listener outside its loopback interface. The
coordinator runs with these arguments.

```text
--bind 0.0.0.0:47990 --discovery 127.0.0.1:47992 --apple-config /etc/daylight/apple/config.json
```

Leases, cookies, connection requests and their answers live in process memory. The Deployment
therefore runs exactly one replica with the `Recreate` strategy. Never
scale it up. A restart or upgrade clears that state and devices register
again within about 30 seconds. Sign-in sessions survive because SQLite
stores them on the `daylight-data` volume at
`/var/lib/daylight/sessions.sqlite3`.

Both containers run as non-root users with read-only root file systems.
They drop every capability, use the `RuntimeDefault` seccomp profile and
have CPU, memory and scratch-space limits. The pod mounts no service
account token. The namespace enforces the `restricted` Pod Security
Standard.

## Prerequisites

- Kubernetes 1.27 or later, and kubectl 1.27 or later locally.
- A `LoadBalancer` implementation that supports UDP and preserves client
  source addresses with `externalTrafficPolicy: Local`. On GKE this is
  the external passthrough Network Load Balancer. On MicroK8s use the
  `metallb` addon. A reverse proxy for HTTPS needs the trusted gateway
  configuration below so that each visitor gets a separate rate limit.
  UDP always travels directly to the service.
- A default StorageClass backed by block storage with `ReadWriteOnce`.
  GKE uses `standard-rwo` by default. MicroK8s needs the
  `hostpath-storage` addon. Do not use NFS or Filestore, because SQLite
  locking is unreliable on network file systems.
- NetworkPolicy enforcement is recommended. GKE needs network policy
  enforcement or Dataplane V2. MicroK8s enforces policies with its
  default Calico CNI. Without enforcement, the policy has no effect.
- Node clocks synchronised by NTP. Signed peer claims must be within
  30 seconds of the server clock.
- Egress from the pod to cluster DNS and to Apple over HTTPS on TCP 443.
  The NetworkPolicy allows exactly these, and blocks private ranges and
  the cloud metadata address.
- A container registry the cluster can pull from, such as Artifact
  Registry for GKE.
- Optionally, cert-manager with a DNS-01 issuer. The pod has no port 80,
  so HTTP-01 challenges cannot work.

## Values you must supply

The repository holds no secret values. The overlays contain placeholders
from reserved ranges (`registry.invalid`, `203.0.113.x`). The
`validate.sh --release` command rejects any placeholder that remains.

| Value | Where it goes |
| --- | --- |
| Coordinator image path and `sha256` digest | `images` in `overlays/<platform>/kustomization.yaml` |
| Proxy image digest | Pinned in the base Deployment |
| Stable public IPv4 address for UDP, and one for HTTPS (may be the same on MicroK8s) | `overlays/<platform>/services.yaml` |
| Public hostname, for example `connect.example.com` | DNS, the TLS certificate and `public_origin` |
| Apple Services ID, Team ID, Key ID and `.p8` private key | Secret `daylight-apple` |
| TLS certificate and key for the hostname | Secret `daylight-api-tls` (type `kubernetes.io/tls`) |
| Owner dashboard token (optional) | Secret `daylight-admin` |
| Volume size or StorageClass (optional) | Patch `daylight-data` in the overlay. The default is 1 GiB of the cluster default class. |

The proxy uses the stable Alpine multi-platform digest (nginx 1.30.6).
Check for security updates before launch. The proxy needs nginx 1.27.4 or
later for `ssl_certificate_cache`.

## Build the image

The Dockerfile compiles with `cargo build --release --locked` on
`rust:1.98.1-trixie`. It copies the binary into
`gcr.io/distroless/cc-debian13:nonroot`, which provides CA roots for
outbound HTTPS to Apple. The image runs as UID 65532. The build fails if
the binary links a shared library the runtime image lacks. The
`.dockerignore` file sends only `Cargo.toml`, `Cargo.lock`, `src/` and
`web/` to the build.

```sh
docker build -t daylight-coordinator:dev .
docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges \
  -p 127.0.0.1:47990:47990/udp daylight-coordinator:dev
```

The second command prints `udp=0.0.0.0:47990 admin=disabled`. Build for
the nodes' architecture, for example
`docker buildx build --platform linux/amd64`. After pushing, record the
image digest and place it in the overlay.

```yaml
images:
  - name: daylight-coordinator
    newName: us-central1-docker.pkg.dev/PROJECT/daylight/daylight-coordinator
    digest: sha256:<digest from the push>
```

`docker buildx imagetools inspect <image>:<tag>` reports a published tag's
digest. Update the pinned indexes in the Dockerfile and Deployment together
with any base image upgrades. Set `--build-arg CARGO_BUILD_JOBS=1` on a shared builder.

### Try the HTTPS path locally

Run the coordinator image and pinned proxy as two non-root containers
sharing a network namespace. The script uses OpenSSL to make temporary
test credentials, binds a random loopback port and verifies the TLS
certificate. It checks readiness, dashboard isolation, authentication,
Apple's return URL, cancellation, replay rejection and log redaction, and
does so with and without an `app_id`, which iPhone sign-in needs. It makes
no requests to Apple. Run a real login separately before rollout.

```sh
python3 tests/https_smoke.py daylight-coordinator:dev
```

For the optional LAN dashboard, also run the following check on Linux
with Docker's default IPv4 bridge. It starts the release image with a
temporary owner password, tests both trusted and untrusted gateway
addresses and checks that the public listener rejects all dashboard paths.

```sh
python3 tests/owner_smoke.py daylight-coordinator:dev
```

## Stable IPv4 addresses

The coordinator is IPv4-only. Both Services request a single-stack IPv4
address. Clients keep using these addresses, so reserve them and never let
them float.

**GKE.** Reserve two regional external addresses in the cluster's region.
Put them in `overlays/gke/services.yaml`.

```sh
gcloud compute addresses create daylight-rendezvous daylight-api --region=REGION
gcloud compute addresses list --filter='name~^daylight-' --format='table(name,address)'
```

**MicroK8s.** Enable the addons with a MetalLB pool that holds the
host's public IPv4 address, or a routed address. Put the address in
`overlays/microk8s/services.yaml`. Both Services share one address
through the `allow-shared-ip` key. MetalLB's layer 2 mode needs a network
that honours ARP for that address. Most cloud VPCs do not, so use GKE or
bare metal.

```sh
sudo microk8s enable dns hostpath-storage metallb:203.0.113.10-203.0.113.10
```

### MicroK8s behind an HTTPS gateway

For a private cluster, reserve an address in the MetalLB pool outside DHCP.
Current versions of the app reach the coordinator over HTTPS only, so they need
no forwarded UDP port and never learn the cluster's public IPv4 address.

Earlier builds also use UDP. For those, forward **UDP 47990** from the public
IPv4 address directly to the same port on the reserved address. Preserve the
public source IP and port of both Macs. That address is written into those
builds, so it is public even if the HTTPS domain uses a web proxy.

For HTTPS, route the public name through the gateway. It must verify the
pod certificate and hostname using SNI. Allow at least 35 seconds for
requests and check `GET /v1/health` for 204. When Cloudflare proxies the
name, use Full (strict), bypass caching, and accept the visitor header
only from [Cloudflare's published networks](https://www.cloudflare.com/ips/).
Replace `X-Real-IP` with the verified visitor address on every request.
Keep credentials, URLs, bodies and identifying headers out of logs.

Use the renderer with the reserved address, the private gateway address
seen at the pod, and the **registry manifest digest** for the target CPU.
It validates an isolated Kustomize overlay and prints the manifests without
contacting Kubernetes. It restricts 8443 to the gateway and trusts its
`X-Real-IP` for rate limits. UDP remains open. The gateway and web proxy
can see directory traffic. Neither receives desktop, clipboard or file data.

```sh
python3 deploy/kubernetes/microk8s.py --vip "$METALLB_IP" --gateway "$GATEWAY_IP" --image "$IMAGE"
```

For a private registry, add `--pull-secret daylight-registry`. Provision a
pull-only `kubernetes.io/dockerconfigjson` Secret with that name in the
`daylight` namespace first. The renderer includes only the reference. The
kubelet uses it without mounting the credentials into either container.

Use the rendered manifests for this topology in place of the default
overlay in the deployment steps below. Check DNS and the TLS chain from
outside the LAN. If you still serve earlier builds, check the UDP service from
the LAN, then test the router from an independent network using the direct
public IPv4 address.

```sh
python3 tests/udp_smoke.py "$METALLB_IP" --expect-ip "$CLIENT_LAN_IP"
python3 tests/udp_smoke.py "$PUBLIC_IP" --require-public --expect-ip "$CLIENT_PUBLIC_IP"
```

The probe checks the transaction and the observed source without creating
a peer registration. Omit `--expect-ip` if the client's external IPv4 is
unknown. A translated source port can be normal on the client's NAT.
Testing the WAN address from inside the LAN only checks hairpin routing.
Finish with two paired Macs on separate networks to verify a direct stream.

### Optional country totals on MicroK8s

The proxy strips `X-Daylight-Country` by default. Leave forwarding off if
you cannot verify the gateway's source of country information. The owner
API still counts accepted requests under `unknown`.

To enable forwarding, first configure the HTTPS gateway to remove every
incoming `X-Daylight-Country` and set a single value from a trusted source.
For Cloudflare, use [`CF-IPCountry`](https://developers.cloudflare.com/fundamentals/reference/http-headers/#cf-ipcountry)
only for requests verified to have passed through your Cloudflare zone.
Omit the header for direct traffic or ambiguous values. Keep both headers
out of logs.

Then add `--trusted-country` to the renderer command above. The proxy checks
the original TCP peer against `--gateway` before accepting two uppercase
letters. The coordinator maps unrecognised codes to `unknown`. Country
has no effect on authentication, rate limits or pairing.

Deploy the coordinator with its matching proxy configuration. Older proxies
may pass through a visitor's header. To disable forwarding, render and
apply the configuration without `--trusted-country`.

## DNS for a direct load balancer

Create `A` records with a TTL of about 300 seconds.

| Name | Points to |
| --- | --- |
| `connect.example.com` | The `daylight-api` address |
| Rendezvous name configured in an earlier build of the app, if it uses one | The `daylight-rendezvous` address |

Do not publish `AAAA` records. The coordinator does not serve IPv6, and
clients that prefer IPv6 would fail. If you use CAA records, allow your
certificate authority.

## Secrets

Create the namespace first, then the Secrets. Keep the source files in a
password manager or secret store, outside this repository. The
`deploy/.gitignore` file blocks common key file names as a backstop.

```sh
kubectl apply -f deploy/kubernetes/base/namespace.yaml
```

**Apple sign-in.** Start from
`deploy/kubernetes/examples/apple-config.example.json`. Keep
`private_key_path` at `/etc/daylight/apple/AuthKey.p8` and
`database_path` at `/var/lib/daylight/sessions.sqlite3`. Set
`public_origin` to `https://` plus the public hostname, with no path or
trailing slash. Register the same domain and the return URL that the
server defines under `/v1/auth/` with the Services ID in the Apple
Developer portal. To let iPhones sign in, add the
[`app_id`](apple-auth.md#configuration) of the iPhone app.

```sh
kubectl -n daylight create secret generic daylight-apple \
  --from-file=config.json=/secure/path/apple-config.json \
  --from-file=AuthKey.p8=/secure/path/AuthKey_KEYID.p8
```

The pod mounts both files read-only at `/etc/daylight/apple` with mode
0440. Only the coordinator container can see them. The pod does not
start until this Secret exists.

**TLS.** Use cert-manager with a DNS-01 issuer
(`deploy/kubernetes/examples/certificate.example.yaml` writes
`daylight-api-tls`), or load a certificate yourself.

```sh
kubectl -n daylight create secret tls daylight-api-tls \
  --cert=/secure/path/fullchain.pem --key=/secure/path/privkey.pem
```

**Owner dashboard (optional).** Generate the token as
[the dashboard guide](dashboard.md) describes. The command reads it at a
hidden prompt and passes it on standard input, never as an argument.

```sh
(
  printf 'Owner password (64 hex characters) '
  IFS= read -rs token
  printf '\n'
  printf '%s' "$token" | kubectl -n daylight create secret generic daylight-admin \
    --from-file=token=/dev/stdin
)
```

## TLS renewal

The proxy loads the certificate during the TLS handshake and checks the
files for changes every minute. When the Secret changes, Kubernetes
updates the mounted files within about a minute and the proxy serves the
new certificate. The pod does not restart, so in-memory state survives.
cert-manager renews 30 days before expiry with the example settings. To
renew by hand, replace the Secret.

```sh
kubectl -n daylight create secret tls daylight-api-tls \
  --cert=/secure/path/fullchain.pem --key=/secure/path/privkey.pem \
  --dry-run=client -o yaml | kubectl apply -f -
```

To check what clients receive, run this command. Monitor expiry
independently.

```sh
openssl s_client -connect connect.example.com:443 -servername connect.example.com \
  </dev/null 2>/dev/null | openssl x509 -noout -subject -enddate
```

## Validate locally

These checks never contact a cluster. The script renders each target with
`kubectl kustomize` against an empty kubeconfig.

```sh
bash deploy/kubernetes/validate.sh                # base, gke and microk8s
bash deploy/kubernetes/validate.sh --release gke  # also rejects placeholders and tags without digests
bash deploy/kubernetes/validate.sh --proxy        # also runs nginx -t in the pinned proxy image
kubectl kustomize deploy/kubernetes/overlays/gke --kubeconfig /dev/null  # inspect the output
```

The script checks the following:

- one replica with `Recreate`, and no Secret objects
- the agreed coordinator arguments, with no `--accounts` or `--admin`
- read-only roots, dropped capabilities, seccomp, non-root users, no
  service account token and no host namespaces or ports
- two `LoadBalancer` Services with `externalTrafficPolicy: Local`, plus
  a third restricted Service only if the renderer gets `--owner-host`
- a proxy with only loopback upstreams, TLS on every listener, a read
  timeout above the 25-second poll and an access log without addresses,
  paths or headers
- pinned images, with digests in `--release` mode
- no key or certificate files under `deploy/`

`--proxy` needs Docker. It pulls the proxy image, then runs it with
networking disabled. For schema checks, pipe the rendered output to
`kubeconform -strict -summary`. That tool downloads schemas from GitHub.

## Deploy and verify

Apply the overlay only after `validate.sh --release` passes for it.

```sh
kubectl apply -k deploy/kubernetes/overlays/gke
kubectl -n daylight rollout status deploy/daylight-coordinator
kubectl -n daylight get svc daylight-rendezvous daylight-api
kubectl -n daylight logs deploy/daylight-coordinator -c coordinator
curl -sS -o /dev/null -w '%{http_code}\n' https://connect.example.com/v1/health  # 204
curl -sS -o /dev/null -w '%{http_code}\n' https://connect.example.com/           # 404
```

The coordinator log shows only its listening addresses, for example
`udp=0.0.0.0:47990 admin=disabled` and `discovery=127.0.0.1:47992`.
Check that each Service's external IP matches its reserved address. The
pod becomes ready only when a health request travels through TLS, the
proxy and the directory listener. The coordinator silently drops
malformed UDP packets, so confirm rendezvous from two Daylight devices.

## Private owner dashboard

The dashboard and `GET /api/stats` share the pod's loopback listener.
No Service publishes TCP 47991. Keep this port out of ingress rules,
reverse proxies and public DNS. Use a local port forward by default or
[configure a LAN gateway](#optional-lan-dashboard-on-microk8s).

Check the coordinator startup log. If it reports `admin=disabled`, there
is no listener or daily usage collection. Configure the optional
[`daylight-admin` Secret](#secrets) with a random token saved in the
owner's password manager. The coordinator reads it only at startup. Plan a
rollout after creating, rotating or deleting it. Restarting the one pod
briefly interrupts discovery and clears all in-memory history.

For an enabled deployment, use the intended Kubernetes context. The example
uses a context named `microk8s`. The operator needs access to read the
Deployment, list and read its pods and create `pods/portforward` in
`daylight`. No Secret read permission is needed to use a token already held
by the operator.

```sh
kubectl --context microk8s -n daylight port-forward --address 127.0.0.1 \
  deployment/daylight-coordinator 47991:47991
```

Wait for `Forwarding from 127.0.0.1:47991`. If the bind fails, stop and
resolve the conflict before entering credentials. Leave the terminal open.
Visit [the dashboard](http://127.0.0.1:47991/) or use the
[JSON API](dashboard.md#verify-access-and-read-the-counters) in another
terminal. Sign in as `owner` with the exact token. Stop the forward with
Control-C when finished. If the selected pod restarts, reconnect.

The token is shared. The coordinator cannot tell which person used it or
verify company membership. Restrict Kubernetes permissions to trusted
operators. Review cluster-wide grants as well as namespace roles. Anyone
with access to the token and the listener can read the aggregates. People
who can [read Secrets or create workloads](https://kubernetes.io/docs/concepts/configuration/secret/)
in this namespace may also obtain the token. Rotate it if an operator's
access ends or the token is exposed.

### Optional LAN dashboard on MicroK8s

For a dedicated internal HTTPS hostname, enable the owner Secret and add
`--owner-host` to the [MicroK8s renderer](#microk8s-behind-an-https-gateway)
command. Keep your existing registry and country options. Both addresses
must be distinct RFC 1918 IPv4 addresses. Use a lowercase, fully qualified
DNS name without a port or trailing dot. Use a name on a domain you control
or a private name with a certificate your devices trust.

```sh
python3 deploy/kubernetes/microk8s.py --vip "$METALLB_IP" --gateway "$GATEWAY_IP" \
  --image "$IMAGE" --owner-host "$OWNER_HOST"
```

This adds `daylight-owner` on the shared MetalLB address. It preserves the
source address, disables allocation of data NodePorts and limits the
load balancer and pod NetworkPolicy to the gateway's `/32` on TCP 8444.
nginx also checks the original TCP peer independently of `X-Real-IP`.
The API on 8443 still has no dashboard routes.

Configure the gateway before enabling internal DNS.

1. Enforce an allowlist of trusted LAN addresses on the incoming TCP peer
   **before** applying any client IP headers. Reject traffic from the public
   frontend, web proxies, guests and any router that rewrites WAN sources to
   an allowed LAN address. Check TLS SNI and the single HTTP Host against
   the private name. A DNS entry alone cannot enforce this boundary.
2. Terminate browser TLS with a trusted certificate for the private name.
   Forward to `$METALLB_IP:8444` over TLS. Use the directory's existing
   origin name for backend SNI and certificate verification. Send the
   private name as HTTP Host, without a port. Keep the owner credential
   out of proxy configuration, logs and URLs. Disable caching.
3. Preserve Authorization, the Basic challenge and Sec-Fetch-Site. Allow
   an absent Origin or one `https://$OWNER_HOST` value. Reject empty,
   duplicate and foreign Origin fields. nginx checks the name and origin
   again and translates both to the loopback address for the Rust handler.
   The gateway can see the password and must be trusted.
4. Point the private name at the gateway only in internal DNS. No public
   DNS record or port forward is needed. Open the URL directly or from
   a bookmark. A link from another site may be refused.

Check that an unauthenticated LAN browser gets a Basic challenge, then
verify `owner` can load the page and `/api/stats`. The listener permits
GET and HEAD only on those paths, `/dashboard.css`, `/dashboard.js` and
`/daylight.png`, without query strings. Check that the public API still
returns 404 for each, the private host refuses `/v1/health` and clients
outside the allowed LAN cannot reach the dashboard even with the right
Host. A direct LAN connection to the VIP on 8444 must also fail unless
it comes from the gateway.

To disable LAN access, remove the gateway route and private DNS record.
Reapply the rendered manifests without `--owner-host` and delete the
`daylight-owner` Service in the `daylight` namespace. Applying a manifest
without a Service leaves the old object in place. Changes to the proxy
configuration restart the pod and clear in-memory counters.

## Operations

- **Upgrades.** Change the image digest and apply. `Recreate` stops the
  old pod first, so expect a short interruption.
- **Logs.** The proxy writes one JSON line per request. It records the
  time, method, route class (for example `hosts` or `auth`), status,
  upstream status, duration and byte counts. It records no client
  address, path, query, header or body. Health probes are not logged.
  The proxy logs errors only at `crit` and above, because lower levels
  include client addresses and request lines.
- **Proxy limits.** Each client address gets 10 requests per second with
  a burst of 40 on `/v1/hosts*`, and 30 per minute with a burst of 10 on
  `/v1/auth/*`. It can hold 32 open connections. Excess requests receive
  429. Request bodies are limited to 4 KiB, or 16 KiB for `/v1/auth/*`.
  The proxy waits up to 35 seconds for a response, which covers 25-second
  long polls. Clients behind one shared NAT share a budget. Tune the
  numbers in `deploy/kubernetes/base/tls-proxy.conf`. A change there rolls
  the pod.
- **Data.** Only sign-in sessions persist. Deleting the `daylight-data`
  claim or the namespace signs every device out.
