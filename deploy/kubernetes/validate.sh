#!/usr/bin/env bash
# Offline checks for the Daylight coordinator manifests.
#
#   deploy/kubernetes/validate.sh                  base and every overlay
#   deploy/kubernetes/validate.sh gke              one overlay
#   deploy/kubernetes/validate.sh --release gke    also reject placeholders
#                                                  and undigested images
#   deploy/kubernetes/validate.sh --proxy          also run nginx -t in the
#                                                  pinned proxy image (Docker)
#
# Rendering uses `kubectl kustomize` with an empty kubeconfig, so no check
# contacts a cluster. --proxy pulls the proxy image and runs it with
# networking disabled. Requires bash 3.2 or later and kubectl 1.27 or later.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
release=0
proxy=0
owner=0
targets=()
for arg in "$@"; do
  case "$arg" in
    --release) release=1 ;;
    --proxy) proxy=1 ;;
    --owner) owner=1 ;;  # microk8s.py requests strict private listener checks
    -h | --help)
      sed -n '2,13p' "${BASH_SOURCE[0]}"
      exit 0
      ;;
    -*)
      echo "unknown option: $arg" >&2
      exit 2
      ;;
    *) targets+=("overlays/$arg") ;;
  esac
done
if [ "${#targets[@]}" -eq 0 ]; then
  targets=(base)
  for dir in "$here"/overlays/*/; do
    targets+=("overlays/$(basename "$dir")")
  done
fi
command -v kubectl >/dev/null || {
  echo "kubectl is required" >&2
  exit 2
}
export KUBECONFIG=/dev/null

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
failures=0
target=deploy
rendered=/dev/null

fail() {
  echo "FAIL [$target] $*" >&2
  failures=$((failures + 1))
}
count() { grep -cE -- "$1" "$rendered" || true; }
expect_count() {
  local found
  found="$(count "$1")"
  [ "$found" -eq "$2" ] || fail "$3 (expected $2, found $found)"
}
present() { grep -qE -- "$1" "$rendered" || fail "$2"; }
absent() {
  if grep -qE -- "$1" "$rendered"; then
    fail "$2: $(grep -m1 -E -- "$1" "$rendered" | sed 's/^ *//')"
  fi
}

# Keys and certificates are created out of band and never committed.
leaks="$(find "$here/.." -type f \( -name '*.p8' -o -name '*.key' -o -name '*.pem' \
  -o -name '*.crt' -o -name 'apple-config.json' \) -print)"
[ -z "$leaks" ] || fail "credential files under deploy/: $leaks"
if grep -rIlE -- '-----BEGIN [A-Z ]*(PRIVATE KEY|CERTIFICATE)-----' "$here/.." >/dev/null; then
  fail "PEM material under deploy/"
fi

for target in "${targets[@]}"; do
  rendered="$work/$(basename "$target").yaml"
  if ! kubectl kustomize --kubeconfig /dev/null "$here/$target" >"$rendered"; then
    fail "kustomize build failed"
    continue
  fi
  before=$failures

  # One pod with in-memory state, and no Secret values in the manifests.
  expect_count '^kind: Deployment$' 1 "exactly one Deployment"
  present '^  replicas: 1$' "one replica"
  present '^    type: Recreate$' "Recreate strategy"
  expect_count '^kind: Secret$' 0 "no Secret objects"

  # Server contract.
  present '^        - 0\.0\.0\.0:47990$' "UDP bind on the pod address"
  present '^        - 127\.0\.0\.1:47992$' "directory on loopback"
  present '^        - /etc/daylight/apple/config\.json$' "Apple config path"
  present '^        - mountPath: /var/lib/daylight$' "database volume"
  absent '--accounts' "test accounts file must not be used"
  absent '--admin' "dashboard must keep its loopback default"

  # Restricted pod security.
  expect_count '^ +readOnlyRootFilesystem: true$' 2 "read-only root on both containers"
  expect_count '^ +allowPrivilegeEscalation: false$' 2 "no privilege escalation"
  expect_count '^ +- ALL$' 2 "all capabilities dropped"
  expect_count '^ +type: RuntimeDefault$' 3 "RuntimeDefault seccomp"
  expect_count '^ *automountServiceAccountToken: false$' 2 "no service account token"
  expect_count '^ +runAsNonRoot: true$' 3 "non-root user"
  absent '^ +(hostNetwork|hostPID|hostIPC): true$' "host namespaces"
  absent 'hostPort:' "host ports"
  absent 'privileged: true' "privileged container"
  absent '^ +limits: \{\}$' "missing resource limits"

  # A third Service exists only for the gateway-restricted owner listener.
  expect_count '^  type: LoadBalancer$' "$((2 + owner))" "load balancers"
  expect_count '^  externalTrafficPolicy: Local$' "$((2 + owner))" "source address preservation"
  expect_count '^    port: 47990$' 1 "UDP rendezvous port"
  expect_count '^    port: 443$' 1 "HTTPS port"
  absent '^ +- (IPv6)$' "IPv6 service family"

  # TLS proxy: loopback upstream only, TLS on every listener, long polls.
  present '^ +server 127\.0\.0\.1:47992 max_fails=0;$' "loopback upstream"
  expect_count '^ +proxy_pass http://daylight_directory;$' 4 "directory routes"
  expect_count 'proxy_pass ' "$((4 + owner))" "only approved loopback upstreams"
  expect_count '^ +listen 8443 ssl default_server;$' 1 "directory TLS listener"
  if [ "$owner" -eq 1 ]; then
    absent '@(GATEWAY|VIP|OWNER_HOST)@' "unresolved owner placeholder"
    expect_count '^ +include /etc/daylight/proxy/[*]-owner\.conf;$' 1 "private listener include"
    expect_count '^  name: daylight-owner$' 1 "private Service"
    expect_count '^  allocateLoadBalancerNodePorts: false$' 1 "no owner data NodePort"
    expect_count '^  loadBalancerSourceRanges:$' 1 "gateway source restriction"
    expect_count '^    port: 8444$' 1 "owner Service port"
    expect_count '^    - port: 8444$' 1 "owner NetworkPolicy port"
    expect_count '^ +targetPort: 8444$' 1 "owner target"
    expect_count '^ +listen 8444 ssl default_server;$' 1 "private TLS listener"
    expect_count '^ +proxy_pass http://127\.0\.0\.1:47991;$' 1 "owner upstream"
    gateway="$(sed -nE 's/^  gateway-trusted\.conf: set_real_ip_from ([0-9.]+)\/32;.*/\1/p' "$rendered")"
    [ -n "$gateway" ] && grep -Fxq "  - $gateway/32" "$rendered" &&
      grep -Fxq "        cidr: $gateway/32" "$rendered" &&
      grep -Fq "if (\$realip_remote_addr != $gateway) { return 403; }" "$rendered" ||
      fail "owner Service, policy and original TCP peer must match the gateway"
    # The sole owner proxy_pass must belong to the dedicated include.
    awk '
      /^  [^ ]/ { private = ($1 == "gateway-owner.conf:") }
      private && /proxy_pass http:\/\/127\.0\.0\.1:47991;/ { found = 1 }
      END { exit !found }
    ' "$rendered" || fail "owner upstream outside private listener"
  else
    absent 'gateway-owner\.conf:|:47991|: 8444$|listen 8444|name: daylight-owner$' "owner not requested"
  fi
  [ "$(count '^ +listen ')" -eq "$(count '^ +listen [0-9]+ ssl')" ] ||
    fail "plaintext listener"
  present '^ +proxy_read_timeout 35s;$' "read timeout above the 25 s poll"
  present '^ +error_log stderr crit;$' "error log level"
  expect_count '^ +proxy_set_header X-Daylight-Country [$]daylight_country;$' 1 "overwrite country header"
  if sed -n '/log_format daylight/,/access_log/p' "$rendered" |
    grep -qE '\$(remote_addr|realip_remote_addr|binary_remote_addr|gateway_country|daylight_country|request|request_uri|uri|args|query_string|http_[a-z_]+|cookie_[a-z_]+|arg_[a-z_]+)\b'; then
    fail "access log records addresses, countries, paths, queries or headers"
  fi

  # Every image carries a tag or digest; release builds require digests.
  while read -r image; do
    last="${image##*/}"
    case "$image" in
      *@sha256:*) ;;
      *:latest) fail "floating latest tag: $image" ;;
      *) [[ "$last" == *:* ]] || fail "image without tag or digest: $image" ;;
    esac
    if [ "$release" -eq 1 ] && [[ "$image" != *@sha256:* ]]; then
      fail "release images must be pinned by digest: $image"
    fi
  done < <(sed -nE 's/^ +image: //p' "$rendered")

  placeholders='registry\.invalid|:unset$|203\.0\.113\.|198\.51\.100\.|192\.0\.2\.|example\.(com|net|org)'
  if [ "$release" -eq 1 ]; then
    absent "$placeholders" "placeholder value remains"
  elif grep -qE -- "$placeholders" "$rendered"; then
    echo "note [$target] placeholders remain; --release rejects them"
  fi

  [ "$failures" -ne "$before" ] || echo "ok   [$target]"
done

if [ "$proxy" -eq 1 ]; then
  target=proxy
  command -v docker >/dev/null || {
    echo "--proxy requires docker" >&2
    exit 2
  }
  image="$(sed -nE 's/^ +image: ([^ ]*nginx[^ ]*)$/\1/p' "$here/base/deployment.yaml")"
  if docker run --rm --network none --read-only --tmpfs /tmp:rw,size=16m \
    --user 101:101 --cap-drop ALL --security-opt no-new-privileges \
    -v "$here/base/tls-proxy.conf:/etc/daylight/proxy/nginx.conf:ro" \
    "$image" nginx -t -c /etc/daylight/proxy/nginx.conf -e stderr; then
    echo "ok   [proxy] nginx -t in $image"
  else
    fail "nginx -t rejected the proxy configuration"
  fi
fi

if [ "$failures" -ne 0 ]; then
  echo "$failures check(s) failed" >&2
  exit 1
fi
