"""Render the MicroK8s overlay with an origin proxy and a shared MetalLB address."""
import argparse
import ipaddress
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
PLACEHOLDER = "registry.invalid/daylight/daylight-coordinator"


def unicast(value):
    ip = ipaddress.IPv4Address(value)
    if ip.is_unspecified or ip.is_multicast or ip.is_loopback or ip.is_link_local or ip.is_reserved:
        raise argparse.ArgumentTypeError("expected a unicast IPv4 address")
    return str(ip)


def overlay(vip, gateway, repository, digest, pull_secret, trusted_country=False):
    patches = []
    for name in ("daylight-rendezvous", "daylight-api"):
        patches.append({
            "target": {"kind": "Service", "name": name},
            "patch": json.dumps([{"op": "replace",
                                  "path": "/metadata/annotations/metallb.io~1loadBalancerIPs",
                                  "value": vip}]),
        })
    if pull_secret:
        patches.append({
            "target": {"kind": "Deployment", "name": "daylight-coordinator"},
            "patch": json.dumps([{"op": "add", "path": "/spec/template/spec/imagePullSecrets",
                                  "value": [{"name": pull_secret}]}]),
        })
    # Only the gateway is permitted to set the original visitor address.
    # Kubelet health checks from the local node are admitted independently.
    rules = [
        {"ports": [{"protocol": "UDP", "port": 47990}]},
        {"from": [{"ipBlock": {"cidr": gateway + "/32"}}],
         "ports": [{"protocol": "TCP", "port": 8443}]},
    ]
    patches.append({
        "target": {"kind": "NetworkPolicy", "name": "daylight-coordinator"},
        "patch": json.dumps([{"op": "replace", "path": "/spec/ingress", "value": rules}]),
    })
    proxy = [f"gateway-trusted.conf=set_real_ip_from {gateway}/32; real_ip_header X-Real-IP;"]
    if trusted_country:
        proxy.append(f"gateway-country.conf={gateway} $http_x_daylight_country;")
    return {
        "apiVersion": "kustomize.config.k8s.io/v1beta1",
        "kind": "Kustomization",
        "namespace": "daylight",
        "resources": ["../microk8s"],
        "images": [{"name": PLACEHOLDER, "newName": repository, "digest": digest}],
        "configMapGenerator": [{
            "name": "daylight-tls-proxy",
            "namespace": "daylight",
            "behavior": "merge",
            "literals": proxy,
        }],
        "patches": patches,
    }


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--vip", type=unicast, required=True, help="reserved MetalLB IP shared by UDP and HTTPS")
    cli.add_argument("--gateway", type=unicast, required=True, help="trusted HTTPS reverse proxy IP")
    cli.add_argument("--trusted-country", action="store_true",
                     help="only when the gateway overwrites X-Daylight-Country with a verified country code")
    cli.add_argument("--image", required=True, help="registry/repository@sha256:...")
    cli.add_argument("--pull-secret", help="existing image pull Secret in the daylight namespace")
    args = cli.parse_args()
    if args.pull_secret is not None and (
        len(args.pull_secret) > 253
        or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
                   for label in args.pull_secret.split("."))
    ):
        cli.error("use a Secret name in the daylight namespace")
    if args.vip == args.gateway:
        cli.error("the gateway must have its own address")
    match = re.fullmatch(r"([a-z0-9.-]+(?::[0-9]{1,5})?/[a-z0-9._/-]+)@(sha256:[0-9a-f]{64})", args.image)
    if not match:
        cli.error("use a fully qualified image pinned by digest")
    with tempfile.TemporaryDirectory(dir=HERE / "overlays", prefix=".microk8s-") as path:
        folder = Path(path)
        spec = overlay(args.vip, args.gateway, *match.groups(), args.pull_secret, args.trusted_country)
        (folder / "kustomization.yaml").write_text(json.dumps(spec))
        subprocess.run(["bash", HERE / "validate.sh", "--release", folder.name], check=True, stdout=sys.stderr)
        subprocess.run(["kubectl", "kustomize", "--kubeconfig", "/dev/null", folder], check=True)


if __name__ == "__main__":
    main()
