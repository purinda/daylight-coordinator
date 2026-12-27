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
PRIVATE = tuple(map(ipaddress.IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))


def unicast(value):
    ip = ipaddress.IPv4Address(value)
    if ip.is_unspecified or ip.is_multicast or ip.is_loopback or ip.is_link_local or ip.is_reserved:
        raise argparse.ArgumentTypeError("expected a unicast IPv4 address")
    return str(ip)


def owner_name(value):
    # This value becomes a literal nginx server name, Host and HTTPS origin.
    labels = value.split(".")
    if (len(value) > 253 or len(labels) < 2 or labels[-1].isdigit()
            or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                   for label in labels)):
        raise argparse.ArgumentTypeError("expected a lowercase DNS name such as stats.home.arpa")
    return value


def overlay(vip, gateway, repository, digest, pull_secret, trusted_country=False, owner_host=None):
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
    if owner_host:
        # Use the same /32 as the directory. Never add this to the open UDP rule.
        rules[1]["ports"].append({"protocol": "TCP", "port": 8444})
    patches.append({
        "target": {"kind": "NetworkPolicy", "name": "daylight-coordinator"},
        "patch": json.dumps([{"op": "replace", "path": "/spec/ingress", "value": rules}]),
    })
    proxy = [f"gateway-trusted.conf=set_real_ip_from {gateway}/32; real_ip_header X-Real-IP;"]
    if trusted_country:
        proxy.append(f"gateway-country.conf={gateway} $http_x_daylight_country;")
    resources = ["../microk8s"]
    if owner_host:
        template = (HERE / "overlays/microk8s/owner.conf.in").read_text()
        owner = template.replace("@GATEWAY@", gateway).replace("@OWNER_HOST@", owner_host)
        proxy.append("gateway-owner.conf=" + owner)
        resources.append("owner-service.yaml")
    return {
        "apiVersion": "kustomize.config.k8s.io/v1beta1",
        "kind": "Kustomization",
        "namespace": "daylight",
        "resources": resources,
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
    cli.add_argument("--owner-host", type=owner_name,
                     help="private dashboard DNS name served by the trusted LAN gateway over HTTPS")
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
    if args.owner_host:
        for address in (args.vip, args.gateway):
            if not any(ipaddress.IPv4Address(address) in network for network in PRIVATE):
                cli.error("--owner-host requires an RFC 1918 VIP and gateway")
    match = re.fullmatch(r"([a-z0-9.-]+(?::[0-9]{1,5})?/[a-z0-9._/-]+)@(sha256:[0-9a-f]{64})", args.image)
    if not match:
        cli.error("use a fully qualified image pinned by digest")
    with tempfile.TemporaryDirectory(dir=HERE / "overlays", prefix=".microk8s-") as path:
        folder = Path(path)
        spec = overlay(args.vip, args.gateway, *match.groups(), args.pull_secret,
                       args.trusted_country, args.owner_host)
        checks = ["bash", HERE / "validate.sh", "--release"]
        if args.owner_host:
            template = (HERE / "overlays/microk8s/owner-service.yaml.in").read_text()
            service = template.replace("@VIP@", args.vip).replace("@GATEWAY@", args.gateway)
            (folder / "owner-service.yaml").write_text(service)
            checks.append("--owner")
        (folder / "kustomization.yaml").write_text(json.dumps(spec))
        subprocess.run([*checks, folder.name], check=True, stdout=sys.stderr)
        subprocess.run(["kubectl", "kustomize", "--kubeconfig", "/dev/null", folder], check=True)


if __name__ == "__main__":
    main()
