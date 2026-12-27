"""Check the generated MicroK8s deployment without talking to a cluster."""
from pathlib import Path
import subprocess
import sys
import unittest

RENDER = Path(__file__).resolve().parents[1] / "deploy/kubernetes/microk8s.py"
IMAGE = "registry.test:5000/daylight@sha256:" + "a" * 64


def render(vip="10.0.0.90", gateway="10.0.0.2", image=IMAGE, pull_secret=None, trusted_country=False):
    command = [sys.executable, RENDER, "--vip", vip, "--gateway", gateway, "--image", image]
    if pull_secret is not None:
        command.extend(["--pull-secret", pull_secret])
    if trusted_country:
        command.append("--trusted-country")
    return subprocess.run(command, capture_output=True, text=True)


class GatewayTests(unittest.TestCase):
    def test_only_gateway_can_supply_client_address(self):
        result = render()
        self.assertEqual(result.returncode, 0, result.stderr)
        body = result.stdout
        self.assertIn("image: " + IMAGE, body)
        self.assertEqual(body.count("metallb.io/loadBalancerIPs: 10.0.0.90"), 2)
        self.assertEqual(body.count("metallb.io/allow-shared-ip: daylight"), 2)
        self.assertNotIn("metallb.universe.tf/", body)
        self.assertIn("set_real_ip_from 10.0.0.2/32; real_ip_header X-Real-IP;", body)
        self.assertIn("include /etc/daylight/proxy/*-trusted.conf;", body)
        self.assertIn("cidr: 10.0.0.2/32", body)
        self.assertIn("port: 8443", body)
        self.assertEqual(body.splitlines().count("  externalTrafficPolicy: Local"), 2)
        self.assertNotIn("registry.invalid", body)

    def test_country_requires_opt_in_and_the_original_gateway_peer(self):
        for enabled in (False, True):
            with self.subTest(enabled=enabled):
                result = render(gateway="10.0.0.7", trusted_country=enabled)
                self.assertEqual(result.returncode, 0, result.stderr)
                body = result.stdout
                self.assertIn("map $realip_remote_addr $gateway_country {", body)
                self.assertIn("include /etc/daylight/proxy/*-country.conf;", body)
                self.assertIn("proxy_set_header X-Daylight-Country $daylight_country;", body)
                self.assertNotIn("$http_cf_ipcountry", body)
                if enabled:
                    self.assertIn("gateway-country.conf: 10.0.0.7 $http_x_daylight_country;", body)
                else:
                    self.assertNotIn("gateway-country.conf:", body)
                    self.assertNotIn("$http_x_daylight_country", body)

    def test_registry_secret_is_optional_and_only_referenced_by_name(self):
        self.assertNotIn("imagePullSecrets:", render().stdout)
        result = render(pull_secret="daylight-registry")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("imagePullSecrets:", result.stdout)
        self.assertIn("- name: daylight-registry", result.stdout)
        self.assertNotIn("kind: Secret", result.stdout)
        self.assertNotEqual(render(pull_secret="other/registry").returncode, 0)

    def test_rejects_ambiguous_origin_and_floating_image(self):
        for inputs in (dict(gateway="10.0.0.90"), dict(gateway="0.0.0.0/0"),
                       dict(vip="127.0.0.1"), dict(image="registry.test/daylight:latest")):
            with self.subTest(inputs=inputs):
                result = render(**inputs)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")


if __name__ == "__main__":
    unittest.main()
