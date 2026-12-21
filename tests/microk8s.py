"""Check the generated MicroK8s deployment without talking to a cluster."""
from pathlib import Path
import subprocess
import sys
import unittest

RENDER = Path(__file__).resolve().parents[1] / "deploy/kubernetes/microk8s.py"
IMAGE = "registry.test:5000/daylight@sha256:" + "a" * 64


def render(vip="10.0.0.90", gateway="10.0.0.2", image=IMAGE, pull_secret=None):
    command = [sys.executable, RENDER, "--vip", vip, "--gateway", gateway, "--image", image]
    if pull_secret is not None:
        command.extend(["--pull-secret", pull_secret])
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
