"""Check the generated MicroK8s deployment without talking to a cluster."""
from pathlib import Path
import subprocess
import sys
import unittest

RENDER = Path(__file__).resolve().parents[1] / "deploy/kubernetes/microk8s.py"
IMAGE = "registry.test:5000/daylight@sha256:" + "a" * 64


def render(vip="10.0.0.90", gateway="10.0.0.2", image=IMAGE, pull_secret=None,
           trusted_country=False, owner_host=None):
    command = [sys.executable, RENDER, "--vip", vip, "--gateway", gateway, "--image", image]
    if pull_secret is not None:
        command.extend(["--pull-secret", pull_secret])
    if owner_host is not None:
        command.extend(["--owner-host", owner_host])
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

    def test_default_exposes_only_the_directory_and_rendezvous(self):
        for country in (False, True):
            with self.subTest(country=country):
                result = render(trusted_country=country)
                self.assertEqual(result.returncode, 0, result.stderr)
                for private in ("gateway-owner.conf:", "listen 8444", "port: 8444", ":47991", "daylight-owner"):
                    self.assertNotIn(private, result.stdout)

    def test_owner_has_a_separate_gateway_only_service_and_listener(self):
        # Keep the original client IP feature independent of dashboard access.
        for country in (False, True):
            with self.subTest(country=country):
                result = render(vip="172.31.0.2", gateway="192.168.1.9",
                                owner_host="stats.home.arpa", trusted_country=country)
                self.assertEqual(result.returncode, 0, result.stderr)
                body = result.stdout
                self.assertEqual(body.count("metallb.io/loadBalancerIPs: 172.31.0.2"), 3)
                self.assertEqual(body.count("metallb.io/allow-shared-ip: daylight"), 3)
                service, = [doc for doc in body.split("\n---\n") if "name: daylight-owner\n" in doc]
                self.assertIn("allocateLoadBalancerNodePorts: false", service)
                self.assertIn("externalTrafficPolicy: Local", service)
                self.assertIn("loadBalancerSourceRanges:\n  - 192.168.1.9/32\n  ports:", service)
                self.assertIn("port: 8444\n    protocol: TCP\n    targetPort: 8444", service)
                self.assertIn("selector:\n    app.kubernetes.io/name: daylight-coordinator", service)
                self.assertIn("cidr: 192.168.1.9/32\n    ports:\n    - port: 8443\n"
                              "      protocol: TCP\n    - port: 8444\n      protocol: TCP", body)
                self.assertEqual("gateway-country.conf:" in body, country)
                owner = body.split("gateway-owner.conf: |", 1)[1].split("\n  gateway-trusted.conf:", 1)[0]
                self.assertIn("listen 8444 ssl default_server;", owner)
                self.assertIn("ssl_certificate $daylight_tls.crt;", owner)
                self.assertIn("access_log off;", owner)
                self.assertIn("if ($realip_remote_addr != 192.168.1.9) { return 403; }", owner)
                self.assertIn("if ($http_host != stats.home.arpa) { return 403; }", owner)
                self.assertIn('map $http_origin $owner_origin {', owner)
                self.assertIn('default invalid;', owner)
                self.assertIn('"" "";', owner)
                self.assertIn('"https://stats.home.arpa" "http://127.0.0.1:47991";', owner)
                self.assertIn('if ($owner_origin = invalid) { return 403; }', owner)
                self.assertIn("proxy_set_header Origin $owner_origin;", owner)
                self.assertIn("proxy_set_header Host 127.0.0.1:47991;", owner)
                self.assertIn("proxy_pass http://127.0.0.1:47991;", owner)
                self.assertIn("if ($request_method !~ ^(GET|HEAD)$) { return 405; }", owner)
                self.assertIn(r"^/(dashboard\.css|dashboard\.js|daylight\.png|api/stats)?$", owner)
                self.assertNotIn("proxy_set_header Authorization", owner)
                self.assertNotIn("proxy_set_header Sec-Fetch-Site", owner)
                self.assertNotIn("proxy_pass_request_headers off", owner)
                self.assertNotIn("daylight_directory", owner)
                self.assertNotIn("47991", body.split("nginx.conf: |", 1)[1])

    def test_owner_requires_private_addresses_and_a_literal_dns_name(self):
        for host in ("", "localhost", "*.home.arpa", "stats.home.arpa.", "a..local",
                     "https://stats.home.arpa", "stats.home.arpa:443", "10.0.0.1",
                     "a" * 64 + ".test", "stats.test; return 200", "stats.test\n#"):
            with self.subTest(host=host):
                result = render(owner_host=host)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")
        for key in ("vip", "gateway"):
            for address in ("8.8.8.8", "100.64.0.1", "172.32.0.1", "192.0.2.1"):
                with self.subTest(key=key, address=address):
                    result = render(owner_host="stats.home.arpa", **{key: address})
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("RFC 1918", result.stderr)
                    self.assertEqual(result.stdout, "")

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
