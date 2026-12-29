"""The core profile starts alone, is healthy and has no way out."""

import errno
import json
import socket
import unittest

from siem import DATA, api, http, streams, token, wait_until

ONE_SHOT = {"certs-init", "storage-init", "siem-init", "siem-api-migrate"}
HEALTHY = {"nats", "opensearch", "postgres", "siem-api", "siem-engine", "siem-notify", "siem-soar", "vector"}
NO_HEALTHCHECK = {"pg-backup", "prometheus"}


class Core(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Written by integration.sh: "docker compose ps -a --format json", one object per line
        lines = (DATA / "ps.json").read_text(encoding="utf-8").splitlines()
        cls.services = {item["Service"]: item for item in map(json.loads, lines)}

    def test_exact_services(self):
        self.assertEqual(set(self.services), ONE_SHOT | HEALTHY | NO_HEALTHCHECK)

    def test_one_shot_services_succeeded(self):
        states = {s: (self.services[s]["State"], self.services[s]["ExitCode"]) for s in ONE_SHOT}
        self.assertEqual(states, {s: ("exited", 0) for s in ONE_SHOT})

    def test_services_are_healthy(self):
        states = {s: (self.services[s]["State"], self.services[s]["Health"]) for s in HEALTHY | NO_HEALTHCHECK}
        expected = {s: ("running", "healthy") for s in HEALTHY} | {s: ("running", "") for s in NO_HEALTHCHECK}
        self.assertEqual(states, expected)

    def test_no_published_port(self):
        ports = {s: [p for p in i["Publishers"] or [] if p["PublishedPort"]] for s, i in self.services.items()}
        self.assertEqual({s: p for s, p in ports.items() if p}, {})

    def test_every_network_is_internal(self):
        # Written by integration.sh from "docker network inspect": "<name> <internal>"
        networks = dict(line.split() for line in (DATA / "networks.txt").read_text().splitlines())
        self.assertGreaterEqual(len(networks), 3)
        self.assertEqual(set(networks.values()), {"true"}, networks)

    def test_no_route_to_the_outside(self):
        # Documentation address: refused at once without a default route, a timeout with one
        with self.assertRaises(OSError) as raised:
            socket.create_connection(("192.0.2.1", 443), timeout=5)
        self.assertEqual(raised.exception.errno, errno.ENETUNREACH)

    def test_each_service_reads_its_stream(self):
        # A service is healthy before its consumer exists, and new consumers skip older messages
        expected = {"EVENTS": {"siem-engine"}, "ALERTS": {"siem-api", "siem-notify", "siem-soar"}}

        def consumers():
            found = streams()
            return all({c["name"] for c in found[s].get("consumer_detail") or []} == names for s, names in expected.items())

        wait_until("consumers of the four services", consumers)

    def test_api_requires_an_account(self):
        viewer = token("viewer")
        self.assertEqual(api("GET", "/health"), (200, "ok"))
        self.assertEqual(api("GET", "/api/whoami")[0], 401)
        self.assertEqual(api("GET", "/api/whoami", "wrong-token")[0], 401)
        self.assertEqual(api("GET", "/api/whoami", viewer), (200, {"name": "it-viewer", "roles": ["viewer"], "permissions": ["read"]}))

    def test_prometheus_scrapes_every_service(self):
        expected = {name: "up" for name in ("prometheus", "siem-api", "siem-engine", "siem-notify", "siem-soar", "vector")}

        def targets():
            _, body = http("GET", "http://prometheus:9090/api/v1/targets?state=active")
            return {t["labels"]["job"]: t["health"] for t in body["data"]["activeTargets"]}

        wait_until("every Prometheus target is up", lambda: targets() == expected)
