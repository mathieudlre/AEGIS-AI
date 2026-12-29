"""View from the lab network, where the attacker lives: what is reachable, what refuses.

Runs in the "probe" service, on the lab network only and without any password.
integration.sh wrote the addresses of the internal services.
"""

import pathlib
import socket
import ssl
import unittest

from siem import ca_context, fetch

INTERNAL = {"opensearch": 9200, "nats": 4222, "postgres": 5432, "siem-api": 9104, "siem-engine": 9100, "siem-notify": 9101, "prometheus": 9090}


def opens(host, port):
    try:
        socket.create_connection((host, port), timeout=3).close()
        return True
    except OSError:
        return False


class Lab(unittest.TestCase):
    def test_1_internal_services_are_out_of_reach(self):
        # Positive control: the probe can open a connection
        self.assertTrue(opens("vector", 5140))
        addresses = [line.split() for line in pathlib.Path("/addresses.txt").read_text().splitlines()]
        self.assertEqual({service for service, *_ in addresses}, set(INTERNAL))
        for service, *found in addresses:
            with self.subTest(service):
                with self.assertRaises(socket.gaierror):
                    socket.getaddrinfo(service, INTERNAL[service])
                self.assertTrue(found)
                self.assertEqual([a for a in found if opens(a, INTERNAL[service])], [])

    def test_2_no_route_to_the_outside(self):
        self.assertFalse(opens("192.0.2.1", 443))
        with self.assertRaises(socket.gaierror):
            socket.getaddrinfo("example.com", 443)

    def test_3_surface_open_to_the_lab(self):
        ports = {
            "vector": [5140, 8080, 8686, 9598],  # syslog, replay (password), Vector API, metrics
            "siem-soar": [9102, 9103],  # internal API (client certificate), metrics
            "victim-linux": [22, 80, 7070],
        }
        found = {host: [p for p in (22, 80, 4222, 5140, 5432, 7070, 8080, 8686, 9102, 9103, 9200, 9598) if opens(host, p)] for host in ports}
        self.assertEqual(found, ports)

    def test_4_replay_needs_its_password(self):
        status, _, _ = fetch("POST", "https://vector:8080/windows", b"{}\n", {"Content-Type": "application/x-ndjson"}, ca_context())
        self.assertEqual(status, 401)

    def test_5_agents_refuse_a_client_without_certificate(self):
        for address in ("victim-linux:7070/v1/status", "siem-soar:9102/health"):
            with self.subTest(address), self.assertRaises((OSError, ssl.SSLError)) as raised:
                fetch("GET", f"https://{address}", context=ca_context())
            self.assertRegex(str(raised.exception), "(?i)certificate.required|reset|closed|broken pipe")

    def test_6_web_server_of_the_victim(self):
        for path, agent, expected in (("/", "Mozilla/5.0 Firefox/133.0", 200), ("/admin/", "sqlmap/1.8.2#stable", 403)):
            with self.subTest(path):
                self.assertEqual(fetch("GET", f"http://victim-linux{path}", headers={"User-Agent": agent})[0], expected)
