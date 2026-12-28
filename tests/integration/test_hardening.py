"""Certificates, account rights in OpenSearch and NATS, and container restrictions."""

import json
import os
import socket
import ssl
import unittest

from siem import DATA, Nats, admin, basic, ca_context, fetch, http, opensearch, wait_until

RUST = {"siem-api", "siem-engine", "siem-notify", "siem-soar"}
NOWHERE = "$JS.API.STREAM.DELETE.IT_NO_SUCH_STREAM"  # nothing to delete, even if it were allowed


def soar(method, path, body=None):
    return opensearch(method, path, "siem-soar", os.environ["OPENSEARCH_SOAR_PASSWORD"], body)


class Certificates(unittest.TestCase):
    def test_opensearch_certificate_comes_from_the_private_authority(self):
        with ca_context().wrap_socket(socket.create_connection(("opensearch", 9200), timeout=10), server_hostname="opensearch") as connection:
            issuer = dict(pair for part in connection.getpeercert()["issuer"] for pair in part)
        self.assertEqual(issuer["commonName"], "SIEM lab CA")

    def test_nats_clients_use_tls(self):
        _, body = http("GET", "http://nats:8222/connz?auth=true")
        versions = {c["name"] or c["cid"]: c.get("tls_version") for c in body["connections"]}
        self.assertGreaterEqual(len(versions), 4)
        self.assertEqual([name for name, version in versions.items() if not version], [])

    def test_nats_refuses_a_client_without_certificate(self):
        with self.assertRaises((ssl.SSLError, ConnectionError)) as raised:
            Nats("admin", certificate=False)
        self.assertRegex(str(raised.exception), "(?i)certificate.required|reset|closed|broken pipe")


class Bus(unittest.TestCase):
    def test_only_the_administrator_manages_streams(self):
        for user, subject in (("vector", "$JS.API.STREAM.INFO.EVENTS"), ("vector", NOWHERE), ("engine", "$JS.API.STREAM.INFO.ALERTS"), ("engine", NOWHERE), ("ai", "alerts.forged"), ("ai", NOWHERE)):
            with self.subTest(user=user, subject=subject), Nats(user) as bus:
                with self.assertRaisesRegex(PermissionError, "Permissions Violation"):
                    bus.request(subject)
        with Nats("admin") as bus:
            self.assertEqual(bus.request(NOWHERE)["error"]["code"], 404)


class Accounts(unittest.TestCase):
    def test_services_are_limited_to_their_indices(self):
        engine = os.environ["OPENSEARCH_ENGINE_PASSWORD"]
        self.assertEqual(opensearch("DELETE", "siem-events-it", "siem-engine", engine)[0], 403)
        self.assertEqual(soar("POST", "siem-events-*/_search", {"size": 0})[0], 403)
        self.assertEqual(soar("POST", "siem-soar-actions/_search", {"size": 0})[0], 200)

    def test_former_audit_index_is_frozen(self):
        # The document does not exist: an accepted request would answer 404 or 201
        document = {"actor": "x"}
        found = [
            soar("DELETE", "siem-audit/_doc/missing")[0],
            soar("POST", "siem-audit/_update/missing", {"doc": document})[0],
            soar("PUT", "siem-audit/_doc/missing", document)[0],
        ]
        self.assertEqual(found, [403, 403, 403])
        # _bulk answers 200 and gives the refusal of each element
        headers = {"Content-Type": "application/x-ndjson", **basic("siem-soar", os.environ["OPENSEARCH_SOAR_PASSWORD"])}
        _, _, raw = fetch("POST", "https://opensearch:9200/siem-audit/_bulk", b'{"delete":{"_id":"missing"}}\n', headers, ca_context())
        self.assertEqual(json.loads(raw)["items"][0]["delete"]["status"], 403)

    def test_named_analysts(self):
        path, password = "_plugins/_security/api/internalusers/", os.environ["OPENSEARCH_ADMIN_PASSWORD"][::-1]
        names = {"it-soc-analyst": "soc_analyst", "it-soc-engineer": "soc_engineer"}
        try:
            for name, role in names.items():
                self.assertEqual(admin("PUT", path + name, {"password": password, "backend_roles": [role]})[0], 201)
            wait_until("the new accounts work", lambda: all(opensearch("GET", "_plugins/_security/authinfo", n, password)[0] == 200 for n in names))
            expected = [
                ("it-soc-analyst", "POST", "siem-alerts-*/_search", {"size": 0}, 200),
                ("it-soc-analyst", "POST", "siem-alerts-it/_doc", {"a": 1}, 403),
                ("it-soc-analyst", "POST", "siem-audit/_search", {"size": 0}, 403),
                ("it-soc-engineer", "POST", "siem-audit/_search", {"size": 0}, 200),
                ("it-soc-engineer", "DELETE", "siem-audit/_doc/missing", None, 403),
            ]
            for name, method, target, body, code in expected:
                with self.subTest(name=name, method=method, target=target):
                    self.assertEqual(opensearch(method, target, name, password, body)[0], code)
        finally:
            for name in names:
                admin("DELETE", path + name)


class Containers(unittest.TestCase):
    def test_rust_services_have_no_privilege(self):
        # Written by integration.sh: "<service> <dropped capabilities> <security options> <uid> <write refused>"
        found = dict(line.split(" ", 1) for line in (DATA / "containers.txt").read_text().splitlines())
        self.assertEqual(set(found), RUST)
        for service, line in found.items():
            with self.subTest(service):
                dropped, options, uid, write = line.split()
                self.assertIn("ALL", dropped)
                self.assertIn("no-new-privileges:true", options)
                self.assertNotEqual(uid, "0")
                self.assertEqual(write, "refused")
