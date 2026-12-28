"""Automated response in dry-run: proposals are recorded, nothing can be executed.

Not testable without a real action, and left out on purpose: blocking, disabling,
isolating, rollback, expiry and the complete four-eyes approval. Rust tests cover
their rules with simulated agents.
"""

import http.client
import ssl
import unittest
import urllib.error

from siem import api, ca_context, fetch, read, token

INTERNAL = "siem-soar:9102"


class DryRun(unittest.TestCase):
    def test_no_action_is_executed(self):
        actions = read("/api/actions")
        self.assertEqual({a["mode"] for a in actions}, {"dry-run"})
        # The only other status: a cloud account is not a valid Linux user name, so nothing is planned
        other = [(a["action"]["target"], a["status"]) for a in actions if a["status"] != "simulated"]
        self.assertEqual(other, [("carol@lab.example", "failed")])
        self.assertEqual({a["action"]["type"] for a in actions}, {"block_ip", "disable_account", "isolate_host"})
        isolated = [a["action"]["target"] for a in actions if a["action"]["type"] == "isolate_host"]
        self.assertEqual(isolated, ["victim-linux"])

    def test_decisions_are_refused(self):
        action = read("/api/actions")[0]
        path = f"/api/actions/{action['id']}"
        self.assertEqual(api("GET", "/api/actions")[0], 401)
        self.assertEqual(api("GET", "/api/actions", "siem_invented")[0], 401)
        self.assertEqual(api("POST", path + "/approve", token("responder"), csrf=False)[0], 403)
        for account in ("viewer", "analyst"):
            self.assertEqual(api("POST", path + "/approve", token(account))[0], 403)
        self.assertEqual(api("POST", path + "/execute", token("responder"))[0], 404)
        for verb in ("approve", "rollback"):
            with self.subTest(verb):
                self.assertEqual(api("POST", f"{path}/{verb}", token("responder"))[0], 409)
        self.assertEqual(read(path), action)


class InternalApi(unittest.TestCase):
    def test_refuses_a_client_without_certificate(self):
        with self.assertRaises((urllib.error.URLError, ssl.SSLError, ConnectionError)) as raised:
            fetch("POST", f"https://{INTERNAL}/v1/actions/x/approve", b'{"actor":"intruder"}', {"Content-Type": "application/json"}, ca_context())
        self.assertRegex(str(raised.exception), "(?i)certificate.required|reset|closed|broken pipe")

    def test_does_not_speak_plain_http(self):
        with self.assertRaises((urllib.error.URLError, http.client.HTTPException, ConnectionError)):
            fetch("GET", f"http://{INTERNAL}/health")
