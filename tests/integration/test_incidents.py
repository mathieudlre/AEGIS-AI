"""Life of the S-03 incident: triage, work, evidence, closure, report and indicators."""

import base64
import hashlib
import unittest

from siem import API, api, fetch, read, token

EVIDENCE = "synthetic attack log 192.0.2.10\n".encode()


class Incident(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        (cls.incident,) = [i for i in read("/api/incidents?limit=50") if i["grouping_key"] == "same-source-ip:192.0.2.10"]
        cls.path = f"/api/incidents/{cls.incident['id']}"

    def post(self, path, body=None, account="analyst", **options):
        return api("POST", self.path + path, token(account), body, **options)

    def version(self):
        return read(self.path)["incident"]["version"]

    def test_1_roles_and_transitions(self):
        version = self.incident["version"]
        self.assertEqual(self.post("/transition", {"to": "triage", "version": version}, "viewer")[0], 403)
        self.assertEqual(self.post("/transition", {"to": "triage", "version": version}, csrf=False)[0], 403)
        self.assertEqual(self.post("/transition", {"to": "eradication", "version": version})[0], 422)
        status, body = self.post("/transition", {"to": "triage", "version": version})
        self.assertEqual((status, body["status"], bool(body["triaged_at"])), (200, "triage", True))
        self.assertEqual(self.post("/transition", {"to": "investigating", "version": version})[0], 409)

    def test_2_work(self):
        self.assertEqual(self.post("/comments", {"body": "Checked by the integration suite."})[0], 201)
        status, task = self.post("/tasks", {"title": "Check the account"})
        self.assertEqual(status, 201)
        self.assertEqual(self.post(f"/tasks/{task['id']}/done")[0], 204)
        status, evidence = self.post("/evidence", {"kind": "file", "name": "../notes.txt", "content_base64": base64.b64encode(EVIDENCE).decode()})
        self.assertEqual((status, evidence["sha256"]), (201, hashlib.sha256(EVIDENCE).hexdigest()))
        status, headers, raw = fetch("GET", f"{API}{self.path}/evidence/{evidence['id']}", headers={"Authorization": f"Bearer {token('viewer')}"})
        self.assertEqual((status, raw, headers.get_content_disposition()), (200, EVIDENCE, "attachment"))
        self.assertNotIn("/", headers.get_filename())

    def test_3_closed_incident_is_frozen(self):
        version = self.version()
        self.assertEqual(self.post("/transition", {"to": "closed", "version": version})[0], 422)
        status, body = self.post("/transition", {"to": "closed", "reason": "integration suite", "version": version})
        self.assertEqual((status, bool(body["closed_at"])), (200, True))
        alert = read(self.path)["alerts"][0]["alert_id"]
        self.assertEqual(self.post(f"/alerts/{alert}/detach")[0], 422)

    def test_4_report_and_indicators(self):
        status, _, raw = fetch("GET", f"{API}{self.path}/report", headers={"Authorization": f"Bearer {token('viewer')}"})
        text = raw.decode()
        self.assertEqual(status, 200)
        self.assertTrue(text.startswith("# Rapport d'incident"), text[:80])
        self.assertIn("## Alertes rattachées (5)", text)
        indicators = read("/api/incidents/metrics?days=1")
        self.assertEqual(indicators["closed"], 1)
        self.assertIsNotNone(indicators["mtta_seconds"])
        self.assertIsNotNone(indicators["mttr_seconds"])
