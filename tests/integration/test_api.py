"""Alert triage, search, live view, priority, assets and reports, with one account per role."""

import threading
import unittest
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

from siem import API, admin, api, fetch, metric, read, token, wait_until

NOBODY = "00000000-0000-0000-0000-000000000000"


class Triage(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        found = [a for a in read("/api/alerts?status=new&limit=200") if "CloudTrail" in a["rule_name"]]
        cls.alert = found[0]
        cls.path = f"/api/alerts/{cls.alert['alert_id']}"

    def test_1_roles_and_csrf(self):
        change = {"to": "acknowledged", "version": self.alert["version"]}
        self.assertEqual(api("GET", "/api/alerts")[0], 401)
        self.assertEqual(api("POST", self.path + "/transition", None, change)[0], 401)
        self.assertEqual(api("POST", self.path + "/transition", token("viewer"), change)[0], 403)
        self.assertEqual(api("POST", self.path + "/transition", token("analyst"), change, csrf=False)[0], 403)
        self.assertEqual(read(self.path)["state"], self.alert)

    def test_2_two_analysts_at_the_same_time(self):
        codes, barrier = [], threading.Barrier(2)

        def change(account, to):
            key = token(account)
            barrier.wait()
            codes.append(api("POST", self.path + "/transition", key, {"to": to, "version": self.alert["version"]})[0])

        threads = [threading.Thread(target=change, args=a) for a in (("analyst", "acknowledged"), ("analyst2", "in_progress"))]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(sorted(codes), [200, 409])

    def test_3_closing_needs_a_verdict_and_is_copied(self):
        version = read(self.path)["state"]["version"]
        self.assertEqual(api("POST", self.path + "/transition", token("analyst"), {"to": "closed", "version": version})[0], 422)
        status, state = api("POST", self.path + "/transition", token("analyst"), {"to": "closed", "verdict": "benign", "version": version})
        self.assertEqual((status, state["status"], state["verdict"]), (200, "closed", "benign"))

        def copied():
            _, body = admin("POST", "siem-alerts-*/_search", {"query": {"ids": {"values": [self.alert["alert_id"]]}}})
            workflow = body["hits"]["hits"][0]["_source"]["siem"].get("workflow", {})
            return (workflow.get("status"), workflow.get("verdict"), workflow.get("version")) == ("closed", "benign", state["version"])

        wait_until("status copied to OpenSearch", copied)
        self.assertEqual(metric("siem-api:9105", "siem_api_workflow_copy_errors_total"), 0)

    def test_4_audit_log_is_for_administrators(self):
        self.assertEqual(api("GET", "/api/audit/verify", token("analyst"))[0], 403)
        report = read("/api/audit/verify", "admin")
        self.assertTrue(report["intact"], report)
        self.assertEqual(report["verified"], report["records"])
        self.assertGreater(report["records"], 0)


class Reading(unittest.TestCase):
    def test_search_is_bounded(self):
        self.assertGreaterEqual(read("/api/search?q=CloudTrail&target=alerts&size=5")["total"], 1)
        month = quote((datetime.now(timezone.utc) - timedelta(days=30)).isoformat())
        self.assertEqual(api("GET", f"/api/search?q=x&from={month}", token("viewer"))[0], 400)

    def test_live_view_is_bounded(self):
        live = read("/api/live?minutes=60")
        self.assertGreaterEqual(live["alerts"]["total"], 1)
        self.assertTrue(25 <= len(live["timeline"]) <= 32, len(live["timeline"]))
        self.assertTrue(1 <= len(live["alerts"]["latest"]) <= 30)
        self.assertTrue(1 <= len(live["events"]["latest"]) <= 30)
        allowed = {"id", "ts", "module", "category", "outcome", "action", "source_ip", "destination_ip", "user", "host", "message"}
        for event in live["events"]["latest"]:
            self.assertEqual(set(event) - allowed, set())
            self.assertLessEqual(len(event.get("message") or ""), 201)
        self.assertEqual(api("GET", "/api/live?minutes=61", token("viewer"))[0], 400)
        self.assertEqual(api("GET", "/api/live")[0], 401)

    def test_priority_is_sorted_and_explained(self):
        ranked = read("/api/alerts/priority?limit=200")
        scores = [a["priority"] for a in ranked]
        self.assertEqual(scores, sorted(scores, reverse=True))
        known = [a for a in ranked if a["host_name"] == "DC01.lab.local"]
        unknown = [a for a in ranked if a["host_name"] == "it-ssh-01"]
        self.assertTrue(known and unknown)
        self.assertTrue(all("criticité" in a["priority_explain"] for a in known))
        self.assertTrue(all("non inventorié" in a["priority_explain"] for a in unknown))

    def test_assets(self):
        body = read("/api/assets")
        found = {a["asset"]["name"]: (a["asset"]["criticality"], a["open_alerts"] > 0) for a in body["assets"]}
        self.assertEqual(found, {
            "DC01": ("critical", True), "victim-linux": ("critical", True), "firewall": ("critical", False), "Postes de travail": ("low", True),
        })
        self.assertGreater(body["open_alerts_uninventoried"], 0)

    def test_report(self):
        body = read("/api/reports/soc?days=7")
        self.assertEqual(len(body["sections"]), 5)
        self.assertGreater(body["report"]["alerts"]["total"], 0)
        self.assertGreater(body["report"]["incidents"]["opened"], 0)
        headers = {"Authorization": f"Bearer {token('viewer')}"}
        status, answer, raw = fetch("GET", f"{API}/api/reports/soc?days=30&sections=alerts,assets&format=markdown", headers=headers)
        self.assertEqual((status, answer.get_content_type(), answer.get_content_disposition()), (200, "text/markdown", "attachment"))
        text = raw.decode()
        self.assertTrue(text.startswith("# Rapport SOC — 30 derniers jours"), text[:80])
        self.assertNotIn("## Incidents", text)
        for query in ("days=0", "days=365", "sections=audit", "format=pdf"):
            with self.subTest(query):
                self.assertEqual(api("GET", f"/api/reports/soc?{query}", token("viewer"))[0], 400)


class Assistant(unittest.TestCase):
    """The core has no AI service: roles are still enforced, then the answer is 503."""

    def test_roles_without_the_ai_profile(self):
        alert = read("/api/alerts?limit=1")[0]["alert_id"]
        for path, body in ((f"/api/alerts/{alert}/assist", None), ("/api/search/assist", {"question": "failed logins"})):
            with self.subTest(path):
                self.assertEqual(api("POST", path, None, body)[0], 401)
                self.assertEqual(api("POST", path, token("viewer"), body)[0], 403)
                self.assertEqual(api("POST", path, token("analyst"), body)[0], 503)
        self.assertEqual(read(f"/api/ai/analyses?target={NOBODY}")["analyses"], [])
