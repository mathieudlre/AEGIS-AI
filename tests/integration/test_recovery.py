"""Ordered by integration.sh, only in its disposable project after the regular tests."""

import base64
import json
import os
import time
import unittest

from siem import DATA, Nats, admin, drained, metric, stored_alerts, streams, wait_until


class Recovery(unittest.TestCase):
    def setUp(self):
        run = os.environ.get("RECOVERY_RUN", "")
        self.assertRegex(run, r"^aegis-it-[0-9]{12}-[a-f0-9]{6}$")
        self.assertEqual((DATA / "recovery-run").read_text().strip(), run)

    def publish(self, name):
        event = {
            "@timestamp": "2026-12-29T12:00:00Z", "message": "synthetic recovery",
            "event": {"kind": "event", "module": "ueba", "dataset": "ueba.anomaly",
                      "category": ["authentication"], "hash": "1" * 64},
            "user": {"name": name},
        }
        with Nats("ai") as bus:
            result = bus.request("events.ueba", json.dumps(event).encode())
        self.assertEqual(result["stream"], "EVENTS")
        return result["seq"]

    def test_during_search_outage(self):
        self.publish("it-frozen")

    def test_replace_stream(self):
        # The engine is stopped. PostgreSQL still has the receipt and frozen alert.
        with Nats("admin") as bus:
            config = bus.request("$JS.API.STREAM.INFO.EVENTS")["config"]
            self.assertEqual(config["subjects"], ["events.>"])
            self.assertTrue(bus.request("$JS.API.STREAM.DELETE.EVENTS")["success"])
            self.assertEqual(bus.request("$JS.API.STREAM.CREATE.EVENTS", json.dumps(config).encode())["config"]["name"], "EVENTS")
        self.assertEqual(self.publish("it-frozen"), 1)
        self.publish("it-after-reset")

    def test_after_reset(self):
        wait_until("new consumer acknowledged both events", lambda: drained("EVENTS"), 120)
        self.assertEqual(metric("siem-engine:9100", "siem_correlation_replayed_skipped_total"), 1)
        self.verify(["it-frozen", "it-after-reset"])

    def test_during_database_outage(self):
        before = streams()["ALERTS"]["state"]["messages"]
        seq = self.publish("it-database")
        wait_until("message visible during outage", lambda: streams()["EVENTS"]["state"]["last_seq"] >= seq)
        for _ in range(10):
            time.sleep(0.5)
            self.assertFalse(drained("EVENTS"))
            self.assertEqual(streams()["ALERTS"]["state"]["messages"], before)

    def test_after_database_restart(self):
        wait_until("event acknowledged after database restart", lambda: drained("EVENTS"), 120)
        self.verify(["it-frozen", "it-after-reset", "it-database"])

    def verify(self, names):
        def selected():
            return [a for a in stored_alerts() if a.get("user", {}).get("name") in names]

        wait_until("recovered alerts in OpenSearch", lambda: len(selected()) >= len(names))
        alerts = selected()
        self.assertCountEqual([a["user"]["name"] for a in alerts], names)
        self.assertEqual(next(a["event"]["id"] for a in alerts if a["user"]["name"] == "it-frozen"),
                         (DATA / "frozen-id").read_text().strip())
        before = int((DATA / "alert-count").read_text())
        self.assertEqual(streams()["ALERTS"]["state"]["messages"], before + len(names))

    def test_baseline(self):
        wait_until("engine idle", lambda: drained("EVENTS"))
        print("baseline-alerts", streams()["ALERTS"]["state"]["messages"])

    def last_alert(self, stream, subject):
        with Nats("admin") as bus:
            message = bus.last_message(stream, subject)
        payload = base64.b64decode(message["data"])
        headers = base64.b64decode(message["hdrs"])
        self.assertLessEqual(len(payload) + len(headers), 1 << 20)
        doc = json.loads(payload)
        self.assertIn(doc["event"]["id"].encode(), headers)
        return doc

    def send_and_wait(self, name):
        seq = self.publish(name)
        wait_until("engine acknowledged synthetic event",
                   lambda: streams()["EVENTS"]["state"]["last_seq"] >= seq and drained("EVENTS"))

    def test_large_alerts(self):
        # Both inputs fit NATS. Each generated alert repeats the name in
        # message, user and source_event, exceeding the broker's 1 MiB cap.
        self.send_and_wait("a" * 380000)
        compact = self.last_alert("ALERTS", "alerts.low")
        self.check_compact(compact)
        self.check_neighbor("it-after-large")
        query = {"query": {"ids": {"values": [compact["event"]["id"]]}}, "_source": False}
        hit = wait_until("full alert indexed", lambda: admin("POST", "siem-alerts-*/_search", query)[1]["hits"]["hits"])[0]
        self.assertRegex(hit["_index"], r"^siem-alerts-[0-9]{4}\.[0-9]{2}\.[0-9]{2}$")

        def keyword_limit(limit):
            mapping = {"properties": {"user": {"properties": {"name": {"type": "keyword", "ignore_above": limit}}}}}
            status, body = admin("PUT", hit["_index"] + "/_mapping", mapping)
            self.assertEqual(status, 200, body)
            self.assertTrue(body["acknowledged"])

        # Only the disposable index. Temporarily reproduce the legacy mapping
        # that sends an oversized keyword to Lucene for a real document refusal.
        before = metric("siem-engine:9100", "siem_alerts_rejected_total")
        try:
            keyword_limit(500000)
            self.send_and_wait("b" * 380000)
            rejected = self.last_alert("DLQ", "dlq.alerts")
            self.check_compact(rejected)
            self.assertNotEqual(rejected["event"]["id"], compact["event"]["id"])
            self.assertEqual(metric("siem-engine:9100", "siem_alerts_rejected_total"), before + 1)
            self.check_neighbor("it-after-rejection")
        finally:
            keyword_limit(8191)

    def check_compact(self, alert):
        self.assertTrue(alert["siem"]["truncated"])
        self.assertGreater(alert["siem"]["original_bytes"], 1 << 20)
        self.assertIsNone(alert["siem"]["source_event"])
        self.assertEqual(alert["siem"]["level"], "low")
        self.assertTrue(alert["rule"]["id"])

    def check_neighbor(self, name):
        self.send_and_wait(name)
        alert = self.last_alert("ALERTS", "alerts.low")
        self.assertEqual(alert["siem"]["source_event"]["user"]["name"], name)
        self.assertNotIn("nats_truncated", alert.get("tags", []))
