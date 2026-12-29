"""Raw event, fingerprint, deduplication and rejected events."""

import base64
import re
import unittest
import uuid

from siem import Nats, admin, metric, replay, streams, wait_until

ENGINE = "siem-engine:9100"


class Stored(unittest.TestCase):
    def test_every_source_keeps_the_raw_event_and_its_fingerprint(self):
        latest = {"top_hits": {"size": 1, "_source": ["event.original", "event.hash", "event.ingested", "ecs.version"]}}
        _, body = admin("POST", "siem-events-*/_search", {"size": 0, "aggs": {"m": {"terms": {"field": "event.module", "size": 20}, "aggs": {"h": latest}}}})
        modules = {b["key"]: b["h"]["hits"]["hits"][0] for b in body["aggregations"]["m"]["buckets"]}
        self.assertGreaterEqual(len(modules), 6)
        for module, hit in modules.items():
            with self.subTest(module):
                event = hit["_source"]["event"]
                self.assertTrue(event["original"])
                self.assertTrue(event["ingested"])
                self.assertRegex(event["hash"], re.compile("^[0-9a-f]{64}$"))
                self.assertEqual(hit["_id"], event["hash"])
                self.assertEqual(hit["_source"]["ecs"]["version"], "8.17.0")

    def test_same_event_twice_is_stored_and_analyzed_once(self):
        user = f"it-{uuid.uuid4().hex[:12]}"
        event = {"@timestamp": "2026-12-28T00:00:00.000Z", "EventID": 4625, "Channel": "Security", "Hostname": "it-dedup-01", "TargetUserName": user, "IpAddress": "192.0.2.70"}
        # Sent after both copies: once it is counted, the copies have been read
        last = {**event, "TargetUserName": f"{user}-last"}
        received = metric(ENGINE, "siem_events_received_total", module="windows")
        for item in (event, event, last):
            replay("windows", [item])
        wait_until("the last event is stored", lambda: self.stored(last["TargetUserName"]) == 1)
        wait_until("the last event is analyzed", lambda: metric(ENGINE, "siem_events_received_total", module="windows") >= received + 2)
        self.assertEqual(self.stored(user), 1)
        self.assertEqual(metric(ENGINE, "siem_events_received_total", module="windows"), received + 2)

    @staticmethod
    def stored(user):
        return admin("POST", "siem-events-windows-*/_count", {"query": {"term": {"user.name": user}}})[1]["count"]


class Rejected(unittest.TestCase):
    def test_unreadable_time_goes_to_the_dead_letter_stream(self):
        invalid = metric(ENGINE, "siem_events_invalid_total", reason="timestamp")
        rejected = streams()["DLQ"]["state"]["messages"]
        with Nats("vector") as bus:
            receipt = bus.request("events.check", b'{"@timestamp":"yesterday evening","event":{"module":"system"},"message":"it-dlq"}')
        self.assertEqual(receipt["stream"], "EVENTS")
        wait_until("one rejected event", lambda: streams()["DLQ"]["state"]["messages"] == rejected + 1)
        wait_until("one invalid event counted", lambda: metric(ENGINE, "siem_events_invalid_total", reason="timestamp") == invalid + 1)
        with Nats("admin") as bus:
            message = bus.last_message("DLQ", "dlq.events")
        self.assertIn("Siem-Dlq-Reason: timestamp", base64.b64decode(message["hdrs"]).decode())
        self.assertIn("it-dlq", base64.b64decode(message["data"]).decode())
