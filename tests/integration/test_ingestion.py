"""Raw event, fingerprint, deduplication and rejected events."""

import base64
import json
import re
import socket
import time
import unittest
import uuid

from siem import Nats, admin, drained, metric, replay, streams, wait_until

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

    def test_syslog_nil_timestamp_preserves_both_arrivals(self):
        # RFC 5424 NILVALUE. Send exactly the same bytes through the real source.
        host = f"it-nil-{uuid.uuid4().hex[:12]}"
        frame = f"<86>1 - {host} it-check 4242 - - synthetic clock check".encode()
        query = {"query": {"term": {"host.name": host}}, "_source": ["@timestamp", "event.hash", "siem.syslog_timestamp_present"]}

        def arrivals():
            _, result = admin("POST", "siem-events-*/_search", query)
            hits = result["hits"]["hits"]
            return hits if len(hits) >= 2 else None

        with socket.create_connection(("vector", 5140), timeout=10) as connection:
            packet = b"%d %s" % (len(frame), frame)
            connection.sendall(packet)
            time.sleep(1.2)
            connection.sendall(packet)
        hits = wait_until("two timestamp-free frames indexed separately", arrivals)
        self.assertEqual(len(hits), 2)
        docs = [hit["_source"] for hit in hits]
        self.assertEqual(len({doc["event"]["hash"] for doc in docs}), 2)
        self.assertEqual(len({doc["@timestamp"] for doc in docs}), 2)
        flags = [doc["siem"]["syslog_timestamp_present"] for doc in docs]
        self.assertTrue(all(isinstance(flag, bool) for flag in flags))
        self.assertEqual(flags[0], flags[1])
        print(f"Vector supplied a timestamp for RFC 5424 NILVALUE: {flags[0]}")

    def test_receipts_without_broker_deduplication(self):
        # Plain PUB never sets Nats-Msg-Id. All four copies must reach the engine.
        event_id = str(uuid.uuid4())
        replay_count = metric(ENGINE, "siem_correlation_replayed_skipped_total")
        collisions = metric(ENGINE, "siem_identity_collisions_total")
        with Nats("vector") as bus:
            for original in ("first", "first", "changed", "changed"):
                event = {"module": "aws", "dataset": "aws.cloudtrail", "id": event_id, "original": original}
                payload = {"@timestamp": "2026-12-28T00:00:00Z", "event": event, "message": "synthetic receipt"}
                self.assertEqual(bus.request("events.aws", json.dumps(payload).encode())["stream"], "EVENTS")
        wait_until("receipt batch acknowledged", lambda: drained("EVENTS"))
        self.assertEqual(metric(ENGINE, "siem_correlation_replayed_skipped_total"), replay_count + 1)
        self.assertEqual(metric(ENGINE, "siem_identity_collisions_total"), collisions + 1)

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
