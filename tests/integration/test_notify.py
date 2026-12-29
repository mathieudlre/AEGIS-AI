"""Grouping, level threshold and e-mail, with the lab mail server.

integration.sh started Mailpit and gave its address to siem-notify just before.
"""

import json
import unittest
from datetime import datetime, timezone

from siem import Nats, http, metric, new_alerts, replay, sample, wait_until

NOTIFY = "siem-notify:9101"
RULE = "1e481e1b-8c3b-4035-ac92-c6124edb1960"


def counted(outcome):
    return metric(NOTIFY, "siem_notify_alerts_total", outcome=outcome)


def mails():
    _, body = http("GET", "http://mailpit:8025/api/v1/messages?limit=100")
    return [m for m in body["messages"] if "CloudTrail" in m["Subject"]]


class Notifications(unittest.TestCase):
    def test_1_burst_gives_one_mail(self):
        events = [e for e in sample("cloudtrail/disable_logging.json") if e["eventName"] in ("StopLogging", "DeleteTrail")]
        self.assertEqual((len(events), mails()), (2, []))
        grouped = counted("grouped")
        alerts = new_alerts(lambda: [replay("cloudtrail", events) for _ in range(2)], 4)
        self.assertEqual(sum(a["rule"]["id"] == RULE for a in alerts), 4)
        wait_until("three alerts join the first one", lambda: counted("grouped") >= grouped + 3)
        # The group waits 15 seconds before its only mail, which counts the four alerts
        (mail,) = wait_until("one CloudTrail mail", mails)
        _, body = http("GET", f"http://mailpit:8025/api/v1/message/{mail['ID']}")
        self.assertRegex(body["Text"], r"Risque : \d+")
        self.assertRegex(body["Text"], r"\b4\b")
        self.assertEqual(metric(NOTIFY, "siem_notify_failed_total"), 0)

    def test_2_low_level_is_not_notified(self):
        below, sent = counted("below_threshold"), metric(NOTIFY, "siem_notify_sent_total", channel="email")
        event = {
            "@timestamp": datetime.now(timezone.utc).isoformat(), "message": "synthetic anomaly",
            "event": {"kind": "event", "module": "ueba", "dataset": "ueba.anomaly", "category": ["authentication"], "hash": "0" * 64},
            "user": {"name": "it-ueba"},
        }

        def publish():
            with Nats("ai") as bus:
                bus.request("events.ueba", json.dumps(event).encode())

        alerts = new_alerts(publish, 1)
        self.assertEqual([a["siem"]["level"] for a in alerts], ["low"])
        wait_until("one alert below the threshold", lambda: counted("below_threshold") == below + 1)
        self.assertEqual(metric(NOTIFY, "siem_notify_sent_total", channel="email"), sent)
        self.assertEqual(len(mails()), 1)
