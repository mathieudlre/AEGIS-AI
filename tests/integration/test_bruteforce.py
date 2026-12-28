"""S-04 then S-03: synthetic SSH events from Vector to the incident in the API.

Correlation uses the time of the events, so they are sent in increasing order.
S-04 must run first, on a stack that has not seen any other event. Any
difference with the expected alerts is a finding: do not adjust the numbers
without explaining it.
"""

import unittest
from collections import Counter
from datetime import datetime, timedelta, timezone

from siem import DATA, admin, api, drained, ssh_events, stored_events, streams, wait_until

START = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=50)
BRUTEFORCE = "16a133d2-dbfa-4fbf-bed4-6822d1da1862"
THEN_SUCCESS = "1339f97e-c78f-4dc3-a3c4-dc7795912826"
RISK = "5b1d0f4e-7c2a-4e8b-9a61-52b3a0e1c0de"
HOST, USER, ATTACKER = "it-ssh-01", "it-user", "192.0.2.10"


def at(minutes, seconds=0):
    return START + timedelta(minutes=minutes, seconds=seconds)


def send(events, total, host):
    """Send events, then wait until they are stored and the engine has processed them all."""
    before = streams()["EVENTS"]["state"]["messages"]
    ssh_events(events)
    wait_until(f"{len(events)} events in NATS", lambda: streams()["EVENTS"]["state"]["messages"] == before + len(events))
    wait_until("engine has processed the events", lambda: drained("EVENTS"))
    wait_until(f"{total} stored events", lambda: stored_events(host) == total)


def read(path):
    status, body = api("GET", path, (DATA / "viewer.token").read_text().strip())
    assert status == 200, (path, status, body)
    return body


def stored_alerts():
    status, body = admin("POST", "siem-alerts-*/_search", {"size": 100})
    assert status == 200, body
    return [hit["_source"] for hit in body["hits"]["hits"]]


class Scenarios(unittest.TestCase):
    maxDiff = None

    def test_1_s04_no_bruteforce(self):
        host = "it-negative-01"
        self.assertEqual(streams()["EVENTS"]["state"]["messages"], 0, "S-04 needs a fresh stack")
        # Four failures, then a success
        four = [("Failed", "it-a", "192.0.2.21", host, at(0, 5 * i)) for i in range(4)]
        # Five failures, never five within five minutes
        slow = [("Failed", "it-b", "192.0.2.22", host, at(10, 90 * i)) for i in range(5)]
        # Five failures from five addresses
        spread = [("Failed", "it-c", f"192.0.2.{31 + i}", host, at(25, 5 * i)) for i in range(5)]
        send(four, 4, host)
        send([("Accepted", "it-a", "192.0.2.21", host, at(1))], 5, host)
        send(slow, 10, host)
        send([("Accepted", "it-b", "192.0.2.22", host, at(17))], 11, host)
        send(spread, 16, host)
        send([("Accepted", "it-c", "192.0.2.35", host, at(26))], 17, host)

        self.assertEqual(streams()["ALERTS"]["state"]["messages"], 0)
        self.assertEqual(stored_alerts(), [])
        self.assertEqual(read("/api/alerts"), [])
        self.assertEqual(read("/api/incidents"), [])
        self.assertEqual(read("/api/actions"), [])

    def test_2_s03_bruteforce_then_success(self):
        send([("Failed", USER, ATTACKER, HOST, at(45, 5 * i)) for i in range(5)], 5, HOST)
        # The success is sent only once the five failures are processed: the rule is ordered
        send([("Accepted", USER, ATTACKER, HOST, at(45, 30))], 6, HOST)
        # The engine acknowledges events after publishing their alerts, so the count is final
        self.assertEqual(streams()["ALERTS"]["state"]["messages"], 5)
        wait_until("API, SOAR and notifications have read the alerts", lambda: drained("ALERTS"))

        expected = {(BRUTEFORCE, "medium"): 1, (THEN_SUCCESS, "high"): 1, (RISK, "high"): 3}
        wait_until("five searchable alerts", lambda: len(stored_alerts()) >= 5)
        alerts = stored_alerts()
        self.assertEqual(Counter((a["rule"]["id"], a["siem"]["level"]) for a in alerts), expected)
        groups = sorted(tuple(a["siem"]["correlation"]["group"].items()) for a in alerts if a["rule"]["id"] == RISK)
        self.assertEqual(groups, [(("host.name", HOST),), (("source.ip", ATTACKER),), (("user.name", USER),)])
        (bruteforce,) = [a for a in alerts if a["rule"]["id"] == BRUTEFORCE]
        self.assertEqual(bruteforce["siem"]["correlation"]["value"], 5)

        # Same alerts in the API, by identity
        listed = read("/api/alerts")
        self.assertEqual(Counter((a["rule_id"], a["level"]) for a in listed), expected)
        identities = {a["event"]["id"] for a in alerts}
        self.assertEqual({a["alert_id"] for a in listed}, identities)

        # One incident holds the five alerts
        incidents = read("/api/incidents")
        self.assertEqual(
            [(i["grouping_key"], i["severity"], i["alert_count"]) for i in incidents],
            [(f"same-source-ip:{ATTACKER}", "high", 5)],
        )
        detail = read(f"/api/incidents/{incidents[0]['id']}")
        self.assertEqual({a["alert_id"] for a in detail["alerts"]}, identities)

        # S-11 for this scenario: proposed responses are simulated, never executed
        wait_until("three response actions", lambda: len(read("/api/actions")) >= 3)
        actions = read("/api/actions")
        self.assertEqual(
            Counter((a["action"]["type"], a["action"]["target"], a["mode"], a["status"]) for a in actions),
            {("block_ip", ATTACKER, "dry-run", "simulated"): 2, ("disable_account", USER, "dry-run", "simulated"): 1},
        )
