"""Three failures of a brute force, saved by the engine. integration.sh then restarts it."""

import base64
import json
import unittest
from datetime import datetime, timedelta, timezone

from siem import Nats, new_alerts, ssh_events, wait_until

RULE, HOST, ATTACKER = "16a133d2-dbfa-4fbf-bed4-6822d1da1862", "it-engine-01", "192.0.2.50"


def failures(count):
    start = datetime.now(timezone.utc) - timedelta(seconds=count)
    ssh_events([("Failed", "it-engine", ATTACKER, HOST, start + timedelta(seconds=i)) for i in range(count)])


class Before(unittest.TestCase):
    def test_state_is_saved(self):
        self.assertEqual(new_alerts(lambda: failures(3), 3), [])

        def saved():
            with Nats("admin") as bus:
                snapshot = json.loads(base64.b64decode(bus.last_message("KV_CORRELATION", "$KV.CORRELATION.engine")["data"]))
            return [len(g["state"]["events"]) for g in snapshot["correlation"]["groups"] if g["rule_id"] == RULE and ATTACKER in g["group"]]

        # Saved at most every 30 seconds
        wait_until("three failures in the saved state", lambda: saved() == [3], 90)
