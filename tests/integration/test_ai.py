"""The synthetic anomaly published by siem-ai becomes one low alert with its explanation.

Run only by "integration.sh WORK_ROOT ai". integration.sh wrote the event fingerprint.
"""

import unittest

from siem import DATA, stored_alerts, wait_until

RULE = "94fc0ba3-bdba-4353-b227-b089eb3cd927"


class Anomaly(unittest.TestCase):
    def test_one_explained_alert(self):
        fingerprint = (DATA / "anomaly.txt").read_text().strip()
        self.assertRegex(fingerprint, "^[0-9a-f]{64}$")

        def found():
            return [a for a in stored_alerts() if a["rule"]["id"] == RULE and a["siem"]["source_event"]["event"]["hash"] == fingerprint]

        (alert,) = wait_until("one anomaly alert", found)
        self.assertEqual((alert["siem"]["level"], alert["user"]["name"]), ("low", "ueba-test"))
        detail = alert["siem"]["source_event"]["siem"]["ueba"]
        self.assertGreater(detail["score"], detail["threshold"])
        self.assertTrue(detail["contributions"])
