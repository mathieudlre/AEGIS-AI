"""After a restart and a rule reload: the two missing failures complete the brute force."""

import unittest

from siem import metric, new_alerts, wait_until
from test_engine_before import ATTACKER, RULE, failures

ENGINE = "siem-engine:9100"


class After(unittest.TestCase):
    def test_state_survives_restart_and_reload(self):
        # integration.sh changed the time of one rule file after the restart
        wait_until("rules reloaded", lambda: metric(ENGINE, "siem_rules_reloads_total") == 1, 90)
        self.assertEqual(metric(ENGINE, "siem_rules_reload_errors_total"), 0)
        self.assertGreaterEqual(metric(ENGINE, "siem_rules_loaded"), 20)

        alerts = new_alerts(lambda: failures(2), 2)
        self.assertEqual([a["rule"]["id"] for a in alerts], [RULE])
        self.assertEqual(alerts[0]["siem"]["correlation"]["group"], {"source.ip": ATTACKER})
        self.assertEqual(alerts[0]["siem"]["correlation"]["value"], 5)

        for name in ("siem_events_received_total", "siem_alerts_total", "siem_correlation_groups"):
            with self.subTest(name):
                self.assertGreater(metric(ENGINE, name), 0)
