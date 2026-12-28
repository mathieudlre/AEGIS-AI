"""Logs written by the real lab containers reach the SIEM. test_lab made the web requests."""

import unittest

from siem import admin, stored_alerts, wait_until

WEB_SCANNER = "07f5542d-0824-48a7-aeae-2cf53cb0c4cf"


def events(*filters):
    _, body = admin("POST", "siem-events-*/_search", {"size": 10, "query": {"bool": {"filter": [{"term": {"host.name": "victim-linux"}}, *filters]}}})
    return [hit["_source"] for hit in body["hits"]["hits"]]


class LabEvents(unittest.TestCase):
    def test_web_server(self):
        web = [{"term": {"event.dataset": "nginx.access"}}]
        found = wait_until("two web requests", lambda: len(e := events(*web)) >= 2 and e)
        self.assertEqual(sorted(e["http"]["response"]["status_code"] for e in found), [200, 403])

        def alerts():
            return [a for a in stored_alerts() if a["rule"]["id"] == WEB_SCANNER and a["host"]["name"] == "victim-linux"]

        (alert,) = wait_until("one scanner alert", alerts)
        self.assertEqual(alert["siem"]["source_event"]["url"]["path"], "/admin/")

    def test_system_log(self):
        # integration.sh wrote this line with logger, in the victim: rsyslog sends it
        found = wait_until("one SSH failure", lambda: events({"term": {"user.name": "it-lab"}}))
        self.assertEqual([(e["event"]["action"], e["event"]["outcome"], e["source"]["ip"]) for e in found], [("ssh_login", "failure", "192.0.2.90")])
