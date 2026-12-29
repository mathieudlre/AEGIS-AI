"""Versioned dashboards of OpenSearch Dashboards and Grafana, and health documents."""

import json
import os
import pathlib
import re
import time
import unittest

from siem import admin, basic, http

DASHBOARDS = "http://opensearch-dashboards:5601"
GRAFANA = "http://grafana:3000"


class Dashboards(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        lines = pathlib.Path("/dashboards/saved-objects/siem-dashboards.ndjson").read_text(encoding="utf-8").splitlines()
        cls.objects = [json.loads(line) for line in lines]

    def test_dashboards_are_imported(self):
        login = basic("admin", os.environ["OPENSEARCH_ADMIN_PASSWORD"])
        self.assertEqual(http("GET", f"{DASHBOARDS}/api/status")[0], 401)
        status, body = http("GET", f"{DASHBOARDS}/api/status", headers=login)
        self.assertEqual((status, body["status"]["overall"]["state"]), (200, "green"))
        _, body = http("GET", f"{DASHBOARDS}/api/saved_objects/_find?type=dashboard&per_page=50", headers=login)
        self.assertEqual({o["id"] for o in body["saved_objects"]}, {"siem-overview", "siem-attack-map", "siem-risk", "siem-health"})

    def test_every_field_of_a_visualization_can_be_aggregated(self):
        checked = 0
        for item in self.objects:
            if item["type"] != "visualization" or not item["references"]:
                continue
            index = item["references"][0]["id"] + "-*"
            for aggregation in json.loads(item["attributes"]["visState"]).get("aggs", []):
                field = aggregation["params"].get("field")
                if not field:
                    continue
                with self.subTest(visualization=item["attributes"]["title"], field=field):
                    _, body = admin("GET", f"{index}/_field_caps?fields={field}")
                    types = body["fields"].get(field, {})
                    self.assertEqual([t["aggregatable"] for t in types.values()], [True], types)
                checked += 1
        self.assertGreater(checked, 10)

    def test_attack_map_has_data(self):
        (heatmap,) = [o for o in self.objects if o["id"] == "siem-v-attack-heatmap"]
        # The saved query is HJSON, which Python cannot read: same query, with its index and its fields
        spec = json.loads(heatmap["attributes"]["visState"])["params"]["spec"]
        (index,) = re.findall(r"index: (\S+)", spec)
        tactic, technique = re.findall(r'terms: \{field: "([^"]+)"', spec)
        query = {"size": 0, "aggs": {"x": {"terms": {"field": tactic}, "aggs": {"y": {"terms": {"field": technique}}}}}}
        _, body = admin("POST", f"{index}/_search", query)
        self.assertTrue(body["aggregations"]["x"]["buckets"])
        self.assertTrue(all(b["y"]["buckets"] for b in body["aggregations"]["x"]["buckets"]))

    def test_health_documents_are_recent(self):
        query = {"size": 1, "sort": [{"@timestamp": "desc"}], "query": {"range": {"@timestamp": {"gte": "now-2m"}}}}
        _, body = admin("POST", "siem-health-*/_search", query)
        health = body["hits"]["hits"][0]["_source"]["siem"]["health"]
        self.assertGreater(health["rules"], 20)
        self.assertIn("consumer_pending", health)


class Grafana(unittest.TestCase):
    def get(self, path, method="GET", body=None):
        return http(method, GRAFANA + path, body, basic("admin", os.environ["GRAFANA_ADMIN_PASSWORD"]))

    def test_anonymous_access_is_refused(self):
        self.assertEqual(http("GET", f"{GRAFANA}/api/search?query=")[0], 401)

    def test_prometheus_is_reachable(self):
        status, body = self.get("/api/datasources/uid/siem-prometheus/health")
        self.assertEqual((status, body["status"]), (200, "OK"))

    def test_dashboard_is_provisioned_and_its_queries_work(self):
        status, body = self.get("/api/dashboards/uid/siem-overview")
        self.assertEqual((status, body["meta"]["provisioned"]), (200, True))
        queries = [t["expr"] for panel in body["dashboard"]["panels"] for t in panel.get("targets", []) if t.get("expr")]
        self.assertGreater(len(queries), 5)
        now, with_data = int(time.time() * 1000), 0
        for query in queries:
            with self.subTest(query):
                source = {"refId": "A", "datasource": {"uid": "siem-prometheus"}, "expr": query, "instant": True}
                status, answer = self.get("/api/ds/query", "POST", {"queries": [source], "from": str(now - 3600000), "to": str(now)})
                self.assertEqual(status, 200, answer)
                self.assertNotIn("error", answer["results"]["A"])
                with_data += any(f["data"]["values"] and f["data"]["values"][0] for f in answer["results"]["A"]["frames"])
        self.assertGreater(with_data, 0)
