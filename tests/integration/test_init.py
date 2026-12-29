"""What the initialization scripts create in OpenSearch and NATS (DEBT-03)."""

import json
import os
import pathlib
import unittest
from datetime import datetime, timezone

from siem import DATA, admin, opensearch, ssh_events, stored_events, streams, wait_until

SERVICE_ACCOUNTS = {
    "siem-vector": "VECTOR", "siem-engine": "ENGINE", "siem-soar": "SOAR",
    "siem-api": "API", "siem-ai": "AI", "kibanaserver": "DASHBOARDS",
}
DEMO_ACCOUNTS = ("admin", "kibanaserver", "kibanaro", "logstash", "readall", "snapshotrestore", "anomalyadmin")
ROLES = ("siem_vector", "siem_engine", "siem_soar", "siem_api", "siem_ai", "soc_analyst", "soc_engineer")
MIB = 1024 * 1024
DAY = 24 * 3600 * 10**9
# name: subjects, maximum age (ns), maximum size, messages kept per subject.
# The nats CLI reads "1GB" in .env as 1 GiB.
STREAMS = {
    "EVENTS": (["events.>"], DAY, 1024 * MIB, -1),
    "ALERTS": (["alerts.>"], 7 * DAY, 256 * MIB, -1),
    "DLQ": (["dlq.>"], 7 * DAY, 256 * MIB, -1),
    "KV_CORRELATION": (["$KV.CORRELATION.>"], 0, 64 * MIB, 1),
}
HOST = "it-init-01"


def service(name, method, path, body=None):
    return opensearch(method, path, name, os.environ[f"OPENSEARCH_{SERVICE_ACCOUNTS[name]}_PASSWORD"], body)


def names(folder):
    return sorted(path.stem for path in pathlib.Path("/dashboards", folder).glob("*.json"))


def messages():
    """Messages kept in the streams that the scripts must not touch."""
    found = streams()
    return {name: found[name]["state"]["messages"] for name in ("EVENTS", "ALERTS", "DLQ")}


def definitions():
    """Everything the scripts define, without the version counters of OpenSearch."""

    def clean(value):
        if isinstance(value, dict):
            skipped = {"_seq_no", "_primary_term", "_version", "last_updated_time", "enabled_time", "start_time", "schema_version"}
            return {k: clean(v) for k, v in sorted(value.items()) if k not in skipped}
        return [clean(v) for v in value] if isinstance(value, list) else value

    paths = [f"_plugins/_security/api/{kind}" for kind in ("internalusers", "roles", "rolesmapping")]
    paths += [f"_index_template/{name}" for name in names("index-templates")]
    paths += [f"_plugins/_ism/policies/{name}" for name in names("ism")]
    paths += ["_snapshot/siem-backups", "_plugins/_sm/policies/siem-daily", "siem-audit"]
    result = {}
    for path in paths:
        status, body = admin("GET", path)
        assert status == 200, (path, status, body)
        result[path] = clean(body)
    result["streams"] = {name: clean(stream["config"]) for name, stream in streams().items()}
    return result


class Accounts(unittest.TestCase):
    def test_exact_accounts(self):
        status, users = admin("GET", "_plugins/_security/api/internalusers")
        self.assertEqual(status, 200)
        self.assertEqual(set(users), {"admin", *SERVICE_ACCOUNTS})

    def test_public_demo_passwords_are_refused(self):
        found = {name: opensearch("GET", "", name, name)[0] for name in DEMO_ACCOUNTS}
        self.assertEqual(found, {name: 401 for name in DEMO_ACCOUNTS})

    def test_each_service_account_works(self):
        found = {name: service(name, "GET", "_plugins/_security/authinfo")[0] for name in SERVICE_ACCOUNTS}
        self.assertEqual(found, {name: 200 for name in SERVICE_ACCOUNTS})

    def test_roles_exist(self):
        _, roles = admin("GET", "_plugins/_security/api/roles")
        self.assertEqual([role for role in ROLES if role not in roles], [])

    def test_accounts_cannot_leave_their_indices(self):
        document = {"message": "must be refused"}
        refused = {
            "vector writes an alert": service("siem-vector", "POST", "siem-alerts-it/_doc", document),
            "engine writes an event": service("siem-engine", "POST", "siem-events-it/_doc", document),
            "ai writes an event": service("siem-ai", "POST", "siem-events-it/_doc", document),
            "soar writes the audit log": service("siem-soar", "POST", "siem-audit/_doc", document),
            "api deletes the alerts": service("siem-api", "DELETE", "siem-alerts-it"),
            "api reads the accounts": service("siem-api", "GET", "_plugins/_security/api/internalusers"),
        }
        self.assertEqual({k: v[0] for k, v in refused.items()}, {k: 403 for k in refused})


class Storage(unittest.TestCase):
    def test_index_templates(self):
        self.assertEqual(len(names("index-templates")), 5)
        for name in names("index-templates"):
            source = json.loads(pathlib.Path(f"/dashboards/index-templates/{name}.json").read_text(encoding="utf-8"))
            status, body = admin("GET", f"_index_template/{name}")
            self.assertEqual(status, 200, name)
            stored = body["index_templates"][0]["index_template"]
            self.assertEqual(stored["index_patterns"], source["index_patterns"], name)
            self.assertEqual(stored["template"]["mappings"], source["template"]["mappings"], name)

    def test_retention_policies(self):
        expected = {"siem-alerts-policy": "90d", "siem-events-policy": "14d", "siem-health-policy": "7d"}
        self.assertEqual(names("ism"), sorted(expected))
        found = {}
        for name in expected:
            status, body = admin("GET", f"_plugins/_ism/policies/{name}")
            self.assertEqual(status, 200, name)
            found[name] = body["policy"]["states"][0]["transitions"][0]["conditions"]["min_index_age"]
        self.assertEqual(found, expected)

    def test_snapshots_are_scheduled_and_work(self):
        status, body = admin("GET", "_plugins/_sm/policies/siem-daily")
        self.assertEqual(status, 200)
        policy = body["sm_policy"]
        self.assertTrue(policy["enabled"])
        self.assertEqual(policy["snapshot_config"]["repository"], "siem-backups")
        self.assertEqual(policy["snapshot_config"]["indices"], "siem-*")
        self.assertEqual(policy["deletion"]["condition"], {"max_age": "14d", "min_count": 1, "max_count": 14})
        # The repository is writable by OpenSearch, thanks to storage-init
        status, body = admin("POST", "_snapshot/siem-backups/_verify")
        self.assertEqual((status, len(body.get("nodes", {}))), (200, 1), body)


class Bus(unittest.TestCase):
    def test_streams(self):
        found = {
            name: (c["subjects"], c["max_age"], c["max_bytes"], c["max_msgs_per_subject"])
            for name, c in ((n, s["config"]) for n, s in streams().items())
        }
        self.assertEqual(found, STREAMS)

    def test_streams_are_on_disk(self):
        found = {n: (s["config"]["storage"], s["config"]["retention"], s["config"]["num_replicas"]) for n, s in streams().items()}
        self.assertEqual(found, {n: ("file", "limits", 1) for n in STREAMS})


class SecondRun(unittest.TestCase):
    """Prepares test_rerun.py, which runs after the scripts have run again."""

    def test_reference_is_recorded(self):
        ssh_events([("Failed", "it-init", "192.0.2.99", HOST, datetime.now(timezone.utc))])
        wait_until("one stored event", lambda: stored_events(HOST) == 1)
        self.assertGreaterEqual(messages()["EVENTS"], 1)
        reference = {"definitions": definitions(), "messages": messages()}
        (DATA / "reference.json").write_text(json.dumps(reference), encoding="utf-8")
