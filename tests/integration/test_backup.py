"""OpenSearch snapshot restored under another name, with the same documents."""

import unittest

from siem import admin

SNAPSHOT, PREFIX, PATTERN = "it-snapshot", "it-restore-", "siem-alerts-*,siem-soar-actions"


def documents(pattern):
    admin("POST", f"{pattern}/_refresh")
    status, body = admin("GET", f"_cat/indices/{pattern}?format=json&h=index,docs.count")
    assert status == 200, body
    return {i["index"]: int(i["docs.count"]) for i in body}


class Snapshot(unittest.TestCase):
    def test_restored_copy_is_complete(self):
        before = documents(PATTERN)
        self.assertGreaterEqual(len(before), 2)
        self.assertTrue(all(before.values()), before)
        status, body = admin("PUT", f"_snapshot/siem-backups/{SNAPSHOT}?wait_for_completion=true", {"indices": "siem-*", "include_global_state": False})
        self.assertEqual((status, body["snapshot"]["state"]), (200, "SUCCESS"))
        restore = {"indices": PATTERN, "include_global_state": False, "rename_pattern": "(.+)", "rename_replacement": PREFIX + "$1"}
        status, body = admin("POST", f"_snapshot/siem-backups/{SNAPSHOT}/_restore?wait_for_completion=true", restore)
        self.assertEqual(status, 200, body)
        self.assertEqual(documents(PREFIX + "*"), {PREFIX + index: count for index, count in before.items()})
        self.assertEqual(documents(PATTERN), before)
