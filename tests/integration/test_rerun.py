"""After the scripts have run again: same definitions, no data lost."""

import json
import unittest

import test_init
from siem import DATA, stored_events


class Rerun(unittest.TestCase):
    maxDiff = 4000

    @classmethod
    def setUpClass(cls):
        cls.reference = json.loads((DATA / "reference.json").read_text(encoding="utf-8"))

    def test_definitions_are_identical(self):
        before = self.reference["definitions"]
        after = json.loads(json.dumps(test_init.definitions()))
        self.assertEqual(set(before), set(after))
        for path in before:
            with self.subTest(path):
                self.assertEqual(before[path], after[path])

    def test_events_and_alerts_are_kept(self):
        self.assertEqual(test_init.messages(), self.reference["messages"])
        self.assertEqual(stored_events(test_init.HOST), 1)
