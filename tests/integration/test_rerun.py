"""After the scripts have run again: same definitions, no data lost."""

import json
import unittest

import test_init
from siem import DATA, streams


class Rerun(unittest.TestCase):
    maxDiff = 4000

    def test_definitions_are_identical(self):
        before = json.loads((DATA / "definitions.json").read_text(encoding="utf-8"))
        after = json.loads(json.dumps(test_init.definitions()))
        self.assertEqual(set(before), set(after))
        for path in before:
            with self.subTest(path):
                self.assertEqual(before[path], after[path])

    def test_event_is_kept(self):
        self.assertEqual(streams()["EVENTS"]["state"]["messages"], 1)
        self.assertEqual(test_init.stored_events(), 1)
