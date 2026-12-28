"""integration.sh changed one audit record as the database superuser. The chain must show it."""

import unittest

from siem import read


class Tampered(unittest.TestCase):
    def test_break_is_found_at_the_changed_record(self):
        report = read("/api/audit/verify", "admin")
        self.assertFalse(report["intact"])
        self.assertEqual(report["first_break"]["seq"], 2)
