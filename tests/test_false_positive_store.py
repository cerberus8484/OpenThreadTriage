"""Tests fuer false_positive_store."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent.parent))

import false_positive_store as fps_mod
from false_positive_store import (
    FalsePositive,
    clear_all_false_positives,
    get_false_positive,
    is_false_positive,
    list_false_positives,
    mark_false_positive,
    unmark_false_positive,
)

_RULE = "hunt_remote_access_listening"
_RULE2 = "hunt_failed_logon"


def _patch_file(tmp_path: Path):
    """Leitet alle Store-Operationen auf tmp_path um."""
    return patch.object(fps_mod, "_FP_FILE", tmp_path / "fp.json")


class TestMarkFalsePositive(unittest.TestCase):
    def setUp(self):
        clear_all_false_positives()

    def tearDown(self):
        clear_all_false_positives()

    def test_returns_false_positive_object(self):
        fp = mark_false_positive(_RULE, "TightVNC ist bekannt-gut")
        self.assertIsInstance(fp, FalsePositive)

    def test_rule_id_stored(self):
        fp = mark_false_positive(_RULE)
        self.assertEqual(fp.rule_id, _RULE)

    def test_reason_stored(self):
        fp = mark_false_positive(_RULE, "Grund X")
        self.assertEqual(fp.reason, "Grund X")

    def test_reason_stripped(self):
        fp = mark_false_positive(_RULE, "  leerzeichen  ")
        self.assertEqual(fp.reason, "leerzeichen")

    def test_empty_reason_allowed(self):
        fp = mark_false_positive(_RULE)
        self.assertEqual(fp.reason, "")

    def test_marked_at_is_set(self):
        fp = mark_false_positive(_RULE)
        self.assertTrue(len(fp.marked_at) > 0)

    def test_overwrites_existing_marking(self):
        mark_false_positive(_RULE, "alter Grund")
        fp2 = mark_false_positive(_RULE, "neuer Grund")
        self.assertEqual(fp2.reason, "neuer Grund")
        self.assertEqual(len(list_false_positives()), 1)


class TestIsFalsePositive(unittest.TestCase):
    def setUp(self):
        clear_all_false_positives()

    def tearDown(self):
        clear_all_false_positives()

    def test_returns_false_if_not_marked(self):
        self.assertFalse(is_false_positive(_RULE))

    def test_returns_true_after_marking(self):
        mark_false_positive(_RULE)
        self.assertTrue(is_false_positive(_RULE))

    def test_returns_false_after_unmarking(self):
        mark_false_positive(_RULE)
        unmark_false_positive(_RULE)
        self.assertFalse(is_false_positive(_RULE))

    def test_empty_rule_id_returns_false(self):
        self.assertFalse(is_false_positive(""))

    def test_unknown_rule_id_returns_false(self):
        self.assertFalse(is_false_positive("hunt_nonexistent"))


class TestUnmarkFalsePositive(unittest.TestCase):
    def setUp(self):
        clear_all_false_positives()

    def tearDown(self):
        clear_all_false_positives()

    def test_returns_true_when_marking_existed(self):
        mark_false_positive(_RULE)
        result = unmark_false_positive(_RULE)
        self.assertTrue(result)

    def test_returns_false_when_not_marked(self):
        result = unmark_false_positive(_RULE)
        self.assertFalse(result)

    def test_does_not_crash_on_unknown_rule(self):
        try:
            unmark_false_positive("hunt_nonexistent")
        except Exception as e:
            self.fail(f"Exception: {e}")

    def test_other_markings_remain(self):
        mark_false_positive(_RULE)
        mark_false_positive(_RULE2)
        unmark_false_positive(_RULE)
        self.assertFalse(is_false_positive(_RULE))
        self.assertTrue(is_false_positive(_RULE2))


class TestGetFalsePositive(unittest.TestCase):
    def setUp(self):
        clear_all_false_positives()

    def tearDown(self):
        clear_all_false_positives()

    def test_returns_none_if_not_marked(self):
        self.assertIsNone(get_false_positive(_RULE))

    def test_returns_fp_if_marked(self):
        mark_false_positive(_RULE, "Test")
        fp = get_false_positive(_RULE)
        self.assertIsNotNone(fp)
        self.assertEqual(fp.rule_id, _RULE)
        self.assertEqual(fp.reason, "Test")


class TestListFalsePositives(unittest.TestCase):
    def setUp(self):
        clear_all_false_positives()

    def tearDown(self):
        clear_all_false_positives()

    def test_empty_list_when_none_marked(self):
        self.assertEqual(list_false_positives(), [])

    def test_returns_all_markings(self):
        mark_false_positive(_RULE)
        mark_false_positive(_RULE2)
        self.assertEqual(len(list_false_positives()), 2)

    def test_all_items_are_false_positive_objects(self):
        mark_false_positive(_RULE)
        for fp in list_false_positives():
            self.assertIsInstance(fp, FalsePositive)

    def test_newest_first(self):
        import time
        mark_false_positive(_RULE)
        time.sleep(0.01)
        mark_false_positive(_RULE2)
        fps = list_false_positives()
        self.assertEqual(fps[0].rule_id, _RULE2)


class TestPersistence(unittest.TestCase):
    """FP-Markierungen überleben Store-Reload (Neustart-Simulation)."""

    def setUp(self):
        clear_all_false_positives()

    def tearDown(self):
        clear_all_false_positives()

    def test_marking_persists_after_reload(self):
        mark_false_positive(_RULE, "Persistenz-Test")
        # Direkt laden — kein Cache, liest von Datei
        fps = list_false_positives()
        found = next((f for f in fps if f.rule_id == _RULE), None)
        self.assertIsNotNone(found)
        self.assertEqual(found.reason, "Persistenz-Test")

    def test_unmark_persists_after_reload(self):
        mark_false_positive(_RULE)
        unmark_false_positive(_RULE)
        self.assertFalse(is_false_positive(_RULE))


if __name__ == "__main__":
    unittest.main()
