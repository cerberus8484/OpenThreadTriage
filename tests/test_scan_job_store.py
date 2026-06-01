"""Tests fuer scan_job_store — Background-Job-Management fuer Scan-Progress."""

from __future__ import annotations

import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from scan_job_store import (
    STEPS_FULL,
    STEPS_SECURITY_ONLY,
    clear_jobs,
    create_job,
    get_job,
    list_jobs,
    update_job,
)


class TestCreateJob(unittest.TestCase):
    def setUp(self):
        clear_jobs()

    def test_returns_job_with_scan_id(self):
        job = create_job("security_only")
        self.assertTrue(len(job.scan_id) > 0)

    def test_initial_status_is_pending(self):
        job = create_job("security_only")
        self.assertEqual(job.status, "pending")

    def test_initial_percent_is_zero(self):
        job = create_job("security_only")
        self.assertEqual(job.percent, 0)

    def test_initial_result_scan_id_is_none(self):
        job = create_job("security_only")
        self.assertIsNone(job.result_scan_id)

    def test_initial_error_is_none(self):
        job = create_job("security_only")
        self.assertIsNone(job.error)

    def test_security_only_has_correct_steps(self):
        job = create_job("security_only")
        names = [s.name for s in job.steps]
        self.assertEqual(names, STEPS_SECURITY_ONLY)

    def test_full_has_correct_steps(self):
        job = create_job("full")
        names = [s.name for s in job.steps]
        self.assertEqual(names, STEPS_FULL)

    def test_all_steps_initially_pending(self):
        job = create_job("full")
        for step in job.steps:
            self.assertEqual(step.status, "pending", f"{step.name} should be pending")

    def test_scan_type_stored(self):
        job = create_job("full")
        self.assertEqual(job.scan_type, "full")

    def test_each_job_gets_unique_id(self):
        ids = {create_job("security_only").scan_id for _ in range(5)}
        self.assertEqual(len(ids), 5)

    def test_started_at_is_set(self):
        job = create_job("security_only")
        self.assertTrue(len(job.started_at) > 0)

    def test_finished_at_is_none(self):
        job = create_job("security_only")
        self.assertIsNone(job.finished_at)


class TestGetJob(unittest.TestCase):
    def setUp(self):
        clear_jobs()

    def test_returns_none_for_unknown_id(self):
        self.assertIsNone(get_job("nonexistent-id"))

    def test_returns_job_after_create(self):
        job = create_job("security_only")
        found = get_job(job.scan_id)
        self.assertIsNotNone(found)
        self.assertEqual(found.scan_id, job.scan_id)

    def test_returns_none_for_empty_id(self):
        self.assertIsNone(get_job(""))


class TestUpdateJob(unittest.TestCase):
    def setUp(self):
        clear_jobs()

    def test_updates_status(self):
        job = create_job("security_only")
        update_job(job.scan_id, status="running")
        self.assertEqual(get_job(job.scan_id).status, "running")

    def test_updates_percent(self):
        job = create_job("full")
        update_job(job.scan_id, percent=42)
        self.assertEqual(get_job(job.scan_id).percent, 42)

    def test_updates_message(self):
        job = create_job("security_only")
        update_job(job.scan_id, message="CVEs werden geprüft...")
        self.assertEqual(get_job(job.scan_id).message, "CVEs werden geprüft...")

    def test_updates_current_step(self):
        job = create_job("full")
        update_job(job.scan_id, current_step="CVEs prüfen")
        self.assertEqual(get_job(job.scan_id).current_step, "CVEs prüfen")

    def test_updates_result_scan_id(self):
        job = create_job("security_only")
        update_job(job.scan_id, result_scan_id="abc-123")
        self.assertEqual(get_job(job.scan_id).result_scan_id, "abc-123")

    def test_updates_error(self):
        job = create_job("full")
        update_job(job.scan_id, error="Scan fehlgeschlagen")
        self.assertEqual(get_job(job.scan_id).error, "Scan fehlgeschlagen")

    def test_updates_finished_at(self):
        job = create_job("security_only")
        update_job(job.scan_id, finished_at="2026-05-26T10:00:00+00:00")
        self.assertEqual(get_job(job.scan_id).finished_at, "2026-05-26T10:00:00+00:00")

    def test_updates_step_status(self):
        job = create_job("full")
        first_step = job.steps[0].name
        update_job(job.scan_id, step_name=first_step, step_status="done")
        updated = get_job(job.scan_id)
        step = next(s for s in updated.steps if s.name == first_step)
        self.assertEqual(step.status, "done")

    def test_unknown_step_name_does_not_crash(self):
        job = create_job("full")
        try:
            update_job(job.scan_id, step_name="Nicht vorhanden", step_status="done")
        except Exception as e:
            self.fail(f"update_job hat Exception geworfen: {e}")

    def test_unknown_scan_id_does_not_crash(self):
        try:
            update_job("nonexistent", status="running")
        except Exception as e:
            self.fail(f"update_job hat Exception geworfen: {e}")

    def test_none_values_do_not_overwrite(self):
        job = create_job("security_only")
        update_job(job.scan_id, status="running")
        update_job(job.scan_id, percent=50)  # status should remain "running"
        self.assertEqual(get_job(job.scan_id).status, "running")


class TestToDict(unittest.TestCase):
    def setUp(self):
        clear_jobs()

    def test_to_dict_has_required_keys(self):
        job = create_job("security_only")
        d = job.to_dict()
        for key in ("scan_id", "scan_type", "status", "current_step",
                    "percent", "message", "started_at", "finished_at",
                    "result_scan_id", "error", "steps"):
            self.assertIn(key, d, f"Key '{key}' fehlt in to_dict()")

    def test_steps_are_dicts(self):
        job = create_job("full")
        d = job.to_dict()
        for step in d["steps"]:
            self.assertIn("name", step)
            self.assertIn("status", step)

    def test_step_count_matches_scan_type(self):
        job_sec = create_job("security_only")
        job_full = create_job("full")
        self.assertEqual(len(job_sec.to_dict()["steps"]), len(STEPS_SECURITY_ONLY))
        self.assertEqual(len(job_full.to_dict()["steps"]), len(STEPS_FULL))


class TestListJobs(unittest.TestCase):
    def setUp(self):
        clear_jobs()

    def test_empty_list_when_no_jobs(self):
        self.assertEqual(list_jobs(), [])

    def test_returns_all_jobs(self):
        for _ in range(3):
            create_job("security_only")
        self.assertEqual(len(list_jobs()), 3)

    def test_newest_first(self):
        job1 = create_job("security_only")
        time.sleep(0.01)
        job2 = create_job("full")
        jobs = list_jobs()
        self.assertEqual(jobs[0].scan_id, job2.scan_id)
        self.assertEqual(jobs[1].scan_id, job1.scan_id)


class TestStepConstants(unittest.TestCase):
    def test_security_only_has_at_least_3_steps(self):
        self.assertGreaterEqual(len(STEPS_SECURITY_ONLY), 3)

    def test_full_has_more_steps_than_security_only(self):
        self.assertGreater(len(STEPS_FULL), len(STEPS_SECURITY_ONLY))

    def test_all_steps_are_strings(self):
        for step in STEPS_SECURITY_ONLY + STEPS_FULL:
            self.assertIsInstance(step, str)
            self.assertTrue(len(step) > 0)


if __name__ == "__main__":
    unittest.main()
