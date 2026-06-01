"""Tests für S2 — ScheduledTaskHunt + Artifact Adapter für Scheduled Tasks.

Ausfuehren: python -m unittest tests/test_scheduled_task_hunt.py -v

Testfälle:
 1. AppData Execute erzeugt Finding
 2. Temp Pfad erzeugt Finding
 3. Downloads Pfad erzeugt Finding
 4. Desktop Pfad erzeugt Finding
 5. powershell.exe erzeugt Finding
 6. cmd.exe erzeugt Finding
 7. wscript.exe erzeugt Finding
 8. mshta.exe erzeugt Finding
 9. Fehlender Author erzeugt Finding
10. Microsoft + System32 — kein Finding
11. Disabled harmloser Task — kein Finding
12. unknown/failed Check — kein Finding
13. Leere Details — kein Finding
14. Doppelter TaskName → nur ein Finding (Dedup)
15. Mehrere verschiedene Tasks → mehrere Findings
16. Evidence enthält TaskName, TaskPath, Execute
17. Finding enthält keine verbotenen Wörter
18. Finding hat korrekte Felder (severity, confidence, category, rule_id)
19. Hunt gibt [] bei keinen scheduled_task Artefakten zurück
20. Adapter erzeugt kein Artefakt für ✓-Zeilen (ok-Status)
21. Default Hunt Engine enthält ScheduledTaskHunt
22. End-to-End: security_results → run_default_hunts_safe → Finding
"""

import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent.parent))

from collectors.base_collector import CollectedArtifact
from findings import Finding
from hunting.artifact_adapters import security_results_to_artifacts

# ─────────────────────────────────────────────────────────────
# Fixtures
# ─────────────────────────────────────────────────────────────

_TS = "2026-05-27T12:00:00"


def _task_artifact(
    name: str = "SomeTask",
    value: str = "C:\\Users\\Admin\\AppData\\Roaming\\evil.exe",
    raw_ref: str | None = "\\CustomTasks\\",
) -> CollectedArtifact:
    """Fertiges scheduled_task-Artefakt — wie vom Adapter erzeugt."""
    return CollectedArtifact(
        source="security_check",
        artifact_type="scheduled_task",
        name=name,
        value=value,
        raw_ref=raw_ref,
        timestamp=_TS,
    )


def _detail_line(
    task_name: str,
    execute: str,
    task_path: str = "\\CustomTasks\\",
    reason: str = "prüfwürdig",
) -> str:
    """Detail-Zeile im exakten Format von check_scheduled_tasks() warning."""
    return f"⚠ {task_name}  |  {execute}  [{task_path}]  ({reason})"


def _security_results_warning(detail_lines: list) -> list:
    """security_results mit status=warning und übergebenen Detail-Zeilen."""
    return [{
        "id": "scheduled_tasks",
        "title": "Geplante Aufgaben",
        "status": "warning",
        "summary": f"{len(detail_lines)} prüfwürdige Task(s) gefunden.",
        "details": detail_lines,
        "recommendation": "Bitte prüfen.",
    }]


def _run_via_adapter(security_results: list) -> list:
    """Adapter + Hunt Pipeline — simuliert den vollen Engine-Pfad."""
    from hunting.scheduled_task_hunt import ScheduledTaskHunt
    artifacts = security_results_to_artifacts(security_results)
    return ScheduledTaskHunt().hunt(artifacts)


# Patch für EventLog-Collector — kein echter PS-Aufruf in Tests
_PATCH_EVENTLOG = patch(
    "hunting.default_engine._collect_eventlog_artifacts_safe", return_value=[]
)


# ═══════════════════════════════════════════════════════════
# Tests 1–9: Trigger-Fälle — Finding erwartet
# ═══════════════════════════════════════════════════════════

class TestScheduledTaskHuntTriggers(unittest.TestCase):

    def test_appdata_execute_creates_finding(self):
        """Test 1: Execute in AppData → Finding."""
        detail = _detail_line(
            "AppDataTask",
            "C:\\Users\\Admin\\AppData\\Roaming\\updater.exe",
            reason="Nutzerpfad",
        )
        findings = _run_via_adapter(_security_results_warning([detail]))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "hunt_suspicious_scheduled_task")

    def test_temp_path_creates_finding(self):
        """Test 2: Execute in Temp → Finding."""
        detail = _detail_line(
            "TempTask",
            "C:\\Windows\\Temp\\dropper.exe",
            reason="Nutzerpfad",
        )
        findings = _run_via_adapter(_security_results_warning([detail]))
        self.assertEqual(len(findings), 1)

    def test_downloads_path_creates_finding(self):
        """Test 3: Execute in Downloads → Finding."""
        detail = _detail_line(
            "DownloadsTask",
            "C:\\Users\\Admin\\Downloads\\setup.exe",
            reason="Nutzerpfad",
        )
        findings = _run_via_adapter(_security_results_warning([detail]))
        self.assertEqual(len(findings), 1)

    def test_desktop_path_creates_finding(self):
        """Test 4: Execute auf Desktop → Finding."""
        detail = _detail_line(
            "DesktopTask",
            "C:\\Users\\Admin\\Desktop\\tool.exe",
            reason="Nutzerpfad",
        )
        findings = _run_via_adapter(_security_results_warning([detail]))
        self.assertEqual(len(findings), 1)

    def test_powershell_creates_finding(self):
        """Test 5: Execute = powershell.exe → Finding."""
        detail = _detail_line(
            "PsTask",
            "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            task_path="\\SomeVendor\\",
            reason="Interpreter: powershell.exe",
        )
        findings = _run_via_adapter(_security_results_warning([detail]))
        self.assertEqual(len(findings), 1)

    def test_cmd_creates_finding(self):
        """Test 6: Execute = cmd.exe → Finding."""
        detail = _detail_line(
            "CmdTask",
            "C:\\Windows\\System32\\cmd.exe",
            task_path="\\SomeVendor\\",
            reason="Interpreter: cmd.exe",
        )
        findings = _run_via_adapter(_security_results_warning([detail]))
        self.assertEqual(len(findings), 1)

    def test_wscript_creates_finding(self):
        """Test 7: wscript.exe → Finding."""
        detail = _detail_line(
            "WscriptTask",
            "C:\\Windows\\System32\\wscript.exe",
            task_path="\\SomeVendor\\",
            reason="Interpreter: wscript.exe",
        )
        findings = _run_via_adapter(_security_results_warning([detail]))
        self.assertEqual(len(findings), 1)

    def test_mshta_creates_finding(self):
        """Test 8: mshta.exe → Finding."""
        detail = _detail_line(
            "MshtaTask",
            "C:\\Windows\\System32\\mshta.exe",
            task_path="\\SomeVendor\\",
            reason="Interpreter: mshta.exe",
        )
        findings = _run_via_adapter(_security_results_warning([detail]))
        self.assertEqual(len(findings), 1)

    def test_missing_author_creates_finding(self):
        """Test 9: Kein Author (nicht-PF-Pfad) → Finding.

        S2-FP: Tasks aus \\Program Files\\ ohne Author sind kein Finding mehr.
        Hier wird ein neutraler Nicht-Program-Files-Pfad verwendet.
        """
        detail = _detail_line(
            "NoAuthorTask",
            "C:\\SomeApp\\vendor\\tool.exe",
            task_path="\\SomeVendor\\",
            reason="kein Author",
        )
        findings = _run_via_adapter(_security_results_warning([detail]))
        self.assertEqual(len(findings), 1)


# ═══════════════════════════════════════════════════════════
# Tests 10–13: Kein Finding erwartet
# ═══════════════════════════════════════════════════════════

class TestScheduledTaskHuntNoTrigger(unittest.TestCase):

    def test_standard_microsoft_task_no_finding(self):
        """Test 10: ok-Status (Microsoft-Standardtask) → kein Finding.
        ok-Details enthalten nur ✓-Zeilen — kein Artefakt → kein Finding."""
        security_results = [{
            "id": "scheduled_tasks",
            "title": "Geplante Aufgaben",
            "status": "ok",
            "summary": "5 geplante Task(s) geprüft — keine prüfwürdigen Einträge.",
            "details": [
                "✓ UpdateOrchestrator  [\\Microsoft\\Windows\\UpdateOrchestrator\\]",
                "✓ AppTrigger          [\\Microsoft\\Windows\\ApplicationData\\]",
            ],
            "recommendation": "Keine Aktion erforderlich.",
        }]
        findings = _run_via_adapter(security_results)
        self.assertEqual(findings, [])

    def test_disabled_harmless_task_no_finding(self):
        """Test 11: Disabled + harmloser Pfad erscheint nicht als ⚠ → kein Finding."""
        # Harmloser disabled Task → _is_suspicious_task() = False → ok → ✓-Zeile
        security_results = [{
            "id": "scheduled_tasks",
            "title": "Geplante Aufgaben",
            "status": "ok",
            "summary": "2 geplante Task(s) geprüft — keine prüfwürdigen Einträge.",
            "details": ["✓ DisabledCleanTask  [\\SomeVendor\\]"],
            "recommendation": "Keine Aktion erforderlich.",
        }]
        findings = _run_via_adapter(security_results)
        self.assertEqual(findings, [])

    def test_unknown_check_no_finding(self):
        """Test 12: unknown Status → kein Finding."""
        security_results = [{
            "id": "scheduled_tasks",
            "title": "Geplante Aufgaben",
            "status": "unknown",
            "summary": "Geplante Tasks konnten nicht ausgelesen werden.",
            "details": [],
            "recommendation": "",
        }]
        findings = _run_via_adapter(security_results)
        self.assertEqual(findings, [])

    def test_empty_details_no_finding(self):
        """Test 13: warning mit leeren Details → kein Finding."""
        security_results = [{
            "id": "scheduled_tasks",
            "title": "Geplante Aufgaben",
            "status": "warning",
            "summary": "1 prüfwürdige Task(s) gefunden.",
            "details": [],
            "recommendation": "Prüfen.",
        }]
        findings = _run_via_adapter(security_results)
        self.assertEqual(findings, [])

    def test_hunt_returns_empty_without_task_artifacts(self):
        """Test 19: Keine scheduled_task-Artefakte → leere Findings-Liste."""
        from hunting.scheduled_task_hunt import ScheduledTaskHunt
        other_artifact = CollectedArtifact(
            source="security_check",
            artifact_type="autostart",  # ← nicht scheduled_task
            name="SomeEntry", value="ok: sauber",
            raw_ref=None, timestamp=_TS,
        )
        findings = ScheduledTaskHunt().hunt([other_artifact])
        self.assertEqual(findings, [])

    def test_adapter_ignores_check_mark_lines(self):
        """Test 20: ✓-Zeilen (ok-Status) erzeugen kein scheduled_task-Artefakt."""
        security_results = [{
            "id": "scheduled_tasks",
            "title": "Geplante Aufgaben",
            "status": "ok",
            "summary": "1 Task geprüft.",
            "details": ["✓ CleanTask  [\\Vendor\\]"],
            "recommendation": "ok",
        }]
        artifacts = security_results_to_artifacts(security_results)
        task_artifacts = [
            a for a in artifacts if a.artifact_type == "scheduled_task"
        ]
        self.assertEqual(task_artifacts, [])


# ═══════════════════════════════════════════════════════════
# Tests 14–18: Qualität der Findings
# ═══════════════════════════════════════════════════════════

class TestScheduledTaskHuntFindingQuality(unittest.TestCase):

    def test_duplicate_task_name_deduplicated(self):
        """Test 14: Gleicher TaskName (case-insensitive) → nur ein Finding."""
        from hunting.scheduled_task_hunt import ScheduledTaskHunt
        art1 = _task_artifact(name="DupTask",  value="C:\\AppData\\evil.exe")
        art2 = _task_artifact(name="duptask",  value="C:\\Temp\\other.exe")
        findings = ScheduledTaskHunt().hunt([art1, art2])
        self.assertEqual(len(findings), 1)

    def test_multiple_different_tasks_create_multiple_findings(self):
        """Test 15: Drei verschiedene Tasks → drei Findings."""
        from hunting.scheduled_task_hunt import ScheduledTaskHunt
        arts = [
            _task_artifact("Task1", "C:\\AppData\\a.exe"),
            _task_artifact("Task2", "C:\\Temp\\b.exe"),
            _task_artifact("Task3", "C:\\Downloads\\c.exe"),
        ]
        findings = ScheduledTaskHunt().hunt(arts)
        self.assertEqual(len(findings), 3)

    def test_evidence_title_is_task_name(self):
        """Test 16a: Evidence 'Geplante Aufgabe' enthält den TaskName im Value.

        S3: evidence[0].title ist jetzt 'Geplante Aufgabe', nicht mehr der TaskName direkt.
        Der TaskName steht im Value des ersten Evidence-Objekts.
        """
        from hunting.scheduled_task_hunt import ScheduledTaskHunt
        art = _task_artifact(name="MyEvilTask", value="C:\\AppData\\evil.exe",
                             raw_ref="\\MyVendor\\")
        finding = ScheduledTaskHunt().hunt([art])[0]
        task_ev = next(
            (e for e in finding.evidence if e.title == "Geplante Aufgabe"), None
        )
        self.assertIsNotNone(task_ev, "Evidence 'Geplante Aufgabe' fehlt")
        self.assertIn("MyEvilTask", task_ev.value)

    def test_evidence_value_contains_execute_path(self):
        """Test 16b: Evidence 'Befehl (Execute)' enthält den Execute-Pfad im Value.

        S3: Execute-Pfad steht im Value des 'Befehl (Execute)'-Evidence-Objekts.
        """
        from hunting.scheduled_task_hunt import ScheduledTaskHunt
        art = _task_artifact(name="MyTask",
                             value="C:\\AppData\\Roaming\\tool.exe")
        finding = ScheduledTaskHunt().hunt([art])[0]
        exec_ev = next(
            (e for e in finding.evidence if e.title == "Befehl (Execute)"), None
        )
        self.assertIsNotNone(exec_ev, "Evidence 'Befehl (Execute)' fehlt")
        self.assertIn("AppData", exec_ev.value)

    def test_evidence_raw_ref_is_task_path(self):
        """Test 16c: Evidence 'Task-Pfad' hat TaskPath im Value und raw_ref.

        S3: TaskPath ist im 'Task-Pfad'-Evidence-Objekt — nicht mehr in evidence[0].raw_ref.
        """
        from hunting.scheduled_task_hunt import ScheduledTaskHunt
        art = _task_artifact(name="MyTask", value="C:\\AppData\\a.exe",
                             raw_ref="\\MyVendor\\")
        finding = ScheduledTaskHunt().hunt([art])[0]
        path_ev = next(
            (e for e in finding.evidence if e.title == "Task-Pfad"), None
        )
        self.assertIsNotNone(path_ev, "Evidence 'Task-Pfad' fehlt")
        self.assertEqual(path_ev.raw_ref, "\\MyVendor\\")

    def test_finding_no_forbidden_words(self):
        """Test 17: Finding enthält keine verbotenen Wörter."""
        from hunting.scheduled_task_hunt import ScheduledTaskHunt
        art = _task_artifact(name="Task1", value="C:\\AppData\\evil.exe")
        finding = ScheduledTaskHunt().hunt([art])[0]
        full_text = (
            finding.title + " " + finding.summary + " " + finding.recommendation
        ).lower()
        for word in ("malware", "infiziert", "gehackt", "kompromittiert", "virus"):
            with self.subTest(word=word):
                self.assertNotIn(word, full_text)

    def test_finding_has_correct_metadata(self):
        """Test 18: severity=warning, confidence=medium, category=persistence."""
        from hunting.scheduled_task_hunt import ScheduledTaskHunt
        art = _task_artifact()
        finding = ScheduledTaskHunt().hunt([art])[0]
        self.assertEqual(finding.severity, "warning")
        self.assertEqual(finding.confidence, "medium")
        self.assertEqual(finding.category, "persistence")
        self.assertEqual(finding.rule_id, "hunt_suspicious_scheduled_task")
        self.assertIsInstance(finding, Finding)

    def test_evidence_source_is_security_check(self):
        """Evidence.source = 'security_check', check_id = 'scheduled_task'."""
        from hunting.scheduled_task_hunt import ScheduledTaskHunt
        art = _task_artifact()
        finding = ScheduledTaskHunt().hunt([art])[0]
        ev = finding.evidence[0]
        self.assertEqual(ev.source, "security_check")
        self.assertEqual(ev.check_id, "scheduled_task")


# ═══════════════════════════════════════════════════════════
# Tests 21–22: Default Hunt Engine Integration
# ═══════════════════════════════════════════════════════════

class TestScheduledTaskHuntEngineRegistration(unittest.TestCase):

    def test_default_engine_contains_scheduled_task_hunt(self):
        """Test 21: build_default_hunt_engine() enthält ScheduledTaskHunt."""
        from hunting.default_engine import build_default_hunt_engine
        from hunting.scheduled_task_hunt import ScheduledTaskHunt
        engine = build_default_hunt_engine()
        hunt_types = {type(h) for h in engine._hunts}
        self.assertIn(ScheduledTaskHunt, hunt_types)

    @_PATCH_EVENTLOG
    def test_end_to_end_finding_via_run_default_hunts_safe(self, _):
        """Test 22: security_results → run_default_hunts_safe → Finding."""
        from hunting.default_engine import run_default_hunts_safe
        detail = _detail_line(
            "BackdoorTask",
            "C:\\Users\\Admin\\AppData\\Local\\Temp\\svc.exe",
            reason="Nutzerpfad",
        )
        security_results = _security_results_warning([detail])
        findings = run_default_hunts_safe(security_results, [], [])
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("hunt_suspicious_scheduled_task", rule_ids)

    @_PATCH_EVENTLOG
    def test_end_to_end_finding_has_task_name_in_title(self, _):
        """Test 22b: Finding.title enthält den TaskName."""
        from hunting.default_engine import run_default_hunts_safe
        detail = _detail_line(
            "SuspiciousUpdater",
            "C:\\Users\\Admin\\AppData\\Roaming\\update.exe",
            reason="Nutzerpfad",
        )
        findings = run_default_hunts_safe(
            _security_results_warning([detail]), [], []
        )
        st_findings = [f for f in findings
                       if f.rule_id == "hunt_suspicious_scheduled_task"]
        self.assertEqual(len(st_findings), 1)
        self.assertIn("SuspiciousUpdater", st_findings[0].title)


# ═══════════════════════════════════════════════════════════
# S3 Tests: Strukturierte Evidence (Multi-Evidence pro Finding)
# ═══════════════════════════════════════════════════════════

class TestScheduledTaskHuntStructuredEvidence(unittest.TestCase):
    """S3: Jedes Finding enthält strukturierte Evidence-Objekte statt einer kombinierten Zeile.

    Jedes Finding soll mindestens 3 Evidence-Objekte enthalten:
      - 'Geplante Aufgabe' → TaskName im Value
      - 'Befehl (Execute)' → Execute-Pfad im Value
      - 'Verdachtsgrund'   → Reason-String im Value (sofern bekannt)
      - 'Task-Pfad'        → TaskPath im Value (sofern bekannt)

    Das raw_ref des Artefakts enthält nach S3 ein JSON-Dict mit den Rohdaten:
      {"task_path": "...", "reason": "..."}
    """

    def _art_with_reason(
        self,
        task_name: str = "SuspTask",
        execute: str = "C:\\AppData\\Roaming\\evil.exe",
        task_path: str = "\\MyVendor\\",
        reason: str = "Nutzerpfad",
    ) -> CollectedArtifact:
        """Artefakt mit JSON-kodiertem raw_ref — wie vom S3-Adapter erzeugt."""
        return CollectedArtifact(
            source="security_check",
            artifact_type="scheduled_task",
            name=task_name,
            value=execute,
            raw_ref=json.dumps({"task_path": task_path, "reason": reason}),
            timestamp=_TS,
        )

    def test_finding_has_multiple_evidence_objects(self):
        """S3-1: Finding enthält mindestens 3 Evidence-Objekte."""
        from hunting.scheduled_task_hunt import ScheduledTaskHunt
        art = self._art_with_reason()
        finding = ScheduledTaskHunt().hunt([art])[0]
        self.assertGreaterEqual(len(finding.evidence), 3)

    def test_evidence_contains_task_name(self):
        """S3-2: Evidence 'Geplante Aufgabe' enthält den TaskName im Value."""
        from hunting.scheduled_task_hunt import ScheduledTaskHunt
        art = self._art_with_reason(task_name="MyEvilTask")
        finding = ScheduledTaskHunt().hunt([art])[0]
        task_ev = next(
            (e for e in finding.evidence if e.title == "Geplante Aufgabe"), None
        )
        self.assertIsNotNone(task_ev, "Evidence 'Geplante Aufgabe' fehlt")
        self.assertIn("MyEvilTask", task_ev.value)

    def test_evidence_contains_execute_path(self):
        """S3-3: Evidence 'Befehl (Execute)' enthält den Execute-Pfad im Value."""
        from hunting.scheduled_task_hunt import ScheduledTaskHunt
        art = self._art_with_reason(execute="C:\\AppData\\Roaming\\tool.exe")
        finding = ScheduledTaskHunt().hunt([art])[0]
        exec_ev = next(
            (e for e in finding.evidence if e.title == "Befehl (Execute)"), None
        )
        self.assertIsNotNone(exec_ev, "Evidence 'Befehl (Execute)' fehlt")
        self.assertIn("AppData", exec_ev.value)

    def test_evidence_contains_reason(self):
        """S3-4: Evidence 'Verdachtsgrund' enthält den Reason-String im Value."""
        from hunting.scheduled_task_hunt import ScheduledTaskHunt
        art = self._art_with_reason(reason="Interpreter: powershell.exe")
        finding = ScheduledTaskHunt().hunt([art])[0]
        reason_ev = next(
            (e for e in finding.evidence if e.title == "Verdachtsgrund"), None
        )
        self.assertIsNotNone(reason_ev, "Evidence 'Verdachtsgrund' fehlt")
        self.assertIn("powershell", reason_ev.value)

    def test_evidence_contains_task_path(self):
        """S3-5: Evidence 'Task-Pfad' enthält den TaskPath im Value."""
        from hunting.scheduled_task_hunt import ScheduledTaskHunt
        art = self._art_with_reason(task_path="\\MyVendor\\")
        finding = ScheduledTaskHunt().hunt([art])[0]
        path_ev = next(
            (e for e in finding.evidence if e.title == "Task-Pfad"), None
        )
        self.assertIsNotNone(path_ev, "Evidence 'Task-Pfad' fehlt")
        self.assertIn("\\MyVendor\\", path_ev.value)

    def test_evidence_reason_propagated_via_adapter(self):
        """S3-6: Adapter propagiert reason end-to-end — Evidence 'Verdachtsgrund' vorhanden."""
        detail = _detail_line(
            "PsTask",
            "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            task_path="\\SomeVendor\\",
            reason="Interpreter: powershell.exe",
        )
        findings = _run_via_adapter(_security_results_warning([detail]))
        self.assertEqual(len(findings), 1)
        reason_ev = next(
            (e for e in findings[0].evidence if e.title == "Verdachtsgrund"),
            None,
        )
        self.assertIsNotNone(reason_ev, "Evidence 'Verdachtsgrund' fehlt nach Adapter")
        self.assertIn("powershell", reason_ev.value)


if __name__ == "__main__":
    unittest.main()
