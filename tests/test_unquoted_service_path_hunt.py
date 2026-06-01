"""Tests für H6 — UnquotedServicePathHunt.

Ausfuehren: python -m unittest tests/test_unquoted_service_path_hunt.py -v

Prüft ob ein Windows-Dienst einen PathName mit Leerzeichen hat,
der nicht in Anführungszeichen steht (Unquoted Service Path).

Testfälle:
  1.  Unquoted Program Files-Pfad mit Leerzeichen → Finding
  2.  Unquoted Vendor-App-Pfad mit Leerzeichen → Finding
  3.  Unquoted Pfad mit Leerzeichen + Argumente → Finding
  4.  Gequoteter Pfad mit Leerzeichen → kein Finding
  5.  System32-Pfad mit Argumenten (kein Leerzeichen im Pfadteil) → kein Finding
  6.  Pfad ohne Leerzeichen → kein Finding
  7.  Leerer Pfad → kein Finding
  8.  Falscher artifact_type → wird ignoriert
  9.  Keine Artefakte → leere Liste
 10.  Dedup: gleicher Name → ein Finding
 11.  Mehrere verschiedene Dienste → mehrere Findings
 12.  Finding: korrekte Metadaten (rule_id, severity, confidence, category)
 13.  Finding: keine verbotenen Wörter
 14.  Evidence: mindestens 2 Objekte
 15.  Evidence: enthält Service-Namen
 16.  Evidence: enthält BinaryPath
 17.  Evidence: source = 'security_check', check_id = 'windows_service'
 18.  Finding-Titel enthält Service-Namen
 19.  End-to-End via Adapter
 20.  build_default_hunt_engine() enthält UnquotedServicePathHunt
 21.  _has_unquoted_space_in_path: direkte Unit-Tests der Kernfunktion
"""

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from collectors.base_collector import CollectedArtifact
from findings import Finding
from hunting.artifact_adapters import security_results_to_artifacts

# ─────────────────────────────────────────────────────────────
# Fixtures
# ─────────────────────────────────────────────────────────────

_TS = "2026-05-28T15:00:00"


def _windows_service_artifact(
    name:       str = "UnquotedSvc",
    path:       str = r"C:\Program Files\Vendor App\service.exe",
    start_mode: str = "Auto",
    start_name: str = "LocalSystem",
    reason:     str = "",
) -> CollectedArtifact:
    """windows_service-Artefakt für H6-Tests."""
    return CollectedArtifact(
        source        = "security_check",
        artifact_type = "windows_service",
        name          = name,
        value         = path,
        raw_ref       = json.dumps({
            "start_mode": start_mode,
            "start_name": start_name,
            "reason":     reason,
        }),
        timestamp     = _TS,
    )


def _services_warning(detail_lines: list[str]) -> list[dict]:
    return [{
        "id":     "windows_services",
        "title":  "Windows-Dienste",
        "status": "warning",
        "summary": f"{len(detail_lines)} pruefwuerdige(r) Dienst(e) gefunden.",
        "details": detail_lines,
        "recommendation": "Bitte prüfen.",
    }]


def _service_detail(
    name:       str = "UnquotedSvc",
    path:       str = r"C:\Program Files\Vendor App\service.exe",
    start_mode: str = "Auto",
    start_name: str = "LocalSystem",
    reason:     str = "Nutzerpfad",
) -> str:
    return f"⚠ {name}  |  {path}  [{start_mode}|{start_name}]  ({reason})"


def _run_via_adapter(security_results: list[dict]) -> list[Finding]:
    """Adapter + Hunt Pipeline."""
    from hunting.unquoted_service_path_hunt import UnquotedServicePathHunt
    artifacts = security_results_to_artifacts(security_results)
    return UnquotedServicePathHunt().hunt(artifacts)


# ═══════════════════════════════════════════════════════════
# Tests 1–3: Trigger-Fälle — Finding erwartet
# ═══════════════════════════════════════════════════════════

class TestUnquotedServicePathHuntTriggers(unittest.TestCase):

    def test_unquoted_program_files_path_with_spaces_creates_finding(self):
        """Test 1: Unquoted 'C:\\Program Files\\...' → Finding."""
        from hunting.unquoted_service_path_hunt import UnquotedServicePathHunt
        art = _windows_service_artifact(
            name="UnquotedPFSvc",
            path=r"C:\Program Files\Vendor App\service.exe",
        )
        findings = UnquotedServicePathHunt().hunt([art])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "hunt_unquoted_service_path")

    def test_unquoted_nested_space_in_directory_creates_finding(self):
        """Test 2: Leerzeichen im Verzeichnisnamen ohne Quotes → Finding."""
        from hunting.unquoted_service_path_hunt import UnquotedServicePathHunt
        art = _windows_service_artifact(
            name="SpaceDirSvc",
            path=r"C:\My Services\backend.exe",
        )
        findings = UnquotedServicePathHunt().hunt([art])
        self.assertEqual(len(findings), 1)

    def test_unquoted_path_with_arguments_creates_finding(self):
        """Test 3: Unquoted Pfad mit Leerzeichen + CLI-Argumente → Finding."""
        from hunting.unquoted_service_path_hunt import UnquotedServicePathHunt
        art = _windows_service_artifact(
            name="ArgSvc",
            path=r"C:\Program Files\Vendor\My Service\svc.exe --mode production",
        )
        findings = UnquotedServicePathHunt().hunt([art])
        self.assertEqual(len(findings), 1)


# ═══════════════════════════════════════════════════════════
# Tests 4–9: Kein Finding erwartet
# ═══════════════════════════════════════════════════════════

class TestUnquotedServicePathHuntNoTrigger(unittest.TestCase):

    def test_quoted_path_with_spaces_creates_no_finding(self):
        """Test 4: Korrekt gequoteter Pfad mit Leerzeichen → kein Finding."""
        from hunting.unquoted_service_path_hunt import UnquotedServicePathHunt
        art = _windows_service_artifact(
            name="QuotedSvc",
            path=r'"C:\Program Files\Vendor App\service.exe" --run',
        )
        findings = UnquotedServicePathHunt().hunt([art])
        self.assertEqual(findings, [])

    def test_system32_with_arguments_creates_no_finding(self):
        """Test 5: System32-Pfad ohne Leerzeichen (nur Argumente) → kein Finding."""
        from hunting.unquoted_service_path_hunt import UnquotedServicePathHunt
        art = _windows_service_artifact(
            name="Svchost",
            path=r"C:\Windows\System32\svchost.exe -k netsvcs",
        )
        findings = UnquotedServicePathHunt().hunt([art])
        self.assertEqual(findings, [])

    def test_path_without_spaces_creates_no_finding(self):
        """Test 6: Pfad komplett ohne Leerzeichen → kein Finding."""
        from hunting.unquoted_service_path_hunt import UnquotedServicePathHunt
        art = _windows_service_artifact(
            name="NoSpaceSvc",
            path=r"C:\Tools\BackendService\svc.exe",
        )
        findings = UnquotedServicePathHunt().hunt([art])
        self.assertEqual(findings, [])

    def test_empty_path_creates_no_finding(self):
        """Test 7: Leerer Pfad → kein Finding."""
        from hunting.unquoted_service_path_hunt import UnquotedServicePathHunt
        art = _windows_service_artifact(name="EmptySvc", path="")
        findings = UnquotedServicePathHunt().hunt([art])
        self.assertEqual(findings, [])

    def test_wrong_artifact_type_is_ignored(self):
        """Test 8: Falscher artifact_type → wird ignoriert."""
        from hunting.unquoted_service_path_hunt import UnquotedServicePathHunt
        art = CollectedArtifact(
            source="security_check",
            artifact_type="scheduled_task",
            name="SomeTask",
            value=r"C:\Program Files\Vendor\task.exe",
            raw_ref=None,
            timestamp=_TS,
        )
        findings = UnquotedServicePathHunt().hunt([art])
        self.assertEqual(findings, [])

    def test_no_artifacts_returns_empty(self):
        """Test 9: Keine Artefakte → leere Liste."""
        from hunting.unquoted_service_path_hunt import UnquotedServicePathHunt
        findings = UnquotedServicePathHunt().hunt([])
        self.assertEqual(findings, [])


# ═══════════════════════════════════════════════════════════
# Tests 10–11: Dedup und Mehrfach-Findings
# ═══════════════════════════════════════════════════════════

class TestUnquotedServicePathHuntDedup(unittest.TestCase):

    def test_duplicate_name_produces_one_finding(self):
        """Test 10: Gleicher Service-Name → ein Finding (case-insensitive)."""
        from hunting.unquoted_service_path_hunt import UnquotedServicePathHunt
        art1 = _windows_service_artifact("VendorSvc", r"C:\My App\svc.exe")
        art2 = _windows_service_artifact("vendorsvc", r"C:\Program Files\Another App\svc.exe")
        findings = UnquotedServicePathHunt().hunt([art1, art2])
        self.assertEqual(len(findings), 1)

    def test_multiple_different_services_produce_multiple_findings(self):
        """Test 11: Drei verschiedene Dienste mit Leerzeichen → drei Findings."""
        from hunting.unquoted_service_path_hunt import UnquotedServicePathHunt
        arts = [
            _windows_service_artifact("Svc1", r"C:\Program Files\App One\svc.exe"),
            _windows_service_artifact("Svc2", r"C:\My Services\backend.exe"),
            _windows_service_artifact("Svc3", r"C:\Program Files (x86)\Old App\service.exe"),
        ]
        findings = UnquotedServicePathHunt().hunt(arts)
        self.assertEqual(len(findings), 3)


# ═══════════════════════════════════════════════════════════
# Tests 12–18: Finding- und Evidence-Qualität
# ═══════════════════════════════════════════════════════════

class TestUnquotedServicePathHuntFindingQuality(unittest.TestCase):

    def test_finding_has_correct_metadata(self):
        """Test 12: rule_id, severity, confidence, category korrekt."""
        from hunting.unquoted_service_path_hunt import UnquotedServicePathHunt
        art = _windows_service_artifact()
        finding = UnquotedServicePathHunt().hunt([art])[0]
        self.assertEqual(finding.rule_id,    "hunt_unquoted_service_path")
        self.assertEqual(finding.severity,   "warning")
        self.assertEqual(finding.confidence, "medium")
        self.assertEqual(finding.category,   "persistence")
        self.assertIsInstance(finding, Finding)

    def test_finding_no_forbidden_words(self):
        """Test 13: Finding enthält keine verbotenen Wörter."""
        from hunting.unquoted_service_path_hunt import UnquotedServicePathHunt
        art = _windows_service_artifact()
        finding = UnquotedServicePathHunt().hunt([art])[0]
        full_text = (
            finding.title + " " + finding.summary + " " + finding.recommendation
        ).lower()
        for word in ("malware", "infiziert", "gehackt", "kompromittiert", "virus"):
            with self.subTest(word=word):
                self.assertNotIn(word, full_text)

    def test_finding_has_at_least_two_evidence_objects(self):
        """Test 14: Finding enthält mindestens 2 Evidence-Objekte."""
        from hunting.unquoted_service_path_hunt import UnquotedServicePathHunt
        art = _windows_service_artifact()
        finding = UnquotedServicePathHunt().hunt([art])[0]
        self.assertGreaterEqual(len(finding.evidence), 2)

    def test_evidence_contains_service_name(self):
        """Test 15: Evidence enthält den Service-Namen."""
        from hunting.unquoted_service_path_hunt import UnquotedServicePathHunt
        art = _windows_service_artifact(name="TargetService")
        finding = UnquotedServicePathHunt().hunt([art])[0]
        all_values = " ".join(e.value for e in finding.evidence)
        self.assertIn("TargetService", all_values)

    def test_evidence_contains_binary_path(self):
        """Test 16: Evidence enthält den BinaryPath."""
        from hunting.unquoted_service_path_hunt import UnquotedServicePathHunt
        path = r"C:\Program Files\Vendor App\service.exe"
        art = _windows_service_artifact(path=path)
        finding = UnquotedServicePathHunt().hunt([art])[0]
        path_ev = next(
            (e for e in finding.evidence if "service.exe" in e.value),
            None,
        )
        self.assertIsNotNone(path_ev, "Kein Evidence-Objekt mit BinaryPath gefunden")
        self.assertIn("service.exe", path_ev.value)

    def test_evidence_source_and_check_id(self):
        """Test 17: Evidence.source + check_id korrekt."""
        from hunting.unquoted_service_path_hunt import UnquotedServicePathHunt
        art = _windows_service_artifact()
        finding = UnquotedServicePathHunt().hunt([art])[0]
        ev = finding.evidence[0]
        self.assertEqual(ev.source,   "security_check")
        self.assertEqual(ev.check_id, "windows_service")

    def test_finding_title_contains_service_name(self):
        """Test 18: Finding.title enthält den Service-Namen."""
        from hunting.unquoted_service_path_hunt import UnquotedServicePathHunt
        art = _windows_service_artifact(name="TargetUnquotedSvc")
        finding = UnquotedServicePathHunt().hunt([art])[0]
        self.assertIn("TargetUnquotedSvc", finding.title)


# ═══════════════════════════════════════════════════════════
# Test 21: _has_unquoted_space_in_path Unit-Tests
# ═══════════════════════════════════════════════════════════

class TestHasUnquotedSpaceInPath(unittest.TestCase):
    """Direkte Unit-Tests der Kernfunktion."""

    def _check(self, path: str) -> bool:
        from hunting.unquoted_service_path_hunt import _has_unquoted_space_in_path
        return _has_unquoted_space_in_path(path)

    def test_program_files_unquoted_is_suspicious(self):
        self.assertTrue(self._check(r"C:\Program Files\App\svc.exe"))

    def test_program_files_quoted_is_safe(self):
        self.assertFalse(self._check(r'"C:\Program Files\App\svc.exe"'))

    def test_system32_with_args_is_safe(self):
        self.assertFalse(self._check(r"C:\Windows\System32\svchost.exe -k netsvcs"))

    def test_no_space_path_is_safe(self):
        self.assertFalse(self._check(r"C:\Tools\BackendSvc\svc.exe"))

    def test_empty_string_is_safe(self):
        self.assertFalse(self._check(""))

    def test_whitespace_only_is_safe(self):
        self.assertFalse(self._check("   "))

    def test_quoted_with_args_is_safe(self):
        self.assertFalse(self._check(r'"C:\Program Files\App\svc.exe" --run'))

    def test_program_files_x86_unquoted_is_suspicious(self):
        self.assertTrue(self._check(r"C:\Program Files (x86)\OldApp\svc.exe"))

    def test_space_in_directory_name_unquoted_is_suspicious(self):
        self.assertTrue(self._check(r"C:\My Services\backend.exe"))


# ═══════════════════════════════════════════════════════════
# Tests 19–20: Integration und Engine-Registrierung
# ═══════════════════════════════════════════════════════════

class TestUnquotedServicePathHuntIntegration(unittest.TestCase):

    def test_end_to_end_via_adapter(self):
        """Test 19: security_results → Adapter → Hunt → Finding."""
        detail = _service_detail(
            "UnquotedVendorSvc",
            r"C:\Program Files\Vendor App\service.exe",
            reason="Nutzerpfad",
        )
        findings = _run_via_adapter(_services_warning([detail]))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "hunt_unquoted_service_path")

    def test_end_to_end_quoted_path_no_finding(self):
        """End-to-End: gequoteter Pfad via Adapter → kein Finding."""
        detail = _service_detail(
            "QuotedVendorSvc",
            r'"C:\Program Files\Vendor App\service.exe"',
            reason="Nutzerpfad",
        )
        findings = _run_via_adapter(_services_warning([detail]))
        self.assertEqual(findings, [])

    def test_default_engine_contains_unquoted_service_path_hunt(self):
        """Test 20: build_default_hunt_engine() enthält UnquotedServicePathHunt."""
        from hunting.default_engine import build_default_hunt_engine
        from hunting.unquoted_service_path_hunt import UnquotedServicePathHunt
        engine = build_default_hunt_engine()
        hunt_types = {type(h) for h in engine._hunts}
        self.assertIn(UnquotedServicePathHunt, hunt_types)


if __name__ == "__main__":
    unittest.main()
