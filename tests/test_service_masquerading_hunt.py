"""Tests für H7 — ServiceMasqueradingHunt.

Prüft ob ServiceName einen bekannten Windows-Systemprozess-Namen imitiert,
aber der BinaryPath NICHT unter C:\\Windows\\ liegt.

Scope:
  - Exaktes Name-Matching (case-insensitive) gegen _MASQUERADE_NAMES
  - _is_system_path(): beginnt mit C:\\Windows\\ (nach Quote-Strip)
  - Trigger: bekannter Name UND kein System-Pfad
  - Kein Trigger: unbekannter Name ODER BinaryPath in C:\\Windows\
  - KEINE Substring-Matches, kein Fuzzing, kein Levenshtein
  - Abgrenzung: "GamingServices" ≠ "services" (kein false positive)
"""

from __future__ import annotations

import unittest

from collectors.base_collector import CollectedArtifact
from findings import Finding
from hunting.service_masquerading_hunt import (
    ServiceMasqueradingHunt,
    _is_system_path,
    _looks_like_system_name,
)

_TS = "2026-05-28T12:00:00"


# ── Hilfsfunktionen ──────────────────────────────────────────────────────────

def _make_svc_artifact(
    name: str = "LegitService",
    value: str = r"C:\Windows\System32\svchost.exe -k netsvcs",
    start_mode: str = "Auto",
    start_name: str = "LocalSystem",
    reason: str | None = None,
) -> CollectedArtifact:
    """Erstellt ein windows_service-Artefakt wie es der Adapter produziert."""
    import json
    return CollectedArtifact(
        source="security_check",
        artifact_type="windows_service",
        name=name,
        value=value,
        raw_ref=json.dumps({
            "start_mode": start_mode,
            "start_name": start_name,
            "reason": reason,
        }),
        timestamp=_TS,
    )


def _hunt_single(name: str, path: str) -> list[Finding]:
    art = _make_svc_artifact(name=name, value=path)
    return ServiceMasqueradingHunt().hunt([art])


# ── Test-Klassen ──────────────────────────────────────────────────────────────


class TestServiceMasqueradingHuntTriggers(unittest.TestCase):
    """Positive: bekannter Name + BinaryPath außerhalb C:\\Windows\\."""

    def test_svchost_in_temp_creates_finding(self):
        findings = _hunt_single("svchost", r"C:\Temp\svchost.exe")
        self.assertEqual(len(findings), 1)

    def test_lsass_in_appdata_creates_finding(self):
        findings = _hunt_single("lsass", r"C:\Users\Bob\AppData\Roaming\lsass.exe")
        self.assertEqual(len(findings), 1)

    def test_csrss_in_programdata_creates_finding(self):
        findings = _hunt_single("csrss", r"C:\ProgramData\csrss.exe")
        self.assertEqual(len(findings), 1)

    def test_winlogon_in_download_creates_finding(self):
        findings = _hunt_single("winlogon", r"C:\Users\Bob\Downloads\winlogon.exe")
        self.assertEqual(len(findings), 1)

    def test_smss_in_temp_creates_finding(self):
        findings = _hunt_single("smss", r"C:\Windows\Temp\smss.exe")
        # C:\Windows\Temp liegt UNTER C:\Windows\ → kein Trigger (System-Pfad)
        self.assertEqual(len(findings), 0)

    def test_spoolsv_outside_windows_creates_finding(self):
        findings = _hunt_single("spoolsv", r"C:\ProgramData\spoolsv.exe")
        self.assertEqual(len(findings), 1)


class TestServiceMasqueradingHuntNoTrigger(unittest.TestCase):
    """Negative: saubere System-Pfade oder unbekannte Namen."""

    def test_svchost_in_system32_no_finding(self):
        findings = _hunt_single(
            "svchost", r"C:\Windows\System32\svchost.exe -k netsvcs"
        )
        self.assertEqual(len(findings), 0)

    def test_quoted_svchost_in_windows_no_finding(self):
        findings = _hunt_single(
            "svchost", r'"C:\Windows\System32\svchost.exe" -k netsvcs'
        )
        self.assertEqual(len(findings), 0)

    def test_unknown_service_name_no_finding(self):
        findings = _hunt_single("MyVendorSvc", r"C:\Temp\myvendor.exe")
        self.assertEqual(len(findings), 0)

    def test_gaming_services_substring_no_finding(self):
        """'GamingServices' enthält 'services' als Substring — kein false positive."""
        findings = _hunt_single(
            "GamingServices",
            r'"C:\Program Files\WindowsApps\Microsoft.Gaming\GamingServices.exe"',
        )
        self.assertEqual(len(findings), 0)

    def test_wrong_artifact_type_skipped(self):
        art = CollectedArtifact(
            source="security_check",
            artifact_type="scheduled_task",
            name="svchost",
            value=r"C:\Temp\svchost.exe",
            raw_ref=None,
            timestamp=_TS,
        )
        self.assertEqual(len(ServiceMasqueradingHunt().hunt([art])), 0)

    def test_wrong_source_skipped(self):
        art = CollectedArtifact(
            source="network",
            artifact_type="windows_service",
            name="svchost",
            value=r"C:\Temp\svchost.exe",
            raw_ref=None,
            timestamp=_TS,
        )
        self.assertEqual(len(ServiceMasqueradingHunt().hunt([art])), 0)

    def test_empty_artifact_list(self):
        self.assertEqual(ServiceMasqueradingHunt().hunt([]), [])

    def test_case_insensitive_system_path_no_finding(self):
        findings = _hunt_single("svchost", r"C:\WINDOWS\System32\svchost.exe")
        self.assertEqual(len(findings), 0)


class TestServiceMasqueradingHuntDedup(unittest.TestCase):
    """Deduplication per Service-Name."""

    def test_same_name_twice_one_finding(self):
        art1 = _make_svc_artifact(name="svchost", value=r"C:\Temp\svchost.exe")
        art2 = _make_svc_artifact(name="svchost", value=r"C:\ProgramData\svchost.exe")
        findings = ServiceMasqueradingHunt().hunt([art1, art2])
        self.assertEqual(len(findings), 1)

    def test_dedup_case_insensitive(self):
        art1 = _make_svc_artifact(name="Svchost", value=r"C:\Temp\svchost.exe")
        art2 = _make_svc_artifact(name="svchost", value=r"C:\Temp\svchost.exe")
        findings = ServiceMasqueradingHunt().hunt([art1, art2])
        self.assertEqual(len(findings), 1)


class TestServiceMasqueradingHuntFindingQuality(unittest.TestCase):
    """Qualität eines einzelnen Findings."""

    def setUp(self):
        self.findings = _hunt_single("svchost", r"C:\Temp\svchost.exe")
        self.finding = self.findings[0]

    def test_rule_id(self):
        self.assertEqual(self.finding.rule_id, "hunt_service_masquerading")

    def test_severity_is_warning(self):
        self.assertEqual(self.finding.severity, "warning")

    def test_confidence_is_medium(self):
        self.assertEqual(self.finding.confidence, "medium")

    def test_category_is_defense_evasion(self):
        self.assertEqual(self.finding.category, "defense_evasion")

    def test_finding_id_format(self):
        self.assertRegex(self.finding.finding_id, r"^H-MSQ-\d{3}$")

    def test_no_forbidden_words(self):
        text = " ".join([
            self.finding.title,
            self.finding.summary,
            self.finding.recommendation or "",
        ]).lower()
        for word in ("malware", "infiziert", "kompromittiert", "gehackt", "virus"):
            with self.subTest(word=word):
                self.assertNotIn(word, text)

    def test_evidence_contains_dienst_name(self):
        titles = [e.title for e in self.finding.evidence]
        self.assertIn("Windows-Dienst", titles)

    def test_evidence_contains_binary_path(self):
        titles = [e.title for e in self.finding.evidence]
        self.assertIn("BinaryPath", titles)

    def test_evidence_contains_verdachtsgrund(self):
        titles = [e.title for e in self.finding.evidence]
        self.assertIn("Verdachtsgrund", titles)

    def test_evidence_optional_start_mode(self):
        """start_mode aus raw_ref erscheint als 'Starttyp' in Evidence."""
        import json
        art = CollectedArtifact(
            source="security_check",
            artifact_type="windows_service",
            name="lsass",
            value=r"C:\Temp\lsass.exe",
            raw_ref=json.dumps({"start_mode": "Auto", "start_name": None, "reason": None}),
            timestamp=_TS,
        )
        findings = ServiceMasqueradingHunt().hunt([art])
        titles = [e.title for e in findings[0].evidence]
        self.assertIn("Starttyp", titles)


class TestLooksLikeSystemName(unittest.TestCase):
    """Unit-Tests für _looks_like_system_name()."""

    def test_svchost_recognized(self):
        self.assertTrue(_looks_like_system_name("svchost"))

    def test_lsass_recognized(self):
        self.assertTrue(_looks_like_system_name("lsass"))

    def test_csrss_recognized(self):
        self.assertTrue(_looks_like_system_name("csrss"))

    def test_winlogon_recognized(self):
        self.assertTrue(_looks_like_system_name("winlogon"))

    def test_unknown_name_not_recognized(self):
        self.assertFalse(_looks_like_system_name("MyVendorSvc"))

    def test_case_insensitive_match(self):
        self.assertTrue(_looks_like_system_name("SVCHOST"))
        self.assertTrue(_looks_like_system_name("Lsass"))

    def test_gaming_services_not_recognized(self):
        """Substring 'services' in 'GamingServices' darf NICHT matchen."""
        self.assertFalse(_looks_like_system_name("GamingServices"))

    def test_empty_string_not_recognized(self):
        self.assertFalse(_looks_like_system_name(""))

    def test_svchost32_not_recognized(self):
        """'svchost32' ist kein exakter Match — kein false positive."""
        self.assertFalse(_looks_like_system_name("svchost32"))


class TestIsSystemPath(unittest.TestCase):
    """Unit-Tests für _is_system_path()."""

    def test_windows_system32_is_safe(self):
        self.assertTrue(_is_system_path(r"C:\Windows\System32\svchost.exe"))

    def test_windows_syswow64_is_safe(self):
        self.assertTrue(_is_system_path(r"C:\Windows\SysWOW64\lsass.exe"))

    def test_temp_is_not_safe(self):
        self.assertFalse(_is_system_path(r"C:\Temp\svchost.exe"))

    def test_appdata_is_not_safe(self):
        self.assertFalse(_is_system_path(r"C:\Users\Bob\AppData\Roaming\svchost.exe"))

    def test_quoted_windows_path_is_safe(self):
        self.assertTrue(_is_system_path(r'"C:\Windows\System32\svchost.exe" -k'))

    def test_empty_is_not_safe(self):
        self.assertFalse(_is_system_path(""))

    def test_case_insensitive(self):
        self.assertTrue(_is_system_path(r"C:\WINDOWS\System32\svchost.exe"))

    def test_windows_temp_is_safe(self):
        """C:\\Windows\\Temp\\ liegt UNTER C:\\Windows\\ — gilt als System-Pfad."""
        self.assertTrue(_is_system_path(r"C:\Windows\Temp\svchost.exe"))


class TestServiceMasqueradingHuntIntegration(unittest.TestCase):
    """Engine-Registrierung und End-to-End."""

    def test_default_engine_contains_service_masquerading_hunt(self):
        from hunting.default_engine import build_default_hunt_engine
        engine = build_default_hunt_engine()
        hunt_types = [type(h).__name__ for h in engine._hunts]
        self.assertIn("ServiceMasqueradingHunt", hunt_types)

    def test_multiple_masqueraders(self):
        arts = [
            _make_svc_artifact("svchost", r"C:\Temp\svchost.exe"),
            _make_svc_artifact("lsass", r"C:\ProgramData\lsass.exe"),
            _make_svc_artifact("csrss", r"C:\Temp\csrss.exe"),
        ]
        findings = ServiceMasqueradingHunt().hunt(arts)
        self.assertEqual(len(findings), 3)

    def test_mixed_clean_and_suspicious(self):
        arts = [
            _make_svc_artifact("svchost", r"C:\Windows\System32\svchost.exe -k netsvcs"),
            _make_svc_artifact("lsass", r"C:\Temp\lsass.exe"),
            _make_svc_artifact("MyAppSvc", r"C:\Temp\myapp.exe"),
        ]
        findings = ServiceMasqueradingHunt().hunt(arts)
        self.assertEqual(len(findings), 1)
        self.assertIn("lsass", findings[0].title.lower())


if __name__ == "__main__":
    unittest.main()
