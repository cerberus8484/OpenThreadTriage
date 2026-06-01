"""Tests für H9 — SuspiciousProcessPathHunt.

Erkennt laufende Prozesse, deren Executable aus einem User-writable /
riskanten Pfad gestartet wurde (AppData, Temp, Downloads, Desktop, Public).

Scope:
  - Nur process_context-Artefakte
  - Pfad-Quelle: raw_ref (exe_path direkt), Fallback: 'path:' in value
  - Trigger: AppData | Temp | Downloads | Desktop | Public
  - Kein Trigger: C:\\Windows\\System32\\ | C:\\Windows\\SysWOW64\\ |
                  C:\\Program Files\\ | C:\\Program Files (x86)\\
  - C:\\Windows\\Temp\\ KEIN sicherer Pfad (Temp ist Temp)
  - Dedup per exe_path (case-insensitiv) — gleiche Exe mehrfach = ein Finding
  - Kein Malware-Claim — nur prüfwürdiger Hinweis
  - Abgrenzung zu H8: H8 erkennt Tool-Namen, H9 erkennt riskante Pfade
    → AnyDesk aus AppData kann H8 + H9 auslösen
"""

from __future__ import annotations

import unittest

from collectors.base_collector import CollectedArtifact
from findings import Finding
from hunting.suspicious_process_path_hunt import (
    SuspiciousProcessPathHunt,
    _extract_exe_path,
    _is_suspicious_process_path,
)

_TS = "2026-05-29T10:00:00"


# ── Hilfsfunktionen ──────────────────────────────────────────────────────────

def _make_process_artifact(
    name: str = "evil.exe",
    exe_path: str = r"C:\Users\Bob\AppData\Roaming\evil.exe",
    value: str = "",
) -> CollectedArtifact:
    """Erstellt ein process_context-Artefakt wie es der Adapter produziert."""
    v = value or (
        f"pid:1234 | signed:False | signer: | parent:explorer.exe "
        f"| cmd:{name} | user:Bob | path:{exe_path} | start:{_TS} | connection:NONE"
    )
    return CollectedArtifact(
        source="process",
        artifact_type="process_context",
        name=name,
        value=v,
        raw_ref=exe_path or None,
        timestamp=_TS,
    )


def _hunt(artifacts: list[CollectedArtifact]) -> list[Finding]:
    return SuspiciousProcessPathHunt().hunt(artifacts)


# ── Test-Klassen ──────────────────────────────────────────────────────────────


class TestSuspiciousProcessPathHuntTriggers(unittest.TestCase):
    """Positive: Prozess aus riskantem Pfad → Finding."""

    def test_appdata_roaming_creates_finding(self):
        art = _make_process_artifact(exe_path=r"C:\Users\Bob\AppData\Roaming\evil.exe")
        self.assertEqual(len(_hunt([art])), 1)

    def test_appdata_local_temp_creates_finding(self):
        art = _make_process_artifact(exe_path=r"C:\Users\Bob\AppData\Local\Temp\loader.exe")
        self.assertEqual(len(_hunt([art])), 1)

    def test_downloads_creates_finding(self):
        art = _make_process_artifact(exe_path=r"C:\Users\Bob\Downloads\setup.exe")
        self.assertEqual(len(_hunt([art])), 1)

    def test_desktop_creates_finding(self):
        art = _make_process_artifact(exe_path=r"C:\Users\Bob\Desktop\run.exe")
        self.assertEqual(len(_hunt([art])), 1)

    def test_public_creates_finding(self):
        art = _make_process_artifact(exe_path=r"C:\Users\Public\tool.exe")
        self.assertEqual(len(_hunt([art])), 1)

    def test_windows_temp_creates_finding(self):
        """C:\\Windows\\Temp ist kein sicherer Pfad — Temp bleibt Temp."""
        art = _make_process_artifact(exe_path=r"C:\Windows\Temp\dropper.exe")
        self.assertEqual(len(_hunt([art])), 1)


class TestSuspiciousProcessPathHuntNoTrigger(unittest.TestCase):
    """Negative: sicherer Pfad oder irrelevanter Artefakt-Typ."""

    def test_system32_no_finding(self):
        art = _make_process_artifact(name="svchost.exe", exe_path=r"C:\Windows\System32\svchost.exe")
        self.assertEqual(len(_hunt([art])), 0)

    def test_syswow64_no_finding(self):
        art = _make_process_artifact(name="wow64.exe", exe_path=r"C:\Windows\SysWOW64\wow64.exe")
        self.assertEqual(len(_hunt([art])), 0)

    def test_program_files_no_finding(self):
        art = _make_process_artifact(name="chrome.exe", exe_path=r"C:\Program Files\Google\Chrome\Application\chrome.exe")
        self.assertEqual(len(_hunt([art])), 0)

    def test_program_files_x86_no_finding(self):
        art = _make_process_artifact(name="app.exe", exe_path=r"C:\Program Files (x86)\Vendor\app.exe")
        self.assertEqual(len(_hunt([art])), 0)

    def test_empty_exe_path_no_finding(self):
        art = CollectedArtifact(
            source="process",
            artifact_type="process_context",
            name="unknown.exe",
            value="pid:999 | path:",
            raw_ref=None,
            timestamp=_TS,
        )
        self.assertEqual(len(_hunt([art])), 0)

    def test_wrong_artifact_type_skipped(self):
        art = CollectedArtifact(
            source="security_check",
            artifact_type="windows_service",
            name="evil.exe",
            value=r"C:\Users\Bob\AppData\evil.exe",
            raw_ref=r"C:\Users\Bob\AppData\evil.exe",
            timestamp=_TS,
        )
        self.assertEqual(len(_hunt([art])), 0)

    def test_empty_artifact_list(self):
        self.assertEqual(_hunt([]), [])


class TestSuspiciousProcessPathHuntDedup(unittest.TestCase):
    """Deduplication per exe_path (case-insensitiv)."""

    def test_same_exe_path_twice_one_finding(self):
        """Gleicher Prozess mehrfach (z.B. mehrere Netzwerkverbindungen) → ein Finding."""
        art1 = _make_process_artifact(name="evil.exe", exe_path=r"C:\Users\Bob\AppData\Roaming\evil.exe")
        art2 = _make_process_artifact(name="evil.exe", exe_path=r"C:\Users\Bob\AppData\Roaming\evil.exe")
        self.assertEqual(len(_hunt([art1, art2])), 1)

    def test_different_paths_two_findings(self):
        art1 = _make_process_artifact(name="a.exe", exe_path=r"C:\Users\Bob\AppData\Roaming\a.exe")
        art2 = _make_process_artifact(name="b.exe", exe_path=r"C:\Users\Bob\Downloads\b.exe")
        self.assertEqual(len(_hunt([art1, art2])), 2)

    def test_dedup_case_insensitive(self):
        art1 = _make_process_artifact(exe_path=r"C:\Users\Bob\AppData\Roaming\evil.exe")
        art2 = _make_process_artifact(exe_path=r"C:\USERS\BOB\APPDATA\ROAMING\evil.exe")
        self.assertEqual(len(_hunt([art1, art2])), 1)


class TestSuspiciousProcessPathHuntFindingQuality(unittest.TestCase):
    """Qualität eines einzelnen Findings."""

    def setUp(self):
        art = _make_process_artifact(
            name="loader.exe",
            exe_path=r"C:\Users\Bob\AppData\Roaming\loader.exe",
        )
        findings = _hunt([art])
        self.finding = findings[0]

    def test_rule_id(self):
        self.assertEqual(self.finding.rule_id, "hunt_suspicious_process_path")

    def test_severity_is_warning(self):
        self.assertEqual(self.finding.severity, "warning")

    def test_confidence_is_medium(self):
        self.assertEqual(self.finding.confidence, "medium")

    def test_category_is_execution(self):
        self.assertEqual(self.finding.category, "execution")

    def test_finding_id_format(self):
        self.assertRegex(self.finding.finding_id, r"^H-PPH-\d{3}$")

    def test_no_forbidden_words(self):
        text = " ".join([
            self.finding.title,
            self.finding.summary,
            self.finding.recommendation or "",
        ]).lower()
        for word in ("malware", "infiziert", "kompromittiert", "gehackt", "virus", "trojan"):
            with self.subTest(word=word):
                self.assertNotIn(word, text)

    def test_evidence_contains_prozessname(self):
        titles = [e.title for e in self.finding.evidence]
        self.assertIn("Prozessname", titles)

    def test_evidence_contains_pfad(self):
        titles = [e.title for e in self.finding.evidence]
        self.assertIn("Executable-Pfad", titles)

    def test_evidence_contains_verdachtsgrund(self):
        titles = [e.title for e in self.finding.evidence]
        self.assertIn("Verdachtsgrund", titles)


class TestIsSuspiciousProcessPath(unittest.TestCase):
    """Unit-Tests für _is_suspicious_process_path()."""

    def test_appdata_is_suspicious(self):
        self.assertTrue(_is_suspicious_process_path(r"C:\Users\Bob\AppData\Roaming\evil.exe"))

    def test_temp_is_suspicious(self):
        self.assertTrue(_is_suspicious_process_path(r"C:\Users\Bob\AppData\Local\Temp\tool.exe"))

    def test_downloads_is_suspicious(self):
        self.assertTrue(_is_suspicious_process_path(r"C:\Users\Bob\Downloads\setup.exe"))

    def test_desktop_is_suspicious(self):
        self.assertTrue(_is_suspicious_process_path(r"C:\Users\Bob\Desktop\run.exe"))

    def test_public_is_suspicious(self):
        self.assertTrue(_is_suspicious_process_path(r"C:\Users\Public\tool.exe"))

    def test_windows_temp_is_suspicious(self):
        self.assertTrue(_is_suspicious_process_path(r"C:\Windows\Temp\dropper.exe"))

    def test_system32_is_safe(self):
        self.assertFalse(_is_suspicious_process_path(r"C:\Windows\System32\svchost.exe"))

    def test_syswow64_is_safe(self):
        self.assertFalse(_is_suspicious_process_path(r"C:\Windows\SysWOW64\wow64.exe"))

    def test_program_files_is_safe(self):
        self.assertFalse(_is_suspicious_process_path(r"C:\Program Files\App\app.exe"))

    def test_program_files_x86_is_safe(self):
        self.assertFalse(_is_suspicious_process_path(r"C:\Program Files (x86)\App\app.exe"))

    def test_empty_is_not_suspicious(self):
        self.assertFalse(_is_suspicious_process_path(""))

    def test_none_like_empty_not_suspicious(self):
        self.assertFalse(_is_suspicious_process_path("   "))

    def test_case_insensitive(self):
        self.assertTrue(_is_suspicious_process_path(r"C:\USERS\BOB\APPDATA\ROAMING\evil.exe"))
        self.assertFalse(_is_suspicious_process_path(r"C:\WINDOWS\SYSTEM32\svchost.exe"))


class TestExtractExePath(unittest.TestCase):
    """Unit-Tests für _extract_exe_path()."""

    def _art(self, raw_ref=None, value=""):
        return CollectedArtifact(
            source="process",
            artifact_type="process_context",
            name="test.exe",
            value=value,
            raw_ref=raw_ref,
            timestamp=_TS,
        )

    def test_raw_ref_used_when_present(self):
        art = self._art(raw_ref=r"C:\Users\Bob\AppData\evil.exe", value="pid:1 | path:other.exe")
        self.assertEqual(_extract_exe_path(art), r"C:\Users\Bob\AppData\evil.exe")

    def test_fallback_parses_path_from_value(self):
        art = self._art(raw_ref=None, value=r"pid:1 | signed:False | path:C:\Users\Bob\AppData\evil.exe | start:...")
        self.assertEqual(_extract_exe_path(art), r"C:\Users\Bob\AppData\evil.exe")

    def test_both_empty_returns_empty(self):
        art = self._art(raw_ref=None, value="")
        self.assertEqual(_extract_exe_path(art), "")

    def test_raw_ref_whitespace_falls_back(self):
        art = self._art(raw_ref="   ", value=r"pid:1 | path:C:\Temp\evil.exe")
        self.assertEqual(_extract_exe_path(art), r"C:\Temp\evil.exe")


class TestSuspiciousProcessPathHuntIntegration(unittest.TestCase):
    """Engine-Registrierung und End-to-End."""

    def test_default_engine_contains_suspicious_process_path_hunt(self):
        from hunting.default_engine import build_default_hunt_engine
        engine = build_default_hunt_engine()
        hunt_types = [type(h).__name__ for h in engine._hunts]
        self.assertIn("SuspiciousProcessPathHunt", hunt_types)

    def test_mixed_clean_and_suspicious(self):
        arts = [
            _make_process_artifact("svchost.exe", r"C:\Windows\System32\svchost.exe"),
            _make_process_artifact("chrome.exe", r"C:\Program Files\Google\Chrome\chrome.exe"),
            _make_process_artifact("loader.exe", r"C:\Users\Bob\AppData\Roaming\loader.exe"),
            _make_process_artifact("drop.exe", r"C:\Users\Bob\Downloads\drop.exe"),
        ]
        findings = _hunt(arts)
        self.assertEqual(len(findings), 2)
        rule_ids = {f.rule_id for f in findings}
        self.assertEqual(rule_ids, {"hunt_suspicious_process_path"})

    def test_h8_h9_orthogonal(self):
        """AnyDesk aus AppData: H9 feuert auf Pfad, H8 feuert auf Tool-Namen."""
        from hunting.remote_access_tool_hunt import RemoteAccessToolHunt
        art = _make_process_artifact("anydesk.exe", r"C:\Users\Bob\AppData\Roaming\AnyDesk\anydesk.exe")
        h8_findings = RemoteAccessToolHunt().hunt([art])
        h9_findings = SuspiciousProcessPathHunt().hunt([art])
        self.assertEqual(len(h8_findings), 1, "H8 soll AnyDesk-Name erkennen")
        self.assertEqual(len(h9_findings), 1, "H9 soll AppData-Pfad erkennen")


if __name__ == "__main__":
    unittest.main()
