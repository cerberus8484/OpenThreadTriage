"""Tests für N8: process_diff_hunt — Hunt-Regel für gestartete Benutzerpfad-Prozesse."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from hunting.process_diff_hunt import (
    CATEGORY,
    CONFIDENCE,
    RULE_ID,
    SEVERITY,
    TITLE,
    _is_user_path,
    hunt_started_user_path_processes,
)

# ─────────────────────────────────────────────────────────────
# Hilfsfunktionen
# ─────────────────────────────────────────────────────────────

def _entry(name="test.exe", exe=None, cmdline=None, pid=1234, username="Admin"):
    """Erstellt einen minimalen ProcessSnapshotEntry-Dict für Tests."""
    return {
        "pid": pid, "name": name,
        "exe": exe, "cmdline": cmdline,
        "username": username, "parent_pid": 100,
        "created_at": 1748260000.0,
        "sha256": None, "signed": None, "signer": None,
    }


# ─────────────────────────────────────────────────────────────
# _is_user_path
# ─────────────────────────────────────────────────────────────

class TestIsUserPath(unittest.TestCase):

    # Positive Matches — sollen True zurückgeben

    def test_appdata_local_path(self):
        self.assertTrue(_is_user_path(r"C:\Users\Admin\AppData\Local\updater.exe"))

    def test_appdata_roaming_path(self):
        self.assertTrue(_is_user_path(r"C:\Users\Admin\AppData\Roaming\tool.exe"))

    def test_temp_path_windows(self):
        self.assertTrue(_is_user_path(r"C:\Users\Admin\AppData\Local\Temp\install.exe"))

    def test_windows_temp_path(self):
        self.assertTrue(_is_user_path(r"C:\Windows\Temp\setup.exe"))

    def test_downloads_path(self):
        self.assertTrue(_is_user_path(r"C:\Users\Admin\Downloads\installer.exe"))

    def test_users_generic_path(self):
        self.assertTrue(_is_user_path(r"C:\Users\Admin\Documents\tool.exe"))

    def test_linux_tmp(self):
        self.assertTrue(_is_user_path("/tmp/malware"))

    def test_linux_var_tmp(self):
        self.assertTrue(_is_user_path("/var/tmp/dropper"))

    def test_mixed_case_temp(self):
        """Case-insensitive matching."""
        self.assertTrue(_is_user_path(r"C:\Users\Admin\AppData\Local\TEMP\x.exe"))

    # Negative Matches — sollen False zurückgeben

    def test_program_files_no_match(self):
        self.assertFalse(_is_user_path(r"C:\Program Files\SomeApp\app.exe"))

    def test_windows_system32_no_match(self):
        self.assertFalse(_is_user_path(r"C:\Windows\System32\svchost.exe"))

    def test_windows_syswow64_no_match(self):
        self.assertFalse(_is_user_path(r"C:\Windows\SysWOW64\cmd.exe"))

    def test_program_files_x86_no_match(self):
        self.assertFalse(_is_user_path(r"C:\Program Files (x86)\App\app.exe"))

    def test_empty_path_no_match(self):
        self.assertFalse(_is_user_path(""))

    # Allowlist — bekannte harmlose Pfade

    def test_windowsapps_allowlisted(self):
        """WindowsApps/Store Apps → False (Allowlist)."""
        self.assertFalse(_is_user_path(
            r"C:\Users\Admin\AppData\Local\Microsoft\WindowsApps\app.exe"
        ))

    def test_onedrive_allowlisted(self):
        self.assertFalse(_is_user_path(
            r"C:\Users\Admin\AppData\Local\Microsoft\OneDrive\OneDrive.exe"
        ))

    def test_google_chrome_allowlisted(self):
        self.assertFalse(_is_user_path(
            r"C:\Users\Admin\AppData\Local\Google\Chrome\Application\chrome.exe"
        ))

    def test_edge_allowlisted(self):
        self.assertFalse(_is_user_path(
            r"C:\Users\Admin\AppData\Local\Microsoft\Edge\Application\msedge.exe"
        ))

    def test_programs_subfolder_allowlisted(self):
        """Installierte Programme unter AppData/Local/Programs sind auf Allowlist."""
        self.assertFalse(_is_user_path(
            r"C:\Users\Admin\AppData\Local\Programs\AppName\app.exe"
        ))

    def test_msix_packages_allowlisted(self):
        """MSIX/Store-App-Pakete (AppData/Local/Packages) sind auf Allowlist."""
        self.assertFalse(_is_user_path(
            r"C:\Users\Admin\AppData\Local\Packages\Claude_pzs8sxrjxfjjc\LocalCache\Roaming\Claude\claude.exe"
        ))

    def test_desktop_is_not_allowlisted(self):
        """Software auf dem Desktop ist NICHT allowlisted — legitimes Signal."""
        self.assertTrue(_is_user_path(
            r"C:\Users\Admin\Desktop\Neuer Ordner\FanControl.exe"
        ))


# ─────────────────────────────────────────────────────────────
# hunt_started_user_path_processes
# ─────────────────────────────────────────────────────────────

class TestHuntStartedUserPathProcesses(unittest.TestCase):

    # Positive Findings

    def test_appdata_temp_exe_triggers_finding(self):
        """Prozess aus AppData/Temp erzeugt Finding."""
        started = [_entry(name="updater.exe",
                          exe=r"C:\Users\Admin\AppData\Local\Temp\updater.exe")]
        results = hunt_started_user_path_processes(started)
        self.assertEqual(len(results), 1)

    def test_temp_path_triggers_finding(self):
        """Prozess aus Temp-Verzeichnis erzeugt Finding."""
        started = [_entry(name="setup.exe",
                          exe=r"C:\Windows\Temp\setup.exe")]
        results = hunt_started_user_path_processes(started)
        self.assertEqual(len(results), 1)

    def test_downloads_triggers_finding(self):
        """Prozess aus Downloads → Finding."""
        started = [_entry(name="installer.exe",
                          exe=r"C:\Users\Admin\Downloads\installer.exe")]
        results = hunt_started_user_path_processes(started)
        self.assertEqual(len(results), 1)

    def test_users_generic_triggers_finding(self):
        """Prozess aus Users-Verzeichnis → Finding."""
        started = [_entry(name="tool.exe",
                          exe=r"C:\Users\Admin\Desktop\tool.exe")]
        results = hunt_started_user_path_processes(started)
        self.assertEqual(len(results), 1)

    def test_cmdline_used_as_fallback(self):
        """Wenn exe=None, cmdline als Pfad-Quelle."""
        started = [_entry(name="script.bat", exe=None,
                          cmdline=r"C:\Users\Admin\Downloads\script.bat")]
        results = hunt_started_user_path_processes(started)
        self.assertEqual(len(results), 1)

    # Negative — kein Finding

    def test_program_files_no_finding(self):
        """Program Files → kein Finding."""
        started = [_entry(name="app.exe",
                          exe=r"C:\Program Files\SomeApp\app.exe")]
        results = hunt_started_user_path_processes(started)
        self.assertEqual(len(results), 0)

    def test_windows_system32_no_finding(self):
        """System32 → kein Finding."""
        started = [_entry(name="svchost.exe",
                          exe=r"C:\Windows\System32\svchost.exe")]
        results = hunt_started_user_path_processes(started)
        self.assertEqual(len(results), 0)

    def test_windowsapps_no_finding(self):
        """WindowsApps Store App → kein Finding (Allowlist)."""
        started = [_entry(name="storeapp.exe",
                          exe=r"C:\Users\Admin\AppData\Local\Microsoft\WindowsApps\app.exe")]
        results = hunt_started_user_path_processes(started)
        self.assertEqual(len(results), 0)

    def test_no_exe_no_cmdline_no_finding(self):
        """Kein Pfad → kein Finding."""
        started = [_entry(name="unknown.exe", exe=None, cmdline=None)]
        results = hunt_started_user_path_processes(started)
        self.assertEqual(len(results), 0)

    def test_empty_started_list(self):
        """Leere Liste → leere Ergebnisse."""
        results = hunt_started_user_path_processes([])
        self.assertEqual(results, [])

    # Terminated-Prozesse lösen nie aus

    def test_terminated_processes_not_in_input(self):
        """Nur started-Prozesse werden übergeben — terminated nicht."""
        # Die Funktion bekommt nur started — test verifiziert dass keine Fehler auftreten
        # wenn man versehentlich terminated übergibt
        terminated_as_started = [_entry(name="gone.exe",
                                        exe=r"C:\Users\Admin\AppData\Local\Temp\gone.exe")]
        results = hunt_started_user_path_processes(terminated_as_started)
        # Würde finding erzeugen wenn Pfad stimmt — nur die Quelle unterscheidet
        self.assertEqual(len(results), 1)  # path ist user-writable

    # Finding-Struktur

    def test_finding_has_correct_rule_id(self):
        started = [_entry(name="x.exe",
                          exe=r"C:\Users\Admin\AppData\Local\Temp\x.exe")]
        f = hunt_started_user_path_processes(started)[0]
        self.assertEqual(f.rule_id, RULE_ID)

    def test_finding_has_correct_severity(self):
        started = [_entry(exe=r"C:\Users\Admin\Downloads\x.exe")]
        f = hunt_started_user_path_processes(started)[0]
        self.assertEqual(f.severity, SEVERITY)

    def test_finding_has_correct_confidence(self):
        started = [_entry(exe=r"C:\Users\Admin\Downloads\x.exe")]
        f = hunt_started_user_path_processes(started)[0]
        self.assertEqual(f.confidence, CONFIDENCE)

    def test_finding_has_correct_category(self):
        started = [_entry(exe=r"C:\Users\Admin\Downloads\x.exe")]
        f = hunt_started_user_path_processes(started)[0]
        self.assertEqual(f.category, CATEGORY)

    def test_finding_has_correct_title(self):
        started = [_entry(exe=r"C:\Users\Admin\Downloads\x.exe")]
        f = hunt_started_user_path_processes(started)[0]
        self.assertEqual(f.title, TITLE)

    def test_finding_summary_contains_process_name(self):
        started = [_entry(name="updater.exe",
                          exe=r"C:\Users\Admin\AppData\Local\Temp\updater.exe")]
        f = hunt_started_user_path_processes(started)[0]
        self.assertIn("updater.exe", f.summary)

    def test_finding_summary_no_malware_claim(self):
        """Summary darf keine Malware-Behauptung enthalten.

        'kein Malware-Beweis' ist OK — das ist gerade der Anti-Alarm-Hinweis.
        Verboten sind Behauptungen wie 'ist Malware', 'infiziert', etc.
        """
        started = [_entry(exe=r"C:\Users\Admin\Downloads\x.exe")]
        f = hunt_started_user_path_processes(started)[0]
        # Verbotene positive Behauptungen (Alarmmeldungen)
        forbidden_claims = [
            "ist malware", "ist infiziert", "wurde infiziert",
            "ist gehackt", "kompromittiert",
            "virus gefunden", "trojaner", "backdoor gefunden",
        ]
        summary_lower = f.summary.lower()
        for claim in forbidden_claims:
            self.assertNotIn(claim, summary_lower,
                             f"Verbotener Claim '{claim}' in Summary: {f.summary}")
        # Sachlicher Hinweis "kein Malware-Beweis" ist explizit ERLAUBT
        self.assertIn("triage-hinweis", summary_lower)

    def test_finding_has_evidence(self):
        """Finding hat mindestens einen Evidence-Eintrag."""
        started = [_entry(exe=r"C:\Users\Admin\AppData\Local\Temp\x.exe")]
        f = hunt_started_user_path_processes(started)[0]
        self.assertGreater(len(f.evidence), 0)

    def test_evidence_source_is_snapshot_diff(self):
        """Evidence-Quelle ist process_snapshot_diff."""
        started = [_entry(exe=r"C:\Users\Admin\AppData\Local\Temp\x.exe")]
        f = hunt_started_user_path_processes(started)[0]
        self.assertEqual(f.evidence[0].source, "process_snapshot_diff")

    def test_evidence_check_id(self):
        started = [_entry(exe=r"C:\Users\Admin\AppData\Local\Temp\x.exe")]
        f = hunt_started_user_path_processes(started)[0]
        self.assertEqual(f.evidence[0].check_id, "started_during_scan")

    def test_evidence_value_contains_pid(self):
        started = [_entry(pid=9999, exe=r"C:\Users\Admin\AppData\Local\Temp\x.exe")]
        f = hunt_started_user_path_processes(started)[0]
        self.assertIn("9999", f.evidence[0].value)

    def test_multiple_started_all_detected(self):
        started = [
            _entry(pid=1, exe=r"C:\Users\Admin\AppData\Local\Temp\a.exe"),
            _entry(pid=2, exe=r"C:\Program Files\App\app.exe"),   # sauber
            _entry(pid=3, exe=r"C:\Users\Admin\Downloads\b.exe"),
        ]
        results = hunt_started_user_path_processes(started)
        self.assertEqual(len(results), 2)

    # None / Fehlertoleranz

    def test_none_exe_cmdline_no_crash(self):
        """None exe + None cmdline → kein Crash, kein Finding."""
        started = [_entry(exe=None, cmdline=None)]
        results = hunt_started_user_path_processes(started)
        self.assertEqual(len(results), 0)

    def test_none_pid_no_crash(self):
        started = [_entry(pid=None,
                          exe=r"C:\Users\Admin\AppData\Local\Temp\x.exe")]
        results = hunt_started_user_path_processes(started)
        self.assertEqual(len(results), 1)

    def test_invalid_entry_skipped(self):
        """Ungültige Einträge werden übersprungen, valide weiter verarbeitet."""
        started = [
            "not a dict",
            None,
            _entry(exe=r"C:\Users\Admin\AppData\Local\Temp\valid.exe"),
        ]
        results = hunt_started_user_path_processes(started)
        self.assertEqual(len(results), 1)

    def test_dict_entry_no_exe_no_cmdline_key(self):
        """Dict ohne exe/cmdline-Key → kein Crash."""
        started = [{"pid": 1, "name": "x.exe"}]
        results = hunt_started_user_path_processes(started)
        self.assertEqual(len(results), 0)


# ─────────────────────────────────────────────────────────────
# Integration: run_default_hunts_safe mit process_snapshot_diff
# ─────────────────────────────────────────────────────────────

class TestRunDefaultHuntsSafeN8Integration(unittest.TestCase):
    """Verifies that run_default_hunts_safe passes process_snapshot_diff to N8."""

    def test_process_snapshot_diff_param_accepted(self):
        """run_default_hunts_safe akzeptiert process_snapshot_diff ohne Fehler."""
        from hunting.default_engine import run_default_hunts_safe
        diff = {
            "started": [
                {"pid": 9999, "name": "updater.exe",
                 "exe": r"C:\Users\Admin\AppData\Local\Temp\updater.exe",
                 "cmdline": None, "username": "Admin", "parent_pid": 100,
                 "created_at": 1748260000.0, "sha256": None, "signed": None, "signer": None}
            ],
            "terminated": [],
            "unchanged_count": 5,
        }
        results = run_default_hunts_safe([], [], [], process_snapshot_diff=diff)
        self.assertIsInstance(results, list)

    def test_user_path_process_in_diff_produces_finding(self):
        """Prozess aus Temp-Pfad → N8-Finding in Gesamt-Ergebnissen."""
        from hunting.default_engine import run_default_hunts_safe
        diff = {
            "started": [
                {"pid": 1234, "name": "loader.exe",
                 "exe": r"C:\Users\Admin\AppData\Local\Temp\loader.exe",
                 "cmdline": None, "username": "Admin", "parent_pid": 500,
                 "created_at": 1748260000.0, "sha256": None, "signed": None, "signer": None}
            ],
            "terminated": [],
            "unchanged_count": 10,
        }
        results = run_default_hunts_safe([], [], [], process_snapshot_diff=diff)
        rule_ids = [f.rule_id if hasattr(f, 'rule_id') else f.get('rule_id', '') for f in results]
        self.assertIn("hunt_started_user_path_process", rule_ids)

    def test_safe_path_process_no_n8_finding(self):
        """Prozess aus Program Files → kein N8-Finding."""
        from hunting.default_engine import run_default_hunts_safe
        diff = {
            "started": [
                {"pid": 1234, "name": "app.exe",
                 "exe": r"C:\Program Files\SomeApp\app.exe",
                 "cmdline": None, "username": "Admin", "parent_pid": 500,
                 "created_at": 1748260000.0, "sha256": None, "signed": None, "signer": None}
            ],
            "terminated": [],
            "unchanged_count": 10,
        }
        results = run_default_hunts_safe([], [], [], process_snapshot_diff=diff)
        rule_ids = [f.rule_id if hasattr(f, 'rule_id') else f.get('rule_id', '') for f in results]
        self.assertNotIn("hunt_started_user_path_process", rule_ids)

    def test_none_diff_no_crash(self):
        """process_snapshot_diff=None → kein Fehler."""
        from hunting.default_engine import run_default_hunts_safe
        results = run_default_hunts_safe([], [], [], process_snapshot_diff=None)
        self.assertIsInstance(results, list)

    def test_empty_diff_no_n8_finding(self):
        """Leerer Diff → kein N8-Finding."""
        from hunting.default_engine import run_default_hunts_safe
        diff = {"started": [], "terminated": [], "unchanged_count": 0}
        results = run_default_hunts_safe([], [], [], process_snapshot_diff=diff)
        rule_ids = [f.rule_id if hasattr(f, 'rule_id') else f.get('rule_id', '') for f in results]
        self.assertNotIn("hunt_started_user_path_process", rule_ids)


if __name__ == "__main__":
    unittest.main()
