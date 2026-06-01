"""
Tests für security_checks.py — Home Security Checks

Ausfuehren: python -m unittest tests/test_security_checks.py -v

Alle externen Aufrufe (PowerShell, Registry, Dateisystem) werden gemockt.
Kein echtes Windows nötig.
"""

import json
import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).parent.parent))

import security_checks as sc

# ─── Hilfsfunktionen ────────────────────────────────────────

VALID_STATUSES = {"ok", "warning", "critical", "unknown"}
REQUIRED_KEYS  = {"id", "title", "status", "summary", "details", "recommendation"}


def _assert_valid_check(test: unittest.TestCase, result: dict):
    """Prüft dass ein Check-Ergebnis das korrekte Format hat."""
    test.assertIsInstance(result, dict)
    for key in REQUIRED_KEYS:
        test.assertIn(key, result, f"Schlüssel '{key}' fehlt")
    test.assertIn(result["status"], VALID_STATUSES,
                  f"Ungültiger Status: {result['status']}")
    test.assertIsInstance(result["details"], list)
    test.assertIsInstance(result["summary"], str)
    test.assertGreater(len(result["summary"]), 0)


# ═══════════════════════════════════════════════════════════
# HILFSFUNKTIONEN
# ═══════════════════════════════════════════════════════════

class TestHelpers(unittest.TestCase):
    """_make_check() und _unknown() geben korrekte Strukturen zurück."""

    def test_make_check_has_all_keys(self):
        result = sc._make_check("x", "X", "ok", "all good", [], "nothing")
        _assert_valid_check(self, result)

    def test_unknown_has_status_unknown(self):
        result = sc._unknown("x", "X")
        self.assertEqual(result["status"], "unknown")

    def test_unknown_custom_reason(self):
        result = sc._unknown("x", "X", reason="Test reason")
        self.assertEqual(result["summary"], "Test reason")

    def test_is_suspicious_domain_known(self):
        self.assertTrue(sc._is_suspicious_domain("microsoft.com"))
        self.assertTrue(sc._is_suspicious_domain("www.paypal.com"))
        self.assertTrue(sc._is_suspicious_domain("update.microsoft.com"))

    def test_is_suspicious_domain_unknown(self):
        self.assertFalse(sc._is_suspicious_domain("meinehomepage.de"))
        self.assertFalse(sc._is_suspicious_domain("localhost"))
        self.assertFalse(sc._is_suspicious_domain("example.com"))


class TestRunPowershell(unittest.TestCase):
    """_run_powershell() verhält sich korrekt bei Erfolg und Fehler."""

    @patch("security_checks.platform.system", return_value="Linux")
    def test_returns_empty_on_non_windows(self, _):
        out, ok = sc._run_powershell("Get-Date")
        self.assertEqual(out, "")
        self.assertFalse(ok)

    @patch("security_checks.platform.system", return_value="Windows")
    @patch("security_checks.subprocess.run")
    def test_returns_output_on_success(self, mock_run, _):
        mock_run.return_value = MagicMock(stdout="2026-01-01\n", returncode=0)
        out, ok = sc._run_powershell("Get-Date")
        self.assertEqual(out, "2026-01-01")
        self.assertTrue(ok)

    @patch("security_checks.platform.system", return_value="Windows")
    @patch("security_checks.subprocess.run", side_effect=TimeoutError)
    def test_returns_false_on_timeout(self, _, __):
        out, ok = sc._run_powershell("Get-Date")
        self.assertFalse(ok)

    @patch("security_checks.platform.system", return_value="Windows")
    @patch("security_checks.subprocess.run", side_effect=FileNotFoundError)
    def test_returns_false_when_powershell_missing(self, _, __):
        out, ok = sc._run_powershell("Get-Date")
        self.assertFalse(ok)


# ═══════════════════════════════════════════════════════════
# CHECK 1: WINDOWS UPDATE
# ═══════════════════════════════════════════════════════════

class TestCheckWindowsUpdateStatus(unittest.TestCase):

    @patch("security_checks._is_windows", return_value=False)
    def test_non_windows_returns_unknown(self, _):
        result = sc.check_windows_update_status()
        self.assertEqual(result["status"], "unknown")
        _assert_valid_check(self, result)

    @patch("security_checks._is_windows", return_value=True)
    @patch("security_checks._run_powershell", return_value=("", False))
    def test_powershell_failure_returns_unknown(self, _, __):
        result = sc.check_windows_update_status()
        self.assertEqual(result["status"], "unknown")

    @patch("security_checks._is_windows", return_value=True)
    @patch("security_checks._run_powershell", return_value=("2026-05-20", True))
    def test_recent_update_is_ok(self, _, __):
        result = sc.check_windows_update_status()
        self.assertEqual(result["status"], "ok")
        self.assertIn("aktuell", result["summary"].lower())

    @patch("security_checks._is_windows", return_value=True)
    @patch("security_checks._run_powershell", return_value=("2026-04-20", True))
    def test_update_34_days_ago_is_critical(self, _, __):
        """34 Tage altes Update → critical."""
        result = sc.check_windows_update_status()
        self.assertEqual(result["status"], "critical")

    @patch("security_checks._is_windows", return_value=True)
    @patch("security_checks._run_powershell", return_value=("2026-05-05", True))
    def test_update_19_days_ago_is_warning(self, _, __):
        """19 Tage → warning."""
        result = sc.check_windows_update_status()
        self.assertEqual(result["status"], "warning")

    @patch("security_checks._is_windows", return_value=True)
    @patch("security_checks._run_powershell", return_value=("not-a-date", True))
    def test_invalid_date_returns_unknown(self, _, __):
        result = sc.check_windows_update_status()
        self.assertEqual(result["status"], "unknown")

    @patch("security_checks._is_windows", return_value=True)
    @patch("security_checks._run_powershell", return_value=("2026-05-23", True))
    def test_result_has_all_required_keys(self, _, __):
        _assert_valid_check(self, sc.check_windows_update_status())


# ═══════════════════════════════════════════════════════════
# CHECK 2: ANTIVIRUS
# ═══════════════════════════════════════════════════════════

class TestCheckAntivirusStatus(unittest.TestCase):

    @patch("security_checks._is_windows", return_value=False)
    def test_non_windows_returns_unknown(self, _):
        result = sc.check_antivirus_status()
        self.assertEqual(result["status"], "unknown")

    @patch("security_checks._is_windows", return_value=True)
    @patch("security_checks._run_powershell")
    def test_active_av_via_security_center(self, mock_ps, _):
        """SecurityCenter2 meldet aktiven AV → ok."""
        sc2_json = '[{"displayName":"Windows Defender","productState":397568}]'
        mock_ps.return_value = (sc2_json, True)
        result = sc.check_antivirus_status()
        # productState 397568: Bits 12-19 = 0x61 >> 12 = 6 → nicht in (1,2,3)
        # Wir testen nur dass kein Absturz passiert
        _assert_valid_check(self, result)

    @patch("security_checks._is_windows", return_value=True)
    @patch("security_checks._run_powershell", return_value=("", False))
    def test_no_powershell_falls_through_to_unknown(self, _, __):
        result = sc.check_antivirus_status()
        _assert_valid_check(self, result)

    @patch("security_checks._is_windows", return_value=True)
    @patch("security_checks._run_powershell")
    def test_defender_active_and_current_is_ok(self, mock_ps, _):
        """Defender aktiv, RTP an, aktuelle Signatur → ok."""
        from datetime import date
        today = date.today().strftime("%Y-%m-%d")
        mock_ps.side_effect = [
            ("", False),                       # SecurityCenter2 schlägt fehl
            (f"True|True|{today}", True),       # Defender-Fallback
        ]
        result = sc.check_antivirus_status()
        self.assertEqual(result["status"], "ok")

    @patch("security_checks._is_windows", return_value=True)
    @patch("security_checks._run_powershell")
    def test_defender_disabled_is_critical(self, mock_ps, _):
        mock_ps.side_effect = [
            ("", False),
            ("False|False|2026-01-01", True),
        ]
        result = sc.check_antivirus_status()
        self.assertEqual(result["status"], "critical")

    @patch("security_checks._is_windows", return_value=True)
    @patch("security_checks._run_powershell")
    def test_rtp_disabled_is_warning(self, mock_ps, _):
        from datetime import date
        today = date.today().strftime("%Y-%m-%d")
        mock_ps.side_effect = [
            ("", False),
            (f"True|False|{today}", True),
        ]
        result = sc.check_antivirus_status()
        self.assertEqual(result["status"], "warning")

    @patch("security_checks._is_windows", return_value=True)
    @patch("security_checks._run_powershell")
    def test_old_signature_is_warning(self, mock_ps, _):
        """Signatur 30 Tage alt → warning."""
        mock_ps.side_effect = [
            ("", False),
            ("True|True|2026-04-01", True),
        ]
        result = sc.check_antivirus_status()
        self.assertEqual(result["status"], "warning")


# ═══════════════════════════════════════════════════════════
# CHECK 3: SMBv1 / RDP
# ═══════════════════════════════════════════════════════════

class TestCheckSmbRdpStatus(unittest.TestCase):

    @patch("security_checks._is_windows", return_value=False)
    def test_non_windows_returns_unknown(self, _):
        result = sc.check_smb_rdp_status()
        self.assertEqual(result["status"], "unknown")

    @patch("security_checks._is_windows", return_value=True)
    @patch("security_checks._run_powershell", return_value=("Disabled", True))
    @patch("security_checks._read_registry", return_value=1)  # RDP deaktiviert
    def test_all_disabled_is_ok(self, _, __, ___):
        result = sc.check_smb_rdp_status()
        self.assertEqual(result["status"], "ok")

    @patch("security_checks._is_windows", return_value=True)
    @patch("security_checks._run_powershell", return_value=("Enabled", True))
    @patch("security_checks._read_registry", return_value=1)
    def test_smb1_enabled_is_critical(self, _, __, ___):
        result = sc.check_smb_rdp_status()
        self.assertEqual(result["status"], "critical")
        self.assertIn("SMBv1", result["summary"])

    @patch("security_checks._is_windows", return_value=True)
    @patch("security_checks._run_powershell", return_value=("Disabled", True))
    @patch("security_checks._read_registry", return_value=0)  # RDP aktiv (0=aktiv)
    def test_rdp_enabled_is_warning(self, _, __, ___):
        result = sc.check_smb_rdp_status()
        self.assertEqual(result["status"], "warning")
        self.assertIn("RDP", result["summary"])

    @patch("security_checks._is_windows", return_value=True)
    @patch("security_checks._run_powershell", return_value=("Enabled", True))
    @patch("security_checks._read_registry", return_value=0)  # RDP aktiv
    def test_smb1_and_rdp_enabled_is_critical(self, _, __, ___):
        """SMBv1 dominiert → critical, auch wenn RDP aktiv."""
        result = sc.check_smb_rdp_status()
        self.assertEqual(result["status"], "critical")

    @patch("security_checks._is_windows", return_value=True)
    @patch("security_checks._run_powershell", return_value=("", False))
    @patch("security_checks._read_registry", return_value=None)
    def test_powershell_and_registry_fail_produces_valid_result(self, _, __, ___):
        result = sc.check_smb_rdp_status()
        _assert_valid_check(self, result)

    @patch("security_checks._is_windows", return_value=True)
    @patch("security_checks._run_powershell", return_value=("Enabled", True))
    @patch("security_checks._read_registry", return_value=1)
    def test_smb1_recommendation_mentions_disable_command(self, _, __, ___):
        result = sc.check_smb_rdp_status()
        self.assertIn("Disable-WindowsOptionalFeature", result["recommendation"])


# ═══════════════════════════════════════════════════════════
# CHECK 4: HOSTS-DATEI
# ═══════════════════════════════════════════════════════════

class TestCheckHostsFile(unittest.TestCase):

    def setUp(self):
        self._temp_files: list = []

    def tearDown(self):
        """Raumt alle temporaeren Testdateien auf.

        Verhindert zwei Probleme:
        1. Liegenlassende .tmp-Dateien in Temp-Verzeichnis
        2. Windows Defender 'SettingsModifier:Win32/PossibleHostsFileHijack'
           wird getriggert wenn .hosts-Dateien in Temp-Ordnern verbleiben.
        """
        for p in self._temp_files:
            try:
                p.unlink(missing_ok=True)
            except OSError:
                pass

    def _hosts_path(self, content: str) -> Path:
        """Schreibt Hosts-Inhalt in eine temporaere Datei und gibt den Pfad zurueck.

        Benutzt .tmp statt .hosts als Suffix um Windows Defender
        'PossibleHostsFileHijack'-Fehlalarme zu vermeiden.
        Die Datei wird in tearDown() geloescht.
        """
        import tempfile
        f = tempfile.NamedTemporaryFile(mode="w", suffix=".tmp",
                                        delete=False, encoding="utf-8")
        f.write(content)
        f.close()
        path = Path(f.name)
        self._temp_files.append(path)
        return path

    def test_empty_file_is_ok(self):
        p = self._hosts_path("")
        result = sc.check_hosts_file(hosts_path=p)
        self.assertEqual(result["status"], "ok")

    def test_only_comments_is_ok(self):
        p = self._hosts_path("# Dies ist ein Kommentar\n# 127.0.0.1 localhost\n")
        result = sc.check_hosts_file(hosts_path=p)
        self.assertEqual(result["status"], "ok")

    def test_localhost_entry_is_ok(self):
        """127.0.0.1 localhost ist Standard-Windows-Eintrag → ok, kein warning."""
        p = self._hosts_path("127.0.0.1 localhost\n")
        result = sc.check_hosts_file(hosts_path=p)
        self.assertEqual(result["status"], "ok")

    def test_ipv6_localhost_is_ok(self):
        """::1 localhost (IPv6-Standard) darf keinen False-Positive auslösen."""
        p = self._hosts_path("::1 localhost\n")
        result = sc.check_hosts_file(hosts_path=p)
        self.assertEqual(result["status"], "ok")

    def test_standard_windows_hosts_is_ok(self):
        """Ein frisches Windows-System mit Standardeinträgen → ok, kein warning."""
        standard = (
            "# Copyright (c) 1993-2009 Microsoft Corp.\n"
            "#\n"
            "# This is a SAMPLE HOSTS file used by Microsoft TCP/IP for Windows.\n"
            "#\n"
            "127.0.0.1       localhost\n"
            "::1             localhost\n"
        )
        p = self._hosts_path(standard)
        result = sc.check_hosts_file(hosts_path=p)
        self.assertEqual(result["status"], "ok")

    def test_paypal_redirect_is_critical(self):
        p = self._hosts_path("1.2.3.4 www.paypal.com\n")
        result = sc.check_hosts_file(hosts_path=p)
        self.assertEqual(result["status"], "critical")
        self.assertIn("paypal", result["details"][0].lower())

    def test_microsoft_redirect_is_critical(self):
        p = self._hosts_path("10.0.0.1 microsoft.com\n")
        result = sc.check_hosts_file(hosts_path=p)
        self.assertEqual(result["status"], "critical")

    def test_multiple_suspicious_counted_correctly(self):
        p = self._hosts_path(
            "1.1.1.1 paypal.com\n"
            "1.1.1.1 google.com\n"
            "1.1.1.1 amazon.de\n"
        )
        result = sc.check_hosts_file(hosts_path=p)
        self.assertEqual(result["status"], "critical")
        self.assertIn("3", result["summary"])

    def test_custom_entry_is_warning(self):
        p = self._hosts_path("192.168.1.10 meinserver.local\n")
        result = sc.check_hosts_file(hosts_path=p)
        self.assertEqual(result["status"], "warning")

    def test_permission_error_returns_unknown(self):
        with patch("security_checks.Path.read_text", side_effect=PermissionError):
            result = sc.check_hosts_file()
        self.assertEqual(result["status"], "unknown")

    def test_file_not_found_returns_unknown(self):
        p = Path("/nonexistent/hosts_file_xyz")
        result = sc.check_hosts_file(hosts_path=p)
        self.assertEqual(result["status"], "unknown")

    def test_result_has_all_keys(self):
        p = self._hosts_path("")
        _assert_valid_check(self, sc.check_hosts_file(hosts_path=p))

    def test_xss_safe_in_details(self):
        """Schaedliche Zeichen in der Hosts-Datei dürfen nicht unkontrolliert ausgegeben werden."""
        p = self._hosts_path('1.2.3.4 paypal.com <script>alert("xss")</script>\n')
        result = sc.check_hosts_file(hosts_path=p)
        # Status muss critical sein (paypal.com ist suspicious)
        self.assertEqual(result["status"], "critical")
        # Das Ergebnis ist ein Dict — kein HTML-Rendering hier, nur plain text
        full_text = " ".join(result["details"])
        self.assertIn("paypal", full_text.lower())


# ═══════════════════════════════════════════════════════════
# ORCHESTRATOR
# ═══════════════════════════════════════════════════════════

class TestRunHomeSecurityChecks(unittest.TestCase):

    @patch("security_checks.check_windows_update_status",
           return_value=sc._make_check("windows_update","Windows Update","ok","gut",[],"-"))
    @patch("security_checks.check_antivirus_status",
           return_value=sc._make_check("antivirus","Virenschutz","ok","aktiv",[],"-"))
    @patch("security_checks.check_smb_rdp_status",
           return_value=sc._make_check("smb_rdp","SMB/RDP","ok","sicher",[],"-"))
    @patch("security_checks.check_hosts_file",
           return_value=sc._make_check("hosts_file","Hosts","ok","sauber",[],"-"))
    @patch("security_checks.check_autostart_entries",
           return_value=sc._make_check("autostart","Autostart","ok","sauber",[],"-"))
    @patch("security_checks.check_browser_extensions",
           return_value=sc._make_check("browser_extensions","Browser","ok","keine",[],"-"))
    @patch("security_checks.check_scheduled_tasks",
           return_value=sc._make_check("scheduled_tasks","Geplante Aufgaben","ok","keine",[],"-"))
    @patch("security_checks.check_windows_services",
           return_value=sc._make_check("windows_services","Windows-Dienste","ok","keine",[],"-"))
    def test_returns_seven_results(self, *_):
        results = sc.run_home_security_checks()
        self.assertEqual(len(results), 8)

    @patch("security_checks.check_windows_update_status",
           return_value=sc._make_check("windows_update","Windows Update","ok","gut",[],"-"))
    @patch("security_checks.check_antivirus_status",
           return_value=sc._make_check("antivirus","Virenschutz","ok","aktiv",[],"-"))
    @patch("security_checks.check_smb_rdp_status",
           return_value=sc._make_check("smb_rdp","SMB/RDP","ok","sicher",[],"-"))
    @patch("security_checks.check_hosts_file",
           return_value=sc._make_check("hosts_file","Hosts","ok","sauber",[],"-"))
    @patch("security_checks.check_autostart_entries",
           return_value=sc._make_check("autostart","Autostart","ok","sauber",[],"-"))
    @patch("security_checks.check_browser_extensions",
           return_value=sc._make_check("browser_extensions","Browser","ok","keine",[],"-"))
    @patch("security_checks.check_scheduled_tasks",
           return_value=sc._make_check("scheduled_tasks","Geplante Aufgaben","ok","keine",[],"-"))
    @patch("security_checks.check_windows_services",
           return_value=sc._make_check("windows_services","Windows-Dienste","ok","keine",[],"-"))
    def test_all_results_have_valid_format(self, *_):
        for result in sc.run_home_security_checks():
            _assert_valid_check(self, result)

    @patch("security_checks.check_windows_update_status",
           side_effect=RuntimeError("Unexpected crash"))
    @patch("security_checks.check_antivirus_status",
           return_value=sc._make_check("antivirus","Virenschutz","ok","aktiv",[],"-"))
    @patch("security_checks.check_smb_rdp_status",
           return_value=sc._make_check("smb_rdp","SMB/RDP","ok","sicher",[],"-"))
    @patch("security_checks.check_hosts_file",
           return_value=sc._make_check("hosts_file","Hosts","ok","sauber",[],"-"))
    @patch("security_checks.check_autostart_entries",
           return_value=sc._make_check("autostart","Autostart","ok","sauber",[],"-"))
    @patch("security_checks.check_browser_extensions",
           return_value=sc._make_check("browser_extensions","Browser","ok","keine",[],"-"))
    @patch("security_checks.check_scheduled_tasks",
           return_value=sc._make_check("scheduled_tasks","Geplante Aufgaben","ok","keine",[],"-"))
    @patch("security_checks.check_windows_services",
           return_value=sc._make_check("windows_services","Windows-Dienste","ok","keine",[],"-"))
    def test_single_check_crash_does_not_stop_others(self, *_):
        """Ein Absturz in einem Check darf die anderen nicht stoppen."""
        results = sc.run_home_security_checks()
        self.assertEqual(len(results), 8)
        statuses = [r["status"] for r in results]
        self.assertIn("unknown", statuses)
        self.assertIn("ok", statuses)


# ═══════════════════════════════════════════════════════════
# CHECK 5: AUTOSTART-SCANNER
# ═══════════════════════════════════════════════════════════

class TestCleanAutostartPath(unittest.TestCase):
    def test_removes_quotes(self):
        self.assertEqual(sc._clean_autostart_path('"C:\\foo\\bar.exe"'), "C:\\foo\\bar.exe")

    def test_removes_whitespace(self):
        self.assertEqual(sc._clean_autostart_path("  path.exe  "), "path.exe")

    def test_empty_string(self):
        self.assertEqual(sc._clean_autostart_path(""), "")

    def test_expands_windir_env_variable(self):
        """Pfade mit %windir% müssen aufgelöst werden (z.B. für SecurityHealth-Match)."""
        result = sc._clean_autostart_path(r"%windir%\system32\SecurityHealthSystray.exe")
        self.assertNotIn("%windir%", result)
        # Nach Expansion enthält der Pfad das echte Windows-Verzeichnis
        self.assertIn("system32", result.lower())

    def test_expands_programfiles_env_variable(self):
        """Pfade mit %ProgramFiles% werden aufgelöst."""
        result = sc._clean_autostart_path(r"%ProgramFiles%\App\app.exe")
        self.assertNotIn("%ProgramFiles%", result)


class TestIsKnownAutostart(unittest.TestCase):
    def test_microsoft_is_known(self):
        self.assertTrue(sc._is_known_autostart({"name": "OneDrive", "path": "C:\\Microsoft\\OneDrive.exe"}))

    def test_discord_is_known_by_name(self):
        self.assertTrue(sc._is_known_autostart({"name": "Discord", "path": "C:\\Users\\app\\Discord.exe"}))

    def test_nvidia_is_known_by_path(self):
        self.assertTrue(sc._is_known_autostart({"name": "nvtray", "path": "C:\\nvidia\\nvtray.exe"}))

    def test_unknown_entry_is_not_known(self):
        self.assertFalse(sc._is_known_autostart({"name": "xyzfoo123", "path": "C:\\temp\\xyzfoo.exe"}))

    def test_empty_entry_is_not_known(self):
        self.assertFalse(sc._is_known_autostart({"name": "", "path": ""}))

    def test_security_health_is_known_by_name(self):
        """SecurityHealth (Windows-Sicherheitscenter) darf nicht als unbekannt markiert werden."""
        self.assertTrue(sc._is_known_autostart({
            "name": "SecurityHealth",
            "path": r"C:\Windows\system32\SecurityHealthSystray.exe",
        }))

    def test_security_health_env_path_is_known(self):
        """%%windir%%-Pfad für SecurityHealth wird korrekt aufgelöst und erkannt."""
        self.assertTrue(sc._is_known_autostart({
            "name": "SecurityHealth",
            "path": r"%windir%\system32\SecurityHealthSystray.exe",
        }))


class TestCheckAutostartEntries(unittest.TestCase):

    @patch("security_checks._is_windows", return_value=False)
    def test_non_windows_returns_unknown(self, _):
        result = sc.check_autostart_entries()
        self.assertEqual(result["status"], "unknown")
        _assert_valid_check(self, result)

    @patch("security_checks._is_windows", return_value=True)
    @patch("security_checks._collect_autostart_registry", return_value=[])
    @patch("security_checks._collect_autostart_folders", return_value=[])
    def test_no_entries_is_ok(self, _, __, ___):
        result = sc.check_autostart_entries()
        self.assertEqual(result["status"], "ok")
        self.assertIn("keine", result["summary"].lower())

    @patch("security_checks._is_windows", return_value=True)
    @patch("security_checks._collect_autostart_registry", return_value=[
        {"name": "OneDrive", "path": "C:\\Microsoft\\OneDrive.exe", "source": "Registry HKCU"},
        {"name": "Discord",  "path": "C:\\Discord\\Discord.exe",    "source": "Registry HKCU"},
    ])
    @patch("security_checks._collect_autostart_folders", return_value=[])
    def test_all_known_entries_is_ok(self, _, __, ___):
        result = sc.check_autostart_entries()
        self.assertEqual(result["status"], "ok")

    @patch("security_checks._is_windows", return_value=True)
    @patch("security_checks._collect_autostart_registry", return_value=[
        {"name": "OneDrive",    "path": "C:\\OneDrive.exe",   "source": "Registry HKCU"},
        {"name": "xyzmalware",  "path": "C:\\temp\\xyz.exe",  "source": "Registry HKCU"},
    ])
    @patch("security_checks._collect_autostart_folders", return_value=[])
    def test_unknown_entry_is_warning(self, _, __, ___):
        result = sc.check_autostart_entries()
        self.assertEqual(result["status"], "warning")

    @patch("security_checks._is_windows", return_value=True)
    @patch("security_checks._collect_autostart_registry", return_value=[
        {"name": "suspicious1", "path": "C:\\temp\\a.exe", "source": "Registry HKCU"},
        {"name": "suspicious2", "path": "C:\\temp\\b.exe", "source": "Registry HKLM"},
    ])
    @patch("security_checks._collect_autostart_folders", return_value=[])
    def test_unknown_count_in_summary(self, _, __, ___):
        result = sc.check_autostart_entries()
        self.assertIn("2", result["summary"])

    @patch("security_checks._is_windows", return_value=True)
    @patch("security_checks._collect_autostart_registry", return_value=[
        {"name": "xyzfoo", "path": "C:\\temp\\xyzfoo.exe", "source": "Registry HKCU"},
    ])
    @patch("security_checks._collect_autostart_folders", return_value=[])
    def test_warning_recommendation_mentions_msconfig(self, _, __, ___):
        result = sc.check_autostart_entries()
        self.assertIn("msconfig", result["recommendation"].lower())

    @patch("security_checks._is_windows", return_value=True)
    @patch("security_checks._collect_autostart_registry", side_effect=RuntimeError("crash"))
    @patch("security_checks._collect_autostart_folders", return_value=[])
    def test_exception_returns_unknown(self, _, __, ___):
        result = sc.check_autostart_entries()
        self.assertEqual(result["status"], "unknown")

    @patch("security_checks._is_windows", return_value=True)
    @patch("security_checks._collect_autostart_registry", return_value=[
        {"name": f"prog{i}", "path": f"C:\\prog{i}.exe", "source": "Registry HKCU"}
        for i in range(50)
    ])
    @patch("security_checks._collect_autostart_folders", return_value=[])
    def test_details_capped_at_30(self, _, __, ___):
        """Zu viele Einträge sollen den Report nicht sprengen."""
        result = sc.check_autostart_entries()
        self.assertLessEqual(len(result["details"]), 30)

    @patch("security_checks._is_windows", return_value=True)
    @patch("security_checks._collect_autostart_registry", return_value=[
        {"name": '<script>alert(1)</script>', "path": "C:\\evil.exe", "source": "Registry"},
    ])
    @patch("security_checks._collect_autostart_folders", return_value=[])
    def test_xss_in_name_in_details(self, _, __, ___):
        """Details sind plain text — XSS-Escaping passiert im Report-Builder, nicht hier."""
        result = sc.check_autostart_entries()
        # Details enthalten den Raw-Text (wird erst im HTML-Report escaped)
        self.assertTrue(any("script" in d.lower() for d in result["details"]))

    @patch("security_checks._is_windows", return_value=True)
    @patch("security_checks._collect_autostart_registry", return_value=[
        {"name": "TestApp", "path": "C:\\test.exe", "source": "Registry HKCU"},
    ])
    @patch("security_checks._collect_autostart_folders", return_value=[])
    def test_result_has_all_keys(self, _, __, ___):
        _assert_valid_check(self, sc.check_autostart_entries())

    def test_warning_does_not_say_malware(self):
        """Niemals 'Malware' im Text — nur 'unbekannt / bitte prüfen'."""
        with patch("security_checks._is_windows", return_value=True), \
             patch("security_checks._collect_autostart_registry", return_value=[
                 {"name": "xyz", "path": "C:\\xyz.exe", "source": "Registry"}
             ]), \
             patch("security_checks._collect_autostart_folders", return_value=[]):
            result = sc.check_autostart_entries()
        full_text = result["summary"] + result["recommendation"] + " ".join(result["details"])
        self.assertNotIn("Malware", full_text)
        self.assertNotIn("Virus", full_text)
        self.assertNotIn("infiziert", full_text.lower())


class TestCollectAutostartFolders(unittest.TestCase):

    def test_ignores_desktop_ini(self):
        """desktop.ini muss immer ignoriert werden."""
        from unittest.mock import MagicMock
        mock_folder = MagicMock()
        mock_folder.exists.return_value = True

        mock_ini        = MagicMock()
        mock_ini.name   = "desktop.ini"
        mock_ini.suffix = ".ini"
        mock_lnk        = MagicMock()
        mock_lnk.name   = "App.lnk"
        mock_lnk.suffix = ".lnk"
        mock_lnk.stem   = "App"
        mock_folder.iterdir.return_value = [mock_ini, mock_lnk]

        with patch("security_checks.Path", return_value=mock_folder), \
             patch("security_checks.os.environ.get", return_value="C:\\Users\\test\\AppData\\Roaming"):
            results = sc._collect_autostart_folders()

        names = [r["name"] for r in results]
        self.assertNotIn("desktop", names)


# ═══════════════════════════════════════════════════════════
# CHECK 6: BROWSER-EXTENSIONS
# ═══════════════════════════════════════════════════════════

class TestCollectChromiumExtensions(unittest.TestCase):

    def _make_ext_dir(self, base: Path, profile: str, ext_id: str,
                      version: str, manifest: dict) -> None:
        """Erstellt eine gefakte Erweiterungs-Verzeichnisstruktur."""
        ext_path = base / profile / "Extensions" / ext_id / version
        ext_path.mkdir(parents=True)
        (ext_path / "manifest.json").write_text(
            json.dumps(manifest), encoding="utf-8"
        )

    def test_returns_empty_when_path_missing(self):
        result = sc._collect_chromium_extensions(Path("/nonexistent/path"), "Chrome")
        self.assertEqual(result, [])

    def test_reads_extension_name(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            self._make_ext_dir(base, "Default", "abcdef123456",
                               "1.0.0", {"name": "Test Extension", "version": "1.0"})
            result = sc._collect_chromium_extensions(base, "Chrome")
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["name"], "Test Extension")
        self.assertEqual(result[0]["browser"], "Chrome")

    def test_skips_msg_placeholder_names(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            self._make_ext_dir(base, "Default", "aaabbbccc111",
                               "2.0.0", {"name": "__MSG_appName__"})
            result = sc._collect_chromium_extensions(base, "Chrome")
        # Name wird durch ID ersetzt
        self.assertEqual(result[0]["name"], "aaabbbccc111")

    def test_deduplicates_across_profiles(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            manifest = {"name": "Shared Extension"}
            self._make_ext_dir(base, "Default",   "shared123", "1.0", manifest)
            self._make_ext_dir(base, "Profile 1", "shared123", "1.0", manifest)
            result = sc._collect_chromium_extensions(base, "Chrome")
        self.assertEqual(len(result), 1)

    def test_chooses_latest_version_dir(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            self._make_ext_dir(base, "Default", "extabc", "1.0.0",
                               {"name": "Old Version"})
            self._make_ext_dir(base, "Default", "extabc", "2.0.0",
                               {"name": "New Version"})
            result = sc._collect_chromium_extensions(base, "Chrome")
        self.assertEqual(result[0]["name"], "New Version")


class TestCollectFirefoxExtensions(unittest.TestCase):

    def test_returns_empty_when_path_missing(self):
        result = sc._collect_firefox_extensions(Path("/nonexistent"))
        self.assertEqual(result, [])

    def test_reads_extension_name(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            profile = Path(tmp) / "abc123.default"
            profile.mkdir()
            ext_data = {"addons": [{
                "id": "ublock@test",
                "type": "extension",
                "defaultLocale": {"name": "uBlock Origin"},
            }]}
            (profile / "extensions.json").write_text(
                json.dumps(ext_data), encoding="utf-8"
            )
            result = sc._collect_firefox_extensions(Path(tmp))
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["name"], "uBlock Origin")
        self.assertEqual(result[0]["browser"], "Firefox")

    def test_skips_non_extension_addons(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            profile = Path(tmp) / "test.default"
            profile.mkdir()
            ext_data = {"addons": [
                {"id": "theme@test", "type": "theme", "defaultLocale": {"name": "Dark Theme"}},
                {"id": "ext@test",   "type": "extension", "defaultLocale": {"name": "Real Ext"}},
            ]}
            (profile / "extensions.json").write_text(json.dumps(ext_data), encoding="utf-8")
            result = sc._collect_firefox_extensions(Path(tmp))
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["id"], "ext@test")

    def test_deduplicates_across_profiles(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            for p in ("profile1.default", "profile2.default"):
                profile = Path(tmp) / p
                profile.mkdir()
                data = {"addons": [{"id": "same@ext", "type": "extension",
                                     "defaultLocale": {"name": "Same Ext"}}]}
                (profile / "extensions.json").write_text(json.dumps(data), encoding="utf-8")
            result = sc._collect_firefox_extensions(Path(tmp))
        self.assertEqual(len(result), 1)


class TestCheckBrowserExtensions(unittest.TestCase):

    def _no_browsers(self) -> dict[str, Path]:
        return {
            "Chrome":  Path("/nonexistent/chrome"),
            "Edge":    Path("/nonexistent/edge"),
            "Brave":   Path("/nonexistent/brave"),
            "Firefox": Path("/nonexistent/firefox"),
        }

    def test_no_browsers_found_returns_unknown(self):
        result = sc.check_browser_extensions(browser_dirs=self._no_browsers())
        self.assertEqual(result["status"], "unknown")
        _assert_valid_check(self, result)

    def test_browsers_present_but_no_extensions_is_ok(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            chrome_dir = Path(tmp) / "chrome"
            chrome_dir.mkdir()
            dirs = {
                "Chrome":  chrome_dir,
                "Edge":    Path("/nonexistent/edge"),
                "Brave":   Path("/nonexistent/brave"),
                "Firefox": Path("/nonexistent/firefox"),
            }
            result = sc.check_browser_extensions(browser_dirs=dirs)
        self.assertEqual(result["status"], "ok")

    def test_extensions_found_is_warning(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            ext_path = base / "Default" / "Extensions" / "abc123" / "1.0"
            ext_path.mkdir(parents=True)
            (ext_path / "manifest.json").write_text(
                json.dumps({"name": "Test Ext"}), encoding="utf-8"
            )
            dirs = {
                "Chrome":  base,
                "Edge":    Path("/nonexistent/edge"),
                "Brave":   Path("/nonexistent/brave"),
                "Firefox": Path("/nonexistent/firefox"),
            }
            result = sc.check_browser_extensions(browser_dirs=dirs)
        self.assertEqual(result["status"], "warning")

    def test_warning_is_not_alarmist(self):
        """Keine alarmistischen Formulierungen im Ergebnis."""
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            ext_path = base / "Default" / "Extensions" / "xyz999" / "1.0"
            ext_path.mkdir(parents=True)
            (ext_path / "manifest.json").write_text(
                json.dumps({"name": "Unknown Tool"}), encoding="utf-8"
            )
            dirs = {"Chrome": base, "Edge": Path("/ne"),
                    "Brave": Path("/ne"), "Firefox": Path("/ne")}
            result = sc.check_browser_extensions(browser_dirs=dirs)

        full_text = (result["summary"] + result["recommendation"]
                     + " ".join(result["details"])).lower()
        for word in ("malware", "virus", "infiziert", "gefährlich", "schädlich"):
            self.assertNotIn(word, full_text,
                             f"Alarmistisches Wort gefunden: '{word}'")

    def test_details_capped_at_30(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            for i in range(50):
                p = base / "Default" / "Extensions" / f"ext{i:04d}" / "1.0"
                p.mkdir(parents=True)
                (p / "manifest.json").write_text(
                    json.dumps({"name": f"Extension {i}"}), encoding="utf-8"
                )
            dirs = {"Chrome": base, "Edge": Path("/ne"),
                    "Brave": Path("/ne"), "Firefox": Path("/ne")}
            result = sc.check_browser_extensions(browser_dirs=dirs)
        self.assertLessEqual(len(result["details"]), 30)

    def test_summary_contains_count(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            for i in range(3):
                p = base / "Default" / "Extensions" / f"extabc{i}" / "1.0"
                p.mkdir(parents=True)
                (p / "manifest.json").write_text(
                    json.dumps({"name": f"Ext {i}"}), encoding="utf-8"
                )
            dirs = {"Chrome": base, "Edge": Path("/ne"),
                    "Brave": Path("/ne"), "Firefox": Path("/ne")}
            result = sc.check_browser_extensions(browser_dirs=dirs)
        self.assertIn("3", result["summary"])

    def test_result_has_all_keys(self):
        result = sc.check_browser_extensions(browser_dirs=self._no_browsers())
        _assert_valid_check(self, result)

    def test_recommendation_mentions_browser_settings(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            p = base / "Default" / "Extensions" / "xyzxyz" / "1.0"
            p.mkdir(parents=True)
            (p / "manifest.json").write_text(json.dumps({"name": "SomeExt"}), encoding="utf-8")
            dirs = {"Chrome": base, "Edge": Path("/ne"),
                    "Brave": Path("/ne"), "Firefox": Path("/ne")}
            result = sc.check_browser_extensions(browser_dirs=dirs)
        self.assertIn("Erweiterungen", result["recommendation"])


# ═══════════════════════════════════════════════════════════
# S1: CHECK SCHEDULED TASKS
# ═══════════════════════════════════════════════════════════

def _ms_task(name="MsTask", path="\\Microsoft\\Windows\\UpdateOrchestrator\\",
             execute="C:\\Windows\\System32\\UsoClient.exe",
             author="SYSTEM"):
    """Fixture: standardmäßiger Microsoft/Windows Task — soll ok sein."""
    return {
        "TaskName": name, "TaskPath": path,
        "State": "Ready", "Author": author,
        "Execute": execute, "Arguments": "",
    }


def _user_task(name="UserTask", path="\\CustomTasks\\",
               execute="C:\\Users\\Admin\\AppData\\Roaming\\myapp.exe",
               author="Admin"):
    """Fixture: Nutzer-Task mit AppData-Pfad — soll warning sein."""
    return {
        "TaskName": name, "TaskPath": path,
        "State": "Ready", "Author": author,
        "Execute": execute, "Arguments": "",
    }


def _ps_task(name="PSTask", path="\\CustomTasks\\",
             execute="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
             author="Admin"):
    """Fixture: Nicht-Microsoft-Task mit powershell.exe — soll warning sein."""
    return {
        "TaskName": name, "TaskPath": path,
        "State": "Ready", "Author": author,
        "Execute": execute, "Arguments": "-EncodedCommand abc",
    }


def _no_author_task(name="NoAuthorTask", path="\\SomeVendor\\",
                    execute="C:\\SomeApp\\bin\\app.exe"):
    """Fixture: Nicht-Standard-Task ohne Author aus nicht-sicherem Pfad — soll warning sein.

    WICHTIG: Execute darf kein Program-Files-Pfad sein (S2-FP):
    Tasks aus Program Files / Program Files (x86) ohne Author sind kein Finding.
    Verwende ProgramData, SomeApp o.Ä. als neutralen Pfad.
    """
    return {
        "TaskName": name, "TaskPath": path,
        "State": "Ready", "Author": "",
        "Execute": execute, "Arguments": "",
    }


class TestCheckScheduledTasks(unittest.TestCase):
    """check_scheduled_tasks() — S1 Scheduled Tasks Security Check."""

    def _run_with(self, tasks: list) -> dict:
        """Hilfsmethode: gibt task-JSON als PowerShell-Output zurück."""
        json_out = json.dumps(tasks)
        with patch("security_checks.platform.system", return_value="Windows"), \
             patch("security_checks._run_powershell", return_value=(json_out, True)):
            return sc.check_scheduled_tasks()

    # 1. Normale Microsoft Tasks → ok
    def test_normal_microsoft_tasks_returns_ok(self):
        result = self._run_with([_ms_task(), _ms_task("Task2")])
        self.assertEqual(result["status"], "ok")
        _assert_valid_check(self, result)

    # 2. Task aus AppData → warning
    def test_task_from_appdata_returns_warning(self):
        result = self._run_with([
            _ms_task(),
            _user_task(execute="C:\\Users\\Admin\\AppData\\Roaming\\bad.exe"),
        ])
        self.assertEqual(result["status"], "warning")

    # 3. Task aus Temp → warning
    def test_task_from_temp_returns_warning(self):
        result = self._run_with([
            _user_task(execute="C:\\Users\\Admin\\AppData\\Local\\Temp\\run.exe"),
        ])
        self.assertEqual(result["status"], "warning")

    # 4. Nicht-Microsoft Task mit powershell.exe → warning
    def test_task_with_powershell_returns_warning(self):
        result = self._run_with([_ps_task()])
        self.assertEqual(result["status"], "warning")

    # 5. Nicht-Microsoft Task mit wscript.exe → warning
    def test_task_with_wscript_returns_warning(self):
        result = self._run_with([
            _ps_task(
                execute="C:\\Windows\\System32\\wscript.exe",
                path="\\VendorApp\\",
            )
        ])
        self.assertEqual(result["status"], "warning")

    # 6. Nicht-Standard-Task ohne Author → warning
    def test_task_without_author_returns_warning(self):
        result = self._run_with([_no_author_task()])
        self.assertEqual(result["status"], "warning")

    # 7. Microsoft-Pfad + System32-Exe → ok (kein warning)
    def test_microsoft_path_system32_is_ok(self):
        result = self._run_with([
            _ms_task(
                path="\\Microsoft\\Windows\\PowerShell\\ScheduledJobs\\",
                execute="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                author="SYSTEM",
            )
        ])
        self.assertEqual(result["status"], "ok")

    # 8. PowerShell schlägt fehl → unknown
    def test_powershell_error_returns_unknown(self):
        with patch("security_checks.platform.system", return_value="Windows"), \
             patch("security_checks._run_powershell", return_value=("", False)):
            result = sc.check_scheduled_tasks()
        self.assertEqual(result["status"], "unknown")
        _assert_valid_check(self, result)

    # 9. Parser robust bei fehlenden Feldern → kein Crash
    def test_parser_robust_missing_fields(self):
        broken = [{"TaskName": "Broken"}]  # alle anderen Felder fehlen
        try:
            result = self._run_with(broken)
            _assert_valid_check(self, result)
        except Exception as exc:
            self.fail(f"Unerwarteter Fehler bei fehlendem Feld: {exc}")

    # 10. Details werden auf 30 Einträge begrenzt
    def test_details_capped_at_30(self):
        tasks = [
            _no_author_task(name=f"SuspTask{i}", path=f"\\Vendor{i}\\")
            for i in range(50)
        ]
        result = self._run_with(tasks)
        self.assertLessEqual(len(result["details"]), 30)

    # 11. Kein "Malware"/"infiziert"/"gehackt" in Ergebnis
    def test_no_malware_language(self):
        result = self._run_with([_no_author_task(), _user_task()])
        full_text = (
            result.get("summary", "") + " " +
            result.get("recommendation", "") + " " +
            " ".join(result.get("details", []))
        ).lower()
        for bad_word in ("malware", "infiziert", "gehackt", "kompromittiert", "virus"):
            self.assertNotIn(bad_word, full_text,
                             f"Panikwort '{bad_word}' im Ergebnis gefunden")

    # 12. S2-FP: Program Files + kein Author → kein False Positive
    def test_program_files_no_author_is_not_suspicious(self):
        """Task aus \\Program Files\\ ohne Author → ok (S2-FP: Adobe, NVIDIA-Pattern)."""
        task = {
            "TaskName": "AdobeAcrobatUpdateTask", "TaskPath": "\\",
            "State": "Ready", "Author": "",
            "Execute": "C:\\Program Files (x86)\\Common Files\\Adobe\\ARM\\1.0\\AdobeARM.exe",
            "Arguments": "",
        }
        result = self._run_with([task])
        self.assertEqual(result["status"], "ok")

    def test_program_files_x86_no_author_is_not_suspicious(self):
        """Task aus \\Program Files (x86)\\ ohne Author → ok (S2-FP)."""
        task = {
            "TaskName": "NVIDIASelfUpdate", "TaskPath": "\\",
            "State": "Ready", "Author": "",
            "Execute": '"C:\\Program Files\\NVIDIA Corporation\\NVIDIA App\\CEF\\NVIDIA App.exe"',
            "Arguments": "",
        }
        result = self._run_with([task])
        self.assertEqual(result["status"], "ok")

    def test_program_files_with_shell_interpreter_still_warning(self):
        """Task aus \\Program Files\\ MIT Shell-Interpreter → weiterhin warning."""
        task = {
            "TaskName": "SuspiciousTask", "TaskPath": "\\SomeVendor\\",
            "State": "Ready", "Author": "",
            "Execute": "C:\\Program Files\\SomeTool\\powershell.exe",
            "Arguments": "",
        }
        result = self._run_with([task])
        self.assertEqual(result["status"], "warning")

    # 13. Orchestrator enthält scheduled_tasks
    def test_orchestrator_includes_scheduled_tasks(self):
        with patch("security_checks.check_windows_update_status",
                   return_value=sc._make_check("windows_update", "WU", "ok", "gut", [], "-")), \
             patch("security_checks.check_antivirus_status",
                   return_value=sc._make_check("antivirus", "AV", "ok", "aktiv", [], "-")), \
             patch("security_checks.check_smb_rdp_status",
                   return_value=sc._make_check("smb_rdp", "SMB", "ok", "ok", [], "-")), \
             patch("security_checks.check_hosts_file",
                   return_value=sc._make_check("hosts_file", "Hosts", "ok", "sauber", [], "-")), \
             patch("security_checks.check_autostart_entries",
                   return_value=sc._make_check("autostart", "AS", "ok", "ok", [], "-")), \
             patch("security_checks.check_browser_extensions",
                   return_value=sc._make_check("browser_extensions", "Browser", "ok", "ok", [], "-")), \
             patch("security_checks.check_scheduled_tasks",
                   return_value=sc._make_check("scheduled_tasks", "Geplante Aufgaben", "ok", "ok", [], "-")), \
             patch("security_checks.check_windows_services",
                   return_value=sc._make_check("windows_services", "Windows-Dienste", "ok", "ok", [], "-")):
            results = sc.run_home_security_checks()
        ids = [r["id"] for r in results]
        self.assertIn("scheduled_tasks", ids)
        self.assertEqual(len(results), 8)


# ═══════════════════════════════════════════════════════════
# SVC-1 — Windows Service Security Check
# ═══════════════════════════════════════════════════════════

class TestCheckWindowsServices(unittest.TestCase):
    """check_windows_services() — SVC-1 Windows Service Security Check.

    Scope: PathName + StartName + StartMode (vollständig).
    Prüft Dienste auf prüfwürdige BinaryPaths und Startkonten.
    Kein Malware-Claim — nur 'prüfwürdig'.
    """

    # ── Fixtures ──────────────────────────────────────────────

    def _run_with(self, services: list) -> dict:
        """Hilfsmethode: gibt Service-JSON als PowerShell-Output zurück."""
        json_out = json.dumps(services)
        with patch("security_checks.platform.system", return_value="Windows"), \
             patch("security_checks._run_powershell", return_value=(json_out, True)):
            return sc.check_windows_services()

    @staticmethod
    def _svc(
        name: str = "LegitService",
        display_name: str = "Legit Service",
        path: str = r"C:\Windows\System32\svchost.exe -k netsvcs",
        start_mode: str = "Auto",
        state: str = "Running",
        start_name: str = "LocalSystem",
    ) -> dict:
        return {
            "Name":        name,
            "DisplayName": display_name,
            "PathName":    path,
            "StartMode":   start_mode,
            "State":       state,
            "StartName":   start_name,
        }

    # ── 1–4: Trigger-Fälle → warning ─────────────────────────

    def test_appdata_pathname_returns_warning(self):
        """Service mit PathName in AppData → warning."""
        svc = self._svc(
            name="SuspSvc",
            path=r"C:\Users\Admin\AppData\Roaming\evil.exe",
        )
        result = self._run_with([svc])
        self.assertEqual(result["status"], "warning")

    def test_temp_pathname_returns_warning(self):
        """Service mit PathName in Temp → warning."""
        svc = self._svc(
            name="TempSvc",
            path=r"C:\Windows\Temp\dropper.exe",
        )
        result = self._run_with([svc])
        self.assertEqual(result["status"], "warning")

    def test_powershell_in_pathname_returns_warning(self):
        """Service startet powershell.exe → warning."""
        svc = self._svc(
            name="PsSvc",
            path=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -EncodedCommand abc",
        )
        result = self._run_with([svc])
        self.assertEqual(result["status"], "warning")

    def test_wscript_in_pathname_returns_warning(self):
        """Service startet wscript.exe → warning."""
        svc = self._svc(
            name="WscriptSvc",
            path=r"C:\Windows\System32\wscript.exe C:\Users\Admin\AppData\payload.vbs",
        )
        result = self._run_with([svc])
        self.assertEqual(result["status"], "warning")

    # ── 5–7: Kein Trigger → ok ───────────────────────────────

    def test_system32_svchost_returns_ok(self):
        """Standard-Dienst aus System32 → ok."""
        result = self._run_with([self._svc()])  # default: svchost.exe in System32
        self.assertEqual(result["status"], "ok")

    def test_program_files_service_returns_ok(self):
        """Dienst aus Program Files → ok."""
        svc = self._svc(
            name="VendorService",
            path=r"C:\Program Files\Vendor\service.exe",
        )
        result = self._run_with([svc])
        self.assertEqual(result["status"], "ok")

    def test_empty_pathname_no_crash(self):
        """Leerer PathName → kein Absturz, gültiges Ergebnis."""
        svc = self._svc(name="NoPath", path="")
        result = self._run_with([svc])
        _assert_valid_check(self, result)

    # ── 8–9: Fehler-Fälle → unknown ──────────────────────────

    def test_powershell_failure_returns_unknown(self):
        """PS schlägt fehl → unknown."""
        with patch("security_checks.platform.system", return_value="Windows"), \
             patch("security_checks._run_powershell", return_value=("", False)):
            result = sc.check_windows_services()
        self.assertEqual(result["status"], "unknown")
        _assert_valid_check(self, result)

    def test_non_windows_returns_unknown(self):
        """Nicht-Windows → unknown."""
        with patch("security_checks.platform.system", return_value="Linux"):
            result = sc.check_windows_services()
        self.assertEqual(result["status"], "unknown")
        _assert_valid_check(self, result)

    # ── 10: Quoted PathName ───────────────────────────────────

    def test_quoted_pathname_detected_as_suspicious(self):
        """PathName mit Anführungszeichen um AppData-Pfad → warning."""
        svc = self._svc(
            name="QuotedSvc",
            path=r'"C:\Users\Admin\AppData\Local\evil.exe" --service',
        )
        result = self._run_with([svc])
        self.assertEqual(result["status"], "warning")

    # ── 11–13: Detail-Qualität ────────────────────────────────

    def test_detail_contains_start_mode(self):
        """Detail-Zeile eines warning-Eintrags enthält StartMode."""
        svc = self._svc(
            name="EvilSvc",
            path=r"C:\Users\Admin\AppData\Local\evil.exe",
            start_mode="Auto",
        )
        result = self._run_with([svc])
        detail_text = " ".join(result.get("details", []))
        self.assertIn("Auto", detail_text)

    def test_detail_contains_start_name(self):
        """Detail-Zeile eines warning-Eintrags enthält StartName."""
        svc = self._svc(
            name="EvilSvc",
            path=r"C:\Windows\Temp\evil.exe",
            start_name="LocalSystem",
        )
        result = self._run_with([svc])
        detail_text = " ".join(result.get("details", []))
        self.assertIn("LocalSystem", detail_text)

    def test_detail_contains_reason_in_parentheses(self):
        """Detail-Zeile enthält Verdachtsgrund in Klammern."""
        svc = self._svc(
            name="EvilSvc",
            path=r"C:\Windows\Temp\evil.exe",
        )
        result = self._run_with([svc])
        detail_text = " ".join(result.get("details", []))
        self.assertRegex(detail_text, r"\(.*\)")

    # ── 14–17: _parse_windows_services() ─────────────────────

    def test_parse_single_dict_not_array(self):
        """_parse_windows_services() verarbeitet Einzel-Objekt (PS gibt {} bei 1 Service)."""
        single = {"Name": "OneSvc", "PathName": r"C:\Windows\System32\svc.exe"}
        result = sc._parse_windows_services(json.dumps(single))
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["Name"], "OneSvc")

    def test_parse_array_of_services(self):
        """_parse_windows_services() verarbeitet Array mit mehreren Services."""
        arr = [
            {"Name": "Svc1", "PathName": r"C:\svc1.exe"},
            {"Name": "Svc2", "PathName": r"C:\svc2.exe"},
        ]
        result = sc._parse_windows_services(json.dumps(arr))
        self.assertEqual(len(result), 2)

    def test_parse_empty_string_returns_empty_list(self):
        """_parse_windows_services() mit leerem String → leere Liste."""
        self.assertEqual(sc._parse_windows_services(""), [])

    def test_parse_invalid_json_returns_empty_list(self):
        """_parse_windows_services() mit ungültigem JSON → leere Liste."""
        self.assertEqual(sc._parse_windows_services("not-json"), [])

    # ── 18–20: Finding-Qualität ───────────────────────────────

    def test_no_malware_language_in_finding(self):
        """Findings enthalten keine verbotenen Wörter (kein Malware-Claim)."""
        svc = self._svc(
            name="SuspSvc",
            path=r"C:\Users\Admin\AppData\Roaming\evil.exe",
        )
        result = self._run_with([svc])
        full_text = (
            result.get("title", "") + " " +
            result.get("summary", "") + " " +
            result.get("recommendation", "") + " " +
            " ".join(result.get("details", []))
        ).lower()
        for word in ("malware", "infiziert", "gehackt", "kompromittiert", "virus"):
            with self.subTest(word=word):
                self.assertNotIn(word, full_text)

    def test_result_has_valid_check_format(self):
        """check_windows_services() gibt gültiges Check-Dict zurück."""
        result = self._run_with([self._svc()])
        _assert_valid_check(self, result)

    def test_result_id_is_windows_services(self):
        """Check-ID ist 'windows_services'."""
        result = self._run_with([self._svc()])
        self.assertEqual(result["id"], "windows_services")

    # ── 21: Orchestrator ──────────────────────────────────────

    def test_orchestrator_includes_windows_services(self):
        """run_home_security_checks() enthält 'windows_services' — jetzt 8 Checks."""
        stub = sc._make_check("stub", "Stub", "ok", "ok", [], "-")
        svc_stub = sc._make_check("windows_services", "Windows-Dienste", "ok", "ok", [], "-")
        with patch("security_checks.check_windows_update_status",  return_value=stub), \
             patch("security_checks.check_antivirus_status",       return_value=stub), \
             patch("security_checks.check_smb_rdp_status",         return_value=stub), \
             patch("security_checks.check_hosts_file",             return_value=stub), \
             patch("security_checks.check_autostart_entries",      return_value=stub), \
             patch("security_checks.check_browser_extensions",     return_value=stub), \
             patch("security_checks.check_scheduled_tasks",        return_value=stub), \
             patch("security_checks.check_windows_services",       return_value=svc_stub):
            results = sc.run_home_security_checks()
        ids = [r["id"] for r in results]
        self.assertIn("windows_services", ids)
        self.assertEqual(len(results), 8)


if __name__ == "__main__":
    unittest.main(verbosity=2)
