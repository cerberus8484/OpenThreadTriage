"""Tests fuer findings.py — Commit 1: Fundament + remote_access_stacking.

Getestet wird:
  - Evidence- und Finding-Datenmodell
  - build_findings() gibt leere Liste bei fehlenden Signalen
  - Regel remote_access_stacking: RDP aktiv + Remote-Tool im Autostart
  - Jedes Finding enthaelt vollstaendige Evidence-Objekte
  - Keine Malware-Behauptungen im Text
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import findings

# ─────────────────────────────────────────────────────────────
# Hilfsmethoden
# ─────────────────────────────────────────────────────────────

def _make_rdp_active() -> dict:
    """security_check-Ergebnis: RDP ist aktiv."""
    return {
        "id":             "smb_rdp",
        "title":          "Gefaehrliche Windows-Freigaben",
        "status":         "warning",
        "summary":        "Remote Desktop (RDP) ist aktiv",
        "details":        ["SMBv1: Status unbekannt", "Remote Desktop (RDP): Aktiv"],
        "recommendation": "RDP deaktivieren wenn nicht benoetigt.",
    }


def _make_rdp_inactive() -> dict:
    """security_check-Ergebnis: RDP ist inaktiv."""
    return {
        "id":             "smb_rdp",
        "title":          "Gefaehrliche Windows-Freigaben",
        "status":         "ok",
        "summary":        "Keine Remotezugriffe aktiv.",
        "details":        ["SMBv1: inaktiv", "Remote Desktop (RDP): Deaktiviert"],
        "recommendation": "Keine Aktion erforderlich.",
    }


def _make_autostart_with_vnc() -> dict:
    """security_check-Ergebnis: TightVNC im Autostart."""
    return {
        "id":             "autostart",
        "title":          "Autostart-Programme",
        "status":         "warning",
        "summary":        "3 unbekannte Autostart-Eintraege gefunden (10 gesamt).",
        "details":        [
            r'⚠ tvncontrol  |  C:\Program Files\TightVNC\tvnserver.exe" -controlservice -slave  [Registry HKLM]',
            "✓ OneDrive  [Registry HKCU]",
            "✓ Discord  [Registry HKCU]",
        ],
        "recommendation": "Unbekannte Eintraege pruefen.",
    }


def _make_autostart_clean() -> dict:
    """security_check-Ergebnis: keine Remote-Access-Tools im Autostart."""
    return {
        "id":             "autostart",
        "title":          "Autostart-Programme",
        "status":         "ok",
        "summary":        "Alle Eintraege bekannt.",
        "details":        ["✓ OneDrive  [Registry HKCU]", "✓ Discord  [Registry HKCU]"],
        "recommendation": "Keine Aktion erforderlich.",
    }


def _make_autostart_with_teamviewer() -> dict:
    """security_check-Ergebnis: TeamViewer im Autostart."""
    return {
        "id":      "autostart",
        "status":  "ok",
        "summary": "Alle Eintraege bekannt.",
        "details": [r"✓ TeamViewer  |  C:\Program Files\TeamViewer\TeamViewer.exe  [Registry HKLM]"],
        "recommendation": "",
    }


# ─────────────────────────────────────────────────────────────
# Tests: Datenmodell
# ─────────────────────────────────────────────────────────────

class TestEvidenceModel(unittest.TestCase):
    """Evidence-Dataclass hat die erwarteten Felder."""

    def test_evidence_required_fields(self):
        ev = findings.Evidence(
            source="security_check",
            check_id="smb_rdp",
            title="RDP aktiv",
            value="fDenyTSConnections = 0",
        )
        self.assertEqual(ev.source,   "security_check")
        self.assertEqual(ev.check_id, "smb_rdp")
        self.assertEqual(ev.title,    "RDP aktiv")
        self.assertEqual(ev.value,    "fDenyTSConnections = 0")
        self.assertIsNone(ev.raw_ref)

    def test_evidence_with_raw_ref(self):
        ev = findings.Evidence(
            source="security_check",
            check_id="autostart",
            title="TightVNC im Autostart",
            value=r"C:\Program Files\TightVNC\tvnserver.exe",
            raw_ref="autostart/registry_hklm",
        )
        self.assertEqual(ev.raw_ref, "autostart/registry_hklm")

    def test_evidence_is_frozen(self):
        ev = findings.Evidence(source="x", check_id="y", title="t", value="v")
        with self.assertRaises((AttributeError, TypeError)):
            ev.source = "changed"  # type: ignore[misc]


class TestFindingModel(unittest.TestCase):
    """Finding-Dataclass hat die erwarteten Felder."""

    def _make_finding(self) -> findings.Finding:
        ev = findings.Evidence(
            source="security_check", check_id="smb_rdp",
            title="RDP aktiv", value="aktiv",
        )
        return findings.Finding(
            finding_id="F-TEST-001",
            rule_id="test_rule",
            severity="warning",
            confidence="medium",
            category="remote_access",
            title="Test Finding",
            summary="Test Summary",
            evidence=(ev,),
            recommendation="Test Recommendation",
        )

    def test_finding_required_fields(self):
        f = self._make_finding()
        self.assertEqual(f.finding_id,  "F-TEST-001")
        self.assertEqual(f.rule_id,     "test_rule")
        self.assertEqual(f.severity,    "warning")
        self.assertEqual(f.confidence,  "medium")
        self.assertEqual(f.category,    "remote_access")
        self.assertIsInstance(f.evidence, tuple)

    def test_finding_is_frozen(self):
        f = self._make_finding()
        with self.assertRaises((AttributeError, TypeError)):
            f.severity = "critical"  # type: ignore[misc]

    def test_finding_severity_is_valid(self):
        f = self._make_finding()
        self.assertIn(f.severity, ("critical", "warning", "info"))

    def test_finding_confidence_is_valid(self):
        f = self._make_finding()
        self.assertIn(f.confidence, ("high", "medium", "low"))


# ─────────────────────────────────────────────────────────────
# Tests: build_findings() — leere Eingabe
# ─────────────────────────────────────────────────────────────

class TestBuildFindingsEmpty(unittest.TestCase):
    """build_findings() liefert leere Liste ohne relevante Signale."""

    def test_all_empty_returns_empty_list(self):
        result = findings.build_findings([], [], [])
        self.assertEqual(result, [])

    def test_unrelated_checks_return_empty_list(self):
        checks = [
            {"id": "antivirus",      "status": "ok",   "summary": "AV aktiv",     "details": [], "recommendation": ""},
            {"id": "windows_update", "status": "ok",   "summary": "Aktuell",      "details": [], "recommendation": ""},
            {"id": "hosts_file",     "status": "ok",   "summary": "Keine Auff.",  "details": [], "recommendation": ""},
        ]
        self.assertEqual(findings.build_findings(checks, [], []), [])

    def test_returns_list_type(self):
        result = findings.build_findings([], [], [])
        self.assertIsInstance(result, list)


# ─────────────────────────────────────────────────────────────
# Tests: Regel remote_access_stacking
# ─────────────────────────────────────────────────────────────

class TestRuleRemoteAccessStacking(unittest.TestCase):
    """Regel remote_access_stacking: RDP aktiv + Remote-Tool im Autostart."""

    def _run(self, security_checks=None, network=None, cve=None):
        return findings.build_findings(
            security_checks or [],
            network or [],
            cve or [],
        )

    # ── Positiv-Fall ────────────────────────────────────────────

    def test_rdp_plus_vnc_autostart_creates_finding(self):
        checks = [_make_rdp_active(), _make_autostart_with_vnc()]
        result = self._run(checks)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].rule_id, "remote_access_stacking")

    def test_rdp_plus_teamviewer_autostart_creates_finding(self):
        checks = [_make_rdp_active(), _make_autostart_with_teamviewer()]
        result = self._run(checks)
        self.assertEqual(len(result), 1)

    # ── Negativ-Fälle ────────────────────────────────────────────

    def test_rdp_only_no_finding(self):
        """Nur RDP — kein Remote-Tool im Autostart → kein Finding."""
        checks = [_make_rdp_active(), _make_autostart_clean()]
        self.assertEqual(self._run(checks), [])

    def test_vnc_autostart_only_no_finding(self):
        """Nur VNC im Autostart — RDP inaktiv → kein Finding."""
        checks = [_make_rdp_inactive(), _make_autostart_with_vnc()]
        self.assertEqual(self._run(checks), [])

    def test_clean_system_no_finding(self):
        checks = [_make_rdp_inactive(), _make_autostart_clean()]
        self.assertEqual(self._run(checks), [])

    def test_no_checks_at_all_no_finding(self):
        self.assertEqual(self._run([]), [])

    # ── Evidence-Qualität ─────────────────────────────────────────

    def test_finding_contains_rdp_evidence(self):
        checks = [_make_rdp_active(), _make_autostart_with_vnc()]
        result = self._run(checks)
        check_ids = [e.check_id for e in result[0].evidence]
        self.assertIn("smb_rdp", check_ids,
                      "RDP-Beleg muss in Evidence vorhanden sein")

    def test_finding_contains_autostart_evidence(self):
        checks = [_make_rdp_active(), _make_autostart_with_vnc()]
        result = self._run(checks)
        check_ids = [e.check_id for e in result[0].evidence]
        self.assertIn("autostart", check_ids,
                      "Autostart-Beleg muss in Evidence vorhanden sein")

    def test_all_evidence_have_source_and_value(self):
        checks = [_make_rdp_active(), _make_autostart_with_vnc()]
        result = self._run(checks)
        for ev in result[0].evidence:
            self.assertTrue(ev.source,   f"Evidence.source darf nicht leer sein: {ev}")
            self.assertTrue(ev.check_id, f"Evidence.check_id darf nicht leer sein: {ev}")
            self.assertTrue(ev.title,    f"Evidence.title darf nicht leer sein: {ev}")
            self.assertTrue(ev.value,    f"Evidence.value darf nicht leer sein: {ev}")

    # ── Finding-Qualität ──────────────────────────────────────────

    def test_finding_has_required_metadata(self):
        checks = [_make_rdp_active(), _make_autostart_with_vnc()]
        result = self._run(checks)
        f = result[0]
        self.assertIn(f.severity,   ("critical", "warning", "info"))
        self.assertIn(f.confidence, ("high", "medium", "low"))
        self.assertTrue(f.finding_id)
        self.assertTrue(f.rule_id)
        self.assertTrue(f.title)
        self.assertTrue(f.summary)
        self.assertTrue(f.recommendation)

    def test_finding_severity_is_warning_not_critical(self):
        """Remote-Access-Stacking ist ein Hinweis, kein Angriffsnachweis."""
        checks = [_make_rdp_active(), _make_autostart_with_vnc()]
        result = self._run(checks)
        self.assertEqual(result[0].severity, "warning",
                         "remote_access_stacking ist kein kritischer Fund — nur warning")

    def test_finding_does_not_claim_malware(self):
        """Kein Finding darf Malware-Aussagen enthalten."""
        checks = [_make_rdp_active(), _make_autostart_with_vnc()]
        result = self._run(checks)
        f = result[0]
        full_text = " ".join([
            f.title, f.summary, f.recommendation,
            *(e.title for e in f.evidence),
            *(e.value for e in f.evidence),
        ]).lower()
        forbidden = ["malware", "infiziert", "virus", "schadsoftware",
                     "trojaner", "backdoor", "kompromittiert"]
        for word in forbidden:
            self.assertNotIn(word, full_text,
                             f"Finding enthaelt verbotenes Wort: '{word}'")

    def test_finding_category_is_remote_access(self):
        checks = [_make_rdp_active(), _make_autostart_with_vnc()]
        result = self._run(checks)
        self.assertEqual(result[0].category, "remote_access")


# ─────────────────────────────────────────────────────────────
# Hilfsmethoden: av_protection_gap
# ─────────────────────────────────────────────────────────────

def _make_av_critical() -> dict:
    """security_check-Ergebnis: AV komplett deaktiviert."""
    return {
        "id":             "antivirus",
        "title":          "Virenschutz",
        "status":         "critical",
        "summary":        "Windows Defender ist deaktiviert!",
        "details":        ["Windows Defender aktiv: Nein", "Echtzeitschutz: Deaktiviert"],
        "recommendation": "Aktiviere Windows Defender.",
    }


def _make_av_ok() -> dict:
    """security_check-Ergebnis: AV aktiv und aktuell."""
    return {
        "id":             "antivirus",
        "title":          "Virenschutz",
        "status":         "ok",
        "summary":        "Windows Defender ist aktiv.",
        "details":        ["Windows Defender aktiv: Ja", "Echtzeitschutz: Aktiv"],
        "recommendation": "Keine Aktion erforderlich.",
    }


def _make_av_warning() -> dict:
    """security_check-Ergebnis: AV aktiv, aber Signatur veraltet (nur warning)."""
    return {
        "id":             "antivirus",
        "title":          "Virenschutz",
        "status":         "warning",
        "summary":        "Signaturen veraltet — Update empfohlen.",
        "details":        ["Signatur zuletzt aktualisiert: 2026-05-10"],
        "recommendation": "Update-Check durchfuehren.",
    }


def _make_windows_update_critical() -> dict:
    """security_check-Ergebnis: Windows Update seit 45 Tagen nicht installiert."""
    return {
        "id":             "windows_update",
        "title":          "Windows Update",
        "status":         "critical",
        "summary":        "Letztes Update vor 45 Tagen — dringend updaten!",
        "details":        ["Letztes Update installiert am: 2026-04-09", "Vor 45 Tagen"],
        "recommendation": "Oeffne sofort Windows Update.",
    }


def _make_windows_update_ok() -> dict:
    """security_check-Ergebnis: Windows Update aktuell."""
    return {
        "id":             "windows_update",
        "title":          "Windows Update",
        "status":         "ok",
        "summary":        "Windows ist aktuell — letztes Update vor 5 Tagen.",
        "details":        ["Letztes Update installiert am: 2026-05-19", "Vor 5 Tagen"],
        "recommendation": "Keine Aktion erforderlich.",
    }


def _make_windows_update_warning() -> dict:
    """security_check-Ergebnis: Windows Update 20 Tage alt (warning)."""
    return {
        "id":             "windows_update",
        "title":          "Windows Update",
        "status":         "warning",
        "summary":        "Letztes Update vor 20 Tagen — Update empfohlen.",
        "details":        ["Letztes Update installiert am: 2026-05-04", "Vor 20 Tagen"],
        "recommendation": "Oeffne Windows Update.",
    }


# ─────────────────────────────────────────────────────────────
# Tests: Regel av_protection_gap
# ─────────────────────────────────────────────────────────────

class TestRuleAvProtectionGap(unittest.TestCase):
    """Regel av_protection_gap: AV kritisch UND Windows Update kritisch."""

    def _run(self, security_checks=None):
        return findings.build_findings(security_checks or [], [], [])

    def _get_av_finding(self, result: list):
        return next((f for f in result if f.rule_id == "av_protection_gap"), None)

    # ── Positiv-Fall ─────────────────────────────────────────────

    def test_av_critical_and_update_critical_creates_finding(self):
        checks = [_make_av_critical(), _make_windows_update_critical()]
        result = self._run(checks)
        self.assertIsNotNone(
            self._get_av_finding(result),
            "av_protection_gap-Finding erwartet wenn beide Checks kritisch",
        )

    def test_finding_severity_is_critical(self):
        checks = [_make_av_critical(), _make_windows_update_critical()]
        f = self._get_av_finding(self._run(checks))
        self.assertEqual(f.severity, "critical")

    def test_finding_confidence_is_valid(self):
        checks = [_make_av_critical(), _make_windows_update_critical()]
        f = self._get_av_finding(self._run(checks))
        self.assertIn(f.confidence, ("high", "medium", "low"))

    def test_finding_category_is_baseline_security(self):
        checks = [_make_av_critical(), _make_windows_update_critical()]
        f = self._get_av_finding(self._run(checks))
        self.assertEqual(f.category, "baseline_security")

    # ── Evidence-Qualitaet ────────────────────────────────────────

    def test_finding_contains_av_evidence(self):
        checks = [_make_av_critical(), _make_windows_update_critical()]
        f = self._get_av_finding(self._run(checks))
        check_ids = [e.check_id for e in f.evidence]
        self.assertIn("antivirus", check_ids, "Antivirus-Beleg muss vorhanden sein")

    def test_finding_contains_windows_update_evidence(self):
        checks = [_make_av_critical(), _make_windows_update_critical()]
        f = self._get_av_finding(self._run(checks))
        check_ids = [e.check_id for e in f.evidence]
        self.assertIn("windows_update", check_ids, "Windows-Update-Beleg muss vorhanden sein")

    def test_all_evidence_have_source_and_value(self):
        checks = [_make_av_critical(), _make_windows_update_critical()]
        f = self._get_av_finding(self._run(checks))
        for ev in f.evidence:
            self.assertTrue(ev.source,   f"Evidence.source darf nicht leer sein: {ev}")
            self.assertTrue(ev.check_id, f"Evidence.check_id darf nicht leer sein: {ev}")
            self.assertTrue(ev.title,    f"Evidence.title darf nicht leer sein: {ev}")
            self.assertTrue(ev.value,    f"Evidence.value darf nicht leer sein: {ev}")

    # ── Negativ-Faelle: nur ein kritisches Signal → kein Finding ──

    def test_av_critical_only_no_finding(self):
        """Nur AV kritisch, Update ok → kein av_protection_gap."""
        checks = [_make_av_critical(), _make_windows_update_ok()]
        rule_ids = [f.rule_id for f in self._run(checks)]
        self.assertNotIn("av_protection_gap", rule_ids)

    def test_update_critical_only_no_finding(self):
        """Nur Update kritisch, AV ok → kein av_protection_gap."""
        checks = [_make_av_ok(), _make_windows_update_critical()]
        rule_ids = [f.rule_id for f in self._run(checks)]
        self.assertNotIn("av_protection_gap", rule_ids)

    def test_av_warning_and_update_critical_no_finding(self):
        """Warning + Critical reicht nicht — beide muessen kritisch sein."""
        checks = [_make_av_warning(), _make_windows_update_critical()]
        rule_ids = [f.rule_id for f in self._run(checks)]
        self.assertNotIn("av_protection_gap", rule_ids)

    def test_av_critical_and_update_warning_no_finding(self):
        """Critical + Warning reicht nicht — beide muessen kritisch sein."""
        checks = [_make_av_critical(), _make_windows_update_warning()]
        rule_ids = [f.rule_id for f in self._run(checks)]
        self.assertNotIn("av_protection_gap", rule_ids)

    def test_both_ok_no_finding(self):
        checks = [_make_av_ok(), _make_windows_update_ok()]
        rule_ids = [f.rule_id for f in self._run(checks)]
        self.assertNotIn("av_protection_gap", rule_ids)

    def test_no_checks_no_finding(self):
        self.assertEqual(self._run([]), [])

    # ── Keine Infektionsaussagen ───────────────────────────────────

    def test_finding_does_not_claim_infection(self):
        """Finding darf keine Infektions- oder Malware-Aussagen enthalten."""
        checks = [_make_av_critical(), _make_windows_update_critical()]
        f = self._get_av_finding(self._run(checks))
        full_text = " ".join([
            f.title, f.summary, f.recommendation,
            *(e.title for e in f.evidence),
            *(e.value for e in f.evidence),
        ]).lower()
        forbidden = ["malware", "infiziert", "trojaner",
                     "backdoor", "kompromittiert", "gehackt", "schadsoftware"]
        for word in forbidden:
            self.assertNotIn(word, full_text,
                             f"Finding enthaelt verbotenes Wort: '{word}'")

    # ── Finding-Metadaten ─────────────────────────────────────────

    def test_finding_has_title_summary_recommendation(self):
        checks = [_make_av_critical(), _make_windows_update_critical()]
        f = self._get_av_finding(self._run(checks))
        self.assertTrue(f.title)
        self.assertTrue(f.summary)
        self.assertTrue(f.recommendation)
        self.assertTrue(f.finding_id)
        self.assertTrue(f.rule_id)


# ─────────────────────────────────────────────────────────────
# Tests: _process_matches_package()
# ─────────────────────────────────────────────────────────────

def _proc(name: str, exe: str = "") -> dict:
    """Erstellt ein minimales Prozess-Dict fuer Match-Tests."""
    return {"process": name, "proc_exe": exe}


class TestProcessMatchesPackage(unittest.TestCase):
    """_process_matches_package() — zuverlaessige Prozess-Paket-Zuordnung.

    Drei Matching-Stufen: Alias-Tabelle → Normalisierter Name → Pfad.
    Kein Substring-Match — immer Gleichheitsvergleich normalisierter Tokens.
    """

    # ── Alias-Tabelle: bekannte Paare ─────────────────────────────

    def test_microsoft_edge_matches_msedge(self):
        self.assertTrue(
            findings._process_matches_package(_proc("msedge.exe"), "Microsoft Edge")
        )

    def test_google_chrome_matches_chrome(self):
        self.assertTrue(
            findings._process_matches_package(_proc("chrome.exe"), "Google Chrome")
        )

    def test_mozilla_firefox_matches_firefox(self):
        self.assertTrue(
            findings._process_matches_package(_proc("firefox.exe"), "Mozilla Firefox")
        )

    def test_nvidia_container_matches_nvcontainer(self):
        self.assertTrue(
            findings._process_matches_package(_proc("nvcontainer.exe"), "NVIDIA Container")
        )

    # ── Normalisierter Namensvergleich ────────────────────────────

    def test_onedrive_matches_by_normalization(self):
        self.assertTrue(
            findings._process_matches_package(_proc("OneDrive.exe"), "OneDrive")
        )

    def test_discord_matches_by_normalization(self):
        self.assertTrue(
            findings._process_matches_package(_proc("Discord.exe"), "Discord")
        )

    def test_github_desktop_matches_by_normalization(self):
        self.assertTrue(
            findings._process_matches_package(_proc("GitHubDesktop.exe"), "GitHub Desktop")
        )

    def test_putty_matches_by_normalization(self):
        self.assertTrue(
            findings._process_matches_package(_proc("putty.exe"), "PuTTY")
        )

    # ── Pfad-Match als Fallback ───────────────────────────────────

    def test_matches_by_install_path_when_process_name_differs(self):
        """Paketname als Verzeichniskomponente im Prozesspfad."""
        proc = _proc(
            "some_launcher.exe",
            r"C:\Users\Admin\AppData\Local\Microsoft\OneDrive\OneDrive.exe",
        )
        self.assertTrue(
            findings._process_matches_package(proc, "OneDrive")
        )

    def test_path_match_uses_directory_name(self):
        """Paketname als Ordner im Installationspfad erkannt."""
        proc = _proc(
            "putty.exe",
            r"C:\Program Files\PuTTY\putty.exe",
        )
        self.assertTrue(
            findings._process_matches_package(proc, "PuTTY")
        )

    # ── Keine Substring-Fallen ────────────────────────────────────

    def test_edge_does_not_match_knowledge_exe(self):
        """'edge' darf kein Substring von 'knowledge.exe' sein."""
        self.assertFalse(
            findings._process_matches_package(_proc("knowledge.exe"), "edge")
        )

    def test_drive_does_not_match_onedrive_process(self):
        """'drive' allein darf OneDrive.exe nicht matchen."""
        self.assertFalse(
            findings._process_matches_package(_proc("OneDrive.exe"), "drive")
        )

    def test_drive_does_not_match_onedrive_path(self):
        """'drive' darf auch per Pfad-Match kein OneDrive sein."""
        proc = _proc("OneDrive.exe", r"C:\Users\Admin\OneDrive\OneDrive.exe")
        self.assertFalse(
            findings._process_matches_package(proc, "drive")
        )

    def test_unrelated_package_no_match(self):
        self.assertFalse(
            findings._process_matches_package(_proc("notepad.exe"), "Python")
        )

    def test_short_token_no_match_via_path(self):
        """Token kuerzer als 4 Zeichen darf per Pfad nicht matchen."""
        proc = _proc("go.exe", r"C:\go\bin\go.exe")
        self.assertFalse(
            findings._process_matches_package(proc, "go")
        )

    # ── Alias: falscher Prozess wird abgelehnt ────────────────────

    def test_edge_alias_rejects_wrong_process(self):
        """Alias greift nicht wenn Prozess nicht msedge ist."""
        self.assertFalse(
            findings._process_matches_package(_proc("edge.exe"), "Microsoft Edge")
        )

    def test_chrome_alias_rejects_wrong_process(self):
        self.assertFalse(
            findings._process_matches_package(_proc("googlechrome.exe"), "Google Chrome")
        )

    # ── Robustheit: leere / None-Eingaben ─────────────────────────

    def test_empty_process_name_no_match(self):
        self.assertFalse(
            findings._process_matches_package(_proc(""), "Microsoft Edge")
        )

    def test_empty_package_name_no_match(self):
        self.assertFalse(
            findings._process_matches_package(_proc("msedge.exe"), "")
        )

    def test_none_exe_no_crash(self):
        """proc_exe=None darf keinen Absturz verursachen."""
        proc = {"process": "msedge.exe", "proc_exe": None}
        # Muss False zurueckgeben oder True (kein Crash)
        result = findings._process_matches_package(proc, "Microsoft Edge")
        self.assertIsInstance(result, bool)

    def test_missing_keys_no_crash(self):
        """Leeres Dict darf keinen Absturz verursachen."""
        result = findings._process_matches_package({}, "Microsoft Edge")
        self.assertFalse(result)


# ─────────────────────────────────────────────────────────────
# Hilfsmethoden: unpatched_software_network_active
# ─────────────────────────────────────────────────────────────

def _make_cve_result(
    pkg_name: str,
    version: str,
    cve_id: str,
    score: float,
    match_status: str,
) -> dict:
    """CVE-Scan-Ergebnis wie scan_cves() es liefert."""
    actionable = match_status in ("confirmed", "likely")
    return {
        "package": {"name": pkg_name, "version": version, "source": "registry"},
        "cves": [
            {
                "cve_id":           cve_id,
                "score":            score,
                "severity":         "CRITICAL" if score >= 9.0 else "HIGH" if score >= 7.0 else "MEDIUM",
                "_match_status":    match_status,
                "_match_confidence": "high",
                "_match_reasons":   ["product_match"],
            }
        ],
        "max_score":           score,
        "confirmed_max_score": score if actionable else 0.0,
    }


def _make_network_proc(
    proc_name: str,
    proc_exe: str = "",
    status: str = "ESTABLISHED",
    remote_ip: str = "1.2.3.4",
    remote_port: int = 443,
    local_port: int = 49152,
) -> dict:
    """Netzwerkverbindungs-Dict wie analyze_connection() es liefert."""
    return {
        "status":      status,
        "process":     proc_name,
        "proc_exe":    proc_exe,
        "proc_user":   "Admin",
        "pid":         1234,
        "local_ip":    "192.168.1.1",
        "local_port":  local_port,
        "local_addr":  f"192.168.1.1:{local_port}",
        "remote_ip":   remote_ip if status == "ESTABLISHED" else "",
        "remote_port": remote_port if status == "ESTABLISHED" else 0,
        "protocol":    "TCP",
        "flags":       [],
        "risk":        "MEDIUM",
        "country":     "US",
        "org":         "Example Corp",
        "asn":         "AS12345",
    }


# ─────────────────────────────────────────────────────────────
# Tests: Regel unpatched_software_network_active
# ─────────────────────────────────────────────────────────────

class TestRuleUnpatchedSoftwareNetworkActive(unittest.TestCase):
    """Regel unpatched_software_network_active:
    CVE confirmed/likely + passender Netzwerkprozess → Finding.
    """

    def _run(self, security_checks=None, network_results=None, cve_results=None):
        return findings.build_findings(
            security_checks or [],
            network_results or [],
            cve_results or [],
        )

    def _get_una(self, result: list) -> list:
        return [f for f in result if f.rule_id == "unpatched_software_network_active"]

    # ── Positiv-Faelle ────────────────────────────────────────────

    def test_confirmed_cve_with_matching_process_creates_finding(self):
        cve  = _make_cve_result("Discord", "1.0.0", "CVE-2024-0001", 8.5, "confirmed")
        proc = _make_network_proc("Discord.exe")
        result = self._run(cve_results=[cve], network_results=[proc])
        self.assertEqual(len(self._get_una(result)), 1)

    def test_likely_cve_with_matching_process_creates_finding(self):
        cve  = _make_cve_result("Discord", "1.0.0", "CVE-2024-0001", 8.5, "likely")
        proc = _make_network_proc("Discord.exe")
        result = self._run(cve_results=[cve], network_results=[proc])
        self.assertEqual(len(self._get_una(result)), 1)

    def test_multiple_packages_produce_multiple_findings(self):
        cve1  = _make_cve_result("Discord", "1.0.0", "CVE-2024-0001", 8.5, "confirmed")
        cve2  = _make_cve_result("PuTTY",   "0.79",  "CVE-2024-0002", 9.0, "confirmed")
        proc1 = _make_network_proc("Discord.exe")
        proc2 = _make_network_proc("putty.exe")
        result = self._run(cve_results=[cve1, cve2], network_results=[proc1, proc2])
        self.assertEqual(len(self._get_una(result)), 2)

    # ── Severity basierend auf CVSS ────────────────────────────────

    def test_confirmed_cvss_8_5_is_warning_not_critical(self):
        """Confirmed 8.5 → warning (only confirmed 9.0+ is critical)."""
        cve  = _make_cve_result("Discord", "1.0.0", "CVE-2024-0001", 8.5, "confirmed")
        proc = _make_network_proc("Discord.exe")
        una  = self._get_una(self._run(cve_results=[cve], network_results=[proc]))
        self.assertEqual(una[0].severity, "warning")

    def test_confirmed_cvss_5_5_is_warning(self):
        """Confirmed < 7.0 → warning."""
        cve  = _make_cve_result("Discord", "1.0.0", "CVE-2024-0001", 5.5, "confirmed")
        proc = _make_network_proc("Discord.exe")
        una  = self._get_una(self._run(cve_results=[cve], network_results=[proc]))
        self.assertEqual(una[0].severity, "warning")

    def test_confirmed_cvss_7_0_is_warning_not_critical(self):
        """Confirmed 7.0 → warning. Only 9.0+ is critical."""
        cve  = _make_cve_result("Discord", "1.0.0", "CVE-2024-0001", 7.0, "confirmed")
        proc = _make_network_proc("Discord.exe")
        una  = self._get_una(self._run(cve_results=[cve], network_results=[proc]))
        self.assertEqual(una[0].severity, "warning")

    # ── Negativ-Faelle: kein Finding ──────────────────────────────

    def test_needs_review_cve_creates_no_finding(self):
        """needs_review darf die Regel nicht ausloesen."""
        cve  = _make_cve_result("Discord", "1.0.0", "CVE-2024-0001", 8.5, "needs_review")
        proc = _make_network_proc("Discord.exe")
        self.assertEqual(len(self._get_una(
            self._run(cve_results=[cve], network_results=[proc])
        )), 0)

    def test_filtered_cve_creates_no_finding(self):
        """filtered wird vollstaendig ignoriert."""
        cve  = _make_cve_result("Discord", "1.0.0", "CVE-2024-0001", 8.5, "filtered")
        proc = _make_network_proc("Discord.exe")
        self.assertEqual(len(self._get_una(
            self._run(cve_results=[cve], network_results=[proc])
        )), 0)

    def test_no_matching_process_no_finding(self):
        """CVE ohne passenden Netzwerkprozess → kein Finding."""
        cve  = _make_cve_result("Discord", "1.0.0", "CVE-2024-0001", 8.5, "confirmed")
        proc = _make_network_proc("notepad.exe")
        self.assertEqual(len(self._get_una(
            self._run(cve_results=[cve], network_results=[proc])
        )), 0)

    def test_no_network_results_no_finding(self):
        cve = _make_cve_result("Discord", "1.0.0", "CVE-2024-0001", 8.5, "confirmed")
        self.assertEqual(len(self._get_una(
            self._run(cve_results=[cve], network_results=[])
        )), 0)

    def test_no_cve_results_no_finding(self):
        proc = _make_network_proc("Discord.exe")
        self.assertEqual(len(self._get_una(
            self._run(cve_results=[], network_results=[proc])
        )), 0)

    # ── Evidence-Qualitaet ─────────────────────────────────────────

    def test_finding_contains_cve_evidence(self):
        cve  = _make_cve_result("Discord", "1.0.0", "CVE-2024-0001", 8.5, "confirmed")
        proc = _make_network_proc("Discord.exe")
        una  = self._get_una(self._run(cve_results=[cve], network_results=[proc]))
        sources = [e.source for e in una[0].evidence]
        self.assertIn("cve", sources, "CVE-Beleg muss vorhanden sein")

    def test_finding_contains_network_evidence(self):
        cve  = _make_cve_result("Discord", "1.0.0", "CVE-2024-0001", 8.5, "confirmed")
        proc = _make_network_proc("Discord.exe")
        una  = self._get_una(self._run(cve_results=[cve], network_results=[proc]))
        sources = [e.source for e in una[0].evidence]
        self.assertIn("network", sources, "Netzwerk-Beleg muss vorhanden sein")

    def test_cve_evidence_contains_cve_id(self):
        cve  = _make_cve_result("Discord", "1.0.0", "CVE-2024-9999", 8.5, "confirmed")
        proc = _make_network_proc("Discord.exe")
        una  = self._get_una(self._run(cve_results=[cve], network_results=[proc]))
        cve_ev = next(e for e in una[0].evidence if e.source == "cve")
        self.assertIn("CVE-2024-9999", cve_ev.value)

    def test_network_evidence_contains_process_name(self):
        cve  = _make_cve_result("Discord", "1.0.0", "CVE-2024-0001", 8.5, "confirmed")
        proc = _make_network_proc("Discord.exe")
        una  = self._get_una(self._run(cve_results=[cve], network_results=[proc]))
        net_ev = next(e for e in una[0].evidence if e.source == "network")
        self.assertIn("Discord.exe", net_ev.title + net_ev.value)

    # ── Keine Infektions-Aussagen ──────────────────────────────────

    def test_finding_does_not_claim_compromise(self):
        """Finding darf keine Kompromittierungs-Aussagen enthalten."""
        cve  = _make_cve_result("Discord", "1.0.0", "CVE-2024-0001", 8.5, "confirmed")
        proc = _make_network_proc("Discord.exe")
        una  = self._get_una(self._run(cve_results=[cve], network_results=[proc]))
        f    = una[0]
        full_text = " ".join([
            f.title, f.summary, f.recommendation,
            *(e.title for e in f.evidence),
            *(e.value for e in f.evidence),
        ]).lower()
        forbidden = ["kompromittiert", "infiziert", "gehackt",
                     "trojaner", "backdoor", "malware", "schadsoftware"]
        for word in forbidden:
            self.assertNotIn(word, full_text,
                             f"Finding enthaelt verbotenes Wort: '{word}'")

    # ── Metadaten ─────────────────────────────────────────────────

    def test_finding_category_is_vulnerability_exposure(self):
        cve  = _make_cve_result("Discord", "1.0.0", "CVE-2024-0001", 8.5, "confirmed")
        proc = _make_network_proc("Discord.exe")
        una  = self._get_una(self._run(cve_results=[cve], network_results=[proc]))
        self.assertEqual(una[0].category, "vulnerability_exposure")

    def test_finding_confidence_is_high_for_confirmed(self):
        """Confirmed CVE → high confidence."""
        cve  = _make_cve_result("Discord", "1.0.0", "CVE-2024-0001", 8.5, "confirmed")
        proc = _make_network_proc("Discord.exe")
        una  = self._get_una(self._run(cve_results=[cve], network_results=[proc]))
        self.assertEqual(una[0].confidence, "high")

    def test_confirmed_cvss_9_0_is_critical(self):
        """Confirmed + CVSS 9.0+ → critical."""
        cve  = _make_cve_result("Discord", "1.0.0", "CVE-2024-0001", 9.0, "confirmed")
        proc = _make_network_proc("Discord.exe")
        una  = self._get_una(self._run(cve_results=[cve], network_results=[proc]))
        self.assertEqual(una[0].severity, "critical")

    def test_confirmed_cvss_9_8_is_critical(self):
        """Confirmed + CVSS > 9.0 → critical."""
        cve  = _make_cve_result("Discord", "1.0.0", "CVE-2024-0001", 9.8, "confirmed")
        proc = _make_network_proc("Discord.exe")
        una  = self._get_una(self._run(cve_results=[cve], network_results=[proc]))
        self.assertEqual(una[0].severity, "critical")

    def test_likely_cvss_9_0_is_warning(self):
        """Likely + CVSS 9.0+ → warning (not critical)."""
        cve  = _make_cve_result("Discord", "1.0.0", "CVE-2024-0001", 9.0, "likely")
        proc = _make_network_proc("Discord.exe")
        una  = self._get_una(self._run(cve_results=[cve], network_results=[proc]))
        self.assertEqual(una[0].severity, "warning")

    def test_likely_cvss_8_5_is_warning(self):
        """Likely + CVSS >= 7.0 → warning."""
        cve  = _make_cve_result("Discord", "1.0.0", "CVE-2024-0001", 8.5, "likely")
        proc = _make_network_proc("Discord.exe")
        una  = self._get_una(self._run(cve_results=[cve], network_results=[proc]))
        self.assertEqual(una[0].severity, "warning")

    def test_likely_cvss_7_0_is_warning(self):
        """Likely + CVSS 7.0 → warning."""
        cve  = _make_cve_result("Discord", "1.0.0", "CVE-2024-0001", 7.0, "likely")
        proc = _make_network_proc("Discord.exe")
        una  = self._get_una(self._run(cve_results=[cve], network_results=[proc]))
        self.assertEqual(una[0].severity, "warning")

    def test_likely_cvss_6_0_no_finding(self):
        """Likely + CVSS < 7.0 → no finding (not actionable)."""
        cve  = _make_cve_result("Discord", "1.0.0", "CVE-2024-0001", 6.0, "likely")
        proc = _make_network_proc("Discord.exe")
        una  = self._get_una(self._run(cve_results=[cve], network_results=[proc]))
        self.assertEqual(len(una), 0)

    def test_finding_confidence_is_medium_for_likely(self):
        """Likely CVE → medium confidence."""
        cve  = _make_cve_result("Discord", "1.0.0", "CVE-2024-0001", 8.5, "likely")
        proc = _make_network_proc("Discord.exe")
        una  = self._get_una(self._run(cve_results=[cve], network_results=[proc]))
        self.assertEqual(una[0].confidence, "medium")


# ─────────────────────────────────────────────────────────────
# Tests: _package_base_name()
# ─────────────────────────────────────────────────────────────

class TestPackageBaseName(unittest.TestCase):
    """_package_base_name() bereinigt Windows-Registry-Paketnamen.

    Entfernt Versions- und Architektur-Suffixe konservativ.
    4-stellige Jahreszahlen, .NET, Node.js und Visual-C++-Jahreszahlen
    werden nicht veraendert.
    """

    # ── Versionen entfernen ───────────────────────────────────────

    def test_strips_version_suffix(self):
        self.assertEqual(findings._package_base_name("Greenshot 1.3.301"), "Greenshot")

    def test_strips_minor_version(self):
        self.assertEqual(findings._package_base_name("7-Zip 24.09"), "7-Zip")

    def test_strips_version_with_v_prefix(self):
        self.assertEqual(findings._package_base_name("SomeTool v2.1.0"), "SomeTool")

    def test_strips_release_pattern(self):
        self.assertEqual(findings._package_base_name("PuTTY release 0.84"), "PuTTY")

    # ── Architektur-Suffix entfernen ──────────────────────────────

    def test_strips_x86_suffix(self):
        self.assertEqual(
            findings._package_base_name("Everything 1.4.1.1032 (x86)"),
            "Everything",
        )

    def test_strips_64bit_suffix_hyphen(self):
        self.assertEqual(
            findings._package_base_name("PuTTY release 0.84 (64-bit)"),
            "PuTTY",
        )

    def test_strips_64_bit_suffix_space(self):
        self.assertEqual(
            findings._package_base_name("PDF24 Creator 11.30.1 (64 Bit)"),
            "PDF24 Creator",
        )

    def test_strips_x64_suffix(self):
        result = findings._package_base_name("SomeTool 3.1.0 (x64)")
        self.assertEqual(result, "SomeTool")

    # ── Unveraendert lassen ───────────────────────────────────────

    def test_preserves_edge_without_version(self):
        self.assertEqual(
            findings._package_base_name("Microsoft Edge"),
            "Microsoft Edge",
        )

    def test_preserves_discord(self):
        self.assertEqual(findings._package_base_name("Discord"), "Discord")

    def test_preserves_visual_cpp_year_range(self):
        """4-stellige Jahreszahl darf nicht als Version behandelt werden."""
        result = findings._package_base_name(
            "Microsoft Visual C++ 2015-2022 Redistributable"
        )
        self.assertIn("2015", result,
                      "Jahreszahl 2015 darf nicht entfernt werden")

    def test_preserves_dotnet_single_digit(self):
        """.NET 8 Desktop Runtime: '8' ohne Punkt-Trenner bleibt erhalten."""
        result = findings._package_base_name(".NET 8 Desktop Runtime")
        self.assertIn("8", result)

    def test_preserves_nodejs(self):
        result = findings._package_base_name("Node.js 22.0.0")
        self.assertIn("Node", result)
        # Versionsnummer kann entfernt worden sein — Produktname muss bleiben

    # ── Robustheit ────────────────────────────────────────────────

    def test_returns_nonempty_for_pure_version_string(self):
        """Wenn alles entfernt wuerde, Original zurueckgeben."""
        result = findings._package_base_name("1.2.3")
        self.assertTrue(result)

    def test_empty_string_returns_empty(self):
        self.assertEqual(findings._package_base_name(""), "")


# ─────────────────────────────────────────────────────────────
# Tests: _process_matches_package() mit Versionssuffix
# ─────────────────────────────────────────────────────────────

class TestProcessMatchesPackageWithVersion(unittest.TestCase):
    """_process_matches_package() matcht nach Basisnamen-Bereinigung."""

    # ── Treffer nach Basisnamen-Bereinigung ───────────────────────

    def test_greenshot_matches_after_version_strip(self):
        """'Greenshot 1.3.301' soll 'Greenshot.exe' matchen."""
        self.assertTrue(
            findings._process_matches_package(_proc("Greenshot.exe"), "Greenshot 1.3.301")
        )

    def test_putty_matches_after_release_strip(self):
        """'PuTTY release 0.84 (64-bit)' soll 'putty.exe' matchen."""
        self.assertTrue(
            findings._process_matches_package(
                _proc("putty.exe"), "PuTTY release 0.84 (64-bit)"
            )
        )

    def test_everything_matches_after_arch_strip(self):
        """'Everything 1.4.1.1032 (x86)' soll 'Everything.exe' matchen."""
        self.assertTrue(
            findings._process_matches_package(
                _proc("Everything.exe",
                      r"C:\Program Files (x86)\Everything\Everything.exe"),
                "Everything 1.4.1.1032 (x86)",
            )
        )

    def test_pdf24_path_match_after_creator_suffix(self):
        """'PDF24 Creator 11.30.1 (64 Bit)' soll per Pfad gegen 'pdf24.exe' matchen."""
        self.assertTrue(
            findings._process_matches_package(
                _proc("pdf24.exe", r"C:\Program Files\PDF24\pdf24.exe"),
                "PDF24 Creator 11.30.1 (64 Bit)",
            )
        )

    # ── Sicherheitstests: kein neuer False Positive ───────────────

    def test_visual_cpp_does_not_match_unrelated_process(self):
        self.assertFalse(
            findings._process_matches_package(
                _proc("notepad.exe"),
                "Microsoft Visual C++ 2015-2022 Redistributable",
            )
        )

    def test_dotnet_does_not_match_unrelated_process(self):
        self.assertFalse(
            findings._process_matches_package(
                _proc("chrome.exe"),
                ".NET 8 Desktop Runtime",
            )
        )

    def test_version_strip_does_not_create_drive_substring_match(self):
        """'OneDrive 24.1.0' → Basis 'OneDrive' — 'drive' allein matcht nicht."""
        self.assertFalse(
            findings._process_matches_package(
                _proc("OneDrive.exe"), "drive"
            )
        )


# ─────────────────────────────────────────────────────────────
# Hilfsmethoden: unknown_autostart_communicating
# ─────────────────────────────────────────────────────────────

def _make_autostart_unknown_with_exe() -> dict:
    """security_check-Ergebnis: ein unbekannter Eintrag mit eindeutigem Namen + Exe."""
    return {
        "id":             "autostart",
        "title":          "Autostart-Programme",
        "status":         "warning",
        "summary":        "1 unbekannte Autostart-Eintraege gefunden (2 gesamt).",
        "details":        [
            r"⚠ CustomInspector  |  C:\CustomApp\CustomInspector.exe  [Registry HKLM]",
            "✓ OneDrive  [Registry HKCU]",
        ],
        "recommendation": "Unbekannte Eintraege pruefen.",
    }


def _make_autostart_unknown_vnc() -> dict:
    """security_check-Ergebnis: unbekannter VNC-Eintrag (Name ≠ Exe-Dateiname)."""
    return {
        "id":             "autostart",
        "title":          "Autostart-Programme",
        "status":         "warning",
        "summary":        "1 unbekannte Autostart-Eintraege gefunden (1 gesamt).",
        "details":        [
            r'⚠ tvncontrol  |  C:\Program Files\TightVNC\tvnserver.exe" -controlservice -slave  [Registry HKLM]',
        ],
        "recommendation": "Unbekannte Eintraege pruefen.",
    }


def _make_network_proc_matching_autostart_name() -> dict:
    """Netzwerkprozess: passt per Name zu CustomInspector-Autostart-Eintrag."""
    return _make_network_proc(
        "CustomInspector.exe",
        proc_exe=r"C:\CustomApp\CustomInspector.exe",
    )


def _make_network_proc_tvnserver() -> dict:
    """Netzwerkprozess: tvnserver.exe — passt per Exe-Pfad zum tvncontrol-Eintrag."""
    return _make_network_proc(
        "tvnserver.exe",
        proc_exe=r"C:\Program Files\TightVNC\tvnserver.exe",
    )


# ─────────────────────────────────────────────────────────────
# Tests: Regel unknown_autostart_communicating
# ─────────────────────────────────────────────────────────────

class TestRuleUnknownAutostartCommunicating(unittest.TestCase):
    """Regel unknown_autostart_communicating:
    Unbekannter Autostart-Eintrag + passender Netzwerkprozess → Finding.
    """

    def _run(self, security_checks=None, network_results=None):
        return findings.build_findings(
            security_checks or [],
            network_results or [],
            [],
        )

    def _get_uac(self, result: list) -> list:
        return [f for f in result if f.rule_id == "unknown_autostart_communicating"]

    # ── Positiv-Faelle ────────────────────────────────────────────

    def test_unknown_autostart_with_matching_process_creates_finding(self):
        """Finding entsteht bei unbekanntem Autostart + passendem Netzwerkprozess."""
        autostart = _make_autostart_unknown_with_exe()
        proc      = _make_network_proc_matching_autostart_name()
        result    = self._run(security_checks=[autostart], network_results=[proc])
        self.assertEqual(len(self._get_uac(result)), 1)

    def test_unknown_autostart_matches_via_exe_path(self):
        """Finding entsteht auch wenn Prozessname vom Autostart-Namen abweicht
        und nur der Exe-Dateiname uebereinstimmt (VNC-Fall: tvncontrol → tvnserver.exe)."""
        autostart = _make_autostart_unknown_vnc()
        proc      = _make_network_proc_tvnserver()
        result    = self._run(security_checks=[autostart], network_results=[proc])
        self.assertEqual(len(self._get_uac(result)), 1)

    # ── Negativ-Faelle ────────────────────────────────────────────

    def test_unknown_autostart_without_network_match_no_finding(self):
        """Kein Finding wenn kein Netzwerkprozess zum Autostart passt."""
        autostart = _make_autostart_unknown_with_exe()
        proc      = _make_network_proc("notepad.exe")
        result    = self._run(security_checks=[autostart], network_results=[proc])
        self.assertEqual(len(self._get_uac(result)), 0)

    def test_known_autostart_no_finding(self):
        """Kein Finding wenn alle Autostart-Eintraege bekannt sind (nur ✓-Eintraege)."""
        autostart = _make_autostart_clean()
        proc      = _make_network_proc_matching_autostart_name()
        result    = self._run(security_checks=[autostart], network_results=[proc])
        self.assertEqual(len(self._get_uac(result)), 0)

    def test_no_autostart_check_no_finding(self):
        """Kein Finding wenn kein Autostart-Check in den Security-Checks vorhanden."""
        proc   = _make_network_proc_matching_autostart_name()
        result = self._run(security_checks=[], network_results=[proc])
        self.assertEqual(len(self._get_uac(result)), 0)

    def test_no_network_results_no_finding(self):
        """Kein Finding wenn keine Netzwerkdaten vorhanden."""
        autostart = _make_autostart_unknown_with_exe()
        result    = self._run(security_checks=[autostart], network_results=[])
        self.assertEqual(len(self._get_uac(result)), 0)

    def test_wrong_process_no_substring_match(self):
        """Kein Finding bei kuerzem Substring — 'custom' darf 'CustomInspector' nicht matchen."""
        autostart = _make_autostart_unknown_with_exe()
        proc      = _make_network_proc("custom.exe")
        result    = self._run(security_checks=[autostart], network_results=[proc])
        self.assertEqual(len(self._get_uac(result)), 0)

    def test_unrelated_process_no_finding(self):
        """Kein Finding bei komplett unverwandtem Prozess."""
        autostart = _make_autostart_unknown_with_exe()
        proc      = _make_network_proc("svchost.exe", proc_exe=r"C:\Windows\System32\svchost.exe")
        result    = self._run(security_checks=[autostart], network_results=[proc])
        self.assertEqual(len(self._get_uac(result)), 0)

    # ── Evidence-Qualitaet ─────────────────────────────────────────

    def test_finding_contains_autostart_evidence(self):
        """Finding muss Autostart-Beleg enthalten."""
        autostart = _make_autostart_unknown_with_exe()
        proc      = _make_network_proc_matching_autostart_name()
        result    = self._run(security_checks=[autostart], network_results=[proc])
        sources   = [e.source for e in self._get_uac(result)[0].evidence]
        self.assertIn("autostart", sources)

    def test_finding_contains_network_evidence(self):
        """Finding muss Netzwerk-Beleg enthalten."""
        autostart = _make_autostart_unknown_with_exe()
        proc      = _make_network_proc_matching_autostart_name()
        result    = self._run(security_checks=[autostart], network_results=[proc])
        sources   = [e.source for e in self._get_uac(result)[0].evidence]
        self.assertIn("network", sources)

    def test_autostart_evidence_contains_entry_name(self):
        """Autostart-Beleg muss den Namen des Eintrags enthalten."""
        autostart = _make_autostart_unknown_with_exe()
        proc      = _make_network_proc_matching_autostart_name()
        result    = self._run(security_checks=[autostart], network_results=[proc])
        uac       = self._get_uac(result)[0]
        auto_ev   = next(e for e in uac.evidence if e.source == "autostart")
        self.assertIn("custominspector", auto_ev.value.lower())

    def test_network_evidence_contains_process_name(self):
        """Netzwerk-Beleg muss Prozessnamen enthalten."""
        autostart = _make_autostart_unknown_with_exe()
        proc      = _make_network_proc_matching_autostart_name()
        result    = self._run(security_checks=[autostart], network_results=[proc])
        uac       = self._get_uac(result)[0]
        net_ev    = next(e for e in uac.evidence if e.source == "network")
        self.assertIn("custominspector", (net_ev.title + net_ev.value).lower())

    def test_all_evidence_fields_are_nonempty(self):
        """Kein Evidence-Feld darf leer sein."""
        autostart = _make_autostart_unknown_with_exe()
        proc      = _make_network_proc_matching_autostart_name()
        result    = self._run(security_checks=[autostart], network_results=[proc])
        for ev in self._get_uac(result)[0].evidence:
            self.assertTrue(ev.source,   f"Evidence.source leer: {ev}")
            self.assertTrue(ev.check_id, f"Evidence.check_id leer: {ev}")
            self.assertTrue(ev.title,    f"Evidence.title leer: {ev}")
            self.assertTrue(ev.value,    f"Evidence.value leer: {ev}")

    # ── Finding-Metadaten ─────────────────────────────────────────

    def test_finding_rule_id(self):
        autostart = _make_autostart_unknown_with_exe()
        proc      = _make_network_proc_matching_autostart_name()
        result    = self._run(security_checks=[autostart], network_results=[proc])
        self.assertEqual(self._get_uac(result)[0].rule_id, "unknown_autostart_communicating")

    def test_finding_severity_is_warning(self):
        """Unbekannter Autostart + Netzwerk ist prüfwürdig, kein Beweis — nur warning."""
        autostart = _make_autostart_unknown_with_exe()
        proc      = _make_network_proc_matching_autostart_name()
        result    = self._run(security_checks=[autostart], network_results=[proc])
        self.assertEqual(self._get_uac(result)[0].severity, "warning")

    def test_finding_confidence_is_medium(self):
        autostart = _make_autostart_unknown_with_exe()
        proc      = _make_network_proc_matching_autostart_name()
        result    = self._run(security_checks=[autostart], network_results=[proc])
        self.assertEqual(self._get_uac(result)[0].confidence, "medium")

    def test_finding_category_is_persistence_network(self):
        autostart = _make_autostart_unknown_with_exe()
        proc      = _make_network_proc_matching_autostart_name()
        result    = self._run(security_checks=[autostart], network_results=[proc])
        self.assertEqual(self._get_uac(result)[0].category, "persistence_network")

    def test_finding_has_title_summary_recommendation(self):
        autostart = _make_autostart_unknown_with_exe()
        proc      = _make_network_proc_matching_autostart_name()
        result    = self._run(security_checks=[autostart], network_results=[proc])
        f = self._get_uac(result)[0]
        self.assertTrue(f.finding_id)
        self.assertTrue(f.title)
        self.assertTrue(f.summary)
        self.assertTrue(f.recommendation)

    # ── Keine Malware-Aussagen ─────────────────────────────────────

    def test_finding_does_not_claim_malware(self):
        """Kein Finding darf Malware-, Infections- oder Kompromittierungs-Aussagen enthalten."""
        autostart = _make_autostart_unknown_with_exe()
        proc      = _make_network_proc_matching_autostart_name()
        result    = self._run(security_checks=[autostart], network_results=[proc])
        f         = self._get_uac(result)[0]
        full_text = " ".join([
            f.title, f.summary, f.recommendation,
            *(e.title for e in f.evidence),
            *(e.value for e in f.evidence),
        ]).lower()
        forbidden = [
            "malware", "infiziert", "virus", "schadsoftware",
            "trojaner", "backdoor", "kompromittiert", "gehackt",
        ]
        for word in forbidden:
            self.assertNotIn(word, full_text,
                             f"Finding enthaelt verbotenes Wort: '{word}'")


# ─────────────────────────────────────────────────────────────
# Hilfsmethoden: browser_extension_spread
# ─────────────────────────────────────────────────────────────

def _make_browser_ext_check(details: list[str], status: str = "warning") -> dict:
    """Basisstruktur eines browser_extensions-Security-Checks."""
    return {
        "id":             "browser_extensions",
        "title":          "Browser-Erweiterungen",
        "status":         status,
        "summary":        f"{len(details)} Browser-Erweiterungen gefunden.",
        "details":        details,
        "recommendation": "Unbekannte Erweiterungen pruefen.",
    }


def _make_browser_ext_spread_two() -> dict:
    """Dieselbe Extension in Chrome UND Edge — erwartet Finding."""
    return _make_browser_ext_check([
        "Chrome: Daxab Ultimate  [enakmcmeealkdoeindgoeogldodhde]",
        "Edge: Daxab Ultimate  [enakmcmeealkdoeindgoeogldodhde]",
        "Chrome: uBlock Origin  [cjpalhdlnbpafiamejdnhcphjbkeiagm]",
    ])


def _make_browser_ext_spread_three() -> dict:
    """Dieselbe Extension in Chrome, Edge UND Firefox — erwartet Finding."""
    return _make_browser_ext_check([
        "Chrome: SuspectAddon  [abcdefghijklmnopqrstuvwxyz1234]",
        "Edge: SuspectAddon  [abcdefghijklmnopqrstuvwxyz1234]",
        "Firefox: SuspectAddon  [{a1b2c3d4-e5f6-7890-abcd-ef1234567890}]",
    ])


def _make_browser_ext_single_browser() -> dict:
    """Extension nur in einem Browser — kein Finding erwartet."""
    return _make_browser_ext_check([
        "Chrome: uBlock Origin  [cjpalhdlnbpafiamejdnhcphjbkeiagm]",
        "Chrome: Privacy Badger  [pkehgijcmpdhfbdbbnkijodmdjhbjlgp]",
    ])


def _make_browser_ext_empty() -> dict:
    """Browser-Check ohne Erweiterungen (status=ok)."""
    return _make_browser_ext_check([], status="ok")


def _make_browser_ext_different_per_browser() -> dict:
    """Verschiedene Extensions je Browser — kein Finding erwartet."""
    return _make_browser_ext_check([
        "Chrome: uBlock Origin  [cjpalhdlnbpafiamejdnhcphjbkeiagm]",
        "Edge: Privacy Badger  [pkehgijcmpdhfbdbbnkijodmdjhbjlgp]",
        "Firefox: HTTPS Everywhere  [{74145f27-f039-47ce-a470-a662b129930a}]",
    ])


def _make_browser_ext_two_spread_extensions() -> dict:
    """Zwei verschiedene Extensions sind je über 2 Browser verteilt."""
    return _make_browser_ext_check([
        "Chrome: ExtA  [aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa]",
        "Edge: ExtA  [aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa]",
        "Chrome: ExtB  [bbbbbbbbbbbbbbbbbbbbbbbbbbbbbb]",
        "Firefox: ExtB  [{b1b2b3b4-bbbb-bbbb-bbbb-bbbbbbbbbbbb}]",
    ])


# ─────────────────────────────────────────────────────────────
# Tests: Regel browser_extension_spread
# ─────────────────────────────────────────────────────────────

# Fixtures fuer Allowlist-Tests: Ein Beispiel aus der Vertrauensliste,
# ein generisches Tracking/Panel-Addon das NICHT allowgelistet ist.
def _make_browser_ext_trusted_spread() -> dict:
    """Extension in der kuratierten Vertrauensliste, in 2 Browsern installiert."""
    return _make_browser_ext_check([
        "Chrome: VT4Browsers  [jilbfmegflmkikmflmgigdfghefebel]",
        "Edge: VT4Browsers  [jilbfmegflmkikmflmgigdfghefebel]",
    ])


def _make_browser_ext_panel_spread() -> dict:
    """Panel-/Tracking-Extension in 2 Browsern — nicht in Vertrauensliste."""
    return _make_browser_ext_check([
        "Chrome: SamplePanelAddon  [aabbccddeeaabbccddeeaabbccddee]",
        "Edge: SamplePanelAddon  [aabbccddeeaabbccddeeaabbccddee]",
    ])


# ─────────────────────────────────────────────────────────────
# Tests: browser_extension_spread Allowlist (H6-Quality-Fix)
# ─────────────────────────────────────────────────────────────

class TestBrowserExtensionSpreadAllowlist(unittest.TestCase):
    """Allowlist-Verhalten in browser_extension_spread (H6-Quality-Fix).

    Tests pruefen allgemeines Verhalten, nicht konkrete Produktnamen.
    Die Allowlist-Fixtures koennen Eintraege aus der kuratierten Liste nutzen,
    aber die Testnamen beschreiben das Verhalten.
    """

    def _run(self, security_checks=None):
        return findings.build_findings(security_checks or [], [], [])

    def _get_bes(self, result: list) -> list:
        return [f for f in result if f.rule_id == "browser_extension_spread"]

    def test_browser_extension_spread_ignores_trusted_extensions(self):
        """Extension in kuratierten Vertrauensliste → kein Finding, auch in 2 Browsern."""
        result = self._run([_make_browser_ext_trusted_spread()])
        self.assertEqual(len(self._get_bes(result)), 0,
                         "Vertrauenswuerdige Extension darf kein Spread-Finding ausloesen")

    def test_browser_extension_spread_still_flags_untrusted_extensions(self):
        """Unbekannte Extension in 2 Browsern → Finding bleibt erhalten."""
        result = self._run([_make_browser_ext_spread_two()])
        self.assertEqual(len(self._get_bes(result)), 1,
                         "Nicht-vertrauenswuerdige Extension muss weiterhin gemeldet werden")

    def test_browser_extension_spread_does_not_ignore_non_trusted_common_extensions(self):
        """Verbreitete aber nicht kuratierte Extension (z.B. Panel/Tracking) → Finding bleibt."""
        result = self._run([_make_browser_ext_panel_spread()])
        self.assertEqual(len(self._get_bes(result)), 1,
                         "Panel-/Tracking-Extensions ohne Allowlist-Eintrag muessen gemeldet werden")

    def test_browser_extension_spread_requires_multiple_browsers_even_for_untrusted(self):
        """Nicht-vertrauenswuerdige Extension in nur 1 Browser → kein Finding."""
        check  = _make_browser_ext_single_browser()
        result = self._run([check])
        self.assertEqual(len(self._get_bes(result)), 0)

    def test_is_trusted_function_accessible(self):
        """_is_trusted_browser_extension() muss fuer Debugging zugaenglich sein."""
        self.assertTrue(hasattr(findings, "_is_trusted_browser_extension"),
                        "_is_trusted_browser_extension muss als interne Funktion vorhanden sein")


class TestRuleBrowserExtensionSpread(unittest.TestCase):
    """Regel browser_extension_spread:
    Gleiche Extension in 2+ Browsern vorhanden → warning-Finding.
    """

    def _run(self, security_checks=None):
        return findings.build_findings(security_checks or [], [], [])

    def _get_bes(self, result: list) -> list:
        return [f for f in result if f.rule_id == "browser_extension_spread"]

    # ── Positiv-Faelle ────────────────────────────────────────────

    def test_same_extension_in_two_browsers_creates_finding(self):
        """Finding entsteht wenn gleiche Extension in Chrome + Edge."""
        result = self._run([_make_browser_ext_spread_two()])
        self.assertEqual(len(self._get_bes(result)), 1)

    def test_same_extension_in_three_browsers_creates_finding(self):
        """Finding entsteht auch bei Chrome + Edge + Firefox."""
        result = self._run([_make_browser_ext_spread_three()])
        self.assertEqual(len(self._get_bes(result)), 1)

    def test_two_spread_extensions_create_two_findings(self):
        """Zwei verschiedene Extensions je in 2 Browsern → zwei Findings."""
        result = self._run([_make_browser_ext_two_spread_extensions()])
        self.assertEqual(len(self._get_bes(result)), 2)

    def test_case_insensitive_name_matching(self):
        """Gross/Kleinschreibung darf kein separates Finding erzeugen."""
        check = _make_browser_ext_check([
            "Chrome: daxab ultimate  [enakmcmeealkdoeindgoeogldodhde]",
            "Edge: Daxab Ultimate  [enakmcmeealkdoeindgoeogldodhde]",
        ])
        result = self._run([check])
        self.assertEqual(len(self._get_bes(result)), 1)

    # ── Negativ-Faelle ────────────────────────────────────────────

    def test_extension_in_single_browser_no_finding(self):
        """Kein Finding wenn Extension nur in einem Browser vorhanden."""
        result = self._run([_make_browser_ext_single_browser()])
        self.assertEqual(len(self._get_bes(result)), 0)

    def test_no_extensions_no_finding(self):
        """Kein Finding bei leerem Extension-Check (status=ok)."""
        result = self._run([_make_browser_ext_empty()])
        self.assertEqual(len(self._get_bes(result)), 0)

    def test_no_browser_ext_check_no_finding(self):
        """Kein Finding wenn kein browser_extensions-Check vorhanden."""
        result = self._run([])
        self.assertEqual(len(self._get_bes(result)), 0)

    def test_different_extensions_per_browser_no_finding(self):
        """Kein Finding wenn jeder Browser andere Extensions hat."""
        result = self._run([_make_browser_ext_different_per_browser()])
        self.assertEqual(len(self._get_bes(result)), 0)

    # ── Evidence-Qualitaet ─────────────────────────────────────────

    def test_finding_has_evidence_per_browser(self):
        """Finding muss fuer jeden betroffenen Browser einen Evidence-Eintrag haben."""
        result = self._run([_make_browser_ext_spread_two()])
        bes    = self._get_bes(result)[0]
        # Daxab Ultimate ist in Chrome + Edge → 2 Evidence-Eintraege
        self.assertEqual(len(bes.evidence), 2)

    def test_finding_has_three_evidence_for_three_browsers(self):
        """Drei Browser → drei Evidence-Eintraege."""
        result = self._run([_make_browser_ext_spread_three()])
        bes    = self._get_bes(result)[0]
        self.assertEqual(len(bes.evidence), 3)

    def test_evidence_sources_are_browser_extensions(self):
        """Alle Evidence-Eintraege haben source='browser_extensions'."""
        result = self._run([_make_browser_ext_spread_two()])
        bes    = self._get_bes(result)[0]
        for ev in bes.evidence:
            self.assertEqual(ev.source, "browser_extensions")

    def test_evidence_contains_browser_name(self):
        """Jedes Evidence-Objekt muss den Browser-Namen enthalten."""
        result = self._run([_make_browser_ext_spread_two()])
        bes    = self._get_bes(result)[0]
        browser_names_in_evidence = [
            ev.title + ev.value for ev in bes.evidence
        ]
        combined = " ".join(browser_names_in_evidence).lower()
        self.assertIn("chrome", combined)
        self.assertIn("edge", combined)

    def test_all_evidence_fields_nonempty(self):
        """Kein Evidence-Feld darf leer sein."""
        result = self._run([_make_browser_ext_spread_two()])
        bes    = self._get_bes(result)[0]
        for ev in bes.evidence:
            self.assertTrue(ev.source,   f"source leer: {ev}")
            self.assertTrue(ev.check_id, f"check_id leer: {ev}")
            self.assertTrue(ev.title,    f"title leer: {ev}")
            self.assertTrue(ev.value,    f"value leer: {ev}")

    # ── Finding-Metadaten ─────────────────────────────────────────

    def test_finding_rule_id(self):
        result = self._run([_make_browser_ext_spread_two()])
        self.assertEqual(self._get_bes(result)[0].rule_id, "browser_extension_spread")

    def test_finding_severity_is_warning(self):
        """Browser-Spread ist prüfwürdig, kein kritischer Befund."""
        result = self._run([_make_browser_ext_spread_two()])
        self.assertEqual(self._get_bes(result)[0].severity, "warning")

    def test_finding_confidence_is_medium(self):
        result = self._run([_make_browser_ext_spread_two()])
        self.assertEqual(self._get_bes(result)[0].confidence, "medium")

    def test_finding_category_is_browser_risk(self):
        result = self._run([_make_browser_ext_spread_two()])
        self.assertEqual(self._get_bes(result)[0].category, "browser_risk")

    def test_finding_has_title_summary_recommendation(self):
        result = self._run([_make_browser_ext_spread_two()])
        f = self._get_bes(result)[0]
        self.assertTrue(f.finding_id)
        self.assertTrue(f.title)
        self.assertTrue(f.summary)
        self.assertTrue(f.recommendation)

    def test_finding_title_contains_extension_name(self):
        """Der Finding-Titel soll den Namen der Extension enthalten."""
        result = self._run([_make_browser_ext_spread_two()])
        f = self._get_bes(result)[0]
        self.assertIn("daxab", f.title.lower())

    # ── Keine Malware-Aussagen ─────────────────────────────────────

    def test_finding_does_not_claim_malware(self):
        """Kein Finding darf Malware-/Infections-Aussagen enthalten."""
        result = self._run([_make_browser_ext_spread_two()])
        f      = self._get_bes(result)[0]
        full_text = " ".join([
            f.title, f.summary, f.recommendation,
            *(e.title for e in f.evidence),
            *(e.value for e in f.evidence),
        ]).lower()
        forbidden = [
            "malware", "infiziert", "virus", "schadsoftware",
            "trojaner", "backdoor", "kompromittiert", "gehackt",
        ]
        for word in forbidden:
            self.assertNotIn(word, full_text,
                             f"Finding enthaelt verbotenes Wort: '{word}'")


# ─────────────────────────────────────────────────────────────
# Hilfsmethoden: remote_access_listening
# ─────────────────────────────────────────────────────────────

def _make_listen_proc(
    proc_name: str,
    proc_exe: str = "",
    local_ip: str = "0.0.0.0",
    local_port: int = 5900,
) -> dict:
    """LISTEN-Prozess-Dict fuer H4-Tests.

    Ergaenzt _make_network_proc() — erlaubt variable local_ip fuer
    Loopback- vs. Netzwerk-Adress-Tests.
    """
    return {
        "status":      "LISTEN",
        "process":     proc_name,
        "proc_exe":    proc_exe,
        "proc_user":   "SYSTEM",
        "pid":         9999,
        "local_ip":    local_ip,
        "local_port":  local_port,
        "local_addr":  f"{local_ip}:{local_port}",
        "remote_ip":   "",
        "remote_port": 0,
        "protocol":    "TCP",
        "flags":       [],
        "risk":        "MEDIUM",
        "country":     None,
        "org":         "Listening",
        "asn":         None,
    }


# ─────────────────────────────────────────────────────────────
# Tests: Regel remote_access_listening
# ─────────────────────────────────────────────────────────────

class TestRuleRemoteAccessListening(unittest.TestCase):
    """Regel remote_access_listening:
    Remote-Access-Prozess mit LISTEN-Socket (nicht Loopback) → warning-Finding.
    """

    def _run(self, network_results=None):
        return findings.build_findings([], network_results or [], [])

    def _get_ral(self, result: list) -> list:
        return [f for f in result if f.rule_id == "remote_access_listening"]

    # ── Positiv-Faelle: bekannte Tools ────────────────────────────

    def test_vnc_listen_on_all_interfaces_creates_finding(self):
        """tvnserver.exe lauscht auf 0.0.0.0 — kein Loopback → Finding."""
        proc   = _make_listen_proc("tvnserver.exe", local_ip="0.0.0.0", local_port=5900)
        result = self._run([proc])
        self.assertEqual(len(self._get_ral(result)), 1)

    def test_anydesk_listen_creates_finding(self):
        """AnyDesk.exe lauscht auf LAN-IP → Finding."""
        proc   = _make_listen_proc("AnyDesk.exe", local_ip="192.168.1.100", local_port=7070)
        result = self._run([proc])
        self.assertEqual(len(self._get_ral(result)), 1)

    def test_teamviewer_listen_creates_finding(self):
        """TeamViewer_Service.exe lauscht → Finding."""
        proc   = _make_listen_proc(
            "TeamViewer_Service.exe",
            proc_exe=r"C:\Program Files\TeamViewer\TeamViewer_Service.exe",
            local_ip="0.0.0.0",
            local_port=5938,
        )
        result = self._run([proc])
        self.assertEqual(len(self._get_ral(result)), 1)

    def test_rustdesk_listen_creates_finding(self):
        proc   = _make_listen_proc("rustdesk.exe", local_ip="0.0.0.0", local_port=21115)
        result = self._run([proc])
        self.assertEqual(len(self._get_ral(result)), 1)

    def test_match_via_exe_path_creates_finding(self):
        """Prozessname unbekannt, aber Exe-Pfad enthaelt bekanntes Keyword → Finding."""
        proc = _make_listen_proc(
            "service_host.exe",
            proc_exe=r"C:\Program Files\TightVNC\tvnserver.exe",
            local_ip="0.0.0.0",
            local_port=5900,
        )
        result = self._run([proc])
        self.assertEqual(len(self._get_ral(result)), 1)

    def test_lan_ip_is_not_loopback_creates_finding(self):
        """LISTEN auf LAN-IP (192.168.x.x) ist nicht Loopback → Finding."""
        proc   = _make_listen_proc("tvnserver.exe", local_ip="192.168.1.50", local_port=5900)
        result = self._run([proc])
        self.assertEqual(len(self._get_ral(result)), 1)

    def test_two_different_tools_create_two_findings(self):
        """VNC + AnyDesk beide LISTEN → zwei separate Findings."""
        procs  = [
            _make_listen_proc("tvnserver.exe", local_ip="0.0.0.0", local_port=5900),
            _make_listen_proc("AnyDesk.exe",   local_ip="0.0.0.0", local_port=7070),
        ]
        result = self._run(procs)
        self.assertEqual(len(self._get_ral(result)), 2)

    # ── Negativ-Faelle ────────────────────────────────────────────

    def test_established_connection_no_finding(self):
        """ESTABLISHED (kein LISTEN) → kein Finding."""
        proc   = _make_network_proc("tvnserver.exe")   # status=ESTABLISHED (default)
        result = self._run([proc])
        self.assertEqual(len(self._get_ral(result)), 0)

    def test_loopback_127_0_0_1_no_finding(self):
        """LISTEN auf 127.0.0.1 → nur lokal, kein Finding."""
        proc   = _make_listen_proc("tvnserver.exe", local_ip="127.0.0.1", local_port=5900)
        result = self._run([proc])
        self.assertEqual(len(self._get_ral(result)), 0)

    def test_loopback_ipv6_no_finding(self):
        """LISTEN auf ::1 → Loopback, kein Finding."""
        proc   = _make_listen_proc("AnyDesk.exe", local_ip="::1", local_port=7070)
        result = self._run([proc])
        self.assertEqual(len(self._get_ral(result)), 0)

    def test_loopback_127_prefix_no_finding(self):
        """LISTEN auf 127.x.x.x Bereich → Loopback, kein Finding."""
        proc   = _make_listen_proc("tvnserver.exe", local_ip="127.0.0.2", local_port=5900)
        result = self._run([proc])
        self.assertEqual(len(self._get_ral(result)), 0)

    def test_non_remote_tool_listen_no_finding(self):
        """svchost.exe LISTEN → kein bekanntes Remote-Tool, kein Finding."""
        proc   = _make_listen_proc("svchost.exe", local_ip="0.0.0.0", local_port=135)
        result = self._run([proc])
        self.assertEqual(len(self._get_ral(result)), 0)

    def test_empty_network_results_no_finding(self):
        result = self._run([])
        self.assertEqual(len(self._get_ral(result)), 0)

    def test_dedup_same_process_two_ports_one_finding(self):
        """Gleicher Prozessname lauscht auf zwei Ports → nur ein Finding."""
        procs  = [
            _make_listen_proc("tvnserver.exe", local_ip="0.0.0.0", local_port=5900),
            _make_listen_proc("tvnserver.exe", local_ip="0.0.0.0", local_port=5800),
        ]
        result = self._run(procs)
        self.assertEqual(len(self._get_ral(result)), 1)

    # ── Evidence-Qualitaet ─────────────────────────────────────────

    def test_finding_contains_network_evidence(self):
        """Finding muss Network-Beleg mit source='network' enthalten."""
        proc   = _make_listen_proc("tvnserver.exe", local_ip="0.0.0.0", local_port=5900)
        result = self._run([proc])
        ral    = self._get_ral(result)[0]
        sources = [e.source for e in ral.evidence]
        self.assertIn("network", sources)

    def test_evidence_contains_process_name(self):
        proc   = _make_listen_proc("tvnserver.exe", local_ip="0.0.0.0", local_port=5900)
        result = self._run([proc])
        ral    = self._get_ral(result)[0]
        ev     = ral.evidence[0]
        self.assertIn("tvnserver", (ev.title + ev.value).lower())

    def test_evidence_contains_local_address(self):
        """Evidence muss lokale Adresse + Port enthalten."""
        proc   = _make_listen_proc("tvnserver.exe", local_ip="0.0.0.0", local_port=5900)
        result = self._run([proc])
        ral    = self._get_ral(result)[0]
        ev     = ral.evidence[0]
        self.assertIn("5900", ev.value)

    def test_all_evidence_fields_nonempty(self):
        proc   = _make_listen_proc("tvnserver.exe", local_ip="0.0.0.0", local_port=5900)
        result = self._run([proc])
        for ev in self._get_ral(result)[0].evidence:
            self.assertTrue(ev.source,   f"source leer: {ev}")
            self.assertTrue(ev.check_id, f"check_id leer: {ev}")
            self.assertTrue(ev.title,    f"title leer: {ev}")
            self.assertTrue(ev.value,    f"value leer: {ev}")

    # ── Finding-Metadaten ─────────────────────────────────────────

    def test_finding_rule_id(self):
        proc   = _make_listen_proc("tvnserver.exe", local_ip="0.0.0.0")
        result = self._run([proc])
        self.assertEqual(self._get_ral(result)[0].rule_id, "remote_access_listening")

    def test_finding_severity_is_warning(self):
        """Aktiver LISTEN-Dienst ist prüfwürdig, kein kritischer Angriffsnachweis."""
        proc   = _make_listen_proc("tvnserver.exe", local_ip="0.0.0.0")
        result = self._run([proc])
        self.assertEqual(self._get_ral(result)[0].severity, "warning")

    def test_finding_confidence_is_high(self):
        """LISTEN-Socket + bekanntes Tool = zuverlässiger Befund → high confidence."""
        proc   = _make_listen_proc("tvnserver.exe", local_ip="0.0.0.0")
        result = self._run([proc])
        self.assertEqual(self._get_ral(result)[0].confidence, "high")

    def test_finding_category_is_remote_access(self):
        proc   = _make_listen_proc("tvnserver.exe", local_ip="0.0.0.0")
        result = self._run([proc])
        self.assertEqual(self._get_ral(result)[0].category, "remote_access")

    def test_finding_has_title_summary_recommendation(self):
        proc   = _make_listen_proc("tvnserver.exe", local_ip="0.0.0.0")
        result = self._run([proc])
        f = self._get_ral(result)[0]
        self.assertTrue(f.finding_id)
        self.assertTrue(f.title)
        self.assertTrue(f.summary)
        self.assertTrue(f.recommendation)

    # ── Keine gefährliche Sprache ──────────────────────────────────

    def test_finding_does_not_claim_compromise(self):
        """Finding darf keine Kompromittierungs- oder Malware-Aussagen enthalten."""
        proc   = _make_listen_proc("tvnserver.exe", local_ip="0.0.0.0", local_port=5900)
        result = self._run([proc])
        f      = self._get_ral(result)[0]
        full_text = " ".join([
            f.title, f.summary, f.recommendation,
            *(e.title for e in f.evidence),
            *(e.value for e in f.evidence),
        ]).lower()
        forbidden = [
            "kompromittiert", "infiziert", "gehackt", "malware",
            "trojaner", "backdoor", "schadsoftware",
            "oeffentlich erreichbar", "öffentlich erreichbar",
        ]
        for word in forbidden:
            self.assertNotIn(word, full_text,
                             f"Finding enthaelt verbotenes Wort: '{word}'")


# ─────────────────────────────────────────────────────────────
# Hilfsmethoden: user_path_network_process
# ─────────────────────────────────────────────────────────────

def _make_appdata_proc(
    proc_name: str = "unknowntool.exe",
    proc_exe:  str = r"C:\Users\Admin\AppData\Roaming\UnknownVendor\unknowntool.exe",
    remote_ip: str = "203.0.113.1",
    remote_port: int = 443,
    status: str = "ESTABLISHED",
) -> dict:
    """Prozess-Dict mit Benutzerpfad + externer Verbindung fuer H5-Tests.

    203.0.113.x = TEST-NET-3 (RFC 5737) — garantiert externe, nicht-private IP.
    """
    return {
        "status":      status,
        "process":     proc_name,
        "proc_exe":    proc_exe,
        "proc_user":   "Admin",
        "pid":         4242,
        "local_ip":    "192.168.1.100",
        "local_port":  54321,
        "local_addr":  "192.168.1.100:54321",
        "remote_ip":   remote_ip,
        "remote_port": remote_port,
        "protocol":    "TCP",
        "flags":       [],
        "risk":        "MEDIUM",
        "country":     "US",
        "org":         "Unknown Corp",
        "asn":         "AS99999",
    }


# ─────────────────────────────────────────────────────────────
# Tests: Regel user_path_network_process
# ─────────────────────────────────────────────────────────────

class TestRuleUserPathNetworkProcess(unittest.TestCase):
    """Regel user_path_network_process:
    Unbekannter Prozess aus AppData/Downloads mit externer ESTABLISHED-Verbindung
    → warning/medium-Finding.
    """

    def _run(self, network_results=None):
        return findings.build_findings([], network_results or [], [])

    def _get_upn(self, result: list) -> list:
        return [f for f in result if f.rule_id == "user_path_network_process"]

    # ── Positiv-Faelle ────────────────────────────────────────────

    def test_appdata_roaming_external_creates_finding(self):
        """Prozess aus AppData\\Roaming mit externer IP → Finding."""
        proc   = _make_appdata_proc(
            proc_exe=r"C:\Users\Admin\AppData\Roaming\UnknownVendor\tool.exe",
        )
        result = self._run([proc])
        self.assertEqual(len(self._get_upn(result)), 1)

    def test_appdata_local_external_creates_finding(self):
        """Prozess aus AppData\\Local mit externer IP → Finding."""
        proc   = _make_appdata_proc(
            proc_exe=r"C:\Users\Admin\AppData\Local\SomeTool\sometool.exe",
        )
        result = self._run([proc])
        self.assertEqual(len(self._get_upn(result)), 1)

    def test_downloads_external_creates_finding(self):
        """Prozess aus Downloads-Ordner mit externer IP → Finding."""
        proc   = _make_appdata_proc(
            proc_exe=r"C:\Users\Admin\Downloads\suspicious.exe",
        )
        result = self._run([proc])
        self.assertEqual(len(self._get_upn(result)), 1)

    def test_two_unknown_procs_two_findings(self):
        """Zwei verschiedene unbekannte AppData-Prozesse → zwei Findings."""
        procs  = [
            _make_appdata_proc("toolA.exe", r"C:\Users\Admin\AppData\Roaming\A\toolA.exe"),
            _make_appdata_proc("toolB.exe", r"C:\Users\Admin\AppData\Roaming\B\toolB.exe"),
        ]
        result = self._run(procs)
        self.assertEqual(len(self._get_upn(result)), 2)

    # ── Negativ-Faelle: Pfad ──────────────────────────────────────

    def test_program_files_no_finding(self):
        """Prozess aus Program Files → kein Finding (legitimer Systempfad)."""
        proc   = _make_appdata_proc(
            proc_exe=r"C:\Program Files\SomeTool\sometool.exe",
        )
        result = self._run([proc])
        self.assertEqual(len(self._get_upn(result)), 0)

    def test_windows_system32_no_finding(self):
        """Prozess aus Windows\\System32 → kein Finding."""
        proc   = _make_appdata_proc(
            proc_exe=r"C:\Windows\System32\svchost.exe",
        )
        result = self._run([proc])
        self.assertEqual(len(self._get_upn(result)), 0)

    def test_empty_exe_path_no_finding(self):
        """Leerer Exe-Pfad → kein Finding (nicht genug Info)."""
        proc   = _make_appdata_proc(proc_exe="")
        result = self._run([proc])
        self.assertEqual(len(self._get_upn(result)), 0)

    # ── Negativ-Faelle: IP ────────────────────────────────────────

    def test_private_ip_10_no_finding(self):
        """Private IP 10.x.x.x → kein Finding."""
        proc   = _make_appdata_proc(remote_ip="10.0.0.1")
        result = self._run([proc])
        self.assertEqual(len(self._get_upn(result)), 0)

    def test_private_ip_192_168_no_finding(self):
        """Private IP 192.168.x.x → kein Finding."""
        proc   = _make_appdata_proc(remote_ip="192.168.1.1")
        result = self._run([proc])
        self.assertEqual(len(self._get_upn(result)), 0)

    def test_loopback_no_finding(self):
        """Loopback 127.0.0.1 → kein Finding."""
        proc   = _make_appdata_proc(remote_ip="127.0.0.1")
        result = self._run([proc])
        self.assertEqual(len(self._get_upn(result)), 0)

    def test_empty_remote_ip_no_finding(self):
        """Leere remote_ip → kein Finding (kein Verbindungsziel bekannt)."""
        proc   = _make_appdata_proc(remote_ip="")
        result = self._run([proc])
        self.assertEqual(len(self._get_upn(result)), 0)

    # ── Negativ-Faelle: Status ────────────────────────────────────

    def test_listen_status_no_finding(self):
        """LISTEN statt ESTABLISHED → kein Finding (H4 behandelt LISTEN)."""
        proc   = _make_appdata_proc(status="LISTEN")
        result = self._run([proc])
        self.assertEqual(len(self._get_upn(result)), 0)

    # ── Negativ-Faelle: Allowlist ─────────────────────────────────

    def test_discord_appdata_no_finding(self):
        """Discord aus AppData → bekannte App, kein Finding."""
        proc   = _make_appdata_proc(
            proc_name="Discord.exe",
            proc_exe=r"C:\Users\Admin\AppData\Local\Discord\app-1.0.9001\Discord.exe",
        )
        result = self._run([proc])
        self.assertEqual(len(self._get_upn(result)), 0)

    def test_chrome_appdata_no_finding(self):
        """Chrome aus AppData → bekannte App, kein Finding."""
        proc   = _make_appdata_proc(
            proc_name="chrome.exe",
            proc_exe=r"C:\Users\Admin\AppData\Local\Google\Chrome\Application\chrome.exe",
        )
        result = self._run([proc])
        self.assertEqual(len(self._get_upn(result)), 0)

    def test_spotify_appdata_no_finding(self):
        """Spotify aus AppData → bekannte App, kein Finding."""
        proc   = _make_appdata_proc(
            proc_name="Spotify.exe",
            proc_exe=r"C:\Users\Admin\AppData\Roaming\Spotify\Spotify.exe",
        )
        result = self._run([proc])
        self.assertEqual(len(self._get_upn(result)), 0)

    def test_claude_desktop_appdata_no_finding(self):
        """Claude Desktop (Windows Store) aus Packages-Pfad → bekannte App, kein Finding."""
        proc   = _make_appdata_proc(
            proc_name="claude.exe",
            proc_exe=(
                r"C:\Users\Admin\AppData\Local\Packages\Claude_pzs8sxrjxfjjc"
                r"\LocalCache\Roaming\claude\claude.exe"
            ),
        )
        result = self._run([proc])
        self.assertEqual(len(self._get_upn(result)), 0)

    def test_dedup_same_process_two_connections_one_finding(self):
        """Gleicher Prozess mit zwei Verbindungen → nur ein Finding."""
        procs  = [
            _make_appdata_proc("tool.exe", r"C:\Users\Admin\AppData\Roaming\T\tool.exe",
                               remote_ip="203.0.113.1"),
            _make_appdata_proc("tool.exe", r"C:\Users\Admin\AppData\Roaming\T\tool.exe",
                               remote_ip="203.0.113.2"),
        ]
        result = self._run(procs)
        self.assertEqual(len(self._get_upn(result)), 1)

    # ── Evidence-Qualitaet ─────────────────────────────────────────

    def test_finding_contains_network_evidence(self):
        proc   = _make_appdata_proc()
        result = self._run([proc])
        sources = [e.source for e in self._get_upn(result)[0].evidence]
        self.assertIn("network", sources)

    def test_evidence_contains_process_name(self):
        proc   = _make_appdata_proc(proc_name="unknowntool.exe")
        result = self._run([proc])
        ev     = self._get_upn(result)[0].evidence[0]
        self.assertIn("unknowntool", (ev.title + ev.value).lower())

    def test_evidence_contains_remote_ip(self):
        proc   = _make_appdata_proc(remote_ip="203.0.113.42")
        result = self._run([proc])
        ev     = self._get_upn(result)[0].evidence[0]
        self.assertIn("203.0.113.42", ev.value)

    def test_evidence_contains_exe_path(self):
        proc   = _make_appdata_proc(
            proc_exe=r"C:\Users\Admin\AppData\Roaming\X\tool.exe"
        )
        result = self._run([proc])
        ev     = self._get_upn(result)[0].evidence[0]
        self.assertIn("appdata", ev.value.lower())

    def test_all_evidence_fields_nonempty(self):
        proc = _make_appdata_proc()
        result = self._run([proc])
        for ev in self._get_upn(result)[0].evidence:
            self.assertTrue(ev.source,   f"source leer: {ev}")
            self.assertTrue(ev.check_id, f"check_id leer: {ev}")
            self.assertTrue(ev.title,    f"title leer: {ev}")
            self.assertTrue(ev.value,    f"value leer: {ev}")

    # ── Finding-Metadaten ─────────────────────────────────────────

    def test_finding_rule_id(self):
        proc = _make_appdata_proc()
        self.assertEqual(
            self._get_upn(self._run([proc]))[0].rule_id,
            "user_path_network_process",
        )

    def test_finding_severity_is_warning(self):
        proc = _make_appdata_proc()
        self.assertEqual(self._get_upn(self._run([proc]))[0].severity, "warning")

    def test_finding_confidence_is_medium(self):
        proc = _make_appdata_proc()
        self.assertEqual(self._get_upn(self._run([proc]))[0].confidence, "medium")

    def test_finding_category_is_process_network(self):
        proc = _make_appdata_proc()
        self.assertEqual(self._get_upn(self._run([proc]))[0].category, "process_network")

    def test_finding_has_title_summary_recommendation(self):
        proc = _make_appdata_proc()
        f = self._get_upn(self._run([proc]))[0]
        self.assertTrue(f.finding_id)
        self.assertTrue(f.title)
        self.assertTrue(f.summary)
        self.assertTrue(f.recommendation)

    # ── Keine Malware-Sprache ─────────────────────────────────────

    def test_finding_does_not_claim_malware(self):
        proc      = _make_appdata_proc()
        result    = self._run([proc])
        f         = self._get_upn(result)[0]
        full_text = " ".join([
            f.title, f.summary, f.recommendation,
            *(e.title for e in f.evidence),
            *(e.value for e in f.evidence),
        ]).lower()
        forbidden = [
            "malware", "infiziert", "virus", "schadsoftware",
            "trojaner", "backdoor", "kompromittiert", "gehackt",
        ]
        for word in forbidden:
            self.assertNotIn(word, full_text,
                             f"Finding enthaelt verbotenes Wort: '{word}'")


if __name__ == "__main__":
    unittest.main()
