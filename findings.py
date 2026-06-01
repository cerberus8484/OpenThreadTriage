"""Triage Findings Engine — korreliert Scan-Ergebnisse zu nachvollziehbaren Findings.

Jedes Finding enthält:
  - vollständige Evidence-Objekte mit Quellenangaben (rückverfolgbar)
  - eine spezifische Regel-ID zur Audit-Nachvollziehbarkeit
  - Schweregrad und Confidence — niemals Malware-Aussagen ohne Beweis

Architektur:
  build_findings(security_checks, network_results, cve_results)
    └─ _rule_remote_access_stacking(security_checks)
    └─ [weitere Regeln in späteren Commits]

Commit 1 implementiert: Evidence/Finding-Datenmodell + remote_access_stacking.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# ─────────────────────────────────────────────────────────────
# Datenmodell
# ─────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Evidence:
    """Ein einzelner, rückverfolgbarer Beleg für ein Finding.

    Jedes Evidence-Objekt verweist auf eine konkrete Datenquelle
    (security_check, network, cve, autostart), damit Findings
    nicht wie Behauptungen wirken, sondern wie Befunde.
    """

    source:   str         # "security_check" | "network" | "cve" | "autostart"
    check_id: str         # z. B. "smb_rdp" | "autostart" | "antivirus"
    title:    str         # Kurzbeschreibung des Belegs
    value:    str         # Konkreter Wert / Fund
    raw_ref:  str | None = None  # Optionaler Pfad/Schlüssel zur Originalquelle


@dataclass(frozen=True)
class Finding:
    """Ein korreliertes Sicherheitsfinding mit vollständigen Belegen.

    Severity und Confidence beschreiben Wichtigkeit und Zuverlässigkeit
    des Befunds — ohne Malware-Aussagen, die nicht beweisbar sind.
    Das Tool sagt niemals "infiziert" oder "kompromittiert" ohne Nachweis.
    """

    finding_id:     str           # Eindeutige ID, z. B. "F-RAS-001"
    rule_id:        str           # Regelname, der das Finding ausgelöst hat
    severity:       str           # "critical" | "warning" | "info"
    confidence:     str           # "high" | "medium" | "low"
    category:       str           # "remote_access" | "patch_gap" | ...
    title:          str           # Kurztitel für den Report
    summary:        str           # Ausführliche Erklärung des Befunds
    evidence:       tuple[Evidence, ...]  # Alle Belege (mindestens einer)
    recommendation: str           # Konkreter nächster Prüfschritt


# ─────────────────────────────────────────────────────────────
# Regel: remote_access_stacking
# ─────────────────────────────────────────────────────────────

# Keywords für bekannte Remote-Zugriff-Tools — Abgleich gegen Autostart-Details.
# Erweiterbar ohne Regeländerung.
_REMOTE_TOOL_KEYWORDS: tuple[str, ...] = (
    "teamviewer",
    "tightvnc",
    "tvnserver",
    "tvncontrol",
    "anydesk",
    "vnc",
    "ultravnc",
    "realvnc",
    "rustdesk",
    "logmein",
    "gotomypc",
    "supremo",
    "ammyy",
    "dameware",
    "splashtop",
)

_FINDING_ID_REMOTE_ACCESS_STACKING = "F-RAS-001"
_RULE_ID_REMOTE_ACCESS_STACKING    = "remote_access_stacking"


def _is_rdp_active(rdp_smb_check: dict) -> bool:
    """Gibt True zurück wenn das rdp_smb-Ergebnis RDP als aktiv ausweist."""
    details: list[str] = rdp_smb_check.get("details", [])
    return any("Remote Desktop (RDP): Aktiv" in line for line in details)


def _find_remote_tool_line(autostart_check: dict) -> str | None:
    """Gibt den ersten Autostart-Detail-Eintrag zurück, der ein Remote-Tool enthält.

    Gibt None zurück wenn kein bekanntes Remote-Tool gefunden wurde.
    """
    details: list[str] = autostart_check.get("details", [])
    for line in details:
        line_lower = line.lower()
        if any(keyword in line_lower for keyword in _REMOTE_TOOL_KEYWORDS):
            return line
    return None


def _rule_remote_access_stacking(security_checks: list[dict]) -> Finding | None:
    """Regel: RDP aktiv UND Remote-Tool im Autostart.

    Rationale: Wenn RDP aktiviert ist und gleichzeitig ein bekanntes
    Remote-Zugriff-Tool automatisch startet, ergibt sich eine erweiterte
    Angriffsfläche. Beide Zugänge könnten absichtlich oder unbeabsichtigt
    nebeneinander aktiv sein — das ist prüfenswert, aber kein Malware-Beweis.

    Severity 'warning' (nicht 'critical'): Das ist ein Konfigurationshinweis,
    kein Angriffsnachweis.
    """
    rdp_check = next(
        (c for c in security_checks if c.get("id") == "smb_rdp"),
        None,
    )
    autostart_check = next(
        (c for c in security_checks if c.get("id") == "autostart"),
        None,
    )

    if rdp_check is None or autostart_check is None:
        return None
    if not _is_rdp_active(rdp_check):
        return None

    remote_tool_line = _find_remote_tool_line(autostart_check)
    if remote_tool_line is None:
        return None

    evidence_rdp = Evidence(
        source="security_check",
        check_id="smb_rdp",
        title="RDP aktiv",
        value="Remote Desktop (RDP): Aktiv",
    )
    evidence_autostart = Evidence(
        source="security_check",
        check_id="autostart",
        title="Remote-Zugriff-Tool im Autostart",
        value=remote_tool_line,
    )

    return Finding(
        finding_id=_FINDING_ID_REMOTE_ACCESS_STACKING,
        rule_id=_RULE_ID_REMOTE_ACCESS_STACKING,
        severity="warning",
        confidence="medium",
        category="remote_access",
        title="Gestapelter Fernzugriff: RDP aktiv und Remote-Tool im Autostart",
        summary=(
            "Remote Desktop (RDP) ist aktiviert und gleichzeitig startet ein "
            "Remote-Zugriff-Tool automatisch mit Windows. Diese Kombination "
            "schafft zwei parallele Fernzugangswege. Bitte prüfen ob beide "
            "Zugänge bewusst eingerichtet wurden und wer darüber Zugriff hat."
        ),
        evidence=(evidence_rdp, evidence_autostart),
        recommendation=(
            "Prüfe ob RDP und das Remote-Tool gleichzeitig benötigt werden. "
            "Deaktiviere nicht benötigte Fernzugänge. "
            "Schränke aktive Zugänge auf bekannte Nutzer und IP-Bereiche ein."
        ),
    )


# ─────────────────────────────────────────────────────────────
# Regel: av_protection_gap
# ─────────────────────────────────────────────────────────────

_FINDING_ID_AV_PROTECTION_GAP = "F-APG-001"
_RULE_ID_AV_PROTECTION_GAP    = "av_protection_gap"


def _get_check(security_checks: list[dict], check_id: str) -> dict | None:
    """Gibt den ersten Check mit passender id zurück, oder None."""
    return next((c for c in security_checks if c.get("id") == check_id), None)


def _is_critical(check: dict | None) -> bool:
    """Gibt True zurück wenn ein Check den Status 'critical' hat."""
    return check is not None and check.get("status") == "critical"


def _rule_av_protection_gap(security_checks: list[dict]) -> Finding | None:
    """Regel: Virenschutz kritisch UND Windows Update kritisch.

    Rationale: Fehlt der Grundschutz aus zwei Richtungen gleichzeitig —
    kein aktiver AV-Schutz und veraltete System-Patches — ist die
    Angriffsfläche erheblich größer als bei einzelnen Auffälligkeiten.
    Beide Signale müssen kritisch sein, damit das Finding ausgelöst wird:
    ein einzelnes kritisches Signal deckt der jeweilige Security-Check bereits ab.

    Severity 'critical': Das ist keine Konfigurationswarnung, sondern ein
    konkreter Grundschutz-Ausfall. Kein Infektionsnachweis.
    """
    av_check     = _get_check(security_checks, "antivirus")
    update_check = _get_check(security_checks, "windows_update")

    if not _is_critical(av_check) or not _is_critical(update_check):
        return None

    evidence_av = Evidence(
        source="security_check",
        check_id="antivirus",
        title="Grundschutz deaktiviert",
        value=av_check.get("summary", "Kein Virenschutz gefunden"),  # type: ignore[union-attr]
    )
    evidence_update = Evidence(
        source="security_check",
        check_id="windows_update",
        title="Updates ausstehend",
        value=update_check.get("summary", "Windows Update nicht aktuell"),  # type: ignore[union-attr]
    )

    return Finding(
        finding_id=_FINDING_ID_AV_PROTECTION_GAP,
        rule_id=_RULE_ID_AV_PROTECTION_GAP,
        severity="critical",
        confidence="medium",
        category="baseline_security",
        title="Grundschutz eingeschraenkt",
        summary=(
            "Weder der Echtzeitschutz noch der Patch-Status des Systems "
            "sind in einem sicheren Zustand. Beide Schutzebenen sind "
            "gleichzeitig kritisch bewertet. Bitte zeitnah pruefen."
        ),
        evidence=(evidence_av, evidence_update),
        recommendation=(
            "Bitte Echtzeitschutz aktivieren bzw. pruefen "
            "und Windows Updates zeitnah installieren."
        ),
    )


# CVE-Status-Werte die aktives Handeln erfordern
_CVE_ACTIONABLE: frozenset[str] = frozenset({"confirmed", "likely"})

# ─────────────────────────────────────────────────────────────
# Prozess-Paket-Matcher
# ─────────────────────────────────────────────────────────────

def _normalize_name(name: str) -> str:
    """Normalisiert einen Prozess- oder Paketnamen fuer den Vergleich.

    Entfernt .exe-Endung, Leerzeichen, Bindestriche, Unterstriche.
    Gibt lowercase zurueck.
    """
    name = name.lower().strip()
    if name.endswith(".exe"):
        name = name[:-4]
    return re.sub(r"[\s\-_]", "", name)


# Regex-Muster fuer Versions- und Architektur-Suffixe in Windows-Registry-Namen.
# Entfernt von rechts (Reihenfolge: erst Architektur, dann Release, dann Version):
#   (x86), (x64), (64-bit), (32-bit), (64 Bit), (32 Bit)
#   release X.Y.Z
#   v1.2.3  |  1.2.3  (1–3-stellige Hauptversion, um 4-stellige Jahreszahlen zu schonen)
_ARCH_RE    = re.compile(r"\s*\((?:x86|x64|\d{2}[- ]?[Bb]it)\)\s*$", re.IGNORECASE)
_RELEASE_RE = re.compile(r"\s+release\s+\d[\d.]+\s*$", re.IGNORECASE)
_VERSION_RE = re.compile(r"\s+v?\d{1,3}(?:\.\d+)+\s*$")


def _package_base_name(package_name: str) -> str:
    """Entfernt Versions- und Architektur-Suffixe aus Windows-Registry-Paketnamen.

    Beispiele:
        'Greenshot 1.3.301'             → 'Greenshot'
        'PuTTY release 0.84 (64-bit)'   → 'PuTTY'
        'Everything 1.4.1.1032 (x86)'   → 'Everything'
        'Microsoft Edge'                → 'Microsoft Edge'  (unveraendert)
        'Microsoft Visual C++ 2015-2022 Redistributable'
                                        → unveraendert (4-stellige Jahreszahl)

    Konservative Strategie: nur eindeutige Suffixe entfernen.
    4-stellige Jahreszahlen werden als Produktbestandteil behandelt.

    Returns:
        Bereinigter Produktname, oder unveraenderter Eingabename wenn
        das Ergebnis leer waere.
    """
    if not package_name:
        return package_name
    name = package_name
    # Reihenfolge: Architektur zuerst (oft am Ende), dann Release-Muster, dann Version
    name = _ARCH_RE.sub("", name)
    name = _RELEASE_RE.sub("", name)
    name = _VERSION_RE.sub("", name)
    name = name.strip()
    return name or package_name


# Bekannte Alias-Zuordnungen: normalisierter Paketname → normalisierter Prozessname.
# Nötig wenn Normalisierung allein nicht reicht:
#   "googlechrome" ≠ "chrome"  oder  "pdf24creator" ≠ "pdf24".
# Gilt auch fuer bereinigten Basisnamen (nach _package_base_name).
_PROCESS_ALIAS: dict[str, str] = {
    "microsoftedge":   "msedge",
    "googlechrome":    "chrome",
    "mozillafirefox":  "firefox",
    "nvidiacontainer": "nvcontainer",
    "pdf24creator":    "pdf24",    # PDF24 Creator → pdf24.exe
}


def _process_matches_package(process: dict, package_name: str) -> bool:
    """Prueft ob ein laufender Prozess zum genannten Paket gehoert.

    Strategie: Matching wird sowohl mit dem Original-Paketnamen als auch
    mit dem bereinigten Basisnamen (ohne Versions-/Architektur-Suffix)
    versucht. Windows-Registry-Eintraege enthalten oft Versionsnummern
    im Paketnamen ('Greenshot 1.3.301'), waehrend der Prozess den
    Klarnamen traegt ('Greenshot.exe').

    Drei Matching-Stufen je Paketname (streng konservativ):

    1. Alias-Tabelle fuer bekannte Paket/Prozess-Paare die nicht per
       Normalisierung auffindbar sind (z. B. Microsoft Edge → msedge.exe).
       Wenn ein Paketname in der Alias-Tabelle steht, wird AUSSCHLIESSLICH
       der Alias-Prozess akzeptiert — weitere Stufen werden uebersprungen.

    2. Direkter normalisierter Namensvergleich (Leerzeichen, Bindestriche,
       Unterstriche, .exe entfernt). Mindestlaenge 4 Zeichen.

    3. Pfad-basierter Match: Paketname als exaktes Verzeichnis-Token im
       vollstaendigen Prozesspfad. Mindestlaenge 5 Zeichen.
       Kein Substring-Match — immer Gleichheitsvergleich.

    Args:
        process:      Dict mit 'process' (Prozessname) und 'proc_exe' (Pfad).
        package_name: Paketname aus dem Software-Inventar.

    Returns:
        True wenn einer der Treffer zutrifft, sonst False.
    """
    proc_name = (process.get("process") or "").lower()
    proc_exe  = (process.get("proc_exe") or "").lower()
    proc_norm = _normalize_name(proc_name)

    if not proc_norm:
        return False

    # Kandidaten: Original-Name + bereinigter Basisname (falls verschieden)
    candidates: list[str] = [package_name]
    base = _package_base_name(package_name)
    if base and base != package_name:
        candidates.append(base)

    for pkg in candidates:
        pkg_norm = _normalize_name(pkg)
        if not pkg_norm:
            continue

        # Stufe 1: Alias-Tabelle — short-circuits weiteres Matching fuer diesen Namen
        expected_proc = _PROCESS_ALIAS.get(pkg_norm)
        if expected_proc is not None:
            if proc_norm == expected_proc:
                return True
            continue  # Alias definiert exakt den erwarteten Prozess

        # Stufe 2: Direkter normalisierter Namensvergleich (Mindestlaenge 4)
        if len(pkg_norm) >= 4 and pkg_norm == proc_norm:
            return True

        # Stufe 3: Pfad-Match als Verzeichnis-Token (Mindestlaenge 5)
        if len(pkg_norm) >= 5 and proc_exe:
            for token in re.split(r"[/\\:]", proc_exe):
                if _normalize_name(token.strip()) == pkg_norm:
                    return True

    return False


# ─────────────────────────────────────────────────────────────
# Regel: unpatched_software_network_active
# ─────────────────────────────────────────────────────────────


def _rule_unpatched_software_network_active(
    network_results: list[dict],
    cve_results:     list[dict],
) -> list[Finding]:
    """Regel: Verwundbare Software kommuniziert aktiv ueber das Netzwerk.

    Rationale: Eine bestaetigte Sicherheitsluecke ist besonders relevant,
    wenn die betroffene Software gerade aktive Netzwerkverbindungen haelt.
    Das erhoehte Risiko entsteht durch die Kombination — nicht durch eine
    Aussage ueber eine Kompromittierung.

    Severity-Matrix (konservativ):
      - confirmed + CVSS >= 9.0  → critical (hoechste Priorität)
      - confirmed + CVSS >= 7.0  → warning  (Patch empfohlen)
      - likely + CVSS >= 7.0     → warning  (moderate Zuverlässigkeit)
      - likely + CVSS < 7.0      → ignoriert (nicht actionable)
      - needs_review / filtered  → ignoriert (unzuverlässig)

    Confidence:
      - confirmed → high (bewährte Versionsübereinstimmung)
      - likely    → medium (Version / Ratio-Hinweise, kein genaues Match)

    Trigger:
      - CVE mit _match_status 'confirmed' oder 'likely'
      - Passender Netzwerkprozess per _process_matches_package()
      - Kein Match → kein Finding (kein Raten)

    Gibt eine Liste zurueck (ein Finding pro Paket mit Match).
    """
    results: list[Finding] = []

    for cve_result in cve_results:
        package  = cve_result.get("package", {})
        pkg_name = package.get("name", "")
        pkg_ver  = package.get("version", "")

        if not pkg_name:
            continue

        # Filter nach match_status und CVSS-Schwelle fuer likely
        actionable = []
        for c in cve_result.get("cves", []):
            match_status = c.get("_match_status")
            score = c.get("score") or 0.0

            if match_status == "confirmed":
                # Confirmed: alle CVSS-Werte sind relevant
                actionable.append(c)
            elif match_status == "likely" and score >= 7.0:
                # Likely: nur CVSS >= 7.0
                actionable.append(c)
            # needs_review und filtered werden ignoriert

        if not actionable:
            continue

        matching_procs = [
            p for p in network_results
            if _process_matches_package(p, pkg_name)
        ]
        if not matching_procs:
            continue

        # Hoechsten CVSS-Score fuer Severity und primäre Evidence
        best_cve  = max(actionable, key=lambda c: c.get("score") or 0.0)
        max_score = best_cve.get("score") or 0.0
        match_status = best_cve.get("_match_status", "")

        # Severity-Matrix basierend auf match_status und CVSS
        if match_status == "confirmed":
            severity = "critical" if max_score >= 9.0 else "warning"
            confidence = "high"
        elif match_status == "likely":
            # likely + CVSS >= 7.0 → warning (bereits gefiltert oben)
            severity = "warning"
            confidence = "medium"
        else:
            # Sollte nicht vorkommen (wegen Filter oben), aber sicherheitshalber
            continue

        cve_id       = best_cve.get("cve_id", "")
        score        = best_cve.get("score")
        score_str    = f"{score:.1f}" if score is not None else "N/A"

        evidence_cve = Evidence(
            source="cve",
            check_id="cve_scan",
            title=f"CVE: {cve_id}",
            value=f"{pkg_name} v{pkg_ver} | {cve_id} | CVSS {score_str} | {match_status}",
        )

        proc         = matching_procs[0]
        proc_name    = proc.get("process", "")
        proc_exe     = proc.get("proc_exe", "") or ""
        conn_status  = proc.get("status", "")
        remote_ip    = proc.get("remote_ip", "")
        remote_port  = proc.get("remote_port", 0)
        local_port   = proc.get("local_port", 0)
        remote_str   = (
            f"{remote_ip}:{remote_port}" if remote_ip
            else f"LISTEN:{local_port}"
        )

        evidence_net = Evidence(
            source="network",
            check_id="network_analysis",
            title=f"Aktive Verbindung: {proc_name}",
            value=f"{proc_name} | {conn_status} | {remote_str}",
            raw_ref=proc_exe if proc_exe else None,
        )

        idx = len(results) + 1
        results.append(Finding(
            finding_id=f"F-UNA-{idx:03d}",
            rule_id="unpatched_software_network_active",
            severity=severity,
            confidence=confidence,
            category="vulnerability_exposure",
            title="Verwundbare Software aktiv im Netzwerk",
            summary=(
                f"{pkg_name} hat eine Sicherheitsluecke "
                f"(CVSS {score_str}, {match_status}) und ist aktiv im Netzwerk. "
                "Bitte pruefen und zeitnah aktualisieren."
            ),
            evidence=(evidence_cve, evidence_net),
            recommendation=(
                f"Bitte {pkg_name} zeitnah aktualisieren. "
                "Bis zum Patch pruefen ob die Netzwerkverbindung notwendig ist."
            ),
        ))

    return results


# ─────────────────────────────────────────────────────────────
# Regel: unknown_autostart_communicating
# ─────────────────────────────────────────────────────────────

_FINDING_ID_PREFIX_UAC = "F-UAC"
_RULE_ID_UAC           = "unknown_autostart_communicating"

# Regex zum Extrahieren des .exe-Pfads — stoppt nach '.exe', ignoriert Argumente.
_EXE_PATH_RE = re.compile(r".+?\.exe", re.IGNORECASE)


def _extract_exe_from_path(path_str: str) -> str:
    """Extrahiert den .exe-Pfad aus einem Autostart-Pfad mit möglichen Argumenten.

    Beispiel: 'C:\\TightVNC\\tvnserver.exe" -slave' → 'C:\\TightVNC\\tvnserver.exe'
    Gibt leere Zeichenkette zurück wenn kein .exe-Pfad gefunden.
    """
    if not path_str:
        return ""
    m = _EXE_PATH_RE.match(path_str.lstrip('"').lstrip("'"))
    return m.group(0) if m else ""


def _parse_unknown_autostart_entries(autostart_check: dict) -> list[tuple[str, str]]:
    """Extrahiert (name, exe_path) aus unbekannten Autostart-Eintraegen (⚠-Zeilen).

    Zeilen die mit ✓ beginnen werden ignoriert — das sind bekannte Eintraege.
    Returns: Liste von (name, exe_path)-Tupeln. exe_path kann leer sein.
    """
    results: list[tuple[str, str]] = []
    for line in autostart_check.get("details", []):
        stripped = line.strip()
        if not stripped.startswith("⚠"):
            continue
        body = stripped.lstrip("⚠").strip()
        if "|" in body:
            name_part, rest = body.split("|", 1)
            name     = name_part.strip()
            path_str = rest.strip()
            if "[" in path_str:
                path_str = path_str[:path_str.rfind("[")].strip()
            exe_path = _extract_exe_from_path(path_str)
        else:
            name = body
            if "[" in name:
                name = name[:name.rfind("[")].strip()
            name     = name.strip()
            exe_path = ""
        if name:
            results.append((name, exe_path))
    return results


def _process_matches_autostart(process: dict, autostart_name: str, autostart_exe: str) -> bool:
    """Prueft ob ein Netzwerkprozess zu einem unbekannten Autostart-Eintrag gehoert.

    Matching-Stufen (kein Substring-Match — immer Gleichheitsvergleich):
    1. Normalisierter Namensvergleich: autostart_name vs. Prozessname (Mindestlaenge 4)
    2. Dateiname aus autostart_exe vs. Prozessname (Mindestlaenge 5)
    3. Vollstaendiger Pfadvergleich (case-insensitive)
    """
    proc_name = (process.get("process") or "").strip()
    proc_exe  = (process.get("proc_exe") or "").strip().lower()
    proc_norm = _normalize_name(proc_name)

    if not proc_norm:
        return False

    # Stufe 1: Normalisierter Namensvergleich
    auto_norm = _normalize_name(autostart_name)
    if len(auto_norm) >= 4 and auto_norm == proc_norm:
        return True

    if not autostart_exe:
        return False

    # Stufe 2: Dateiname aus autostart_exe vs. Prozessname
    exe_filename = re.split(r"[/\\]", autostart_exe)[-1]
    exe_norm     = _normalize_name(exe_filename)
    if len(exe_norm) >= 5 and exe_norm == proc_norm:
        return True

    # Stufe 3: Vollstaendiger Pfadvergleich
    if proc_exe and autostart_exe.lower() == proc_exe:
        return True

    return False


def _rule_unknown_autostart_communicating(
    security_checks: list[dict],
    network_results:  list[dict],
) -> list[Finding]:
    """Regel: Unbekannter Autostart-Eintrag haelt aktive Netzwerkverbindung.

    Rationale: Die Kombination Persistenz (automatischer Start) und Netzwerkaktivitaet
    ist ein klassisches Analyse-Signal in der SOC-Triage. Jeder Autostart-Eintrag
    der als unbekannt markiert ist und gleichzeitig Netzwerkverbindungen haelt,
    verdient eine manuelle Pruefung — ohne Malware-Behauptung.

    Severity 'warning': Die Kombination ist pruefwuerdig, kein Infektionsnachweis.
    Gibt eine Liste zurueck (ein Finding pro Autostart-Eintrag mit Netzwerk-Match).
    """
    autostart_check = _get_check(security_checks, "autostart")
    if autostart_check is None or not network_results:
        return []

    unknown_entries = _parse_unknown_autostart_entries(autostart_check)
    if not unknown_entries:
        return []

    results: list[Finding] = []

    for name, exe_path in unknown_entries:
        matching_procs = [
            p for p in network_results
            if _process_matches_autostart(p, name, exe_path)
        ]
        if not matching_procs:
            continue

        proc        = matching_procs[0]
        proc_name   = proc.get("process", "")
        proc_exe    = proc.get("proc_exe", "") or ""
        conn_status = proc.get("status", "")
        remote_ip   = proc.get("remote_ip", "")
        remote_port = proc.get("remote_port", 0)
        local_port  = proc.get("local_port", 0)
        remote_str  = (
            f"{remote_ip}:{remote_port}" if remote_ip
            else f"LISTEN:{local_port}"
        )

        autostart_value = f"{name}  |  {exe_path}" if exe_path else name

        evidence_autostart = Evidence(
            source="autostart",
            check_id="autostart",
            title=f"Unbekannter Autostart-Eintrag: {name}",
            value=autostart_value,
        )
        evidence_network = Evidence(
            source="network",
            check_id="network_analysis",
            title=f"Aktiver Netzwerkprozess: {proc_name}",
            value=f"{proc_name} | {conn_status} | {remote_str}",
            raw_ref=proc_exe if proc_exe else None,
        )

        idx = len(results) + 1
        results.append(Finding(
            finding_id=f"{_FINDING_ID_PREFIX_UAC}-{idx:03d}",
            rule_id=_RULE_ID_UAC,
            severity="warning",
            confidence="medium",
            category="persistence_network",
            title="Unbekannter Autostart-Eintrag mit Netzwerkaktivitaet",
            summary=(
                f"Der Autostart-Eintrag '{name}' ist nicht als bekanntes Programm erkannt "
                "und haelt aktive Netzwerkverbindungen. "
                "Dieser Eintrag ist nicht automatisch verdaechtig oder schaedlich. "
                "Da er automatisch startet und Netzwerkaktivitaet zeigt, "
                "sollte er geprueft werden."
            ),
            evidence=(evidence_autostart, evidence_network),
            recommendation=(
                f"Bitte pruefen ob '{name}' ein bekanntes und gewuenschtes Programm ist. "
                "Falls unbekannt: Autostart deaktivieren ueber msconfig.exe oder den "
                "Task-Manager (Autostart-Tab). Prozess und Verbindungsziel pruefen."
            ),
        ))

    return results


# ─────────────────────────────────────────────────────────────
# Regel: browser_extension_spread
# ─────────────────────────────────────────────────────────────

_FINDING_ID_PREFIX_BES = "F-BES"
_RULE_ID_BES           = "browser_extension_spread"

# Parst Detail-Zeilen des browser_extensions-Checks.
# Format aus security_checks.py: "{browser}: {name}  [{id[:30]}]"
# Greedy name-Gruppe + \s{2}\[ als rechter Anker — robust gegen Leerzeichen im Namen.
_BROWSER_EXT_LINE_RE = re.compile(
    r"^(?P<browser>[^:]+):\s+(?P<name>.+)\s{2}\[(?P<ext_id>[^\]]+)\]$"
)


# Kuratierte Allowlist bekannter vertrauenswuerdiger Browser-Erweiterungen.
# Nur bestaetigt sichere Eintraege — kein breites Stichwort-Matching.
# Pruefung per Substring auf dem lowercase Erweiterungsnamen (vor Normalisierung).
# Erkennt z. B. "Malwarebytes Browser Guard" ueber "malwarebytes".
_TRUSTED_BROWSER_EXTENSION_NAMES: frozenset[str] = frozenset({
    "vt4browsers",   # VirusTotal fuer Browser
    "malwarebytes",  # Malwarebytes Browser Guard
})


def _is_trusted_browser_extension(name: str) -> bool:
    """Gibt True zurueck wenn die Extension in der kuratierten Vertrauensliste steht.

    Prueft per Substring auf lowercase-Namen — erkennt mehrteilige Namen wie
    'Malwarebytes Browser Guard' ueber das Stichwort 'malwarebytes'.
    Keine breite Heuristik (kein 'security'/'guard' als Keyword).
    """
    name_lower = name.lower().strip()
    return any(keyword in name_lower for keyword in _TRUSTED_BROWSER_EXTENSION_NAMES)


def _parse_browser_extension_lines(details: list[str]) -> list[tuple[str, str, str]]:
    """Parst Browser-Extensions-Detail-Zeilen zu (browser, name, id)-Tupeln.

    Zeilen die nicht dem erwarteten Format entsprechen werden ignoriert.
    """
    results: list[tuple[str, str, str]] = []
    for line in details:
        m = _BROWSER_EXT_LINE_RE.match(line.strip())
        if m:
            results.append((
                m.group("browser").strip(),
                m.group("name").strip(),
                m.group("ext_id").strip(),
            ))
    return results


def _rule_browser_extension_spread(security_checks: list[dict]) -> list[Finding]:
    """Regel: Dieselbe Browser-Erweiterung ist in mehreren Browsern installiert.

    Rationale: Browser-Erweiterungen haben weitreichende Berechtigungen
    (Leserecht auf alle Seiteninhalte, Netzwerkzugriff). Eine Extension die
    browser-uebergreifend installiert ist, ohne dass der Nutzer sie bewusst
    in jedem Browser eingerichtet hat, verdient eine Pruefung.

    Matching: normalisierter Name (case-insensitive).
    Kein ID-Matching ueber Browser-Grenzen — Firefox- und Chromium-IDs
    unterscheiden sich fuer dieselbe Extension strukturell.

    Severity 'warning': Verbreitung ist auffaellig, kein Malware-Nachweis.
    Gibt eine Liste zurueck (ein Finding pro browser-uebergreifender Extension).
    """
    ext_check = _get_check(security_checks, "browser_extensions")
    if ext_check is None:
        return []

    parsed = _parse_browser_extension_lines(ext_check.get("details", []))
    if not parsed:
        return []

    # Gruppiere nach normalisiertem Namen — kuratierte Allowlist zuerst pruefen
    by_name: dict[str, list[tuple[str, str, str]]] = {}
    for browser, name, ext_id in parsed:
        if _is_trusted_browser_extension(name):
            continue  # bekannte vertrauenswuerdige Extension — nicht melden
        norm = name.lower().strip()
        if norm not in by_name:
            by_name[norm] = []
        if not any(b == browser for b, _, _ in by_name[norm]):
            by_name[norm].append((browser, name, ext_id))

    results: list[Finding] = []

    for idx, (_, occurrences) in enumerate(
        (item for item in by_name.items() if len(item[1]) >= 2),
        start=1,
    ):
        display_name  = occurrences[0][1]
        browser_names = ", ".join(b for b, _, _ in occurrences)

        evidence_tuple = tuple(
            Evidence(
                source="browser_extensions",
                check_id="browser_extensions",
                title=f"Erweiterung in {browser}",
                value=f"{browser}: {name}  [{ext_id}]",
            )
            for browser, name, ext_id in occurrences
        )

        results.append(Finding(
            finding_id=f"{_FINDING_ID_PREFIX_BES}-{idx:03d}",
            rule_id=_RULE_ID_BES,
            severity="warning",
            confidence="medium",
            category="browser_risk",
            title=f"Browser-uebergreifende Erweiterung zur Pruefung: {display_name}",
            summary=(
                f"Die Erweiterung '{display_name}' ist in {len(occurrences)} Browsern "
                f"gleichzeitig installiert ({browser_names}). "
                "Browser-Erweiterungen haben weitreichende Berechtigungen. "
                "Diese Verbreitung ist nicht automatisch verdaechtig — bitte pruefen."
            ),
            evidence=evidence_tuple,
            recommendation=(
                f"Bitte pruefen ob '{display_name}' in allen Browsern bekannt "
                "und gewuenscht ist. Falls nicht: direkt im Browser unter "
                "Erweiterungen / Add-ons verwalten deinstallieren."
            ),
        ))

    return results


# ─────────────────────────────────────────────────────────────
# Regel: remote_access_listening
# ─────────────────────────────────────────────────────────────

_FINDING_ID_PREFIX_RAL = "F-RAL"
_RULE_ID_RAL           = "remote_access_listening"

# Keywords fuer bekannte Remote-Access-Tools — Erweiterung von _REMOTE_TOOL_KEYWORDS.
# Geprueft gegen normalisierten Prozessnamen UND lowercased Exe-Pfad.
_REMOTE_LISTEN_KEYWORDS: tuple[str, ...] = (
    "teamviewer",
    "tightvnc", "tvnserver", "tvncontrol",
    "anydesk",
    "vnc", "ultravnc", "realvnc", "winvnc",
    "rustdesk",
    "logmein",
    "gotomypc",
    "supremo",
    "ammyy",
    "dameware",
    "splashtop",
    "remotinghost",     # Chrome Remote Desktop
    "chromeremotedesktop",
    "radmin",
)

# Loopback-Adressen: LISTEN dort ist nur lokal erreichbar — kein Netzwerkrisiko.
_LOOPBACK_EXACT: frozenset[str] = frozenset({"127.0.0.1", "::1", "localhost"})


def _is_loopback_address(ip: str) -> bool:
    """Gibt True zurueck wenn die IP eine Loopback-Adresse ist.

    Konservative Klassifizierung:
    - 127.x.x.x (gesamter RFC-5735-Block), ::1, localhost → True
    - Leere Adresse → True (unbekannt → nicht ausloesen)
    - 0.0.0.0, ::, LAN-IP, externe IP → False
    """
    ip_lower = ip.strip().lower()
    if not ip_lower or ip_lower in _LOOPBACK_EXACT:
        return True
    return ip_lower.startswith("127.")


def _is_remote_access_proc(process: dict) -> bool:
    """Gibt True zurueck wenn der Prozess einem bekannten Remote-Access-Tool entspricht.

    Prueft normalisierten Prozessnamen und lowercased Exe-Pfad auf Keyword-Treffer.
    """
    proc_norm = _normalize_name(process.get("process") or "")
    proc_exe  = (process.get("proc_exe") or "").lower()
    return any(
        kw in proc_norm or kw in proc_exe
        for kw in _REMOTE_LISTEN_KEYWORDS
    )


def _rule_remote_access_listening(network_results: list[dict]) -> list[Finding]:
    """Regel: Remote-Access-Tool haelt aktiven LISTEN-Socket auf Nicht-Loopback-Adresse.

    Rationale: Wenn ein bekanntes Remote-Zugriffs-Tool einen LISTEN-Socket
    auf einer Nicht-Loopback-Adresse oeffnet, ist der Dienst aktiv erreichbar —
    von lokal, LAN oder extern (abhaengig von Adresse und Firewall).
    Das ist nicht automatisch ein Problem, aber ein Triage-Hinweis:
    Ist dieser Fernzugang beabsichtigt? Wer hat Zugriff?

    LISTEN auf 127.x.x.x oder ::1 wird ignoriert — nur lokal erreichbar.
    ESTABLISHED-Verbindungen werden ignoriert — nur offene Ports sind relevant.

    Dedup: ein Finding pro normalisiertem Prozessnamen (mehrere Ports → ein Finding).
    Severity 'warning' / Confidence 'high': direkter, zuverlässiger Befund.
    """
    if not network_results:
        return []

    results: list[Finding] = []
    seen_procs: set[str]   = set()

    for proc in network_results:
        if proc.get("status") != "LISTEN":
            continue

        local_ip = proc.get("local_ip") or ""
        if _is_loopback_address(local_ip):
            continue

        if not _is_remote_access_proc(proc):
            continue

        proc_name = proc.get("process") or ""
        proc_norm = _normalize_name(proc_name)

        if proc_norm in seen_procs:
            continue
        seen_procs.add(proc_norm)

        proc_exe   = proc.get("proc_exe") or ""
        local_port = proc.get("local_port", 0)
        local_addr = proc.get("local_addr") or f"{local_ip}:{local_port}"

        matched_kw = next(
            (kw for kw in _REMOTE_LISTEN_KEYWORDS
             if kw in proc_norm or kw in proc_exe.lower()),
            proc_name,
        )

        evidence = Evidence(
            source="network",
            check_id="network_analysis",
            title=f"Remote-Zugriffsprozess lauscht: {proc_name}",
            value=f"{proc_name} | LISTEN | {local_addr} | Tool: {matched_kw}",
            raw_ref=proc_exe if proc_exe else None,
        )

        idx = len(results) + 1
        results.append(Finding(
            finding_id=f"{_FINDING_ID_PREFIX_RAL}-{idx:03d}",
            rule_id=_RULE_ID_RAL,
            severity="warning",
            confidence="high",
            category="remote_access",
            title=f"Remote-Zugriffsdienst lauscht auf Netzwerkport: {proc_name}",
            summary=(
                f"Der Remote-Zugriffsdienst '{proc_name}' lauscht aktiv auf {local_addr}. "
                "Dieser Dienst ist ueber das Netzwerk erreichbar. "
                "Bitte pruefen ob dieser Fernzugang beabsichtigt ist "
                "und wer darüber Zugriff hat."
            ),
            evidence=(evidence,),
            recommendation=(
                f"Bitte pruefen ob '{proc_name}' aktiv benoetigt wird. "
                "Falls nicht: Dienst beenden und Autostart deaktivieren. "
                "Falls ja: Zugriff auf bekannte IP-Bereiche oder VPN einschraenken."
            ),
        ))

    return results


# ─────────────────────────────────────────────────────────────
# Regel: user_path_network_process
# ─────────────────────────────────────────────────────────────

_FINDING_ID_PREFIX_UPN = "F-UPN"
_RULE_ID_UPN           = "user_path_network_process"

# Pfad-Segmente die auf Benutzerpfade hinweisen (lowercase, Windows-Separatoren).
# AppData deckt Roaming, Local und Local\Temp ab.
# Downloads deckt den Benutzer-Downloads-Ordner ab.
_USER_PATH_SEGMENTS: tuple[str, ...] = ("\\appdata\\", "\\downloads\\")

# Private/reservierte IP-Bereiche — konsistent mit analyze_connection() in triage.py.
_PRIVATE_IP_PREFIXES: tuple[str, ...] = ("10.", "192.168.", "172.", "127.")
_PRIVATE_IP_EXACT:    frozenset[str]  = frozenset({"127.0.0.1", "::1", "0.0.0.0", "localhost"})

# Bekannte legitime Programme die aus AppData/Downloads kommunizieren.
# Keyword-Match gegen normalisierten Prozessnamen ODER lowercased Exe-Pfad.
_USER_PATH_ALLOWLIST: tuple[str, ...] = (
    # Browser
    "chrome", "firefox", "msedge", "brave", "opera",
    # Kommunikation
    "discord", "slack", "teams", "zoom", "whatsapp", "telegram", "signal",
    # Microsoft
    "onedrive", "skype", "outlook",
    # Game-Plattformen
    "steam", "epicgames", "gog",
    # Cloud-Storage
    "dropbox",
    # Dev-Tools
    "githubdesktop", "vscode", "cursor",
    # Medien
    "spotify",
    # Hardware-Software
    "nvidia", "logitech", "razer",
    # Download-Manager
    "jdownloader",
    # AI / Claude Desktop (Windows Store App unter Packages-Pfad)
    "claude",
)


def _is_user_path(proc_exe: str) -> bool:
    """Gibt True zurueck wenn der Exe-Pfad auf einen Benutzerpfad zeigt.

    AppData (Roaming/Local inkl. Temp) und Downloads werden erkannt.
    Program Files, System32 und andere System-Pfade → False.
    """
    exe_lower = proc_exe.lower()
    return any(seg in exe_lower for seg in _USER_PATH_SEGMENTS)


def _is_external_ip(ip: str) -> bool:
    """Gibt True zurueck wenn die IP eine externe (nicht-private) Adresse ist.

    Loopback, private Ranges (10.x, 192.168.x, 172.x) und leere IPs → False.
    Konsistent mit analyze_connection() in triage.py.
    """
    if not ip or ip in _PRIVATE_IP_EXACT:
        return False
    return not any(ip.startswith(prefix) for prefix in _PRIVATE_IP_PREFIXES)


def _is_allowlisted_user_path_proc(process: dict) -> bool:
    """Gibt True zurueck wenn der Prozess in der Allowlist bekannter legitimer Apps ist."""
    proc_norm = _normalize_name(process.get("process") or "")
    proc_exe  = (process.get("proc_exe") or "").lower()
    return any(kw in proc_norm or kw in proc_exe for kw in _USER_PATH_ALLOWLIST)


def _rule_user_path_network_process(network_results: list[dict]) -> list[Finding]:
    """Regel: Unbekannter Prozess aus Benutzerpfad haelt externe ESTABLISHED-Verbindung.

    Rationale: Programme in AppData oder Downloads sind kein Systempfad —
    Malware landet haeufig dort, weil keine Admin-Rechte noetig sind.
    Eine ESTABLISHED-Verbindung zu einer externen IP verstaerkt den Triage-Hinweis.
    Das ist kein Malware-Nachweis, aber ein Befund der manuell geprueft werden sollte.

    Nicht ausloesen bei:
    - Status != ESTABLISHED (LISTEN liegt bei H4: remote_access_listening)
    - Privaten/Loopback-IPs (kein externer Kontakt)
    - Systempfaden (Program Files, System32, Windows)
    - Bekannten legitimen Apps (Allowlist)

    Dedup: ein Finding pro normalisiertem Prozessnamen.
    Severity 'warning' / Confidence 'medium': Hinweis, kein Beweis.
    """
    if not network_results:
        return []

    results:    list[Finding] = []
    seen_procs: set[str]      = set()

    for proc in network_results:
        if proc.get("status") != "ESTABLISHED":
            continue

        proc_exe = proc.get("proc_exe") or ""
        if not _is_user_path(proc_exe):
            continue

        remote_ip = proc.get("remote_ip") or ""
        if not _is_external_ip(remote_ip):
            continue

        if _is_allowlisted_user_path_proc(proc):
            continue

        proc_name = proc.get("process") or ""
        proc_norm = _normalize_name(proc_name)
        if proc_norm in seen_procs:
            continue
        seen_procs.add(proc_norm)

        remote_port = proc.get("remote_port", 0)

        evidence = Evidence(
            source="network",
            check_id="network_analysis",
            title=f"Prozess aus Benutzerpfad: {proc_name}",
            value=f"{proc_name} | {proc_exe} | ESTABLISHED | {remote_ip}:{remote_port}",
            raw_ref="Benutzerpfad + externe Verbindung",
        )

        idx = len(results) + 1
        results.append(Finding(
            finding_id=f"{_FINDING_ID_PREFIX_UPN}-{idx:03d}",
            rule_id=_RULE_ID_UPN,
            severity="warning",
            confidence="medium",
            category="process_network",
            title=f"Programm aus Benutzerverzeichnis kommuniziert im Netzwerk: {proc_name}",
            summary=(
                f"'{proc_name}' laeuft aus einem Benutzerverzeichnis "
                f"und haelt eine aktive Verbindung zu {remote_ip}:{remote_port}. "
                "Programme in AppData oder Downloads sind nicht automatisch schaedlich. "
                "Da dieser Prozess nicht als bekannte Anwendung erkannt wurde, "
                "sollte er manuell geprueft werden."
            ),
            evidence=(evidence,),
            recommendation=(
                f"Bitte pruefen ob '{proc_name}' ein bekanntes und gewuenschtes Programm ist. "
                "Pfad und Hersteller pruefen. Falls unbekannt: Prozess beenden, "
                "Datei und Hersteller recherchieren."
            ),
        ))

    return results


# ─────────────────────────────────────────────────────────────
# Öffentliche API
# ─────────────────────────────────────────────────────────────


def build_findings(
    security_checks: list[dict],
    network_results:  list[dict],
    cve_results:      list[dict],
) -> list[Finding]:
    """Korreliert Scan-Ergebnisse zu nachvollziehbaren Findings.

    Gibt eine (möglicherweise leere) Liste von Findings zurück.
    Jedes Finding enthält vollständige Evidence-Objekte zur Rückverfolgung.

    Regeln werden nacheinander ausgeführt. Jede Regel prüft selbstständig
    ob ihre Bedingungen erfüllt sind — kein Finding ohne vollständige Belege.

    Args:
        security_checks: Ergebnisse aus security_checks.py (smb_rdp, autostart, …)
        network_results:  Aktive Netzwerkverbindungen (TCPView-Stil)
        cve_results:      CVE-Scan-Ergebnisse mit Confidence-Status

    Returns:
        Liste von Finding-Objekten, leer wenn keine Signale erkannt wurden.
    """
    results: list[Finding] = []

    finding = _rule_remote_access_stacking(security_checks)
    if finding is not None:
        results.append(finding)

    finding = _rule_av_protection_gap(security_checks)
    if finding is not None:
        results.append(finding)

    results.extend(
        _rule_unpatched_software_network_active(network_results, cve_results)
    )

    results.extend(
        _rule_unknown_autostart_communicating(security_checks, network_results)
    )

    results.extend(
        _rule_browser_extension_spread(security_checks)
    )

    results.extend(
        _rule_remote_access_listening(network_results)
    )

    results.extend(
        _rule_user_path_network_process(network_results)
    )

    # Sortierung: critical vor warning vor info; high confidence vor medium vor low.
    # Analyst sieht die wichtigsten Findings zuerst — unabhaengig von Regelreihenfolge.
    _sev  = {"critical": 0, "warning": 1, "info": 2}
    _conf = {"high": 0, "medium": 1, "low": 2}
    results.sort(key=lambda f: (_sev.get(f.severity, 9), _conf.get(f.confidence, 9)))

    return results
