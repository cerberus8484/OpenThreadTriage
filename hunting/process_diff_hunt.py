"""N8 — Process Diff Hunt: Neuer Prozess aus Benutzer-/Temp-Pfad während Scan.

Erkennt Prozesse die während des Scans gestartet wurden und aus
Benutzer-schreibbaren oder temporären Pfaden stammen:
  AppData, Temp/Tmp, Downloads, Users/<name>/...

Hunt-Regel:
  rule_id:    hunt_started_user_path_process
  Severity:   warning
  Confidence: medium
  Category:   process_activity

Architekturprinzip:
  Kein Malware-Claim. Kein ETW. Kein Sysmon. Keine Netzwerk-Verknüpfung (→ N9).
  Nur sachliche Beobachtung:
  "Prozess aus Benutzerpfad gestartet → Pfad + Parent + Signatur prüfen."

Input: process_snapshot_diff["started"] — Liste von ProcessSnapshotEntry-Dicts.
Nur started-Einträge werden geprüft. Terminated-Einträge lösen nie aus.
"""

from __future__ import annotations

import logging

from findings import Evidence, Finding

log = logging.getLogger(__name__)

RULE_ID    = "hunt_started_user_path_process"
SEVERITY   = "warning"
CONFIDENCE = "medium"
CATEGORY   = "process_activity"
TITLE      = "Neuer Benutzerpfad-Prozess während Scan gestartet"

# Pfad-Schlüsselwörter (lowercase) → "user-writable / temp"
_USER_PATH_KEYWORDS: tuple[str, ...] = (
    "\\appdata\\",
    "\\temp\\",
    "\\tmp\\",
    "\\downloads\\",
    "/tmp/",
    "/var/tmp/",
)

# Alle Pfade unter \Users\ gelten als user-writable
_USERS_INFIX = "\\users\\"

# Bekannt-harmlose Unterordner unter \Users\ (Windows-System-Apps, etc.)
_ALLOWLIST_SUFFIXES: tuple[str, ...] = (
    "\\appdata\\local\\microsoft\\windowsapps\\",   # Windows Store Apps
    "\\appdata\\local\\packages\\",                  # MSIX-Pakete (Store + Sideload)
    "\\appdata\\local\\microsoft\\onedrive\\",
    "\\appdata\\roaming\\microsoft\\windows\\",
    "\\appdata\\local\\google\\chrome\\",
    "\\appdata\\local\\microsoft\\edge\\",
    "\\appdata\\local\\programs\\",                  # typische Installer-Ziele
)


# ── Öffentliche API ────────────────────────────────────────────────────────

def hunt_started_user_path_processes(started: list[dict]) -> list[Finding]:
    """Prüft gestartete Prozesse auf Benutzer-/Temp-Pfade.

    Crash-sicher: defekte Einträge werden übersprungen.

    Args:
        started: Liste von ProcessSnapshotEntry-Dicts
                 (aus report_data["process_snapshot_diff"]["started"]).

    Returns:
        Finding-Liste — leer wenn nichts auffälliges erkannt.
    """
    findings: list[Finding] = []
    for idx, entry in enumerate(started):
        try:
            if not isinstance(entry, dict):
                continue
            finding = _check_entry(entry, idx)
            if finding is not None:
                findings.append(finding)
        except Exception:  # noqa: BLE001
            log.debug("N8 process_diff_hunt: Eintrag konnte nicht geprüft werden — übersprungen")
    return findings


# ── Interne Helfer ─────────────────────────────────────────────────────────

def _check_entry(entry: dict, idx: int) -> Finding | None:
    """Erzeugt ein Finding wenn Pfad als user-writable gilt."""
    exe     = str(entry.get("exe")     or "").strip()
    cmdline = str(entry.get("cmdline") or "").strip()
    name    = str(entry.get("name")    or "")
    pid     = entry.get("pid")

    # Matching-Pfad: exe bevorzugt, cmdline als Fallback
    path = exe or cmdline
    if not path:
        return None

    if not _is_user_path(path):
        return None

    display_path = path[:120] + ("..." if len(path) > 120 else "")

    return Finding(
        finding_id=f"N8-UPP-{idx:04d}",
        rule_id=RULE_ID,
        severity=SEVERITY,
        confidence=CONFIDENCE,
        category=CATEGORY,
        title=TITLE,
        summary=(
            f"Während des Scans wurde '{name}' (PID {pid}) aus einem "
            f"Benutzer- oder temporären Pfad gestartet. "
            f"Bitte Pfad, Parent-Prozess und ggf. Signatur prüfen. "
            f"Dies ist ein Triage-Hinweis, kein Malware-Beweis."
        ),
        recommendation=(
            "1. Pfad prüfen: Ist dieser Pfad für das Programm erwartet? "
            "2. Parent-Prozess prüfen: Wer hat den Prozess gestartet? "
            "3. SHA256 / Signatur prüfen (wird in N7+ gesammelt). "
            "4. Netzwerkaktivität prüfen: Network Flow Events Tab."
        ),
        evidence=[
            Evidence(
                source="process_snapshot_diff",
                check_id="started_during_scan",
                title="Prozessstart während Scan",
                value=f"{name} | PID {pid} | {display_path}",
                raw_ref=exe or cmdline,
            )
        ],
    )


def _is_user_path(path: str) -> bool:
    """Gibt True zurueck wenn der Pfad als Benutzer-/Temp-Pfad gilt.

    Prueft auf direkte Schluesselwoerter (Temp, AppData, Downloads)
    und das Users-Praefix. Bekannte harmlose Pfade werden ignoriert.
    """
    lp = path.lower()

    # Direkt-Treffer: \Temp\, \AppData\, \Downloads\, /tmp/
    for kw in _USER_PATH_KEYWORDS:
        if kw in lp:
            # Bekannte Allowlist prüfen
            for suffix in _ALLOWLIST_SUFFIXES:
                if suffix in lp:
                    return False
            return True

    # Generisch: \Users\<name>\... (außer System-bekannter Pfade)
    if _USERS_INFIX in lp:
        for suffix in _ALLOWLIST_SUFFIXES:
            if suffix in lp:
                return False
        return True

    return False
