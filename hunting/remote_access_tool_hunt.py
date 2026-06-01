"""Hunt Engine H8 — RemoteAccessToolHunt.

Erkennt bekannte Remote-Access- / Remote-Administration-Tools in
windows_service-, persistence_entry-, scheduled_task- und process_context-Artefakten.

Hypothese:
  Ein bekanntes Remote-Access-Tool ist auf dem System installiert oder aktiv.
  Das koennte legitim sein (IT-Administration, Support) oder auf unautorisierte
  Fernsteuerung hinweisen. Pruefung der Autorisierung empfohlen.

Scope:
  - Substring-Matching (case-insensitiv) gegen _RAT_TOOLS-Dictionary
  - Vier Artefakt-Typen: windows_service, persistence_entry, scheduled_task, process_context
  - Dedup per Tool-Name — ein Finding pro erkanntem Tool
  - Kein Malware-Claim, keine Panik, kein Deaktivieren
  - MITRE ATT&CK T1219 — Remote Access Software

Abgrenzung zu RemoteAccessHunt (hunt_remote_access_stacking/listening):
  RemoteAccessHunt (bestehend): korreliert RDP-Status + Port-Listening
  RemoteAccessToolHunt (H8):    erkennt Tool-Praesenz in Artefakten, netzwerkstatus-unabhaengig

Architektur-Fluss:
  security_results_to_artifacts() + process_context_to_artifacts()
      ↓ [windows_service, persistence_entry, scheduled_task, process_context]
  RemoteAccessToolHunt.hunt()
      ↓ _detect_rat_tool(name, value)
  Finding(rule_id="hunt_remote_access_tool")
"""

from __future__ import annotations

from collectors.base_collector import CollectedArtifact
from findings import Evidence, Finding
from hunting.base_hunt import BaseHunt

# Bekannte Remote-Access-/Remote-Admin-Tools.
# Key: lowercase Suchstring (Substring-Match gegen name+value)
# Value: Display-Name fuer Finding-Titel und Evidence
_RAT_TOOLS: dict[str, str] = {
    "anydesk":          "AnyDesk",
    "teamviewer":       "TeamViewer",
    "rustdesk":         "RustDesk",
    "splashtop":        "Splashtop",
    "atera":            "Atera",
    "screenconnect":    "ScreenConnect",
    "connectwise":      "ConnectWise",
    "ultravnc":         "UltraVNC",
    "tightvnc":         "TightVNC",
    "tigervnc":         "TigerVNC",
    "realvnc":          "RealVNC",
    "meshcentral":      "MeshCentral",
    "radmin":           "Radmin",
    "logmein":          "LogMeIn",
    "bomgar":           "Bomgar",
    "beyondtrust":      "BeyondTrust",
    "parsec":           "Parsec",
    "supremo":          "Supremo",
    "domotz":           "Domotz",
    "tacticalrmm":      "Tactical RMM",
}

# Artefakt-Typen die H8 durchsucht.
_RELEVANT_TYPES: frozenset[str] = frozenset({
    "windows_service",
    "persistence_entry",
    "scheduled_task",
    "process_context",
})

# Menschenlesbare Labels fuer Fundort-Evidence.
_TYPE_LABELS: dict[str, str] = {
    "windows_service":  "Windows-Dienst",
    "persistence_entry": "Autostart-Eintrag",
    "scheduled_task":   "Geplante Aufgabe",
    "process_context":  "Aktiver Prozess",
}


def _detect_rat_tool(name: str, value: str) -> str | None:
    """Prueft ob name oder value einen bekannten RAT-Tool-Namen enthalten.

    Substring-Match (case-insensitiv) gegen alle _RAT_TOOLS-Schluessel.

    IOSP: nur Rueckgabe des Display-Namens oder None, kein Seiteneffekt.

    Args:
        name:  Artefakt-Name (z.B. Service-Name, Prozessname).
        value: Artefakt-Wert (z.B. BinaryPath, Executable-Pfad).

    Returns:
        Display-Name des erkannten Tools (z.B. "AnyDesk") oder None.
    """
    combined = f"{name} {value}".lower()
    for key, display_name in _RAT_TOOLS.items():
        if key in combined:
            return display_name
    return None


def _fundort_label(artifact_type: str) -> str:
    """Gibt den menschenlesbaren Fundort-Label fuer einen Artefakt-Typ zurueck."""
    return _TYPE_LABELS.get(artifact_type, artifact_type)


def _build_evidence(artifact: CollectedArtifact, tool_name: str) -> tuple[Evidence, ...]:
    """Erzeugt strukturierte Evidence-Objekte fuer einen RAT-Fund.

    Gibt immer mindestens 3 Evidence-Objekte zurueck:
      - 'Remote-Access-Tool' → erkannter Tool-Name
      - 'Fundort'            → menschenlesbarer Artefakt-Typ
      - 'Bezeichnung'        → artifact.name

    Optional:
      - 'Pfad'               → artifact.value (wenn nicht leer)

    IOSP: keine Steuerlogik hier — nur Transformation.
    """
    ev_tool = Evidence(
        source   = artifact.source,
        check_id = artifact.artifact_type,
        title    = "Remote-Access-Tool",
        value    = tool_name,
    )
    ev_fundort = Evidence(
        source   = artifact.source,
        check_id = artifact.artifact_type,
        title    = "Fundort",
        value    = _fundort_label(artifact.artifact_type),
    )
    ev_bezeichnung = Evidence(
        source   = artifact.source,
        check_id = artifact.artifact_type,
        title    = "Bezeichnung",
        value    = artifact.name,
    )
    parts: list[Evidence] = [ev_tool, ev_fundort, ev_bezeichnung]

    if artifact.value and artifact.value.strip():
        parts.append(Evidence(
            source   = artifact.source,
            check_id = artifact.artifact_type,
            title    = "Pfad",
            value    = artifact.value,
            raw_ref  = artifact.raw_ref,
        ))

    return tuple(parts)


class RemoteAccessToolHunt(BaseHunt):
    """Hunt Pack H8: Bekannte Remote-Access-Tools erkennen.

    Durchsucht windows_service-, persistence_entry-, scheduled_task- und
    process_context-Artefakte nach bekannten RAT/RMM-Tool-Namen.

    Ein Finding pro erkanntem Tool (dedup per Tool-Name, case-insensitiv).
    Kein Malware-Claim. Kein Deaktivieren. Keine System-Aenderung.
    Nur: Autorisierung pruefen.
    """

    def hunt(self, artifacts: list[CollectedArtifact]) -> list[Finding]:
        """Prueft RAT/RMM-Tool-Praesenz-Hypothese gegen relevante Artefakte.

        Args:
            artifacts: Vollstaendige Artefakt-Liste aus allen Adaptern.
                       Filtert selbst nach _RELEVANT_TYPES.

        Returns:
            Ein Finding pro einzigartigem erkanntem Tool.
            Leer wenn kein bekanntes RAT-Tool gefunden.
        """
        relevant = [a for a in artifacts if a.artifact_type in _RELEVANT_TYPES]

        findings: list[Finding] = []
        seen_tools: set[str] = set()
        idx = 0

        for art in relevant:
            tool_name = _detect_rat_tool(art.name, art.value or "")
            if tool_name is None:
                continue

            tool_key = tool_name.lower()
            if tool_key in seen_tools:
                continue

            seen_tools.add(tool_key)
            idx += 1

            findings.append(Finding(
                finding_id     = f"H-RAT-{idx:03d}",
                rule_id        = "hunt_remote_access_tool",
                severity       = "warning",
                confidence     = "medium",
                category       = "remote_access",
                title          = f"Remote-Access-Tool: {tool_name}",
                summary        = (
                    f"Das bekannte Remote-Access-Tool '{tool_name}' wurde auf dem System erkannt "
                    f"({_fundort_label(art.artifact_type)}: '{art.name}'). "
                    "Remote-Access-Tools koennen fuer legitime Administration oder Support genutzt werden, "
                    "sollten aber auf Autorisierung geprueft werden."
                ),
                evidence       = _build_evidence(art, tool_name),
                recommendation = (
                    f"Pruefen: Ist '{tool_name}' auf diesem System autorisiert und erwartet? "
                    "Wer hat das Tool installiert? Gibt es einen aktuellen Support-/Administrations-Kontext? "
                    "Falls nicht autorisiert: Dienst pruefen, Autostart-Eintrag pruefen, "
                    "Netzwerkverbindungen des Tools im Hunt Events Tab pruefen. "
                    "Kein automatisches Entfernen — nur nach expliziter Analyse und Freigabe."
                ),
            ))

        return findings
