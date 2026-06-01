"""Hunt Engine H3 — AutorunRegistryHunt.

Erkennt pruefwuerdige Autostart-Eintraege aus security_check-Artefakten
(Typ persistence_entry), die vom Artifact Adapter aus check_autostart_entries()
erzeugt wurden.

Hypothese:
  Ein Autostart-Eintrag startet einen Befehl aus einem Benutzer-/Temp-Pfad
  oder nutzt einen Shell-/Script-Interpreter als Ausfuehrungsumgebung.

Ein Finding pro markiertem Eintrag — mit vollstaendiger Evidence-Kette.
Kein Malware-Claim. Kein Trigger/Zeitplan. Kein Deaktivieren.

Architektur-Fluss:
  security_checks.check_autostart_entries() → warning + detail lines
      ↓ artifact_adapters.security_results_to_artifacts()
  CollectedArtifact(artifact_type="persistence_entry")
      ↓ AutorunRegistryHunt.hunt()
  Finding(rule_id="hunt_suspicious_autorun_registry")
"""

from __future__ import annotations

from collectors.base_collector import CollectedArtifact
from findings import Evidence, Finding
from hunting.base_hunt import BaseHunt

# Pfad-Segmente die auf Benutzer-/Temp-Pfade hinweisen (lowercase, Windows-Separatoren).
# AppData deckt Roaming, Local und Local\Temp ab.
# Temp deckt Windows\Temp und User-lokale Temp-Verzeichnisse ab.
_USER_PATH_SEGMENTS: tuple[str, ...] = (
    "\\appdata\\",   # %AppData%, %LocalAppData%, Local\Temp
    "\\temp\\",      # %Temp%, Windows\Temp
    "\\downloads\\", # %USERPROFILE%\Downloads
    "\\desktop\\",   # %USERPROFILE%\Desktop
)

# Shell-Interpreter und Script-Hosts die als Autostart-Befehl pruefwuerdig sind.
# Powershell/wscript/cscript/mshta sind keine normalen Autostart-Binaries.
_SHELL_INTERPRETERS: tuple[str, ...] = (
    "powershell",
    "wscript",
    "cscript",
    "mshta",
)


def _is_suspicious_autorun(value: str) -> bool:
    """Prueft ob ein Autostart-Pfad als pruefwuerdig einzustufen ist.

    Kriterien (konservativ, in Reihenfolge):
    1. Kein Pfad vorhanden → nicht pruefwuerdig (kein Urteil moeglich)
    2. Shell-Interpreter im Pfad → pruefwuerdig (Criterion: Script Abuse)
    3. Benutzer-/Temp-Pfad → pruefwuerdig (Criterion: User Path Persistence)
    4. Sonst → nicht pruefwuerdig (System-/Program-Files-Pfade, unbekannte Pfade)

    IOSP: nur Boole-Entscheidung, kein Seiteneffekt.

    Args:
        value: Bereinigter Execute-Pfad des Autostart-Eintrags (aus Artefakt).

    Returns:
        True wenn pruefwuerdig, False wenn unauffaellig oder nicht beurteilbar.
    """
    if not value.strip():
        return False

    val_lower = value.lower()

    if any(interp in val_lower for interp in _SHELL_INTERPRETERS):
        return True

    return any(seg in val_lower for seg in _USER_PATH_SEGMENTS)


def _build_evidence(artifact: CollectedArtifact) -> tuple[Evidence, ...]:
    """Erzeugt strukturierte Evidence-Objekte fuer einen pruefwuerdigen Autostart-Eintrag.

    Gibt genau 2 Evidence-Objekte zurueck:
      - 'Autostart-Eintrag' → Entry-Name (Registry-Key-Name)
      - 'Befehl / Pfad'     → Execute-Pfad des Eintrags

    IOSP: keine Steuerlogik hier — nur Transformation.

    Args:
        artifact: Artefakt mit artifact_type='persistence_entry'.

    Returns:
        Tupel mit 2 Evidence-Objekten.
    """
    ev_name = Evidence(
        source   = artifact.source,
        check_id = artifact.artifact_type,
        title    = "Autostart-Eintrag",
        value    = artifact.name,
    )
    ev_path = Evidence(
        source   = artifact.source,
        check_id = artifact.artifact_type,
        title    = "Befehl / Pfad",
        value    = artifact.value,
        raw_ref  = artifact.raw_ref,
    )
    return (ev_name, ev_path)


class AutorunRegistryHunt(BaseHunt):
    """Hunt Pack: pruefwuerdige Autostart-Eintraege erkennen.

    Verarbeitet CollectedArtifact-Objekte mit artifact_type='persistence_entry'.
    Diese werden vom Artifact Adapter aus den check_autostart_entries()-Warnung-Zeilen
    erzeugt (HKCU/HKLM Run-Keys + Startup-Ordner).

    Pro Artefakt (= Eintrag) ein Finding wenn der Pfad pruefwuerdig ist.
    Deduplication per Entry-Name (case-insensitive).
    Kein 'Malware', kein 'infiziert' — nur 'pruefwuerdig'.
    """

    def hunt(self, artifacts: list[CollectedArtifact]) -> list[Finding]:
        """Prueft Persistence-Hypothese gegen persistence_entry-Artefakte.

        Args:
            artifacts: Vollstaendige Artefakt-Liste aus allen Adaptern.
                       Filtert selbst nach artifact_type='persistence_entry'.

        Returns:
            Ein Finding pro einzigartigem pruefwuerdigem Autostart-Eintrag.
            Leer wenn keine passenden Artefakte oder kein verdaechtiger Pfad.
        """
        entry_artifacts = [
            a for a in artifacts
            if a.source == "security_check" and a.artifact_type == "persistence_entry"
        ]

        findings: list[Finding] = []
        seen: set[str] = set()

        for idx, art in enumerate(entry_artifacts, 1):
            key = art.name.lower()
            if key in seen:
                continue

            if not _is_suspicious_autorun(art.value):
                continue

            seen.add(key)
            findings.append(Finding(
                finding_id     = f"H-AR-{idx:03d}",
                rule_id        = "hunt_suspicious_autorun_registry",
                severity       = "warning",
                confidence     = "medium",
                category       = "persistence",
                title          = f"Pruefwuerdiger Autostart-Eintrag: {art.name}",
                summary        = (
                    "Ein Autostart-Eintrag startet einen Befehl aus einem "
                    "pruefwuerdigen Pfad oder nutzt einen Script-Interpreter. "
                    f"Eintrag: '{art.name}' — Befehl: {art.value or '(unbekannt)'}."
                ),
                evidence       = _build_evidence(art),
                recommendation = (
                    "Eintrag, Pfad und Hersteller des Programms pruefen. "
                    "Bekannte Anwendungen koennen ignoriert werden. "
                    "Autostart-Eintraege koennen in der Registry (regedit.exe) unter "
                    "HKCU/HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run "
                    "oder per AutoRuns (Sysinternals) eingesehen werden. "
                    "Unbekannte Eintraege aus AppData- oder Temp-Pfaden sind "
                    "pruefwuerdig — nicht automatisch gefaehrlich."
                ),
            ))

        return findings
