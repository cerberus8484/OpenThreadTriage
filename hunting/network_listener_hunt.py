"""Hunt Engine H11 — NetworkListenerHunt.

Erkennt Prozesse, die aktiv auf einem Netzwerk-Port lauschen (LISTEN-Socket)
und deren Executable aus einem User-writable oder riskanten Pfad stammt.

Hypothese:
  Ein Prozess aus AppData, Temp, Downloads oder einem aehnlichen Benutzer-
  Verzeichnis hat einen offenen LISTEN-Socket. Das ist ein deutliches Signal
  fuer eine potenzielle Backdoor oder ein unautorisiertes Server-Programm.

Scope:
  - Nur connection_listen-Artefakte (aus network_results_to_artifacts())
  - Pfad-Prüfung: raw_ref (proc_exe) in riskantem Verzeichnis
  - Konservativ: nur User-Pfade, keine all-interface-Heuristik (v1)
  - Dedup per (proc_exe.lower() + local_addr) — gleicher Prozess auf gleichem Port = ein Finding

Abgrenzung:
  H9  (SuspiciousProcessPathHunt):  erkennt user-path Prozesse generell
  H11 (NetworkListenerHunt):        erkennt user-path Prozesse mit LISTEN-Socket
  H1  (RemoteAccessHunt):           korreliert RDP-Status + Port-Listening

MITRE ATT&CK: T1571 — Non-Standard Port, T1095 — Non-Application Layer Protocol

Architektur-Fluss:
  run_network_analysis() → network_results_to_artifacts()
      ↓ CollectedArtifact(artifact_type="connection_listen", raw_ref=proc_exe)
  NetworkListenerHunt.hunt()
      ↓ _is_suspicious_listener_path(raw_ref)
  Finding(rule_id="hunt_network_listener_suspicious_path")
"""

from __future__ import annotations

from collectors.base_collector import CollectedArtifact
from findings import Evidence, Finding
from hunting.base_hunt import BaseHunt

# Pfad-Segmente die auf riskante Ausfuehrungsumgebungen hinweisen.
# Identisch mit H9 — gleiche Logik, anderer Kontext (Listener statt laufender Prozess).
_SUSPICIOUS_SEGMENTS: tuple[str, ...] = (
    "\\appdata\\",
    "\\temp\\",
    "\\downloads\\",
    "\\desktop\\",
    "\\users\\public\\",
)

# Sichere Pfad-Praefix — bekannte Installationsverzeichnisse.
_SAFE_PREFIXES: tuple[str, ...] = (
    "c:\\windows\\system32\\",
    "c:\\windows\\syswow64\\",
    "c:\\program files\\",
    "c:\\program files (x86)\\",
)


def _is_suspicious_listener_path(path: str) -> bool:
    """Prueft ob ein Prozess-Pfad auf eine riskante Ausfuehrungsumgebung hinweist.

    Identische Klassifikationslogik wie SuspiciousProcessPathHunt._is_suspicious_process_path(),
    bewusst dupliziert: Hunt Packs sind unabhaengige Einheiten (SRP/SoC).
    C:\\Windows\\Temp\\ ist NICHT sicher — \\Temp\\ wird erkannt.

    IOSP: nur Boole-Entscheidung, kein Seiteneffekt.
    """
    if not path or not path.strip():
        return False
    path_lower = path.strip().lower()
    if any(path_lower.startswith(prefix) for prefix in _SAFE_PREFIXES):
        return False
    return any(seg in path_lower for seg in _SUSPICIOUS_SEGMENTS)


def _extract_local_addr(value: str) -> str:
    """Extrahiert die lokale Adresse aus dem Artefakt-Value-String.

    Format: 'LISTEN 0.0.0.0:4444 -> 0.0.0.0:4444'
    Gibt das zweite Token (nach 'LISTEN') zurueck.

    IOSP: reine Transformation, kein Seiteneffekt.

    Args:
        value: Artefakt-Value-String.

    Returns:
        Lokale Adresse als 'ip:port'-String, oder '' wenn nicht parsebar.
    """
    if not value:
        return ""
    parts = value.split()
    return parts[1] if len(parts) >= 2 else ""


def _build_evidence(artifact: CollectedArtifact, local_addr: str) -> tuple[Evidence, ...]:
    """Erzeugt strukturierte Evidence-Objekte fuer einen verdaechtigen Listener.

    Gibt immer 3 Evidence-Objekte zurueck:
      - 'Prozessname'    → artifact.name
      - 'Lokale Adresse' → lokaler Host:Port des Listeners
      - 'Executable-Pfad' → proc_exe (raw_ref)

    IOSP: keine Steuerlogik hier — nur Transformation.
    """
    return (
        Evidence(
            source   = artifact.source,
            check_id = artifact.artifact_type,
            title    = "Prozessname",
            value    = artifact.name,
        ),
        Evidence(
            source   = artifact.source,
            check_id = artifact.artifact_type,
            title    = "Lokale Adresse",
            value    = local_addr,
            raw_ref  = artifact.value,
        ),
        Evidence(
            source   = artifact.source,
            check_id = artifact.artifact_type,
            title    = "Executable-Pfad",
            value    = artifact.raw_ref or "",
        ),
    )


class NetworkListenerHunt(BaseHunt):
    """Hunt Pack H11: Lauschende Prozesse aus riskanten Pfaden erkennen.

    Verarbeitet CollectedArtifact-Objekte mit artifact_type='connection_listen'.
    Erzeugt ein Finding wenn der Prozess-Pfad ein verdaechtiges Segment enthaelt.

    Kein Malware-Claim. Kein Prozess-Beenden. Keine System-Aenderung.
    """

    def hunt(self, artifacts: list[CollectedArtifact]) -> list[Finding]:
        """Prueft Listener-Hypothese gegen connection_listen-Artefakte.

        Args:
            artifacts: Vollstaendige Artefakt-Liste aus allen Adaptern.
                       Filtert selbst nach artifact_type='connection_listen'.

        Returns:
            Ein Finding pro einzigartigem (proc_exe, local_addr)-Paar aus riskantem Pfad.
            Leer wenn keine passenden Artefakte oder kein prüfwuerdiger Pfad.
        """
        listen_artifacts = [
            a for a in artifacts
            if a.artifact_type == "connection_listen"
        ]

        findings: list[Finding] = []
        seen: set[tuple[str, str]] = set()
        idx = 0

        for art in listen_artifacts:
            proc_exe = (art.raw_ref or "").strip()
            if not _is_suspicious_listener_path(proc_exe):
                continue

            local_addr = _extract_local_addr(art.value)
            dedup_key = (proc_exe.lower(), local_addr)
            if dedup_key in seen:
                continue

            seen.add(dedup_key)
            idx += 1

            findings.append(Finding(
                finding_id     = f"H-NLH-{idx:03d}",
                rule_id        = "hunt_network_listener_suspicious_path",
                severity       = "warning",
                confidence     = "medium",
                category       = "command_and_control",
                title          = f"Lauschender Prozess aus riskantem Pfad: {art.name}",
                summary        = (
                    f"'{art.name}' lauscht auf Port {local_addr} und wurde aus einem "
                    f"prüfwürdigen Pfad gestartet: {proc_exe}. "
                    "Prozesse aus AppData/Temp/Downloads, die aktiv Verbindungen annehmen, "
                    "koennen auf einen Backdoor-Listener oder ein unautorisiertes Server-Programm hinweisen."
                ),
                evidence       = _build_evidence(art, local_addr),
                recommendation = (
                    f"Pruefen: Wer hat '{art.name}' gestartet? Ist dieser Listener bekannt und erwartet? "
                    f"Port {local_addr} in der Firewall pruefen. "
                    "Hash der Executable pruefen (Get-FileHash). "
                    "Parent-Prozess im Process Context Tab pruefen. "
                    "Netzwerkverbindungen auf diesem Port im Hunt Events Tab pruefen. "
                    "Kein automatisches Beenden — nur nach expliziter Analyse."
                ),
            ))

        return findings
