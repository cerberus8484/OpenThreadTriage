"""Hunt Engine — UnsignedProcessNetworkHunt.

Erkennt unsignierte oder verdaechtig gestartete Prozesse mit aktiver
Netzwerkkommunikation anhand von process_context-Artefakten.

Drei Hypothesen:
  1. hunt_unsigned_outbound:
     Unsignierter Prozess + ESTABLISHED-Verbindung zu externer IP
     (nicht in Allowlist bekannter unsignierter Prozesse).
  2. hunt_suspicious_parent:
     Netzwerkprozess gestartet von verdaechtigem Elternprozess
     (cmd.exe, powershell.exe, wscript.exe, mshta.exe, cscript.exe, rundll32.exe).
  3. hunt_temp_path_process:
     Prozess aus %TEMP% oder Downloads-Ordner mit ESTABLISHED-Verbindung
     zu externer IP.

Parallel zur bestehenden Findings Engine — kein Refactor, kein Ersatz.
Keine Systemcalls, keine Integration in triage.py.
"""

from __future__ import annotations

from collectors.base_collector import CollectedArtifact
from findings import Evidence, Finding
from hunting.base_hunt import BaseHunt

# Bekannte unsignierte aber legitime Prozesse — Allowlist fuer hunt_unsigned_outbound.
# Viele Interpreter und Laufzeitumgebungen sind nicht signiert, aber harmlos.
_UNSIGNED_ALLOWLIST: frozenset[str] = frozenset({
    # Interpreter / Laufzeitumgebungen
    "python", "python3", "pythonw", "python3w",
    "node", "java", "javaw",
    "ruby", "perl", "php",
    "go", "rustc", "cargo",
    # Versionsverwaltung
    "git", "git-remote-https",
    # IDE / Entwicklung
    "code", "electron", "antigravity", "language_server",
    # Browser (oft nicht Authenticode-signiert trotz Hersteller-Build)
    "brave", "msedge", "msedgewebview2", "chrome", "firefox",
    # Messenger / bekannte Apps
    "signal", "discord", "slack", "spotify", "telegram",
    "claude",
    # Windows System
    "svchost", "crossdeviceservice", "microsoft.notes",
    "mpdefendercoreservice", "filecoauth",
    # Gaming
    "steam", "steamwebhelper",
})

# Verdaechtige Elternprozesse — Prozesse die selten Netzwerkprozesse starten sollten.
_SUSPICIOUS_PARENTS: frozenset[str] = frozenset({
    "cmd.exe", "powershell.exe", "pwsh.exe",
    "wscript.exe", "cscript.exe",
    "mshta.exe", "rundll32.exe",
    "regsvr32.exe",
})

# Pfad-Fragmente die auf temporaere oder Download-Ordner hinweisen.
_TEMP_PATH_MARKERS: tuple[str, ...] = (
    "\\temp\\",
    "\\tmp\\",
    "\\downloads\\",
    "/temp/",
    "/tmp/",
    "/downloads/",
)

# Loopback- und Private-IP-Praefix — Verbindungen zu diesen Zielen sind nicht extern.
_PRIVATE_IP_PREFIXES: tuple[str, ...] = (
    "127.", "10.", "192.168.", "172.16.", "172.17.", "172.18.", "172.19.",
    "172.20.", "172.21.", "172.22.", "172.23.", "172.24.", "172.25.",
    "172.26.", "172.27.", "172.28.", "172.29.", "172.30.", "172.31.",
    "0.0.0.0", "::1", "fe80:", "fd",
)


def _parse_process_context(value: str) -> dict[str, str]:
    """Parst die pipe-getrennte process_context-Zeichenkette in ein Dictionary.

    Erwartet Format:
      "pid:1234 | signed:False | signer: | parent:cmd.exe | cmd:evil.exe --flag
       | user:Admin | path:C:\\... | start:2026-05-... | connection:ESTABLISHED ..."

    Felder ohne Wert (z. B. 'signer:') ergeben einen Leerstring.
    Unbekannte Felder werden stillschweigend uebernommen.
    """
    fields: dict[str, str] = {}
    parts = value.split("|")
    for part in parts:
        part = part.strip()
        if ":" not in part:
            continue
        key, _, val = part.partition(":")
        fields[key.strip().lower()] = val.strip()
    return fields


def _is_external_ip(ip_str: str) -> bool:
    """Gibt True zurueck wenn die IP-Adresse extern (nicht privat/loopback) ist."""
    if not ip_str:
        return False
    ip_lower = ip_str.lower()
    return not any(ip_lower.startswith(prefix) for prefix in _PRIVATE_IP_PREFIXES)


def _extract_remote_ip(connection: str) -> str:
    """Extrahiert die Remote-IP aus einer Verbindungszeichenkette.

    Erwartet Format: "ESTABLISHED 192.168.1.20:51522 -> 142.250.185.110:443"
    Gibt die Remote-IP (rechts vom ->) zurueck, oder Leerstring.
    """
    if "->" not in connection:
        return ""
    right = connection.split("->", 1)[1].strip()
    # IP:Port — Port abtrennen
    if "]:" in right:
        # IPv6 Format [::1]:443
        return right.split("]:")[0].lstrip("[")
    if ":" in right:
        return right.rsplit(":", 1)[0]
    return right


def _process_stem(name: str) -> str:
    """Gibt den Prozessnamen ohne .exe-Endung in Kleinbuchstaben zurueck."""
    stem = name.lower().strip()
    if stem.endswith(".exe"):
        stem = stem[:-4]
    return stem


def _to_evidence(artifact: CollectedArtifact) -> Evidence:
    """Leitet Evidence direkt aus einem CollectedArtifact ab."""
    return Evidence(
        source=artifact.source,
        check_id=artifact.artifact_type,
        title=artifact.name,
        value=artifact.value,
        raw_ref=artifact.raw_ref,
    )


class UnsignedProcessNetworkHunt(BaseHunt):
    """Hunt Pack: Unsignierte/verdaechtig gestartete Prozesse mit Netzwerkaktivitaet.

    Prueft drei Hypothesen anhand von process_context-Artefakten:
    1. Unsignierter Prozess mit externer ESTABLISHED-Verbindung
    2. Netzwerkprozess gestartet von verdaechtigem Elternprozess
    3. Prozess aus TEMP/Downloads-Pfad mit externer Verbindung

    Jede Hypothese erzeugt ein eigenes Finding mit vollstaendiger Evidence-Kette.
    Keine Malware-Aussage — 'pruefenswert' ist der staerkste Ausdruck.
    """

    def hunt(self, artifacts: list[CollectedArtifact]) -> list[Finding]:
        """Prueft Unsigned-Process-Hypothesen gegen die uebergebenen Artefakte.

        Args:
            artifacts: Vollstaendige Artefakt-Liste aus allen Adaptern.

        Returns:
            Liste von Finding-Objekten, leer wenn keine Hypothese zutrifft.
        """
        results: list[Finding] = []
        results.extend(self._hunt_unsigned_outbound(artifacts))
        results.extend(self._hunt_suspicious_parent(artifacts))
        results.extend(self._hunt_temp_path_process(artifacts))
        return results

    def _hunt_unsigned_outbound(
        self, artifacts: list[CollectedArtifact],
    ) -> list[Finding]:
        """Hypothese 1: Unsignierter Prozess mit ESTABLISHED-Verbindung zu externer IP."""
        results: list[Finding] = []
        seen: set[str] = set()

        for artifact in artifacts:
            if artifact.artifact_type != "process_context":
                continue

            fields = _parse_process_context(artifact.value)

            # Pruefe: unsigniert
            if fields.get("signed", "").lower() != "false":
                continue

            # Pruefe: ESTABLISHED-Verbindung vorhanden
            connection = fields.get("connection", "")
            if "established" not in connection.lower():
                continue

            # Pruefe: externe IP
            remote_ip = _extract_remote_ip(connection)
            if not _is_external_ip(remote_ip):
                continue

            # Pruefe: nicht in Allowlist
            proc_name = artifact.name
            proc_stem = _process_stem(proc_name)
            if proc_stem in _UNSIGNED_ALLOWLIST:
                continue

            # Deduplizierung
            dedup_key = f"unsigned:{proc_stem}"
            if dedup_key in seen:
                continue
            seen.add(dedup_key)

            exe_path = fields.get("path", "")
            idx = len(results) + 1
            results.append(Finding(
                finding_id=f"H-UPO-{idx:03d}",
                rule_id="hunt_unsigned_outbound",
                severity="warning",
                confidence="medium",
                category="unsigned_process",
                title=(
                    f"Unsignierter Prozess mit externer Netzwerkverbindung:"
                    f" {proc_name}"
                ),
                summary=(
                    f"Der Prozess '{proc_name}' ist nicht digital signiert und haelt "
                    f"eine ESTABLISHED-Verbindung zu {remote_ip}. "
                    f"Ausfuehrungspfad: {exe_path or 'unbekannt'}. "
                    "Bitte pruefen ob dieser Prozess bekannt und erwuenscht ist."
                ),
                evidence=(_to_evidence(artifact),),
                recommendation=(
                    f"Pruefen ob '{proc_name}' ein bekanntes und erwuenschtes Programm ist. "
                    "Digitale Signatur und Herkunft der Datei verifizieren. "
                    "Verbindungsziel auf Auffaelligkeiten pruefen."
                ),
            ))
        return results

    def _hunt_suspicious_parent(
        self, artifacts: list[CollectedArtifact],
    ) -> list[Finding]:
        """Hypothese 2: Netzwerkprozess von verdaechtigem Elternprozess gestartet."""
        results: list[Finding] = []
        seen: set[str] = set()

        for artifact in artifacts:
            if artifact.artifact_type != "process_context":
                continue

            fields = _parse_process_context(artifact.value)

            # Pruefe: verdaechtiger Elternprozess
            parent = fields.get("parent", "").strip()
            if not parent or parent.lower() not in {p.lower() for p in _SUSPICIOUS_PARENTS}:
                continue

            # Pruefe: Verbindung vorhanden (jede Art)
            connection = fields.get("connection", "")
            if not connection.strip():
                continue

            proc_name = artifact.name
            proc_stem = _process_stem(proc_name)

            # Deduplizierung
            dedup_key = f"parent:{proc_stem}:{parent.lower()}"
            if dedup_key in seen:
                continue
            seen.add(dedup_key)

            idx = len(results) + 1
            results.append(Finding(
                finding_id=f"H-SPP-{idx:03d}",
                rule_id="hunt_suspicious_parent",
                severity="warning",
                confidence="medium",
                category="suspicious_parent",
                title=(
                    f"Netzwerkprozess von verdaechtigem Elternprozess gestartet:"
                    f" {proc_name}"
                ),
                summary=(
                    f"Der Prozess '{proc_name}' wurde von '{parent}' gestartet "
                    f"und zeigt Netzwerkaktivitaet ({connection}). "
                    "Skript-Interpreter und Systemtools als Elternprozess "
                    "fuer Netzwerkprozesse sind pruefenswert."
                ),
                evidence=(_to_evidence(artifact),),
                recommendation=(
                    f"Pruefen warum '{parent}' den Prozess '{proc_name}' gestartet hat. "
                    "Befehlszeile und Verbindungsziel auf Auffaelligkeiten pruefen. "
                    "Elternprozess-Kette nachvollziehen."
                ),
            ))
        return results

    def _hunt_temp_path_process(
        self, artifacts: list[CollectedArtifact],
    ) -> list[Finding]:
        """Hypothese 3: Prozess aus TEMP/Downloads mit externer ESTABLISHED-Verbindung."""
        results: list[Finding] = []
        seen: set[str] = set()

        for artifact in artifacts:
            if artifact.artifact_type != "process_context":
                continue

            fields = _parse_process_context(artifact.value)

            # Pruefe: Pfad enthaelt TEMP oder Downloads
            exe_path = fields.get("path", "")
            if not exe_path:
                continue
            path_lower = exe_path.lower()
            if not any(marker in path_lower for marker in _TEMP_PATH_MARKERS):
                continue

            # Pruefe: ESTABLISHED-Verbindung vorhanden
            connection = fields.get("connection", "")
            if "established" not in connection.lower():
                continue

            # Pruefe: externe IP
            remote_ip = _extract_remote_ip(connection)
            if not _is_external_ip(remote_ip):
                continue

            proc_name = artifact.name
            proc_stem = _process_stem(proc_name)

            # Deduplizierung
            dedup_key = f"temp:{proc_stem}"
            if dedup_key in seen:
                continue
            seen.add(dedup_key)

            idx = len(results) + 1
            results.append(Finding(
                finding_id=f"H-TPP-{idx:03d}",
                rule_id="hunt_temp_path_process",
                severity="warning",
                confidence="medium",
                category="temp_path_process",
                title=(
                    f"Prozess aus temporaerem Pfad mit externer Verbindung:"
                    f" {proc_name}"
                ),
                summary=(
                    f"Der Prozess '{proc_name}' wird aus einem temporaeren Pfad "
                    f"ausgefuehrt ({exe_path}) und haelt eine ESTABLISHED-Verbindung "
                    f"zu {remote_ip}. Programme in temporaeren Ordnern mit externer "
                    "Netzwerkkommunikation sind pruefenswert."
                ),
                evidence=(_to_evidence(artifact),),
                recommendation=(
                    f"Pruefen ob '{proc_name}' bewusst installiert und gestartet wurde. "
                    "Datei-Herkunft und Verbindungsziel verifizieren. "
                    "Programm bei Bedarf in ein regulaeres Installationsverzeichnis verschieben."
                ),
            ))
        return results
