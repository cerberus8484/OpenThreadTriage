"""Hunt Engine — Default Hunt Engine Factory + Safe Runner.

Registrierte Hunt Packs:
  RemoteAccessHunt            — RDP-Stacking, lauschende Remote-Tools
  SuspiciousCveNetworkHunt    — CVE ≥ 7.0 + Netzwerk-Prozess
  UnsignedProcessNetworkHunt  — unsignierte Prozesse, Temp-Pfade, verdächtige Parent-Prozesse
  EventLogHunt                — 17 Windows Event-IDs
  ScheduledTaskHunt           — S2: pruefwuerdige geplante Aufgaben aus security_check-Artefakten
  AutorunRegistryHunt         — H3: pruefwuerdige Autostart-Eintraege (HKCU/HKLM Run-Keys)
  WindowsServiceHunt          — H5: pruefwuerdige Windows-Dienste (BinaryPath in Nutzerpfad/Interpreter)
  UnquotedServicePathHunt     — H6: Windows-Dienst mit Leerzeichen im Pfad ohne Anführungszeichen
  ServiceMasqueradingHunt     — H7: ServiceName imitiert Windows-Kern-Prozess, Pfad nicht in C:\\Windows\
  RemoteAccessToolHunt        — H8: bekannte RAT/RMM-Tools in Diensten/Autostart/Tasks/Prozessen
  SuspiciousProcessPathHunt   — H9: laufende Prozesse aus AppData/Temp/Downloads/Desktop/Public
  SuspiciousInterpreterHunt   — H10: LOLBin/Interpreter mit verdaechtigen Flags (PowerShell -enc, mshta, ...)
  NetworkListenerHunt         — H11: Prozess aus AppData/Temp lauscht auf Netzwerk-Port
  StartedUserPathProcessHunt  — N8: neue Prozesse aus AppData/Temp/Downloads während Scan

Neues Hunt Pack registrieren:
  1. Neue Klasse in hunting/<name>.py erstellen (BaseHunt)
  2. In build_default_hunt_engine() eintragen
  3. Tests in tests/test_<name>.py

Zentraler Konfigurationspunkt fuer die Hunt Engine.
Neue Hunt Packs hier registrieren — HuntEngine und triage.py bleiben unveraendert.

Architektur-Fluss:
  run_default_hunts_safe(security, network, cve)
        ↓ build_default_hunt_engine()
  HuntEngine([RemoteAccessHunt(), UnsignedProcessNetworkHunt(), ...])
        ↓ engine.run()
  Finding[]

Kein Systemcall, keine Integration in triage.py, keine GUI-Aenderung.
Crash-sicher: Exception wird geloggt, Rueckgabe ist [] statt Absturz.
"""

from __future__ import annotations

import logging

from findings import Finding
from hunting.autorun_registry_hunt import AutorunRegistryHunt
from hunting.cve_network_hunt import SuspiciousCveNetworkHunt
from hunting.engine import HuntEngine
from hunting.eventlog_hunt import EventLogHunt
from hunting.network_listener_hunt import NetworkListenerHunt
from hunting.remote_access_hunt import RemoteAccessHunt
from hunting.remote_access_tool_hunt import RemoteAccessToolHunt
from hunting.scheduled_task_hunt import ScheduledTaskHunt
from hunting.service_masquerading_hunt import ServiceMasqueradingHunt
from hunting.suspicious_interpreter_hunt import SuspiciousInterpreterHunt
from hunting.suspicious_process_path_hunt import SuspiciousProcessPathHunt
from hunting.unquoted_service_path_hunt import UnquotedServicePathHunt
from hunting.unsigned_process_hunt import UnsignedProcessNetworkHunt
from hunting.windows_service_hunt import WindowsServiceHunt

log = logging.getLogger(__name__)


def build_default_hunt_engine() -> HuntEngine:
    """Baut die Standard-Hunt-Engine mit allen produktiven Hunt Packs.

    Neue Hunt Packs koennen hier ergaenzt werden ohne HuntEngine zu aendern.

    Returns:
        HuntEngine-Instanz mit allen registrierten Hunt Packs.
    """
    return HuntEngine(hunts=[
        RemoteAccessHunt(),
        SuspiciousCveNetworkHunt(),
        UnsignedProcessNetworkHunt(),
        EventLogHunt(),
        ScheduledTaskHunt(),      # S2 — Persistence: Geplante Aufgaben
        AutorunRegistryHunt(),    # H3 — Persistence: Autostart-Eintraege
        WindowsServiceHunt(),          # H5 — Persistence: Windows-Dienste (BinaryPath)
        UnquotedServicePathHunt(),     # H6 — Persistence: Unquoted Service Path
        ServiceMasqueradingHunt(),     # H7 — Defense Evasion: Service Masquerading
        RemoteAccessToolHunt(),        # H8 — Remote Access Tool Presence
        SuspiciousProcessPathHunt(),   # H9 — Execution: Prozess aus riskantem Pfad
        SuspiciousInterpreterHunt(),   # H10 — Execution: Verdächtiger Interpreter/LOLBin
        NetworkListenerHunt(),         # H11 — C2: Lauschender Prozess aus riskantem Pfad
    ])


def _enrich_process_context_safe(
    network_results: list[dict],
) -> list:
    """Reichert Netzwerkverbindungen mit Prozesskontext an (crash-sicher).

    Ruft enrich_network_processes() und process_context_to_artifacts() auf.
    Gibt im Fehlerfall [] zurueck — Hunt Engine laeuft ohne Anreicherung weiter.

    Returns:
        Liste von CollectedArtifact-Objekten, oder [] bei Fehler.
    """
    try:
        from collectors.process_enrichment import enrich_network_processes
        from hunting.process_context_adapter import process_context_to_artifacts

        contexts = enrich_network_processes(network_results)
        return process_context_to_artifacts(contexts)
    except Exception:  # noqa: BLE001
        log.exception(
            "_enrich_process_context_safe: Prozessanreicherung fehlgeschlagen "
            "— Hunt Engine laeuft ohne Process Context weiter."
        )
        return []


def _collect_eventlog_artifacts_safe() -> list:
    """Liest Windows Event Log Artefakte (crash-sicher).

    Gibt [] zurueck auf Nicht-Windows oder bei Fehler.
    """
    try:
        from collectors.eventlog.windows_eventlog import collect_eventlog_artifacts
        return collect_eventlog_artifacts()
    except Exception:  # noqa: BLE001
        log.exception(
            "_collect_eventlog_artifacts_safe: Event Log Collection fehlgeschlagen "
            "— Hunt Engine laeuft ohne EventLog-Artefakte weiter."
        )
        return []


def collect_extra_artifacts_safe(network_results: list[dict]) -> list:
    """Sammelt alle Extra-Artefakte fuer Hunt Engine und Scan-Persistenz.

    Ruft Process-Context-Enrichment und EventLog-Collection auf.
    Crash-sicher: gibt [] zurueck bei Fehler oder Nicht-Windows.

    Wird von run_default_hunts_safe() intern genutzt und kann auch direkt
    aufgerufen werden um Artefakte fuer report_data zu persistieren.

    Args:
        network_results: Netzwerk-Verbindungen fuer Process Context Enrichment.

    Returns:
        Liste von CollectedArtifact-Objekten (process_context + event_log_entry).
    """
    process_artifacts = _enrich_process_context_safe(network_results)
    eventlog_artifacts = _collect_eventlog_artifacts_safe()
    return (process_artifacts or []) + (eventlog_artifacts or [])


def run_default_hunts_safe(
    security_results: list[dict],
    network_results:  list[dict],
    cve_results:      list[dict],
    *,
    extra_artifacts:        list | None = None,
    process_snapshot_diff:  dict | None = None,
    process_network_links:  list | None = None,
) -> list[Finding]:
    """Fuehrt alle Standard-Hunts crash-sicher aus.

    Baut die Default-Engine, reichert Netzwerkprozesse mit Kontext an
    und ruft engine.run() auf. Faengt alle Exceptions ab.

    Args:
        security_results:       Ergebnisse aus run_home_security_checks_safe()
        network_results:        Ergebnisse aus run_network_analysis()
        cve_results:            Ergebnisse aus scan_cves()
        extra_artifacts:        Optional vorgesammelte Artefakte (Process + EventLog).
                                Wenn None, werden sie intern gesammelt. Wenn uebergeben,
                                wird kein zweiter Collection-Lauf gemacht (Performance).
        process_snapshot_diff:  N8: Optional process_snapshot_diff dict mit "started"-Liste.
                                Wenn vorhanden, wird hunt_started_user_path_processes ausgefuehrt.
        process_network_links:  N10: Optional Liste von Process-Network-Links (N9-Output).
                                Wenn vorhanden, wird hunt_started_user_path_process_with_network
                                ausgefuehrt — kombiniertes Signal aus N8 + N9.

    Returns:
        Kombinierte Finding-Liste aller Hunt Packs + N8 + N10, oder [] bei Fehler.
    """
    try:
        engine = build_default_hunt_engine()

        # Artefakte verwenden wenn vorgegeben, sonst intern sammeln
        if extra_artifacts is None:
            all_extra = collect_extra_artifacts_safe(network_results)
        else:
            all_extra = list(extra_artifacts)

        findings = list(engine.run(
            security_results, network_results, cve_results,
            extra_artifacts=all_extra or None,
        ))

        # N8: Process Diff Hunt — gestartete Benutzerpfad-Prozesse
        if process_snapshot_diff:
            try:
                from hunting.process_diff_hunt import hunt_started_user_path_processes
                started = process_snapshot_diff.get("started") or []
                findings.extend(hunt_started_user_path_processes(started))
            except Exception:  # noqa: BLE001
                log.exception("run_default_hunts_safe: N8 process_diff_hunt fehlgeschlagen — wird uebersprungen.")

        # N10: Kombiniertes Finding — Benutzerpfad-Prozess + Netzwerkaktivitaet
        if process_network_links:
            try:
                from hunting.process_network_activity_hunt import (
                    hunt_started_user_path_process_with_network,
                )
                findings.extend(hunt_started_user_path_process_with_network(process_network_links))
            except Exception:  # noqa: BLE001
                log.exception("run_default_hunts_safe: N10 process_network_activity_hunt fehlgeschlagen — wird uebersprungen.")

        # C1: Correlation Engine — Compound Findings aus orthogonalen Einzel-Signalen
        try:
            from hunting.correlation_engine import correlate_findings_safe
            compound = correlate_findings_safe(findings)
            if compound:
                findings.extend(compound)
        except Exception:  # noqa: BLE001
            log.exception("run_default_hunts_safe: C1 Correlation fehlgeschlagen — wird uebersprungen.")

        return findings
    except Exception:  # noqa: BLE001
        log.exception("run_default_hunts_safe: unerwartete Exception — gibt [] zurueck.")
        return []
