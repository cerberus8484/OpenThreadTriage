"""Hunt Engine S2 — ScheduledTaskHunt.

Erkennt pruefwuerdige geplante Windows-Tasks aus security_check-Artefakten
(Typ scheduled_task), die vom Artifact Adapter aus dem S1 Security Check
erzeugt wurden.

Hypothese:
  Eine geplante Aufgabe startet einen Befehl aus einem Benutzer-/Temp-Pfad
  oder nutzt einen Shell-/Script-Interpreter.

Ein Finding pro markiertem Task — mit vollstaendiger Evidence-Kette.
Kein Malware-Claim. Kein Trigger/Zeitplan. Kein Deaktivieren.

Architektur-Fluss:
  security_checks.check_scheduled_tasks() → warning + detail lines
      ↓ artifact_adapters.security_results_to_artifacts()
  CollectedArtifact(artifact_type="scheduled_task")
      ↓ ScheduledTaskHunt.hunt()
  Finding(rule_id="hunt_suspicious_scheduled_task")
"""

from __future__ import annotations

import json

from collectors.base_collector import CollectedArtifact
from findings import Evidence, Finding
from hunting.base_hunt import BaseHunt


def _decode_raw_ref(raw_ref: str | None) -> tuple[str | None, str | None]:
    """Dekodiert raw_ref zu (task_path, reason).

    S3: raw_ref ist ein JSON-Dict {"task_path": ..., "reason": ...}.
    Rueckwaertskompatibel: plain-string raw_ref → (raw_ref, None).
    """
    if raw_ref is None:
        return None, None
    try:
        data = json.loads(raw_ref)
        return data.get("task_path"), data.get("reason")
    except (json.JSONDecodeError, AttributeError):
        # Alte Artefakte / Fixtures mit plain-string task_path — graceful fallback
        return raw_ref, None


def _build_evidence(artifact: CollectedArtifact) -> tuple[Evidence, ...]:
    """Erzeugt strukturierte Evidence-Objekte fuer einen pruefwuerdigen Task.

    Gibt mindestens 2 Evidence-Eintraege zurueck (TaskName + Execute).
    Task-Pfad und Verdachtsgrund werden ergaenzt sofern bekannt.

    IOSP: keine Steuerlogik hier — nur Transformation.
    """
    task_path, reason = _decode_raw_ref(artifact.raw_ref)

    ev_task = Evidence(
        source   = artifact.source,
        check_id = artifact.artifact_type,
        title    = "Geplante Aufgabe",
        value    = artifact.name,
    )
    ev_exec = Evidence(
        source   = artifact.source,
        check_id = artifact.artifact_type,
        title    = "Befehl (Execute)",
        value    = artifact.value,
    )

    parts: list[Evidence] = [ev_task, ev_exec]

    if reason:
        parts.append(Evidence(
            source   = artifact.source,
            check_id = artifact.artifact_type,
            title    = "Verdachtsgrund",
            value    = reason,
        ))

    if task_path:
        parts.append(Evidence(
            source   = artifact.source,
            check_id = artifact.artifact_type,
            title    = "Task-Pfad",
            value    = task_path,
            raw_ref  = task_path,
        ))

    return tuple(parts)


class ScheduledTaskHunt(BaseHunt):
    """Hunt Pack: pruefwuerdige Geplante Aufgaben erkennen.

    Verarbeitet CollectedArtifact-Objekte mit artifact_type='scheduled_task'.
    Diese werden vom Artifact Adapter aus den S1-Detail-Zeilen erzeugt —
    jede ⚠-Zeile im scheduled_tasks-Check entspricht einem Artefakt.

    Pro Artefakt (= Task) ein Finding. Deduplication per TaskName.
    Kein 'Malware', kein 'infiziert' — nur 'pruefwuerdig'.
    """

    def hunt(self, artifacts: list[CollectedArtifact]) -> list[Finding]:
        """Prueft Persistence-Hypothese gegen scheduled_task-Artefakte.

        Args:
            artifacts: Vollstaendige Artefakt-Liste aus allen Adaptern.
                       Filtert selbst nach artifact_type='scheduled_task'.

        Returns:
            Ein Finding pro einzigartigem pruefwuerdigem Task.
            Leer wenn keine scheduled_task-Artefakte vorhanden.
        """
        task_artifacts = [
            a for a in artifacts
            if a.source == "security_check" and a.artifact_type == "scheduled_task"
        ]

        findings: list[Finding] = []
        seen: set[str] = set()

        for idx, art in enumerate(task_artifacts, 1):
            key = art.name.lower()
            if key in seen:
                continue
            seen.add(key)

            task_path, _ = _decode_raw_ref(art.raw_ref)
            task_path_str = task_path or "unbekannt"
            findings.append(Finding(
                finding_id    = f"H-ST-{idx:03d}",
                rule_id       = "hunt_suspicious_scheduled_task",
                severity      = "warning",
                confidence    = "medium",
                category      = "persistence",
                title         = f"Pruefwuerdige geplante Aufgabe: {art.name}",
                summary       = (
                    "Eine geplante Aufgabe startet einen pruefwuerdigen Befehl "
                    "oder liegt in einem Benutzer-/Temp-Pfad. "
                    f"Aufgabe: '{art.name}' — Befehl: {art.value or '(unbekannt)'}. "
                    f"Pfad im Taskplaner: {task_path_str}."
                ),
                evidence      = _build_evidence(art),
                recommendation = (
                    "TaskName, TaskPath, Execute und Arguments prüfen. "
                    "Bei Bedarf Hersteller, Signatur und Zweck des Programms "
                    "validieren. Aufgaben können im Task-Scheduler (taskschd.msc) "
                    "oder per PowerShell (Get-ScheduledTask) eingesehen werden. "
                    "Unbekannte Tasks aus Temp- oder AppData-Pfaden sind "
                    "pruefwuerdig — nicht automatisch gefaehrlich."
                ),
            ))

        return findings
