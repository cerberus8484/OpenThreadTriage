"""Scan Job Store — Background-Job-Management fuer Web-Scan-Progress.

Verwaltet laufende und abgeschlossene Scan-Jobs in-memory.

Lebenszyklus:
  create_job()  →  pending
  update_job()  →  running (mit Schritt-/Prozentfortschritt)
  update_job()  →  completed | failed

Thread-sicher via Lock (kein Shared-State ohne Schutz).
"""

from __future__ import annotations

import logging
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone

log = logging.getLogger(__name__)

_lock = threading.Lock()
_jobs: dict[str, ScanJob] = {}

STEPS_SECURITY_ONLY: list[str] = [
    "Systemdaten sammeln",
    "Sicherheitschecks durchführen",
    "Artefakte sammeln",
    "Findings korrelieren",
    "Report speichern",
]

STEPS_FULL: list[str] = [
    "Systemdaten sammeln",
    "Software inventarisieren",
    "CVEs prüfen",
    "Netzwerk analysieren",
    "Sicherheitschecks durchführen",
    "Artefakte sammeln",
    "Findings korrelieren",
    "Report speichern",
]


@dataclass
class ScanStep:
    """Ein einzelner Schritt innerhalb eines Scan-Jobs."""
    name: str
    status: str = "pending"  # pending | running | done | error


@dataclass
class ScanJob:
    """Ein Background-Scan-Job mit Fortschrittsverfolgung."""

    scan_id: str
    scan_type: str           # "security_only" | "full"
    status: str              # "pending" | "running" | "completed" | "failed"
    current_step: str        # Anzeigename des aktiven Schritts
    percent: int             # 0–100
    message: str             # Freitext-Statusmeldung fuer den User
    started_at: str          # ISO-Timestamp
    finished_at: str | None  # ISO-Timestamp oder None wenn noch laufend
    result_scan_id: str | None  # ID in web_scan_store wenn completed
    error: str | None           # Fehlermeldung wenn failed
    steps: list[ScanStep] = field(default_factory=list)

    def to_dict(self) -> dict:
        """Serialisiert den Job fuer JSON-Antworten und Template-Rendering."""
        return {
            "scan_id": self.scan_id,
            "scan_type": self.scan_type,
            "status": self.status,
            "current_step": self.current_step,
            "percent": self.percent,
            "message": self.message,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "result_scan_id": self.result_scan_id,
            "error": self.error,
            "steps": [{"name": s.name, "status": s.status} for s in self.steps],
        }


def _make_steps(scan_type: str) -> list[ScanStep]:
    """Erstellt die initiale Schritt-Liste fuer einen Scan-Typ."""
    names = STEPS_FULL if scan_type == "full" else STEPS_SECURITY_ONLY
    return [ScanStep(name=n) for n in names]


def create_job(scan_type: str) -> ScanJob:
    """Erstellt einen neuen Scan-Job mit Status 'pending'.

    Args:
        scan_type: "security_only" oder "full"

    Returns:
        Neu erstellter ScanJob.
    """
    scan_id = str(uuid.uuid4())
    job = ScanJob(
        scan_id=scan_id,
        scan_type=scan_type,
        status="pending",
        current_step="",
        percent=0,
        message="Scan wird vorbereitet...",
        started_at=datetime.now(tz=timezone.utc).isoformat(),
        finished_at=None,
        result_scan_id=None,
        error=None,
        steps=_make_steps(scan_type),
    )
    with _lock:
        _jobs[scan_id] = job
    return job


def get_job(scan_id: str) -> ScanJob | None:
    """Gibt den Job fuer eine scan_id zurueck, oder None."""
    with _lock:
        return _jobs.get(scan_id)


def update_job(
    scan_id: str,
    *,
    status: str | None = None,
    current_step: str | None = None,
    percent: int | None = None,
    message: str | None = None,
    finished_at: str | None = None,
    result_scan_id: str | None = None,
    error: str | None = None,
    step_name: str | None = None,
    step_status: str | None = None,
) -> None:
    """Aktualisiert Felder eines bestehenden Jobs thread-sicher.

    Nicht angegebene Parameter (None) werden nicht verändert.
    Unbekannte scan_id oder step_name werden ruhig ignoriert.

    Args:
        scan_id:        ID des zu aktualisierenden Jobs.
        status:         Neuer Job-Status.
        current_step:   Name des aktuell laufenden Schritts.
        percent:        Fortschritt 0–100.
        message:        Statusmeldung fuer den User.
        finished_at:    ISO-Timestamp bei Abschluss.
        result_scan_id: ID des gespeicherten ScanResults.
        error:          Fehlermeldung bei Status 'failed'.
        step_name:      Name des zu aktualisierenden Schritts.
        step_status:    Neuer Schritt-Status (pending|running|done|error).
    """
    with _lock:
        job = _jobs.get(scan_id)
        if job is None:
            return
        if status is not None:
            job.status = status
        if current_step is not None:
            job.current_step = current_step
        if percent is not None:
            job.percent = percent
        if message is not None:
            job.message = message
        if finished_at is not None:
            job.finished_at = finished_at
        if result_scan_id is not None:
            job.result_scan_id = result_scan_id
        if error is not None:
            job.error = error
        if step_name is not None and step_status is not None:
            for step in job.steps:
                if step.name == step_name:
                    step.status = step_status
                    break


def list_jobs() -> list[ScanJob]:
    """Gibt alle Jobs zurueck, neueste zuerst."""
    with _lock:
        return sorted(_jobs.values(), key=lambda j: j.started_at, reverse=True)


def clear_jobs() -> None:
    """Leert den Job-Store (fuer Tests)."""
    with _lock:
        _jobs.clear()
