"""N6 — Process Snapshot: Vor/Nach-Vergleich laufender Prozesse.

Erkennt Prozesse, die während eines Scans gestartet oder beendet wurden.

Architektur:
  collect_process_snapshot()           → aktueller Prozess-Zustand (psutil)
  diff_process_snapshots(before, after) → Started / Terminated / Unchanged

Matching über (PID, created_at) — verhindert Fehlzuordnung durch PID-Recycling.

Scope v1:
  - Nur Snapshot-Diff (kein ETW, kein Sysmon, keine Live-Überwachung)
  - sha256 / signed / signer sind None — Signaturprüfung kommt in N7+
  - Crash-sicher: AccessDenied / NoSuchProcess pro Prozess ignoriert
  - Keine Payload-Analyse, keine Remediation, keine GUI
"""

from __future__ import annotations

import logging
from dataclasses import dataclass

import psutil

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class ProcessSnapshotEntry:
    """Ein Prozess-Eintrag in einem Snapshot.

    Alle Felder außer pid und name können None sein (fehlende Rechte / Plattform).
    sha256 / signed / signer werden erst in N7+ befüllt.
    """

    pid:        int
    name:       str
    exe:        str | None
    cmdline:    str | None
    username:   str | None
    parent_pid: int | None
    created_at: float | None
    # N7+ Signatur-Felder — immer None in N6
    sha256: str  | None = None
    signed: bool | None = None
    signer: str  | None = None


@dataclass(frozen=True)
class ProcessSnapshotDiff:
    """Diff zwischen zwei Prozess-Snapshots.

    started:    In after, aber nicht in before → neu gestartet.
    terminated: In before, aber nicht in after → beendet.
    unchanged:  In beiden Snapshots vorhanden.
    """

    started:    list[ProcessSnapshotEntry]
    terminated: list[ProcessSnapshotEntry]
    unchanged:  list[ProcessSnapshotEntry]


def collect_process_snapshot() -> list[ProcessSnapshotEntry]:
    """Sammelt den aktuellen Prozess-Zustand via psutil.

    Crash-sicher: AccessDenied und NoSuchProcess werden pro Prozess ignoriert.
    Fehlende Felder werden als None gespeichert.

    Returns:
        Liste von ProcessSnapshotEntry-Objekten (kann leer sein).
    """
    entries: list[ProcessSnapshotEntry] = []
    try:
        for proc in psutil.process_iter(
            ["pid", "name", "exe", "cmdline", "username", "ppid", "create_time"]
        ):
            try:
                info = proc.info
                raw_cmd = info.get("cmdline")
                entries.append(
                    ProcessSnapshotEntry(
                        pid=info.get("pid") or 0,
                        name=str(info.get("name") or ""),
                        exe=info.get("exe") or None,
                        cmdline=" ".join(raw_cmd) if raw_cmd else None,
                        username=info.get("username") or None,
                        parent_pid=info.get("ppid") or None,
                        created_at=info.get("create_time") or None,
                    )
                )
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                log.debug("process_snapshot: Prozess nicht auslesbar — übersprungen")
            except Exception:  # noqa: BLE001
                log.debug("process_snapshot: Unbekannter Fehler pro Prozess — übersprungen")
    except Exception:
        log.exception("process_snapshot: Prozess-Iteration fehlgeschlagen")
    return entries


def diff_process_snapshots(
    before: list[ProcessSnapshotEntry],
    after: list[ProcessSnapshotEntry],
) -> ProcessSnapshotDiff:
    """Vergleicht zwei Prozess-Snapshots.

    Matching über (PID, created_at) — schützt gegen PID-Recycling.
    None created_at wird als Bestandteil des Schlüssels beibehalten:
    zwei Prozesse mit (PID=X, created_at=None) zählen als identisch.

    Args:
        before: Snapshot vor dem Scan.
        after:  Snapshot nach dem Scan.

    Returns:
        ProcessSnapshotDiff mit started / terminated / unchanged.
    """
    def _key(e: ProcessSnapshotEntry) -> tuple:
        return (e.pid, e.created_at)

    before_map: dict[tuple, ProcessSnapshotEntry] = {_key(e): e for e in before}
    after_map:  dict[tuple, ProcessSnapshotEntry] = {_key(e): e for e in after}

    before_keys = set(before_map)
    after_keys  = set(after_map)

    started    = [after_map[k]  for k in sorted(after_keys  - before_keys)]
    terminated = [before_map[k] for k in sorted(before_keys - after_keys)]
    unchanged  = [after_map[k]  for k in sorted(before_keys & after_keys)]

    return ProcessSnapshotDiff(
        started=started,
        terminated=terminated,
        unchanged=unchanged,
    )
