"""Scan result store — SQLite persistence (DB-1).

Ersetzt den alten In-Memory + JSON-Datei Store (G3a) durch SQLite.
Kein In-Memory-State, kein JSON-File-Sync, keine Race Conditions bei
gleichzeitigen Lese- und Schreiboperationen.

ACID-Transaktionen verhindern Datenverlust bei Server-Absturz.
WAL-Modus erlaubt gleichzeitige Lesezugriffe ohne Sperren.

API (unveraendert gegenueber G3a):
  save_latest_scan(report_data, scan_type) -> ScanResult
  get_latest_scan()                         -> ScanResult | None
  list_scans()                              -> list[ScanResult]
  get_scan(scan_id)                         -> ScanResult | None
  clear_latest_scan()                       -> None

Schema:
  CREATE TABLE scans (
      scan_id     TEXT PRIMARY KEY,
      created_at  TEXT NOT NULL,
      scan_type   TEXT NOT NULL,
      report_data TEXT NOT NULL   -- JSON-Blob
  )

Migration: scan_history.json + latest_scan.json werden beim ersten Start
automatisch importiert und danach geloescht.
"""

from __future__ import annotations

import dataclasses
import json
import logging
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Generator

log = logging.getLogger(__name__)

_DATA_DIR    = Path(__file__).parent / "data"
_DB_FILE     = _DATA_DIR / "scans.db"
_MAX_HISTORY = 50

_db_lock        = threading.Lock()
_db_initialized = False


# ──────────────────────────────────────────────────────────────────────────────
# Datenmodell
# ──────────────────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class ScanResult:
    """Unveraenderliches Ergebnis eines Triage-Scans."""
    scan_id:     str
    created_at:  str
    scan_type:   str
    report_data: dict


# ──────────────────────────────────────────────────────────────────────────────
# JSON-Serialisierung
# ──────────────────────────────────────────────────────────────────────────────

class _Encoder(json.JSONEncoder):
    """Serialisiert Dataclass-Objekte und Tupel fuer JSON."""

    def default(self, obj: object) -> object:
        if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
            return dataclasses.asdict(obj)
        if isinstance(obj, tuple):
            return list(obj)
        return super().default(obj)


def _serialize(report_data: dict) -> str:
    return json.dumps(report_data, cls=_Encoder, ensure_ascii=False)


def _deserialize(text: str) -> dict:
    return json.loads(text)


# ──────────────────────────────────────────────────────────────────────────────
# Datenbankverbindung
# ──────────────────────────────────────────────────────────────────────────────

@contextmanager
def _db() -> Generator[sqlite3.Connection, None, None]:
    """Oeffnet eine SQLite-Verbindung, committet oder rollt zurueck, schliesst sicher.

    Jede Operation bekommt ihre eigene Verbindung — thread-sicher ohne Lock.
    WAL-Modus: Lesezugriffe blockieren keine Schreibvorgaenge.
    """
    _DATA_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(_DB_FILE), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


# ──────────────────────────────────────────────────────────────────────────────
# Initialisierung und Migration
# ──────────────────────────────────────────────────────────────────────────────

def _create_schema(conn: sqlite3.Connection) -> None:
    """Legt das scans-Schema an (idempotent)."""
    conn.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            scan_id     TEXT PRIMARY KEY,
            created_at  TEXT NOT NULL,
            scan_type   TEXT NOT NULL,
            report_data TEXT NOT NULL
        )
    """)


def _migrate_legacy_json(conn: sqlite3.Connection) -> None:
    """Importiert alte JSON-Dateien in SQLite (einmalig bei erster Nutzung).

    scan_history.json und latest_scan.json werden nach erfolgreichem Import
    geloescht. Duplikate werden per INSERT OR IGNORE verhindert.
    """
    history_file = _DATA_DIR / "scan_history.json"
    latest_file  = _DATA_DIR / "latest_scan.json"
    imported_ids: set[str] = set()

    # scan_history.json — alle Eintraege importieren
    if history_file.exists():
        try:
            entries = json.loads(history_file.read_text(encoding="utf-8"))
            if isinstance(entries, list):
                for e in entries:
                    try:
                        sid = e.get("scan_id", "")
                        if not sid:
                            continue
                        conn.execute(
                            "INSERT OR IGNORE INTO scans "
                            "(scan_id, created_at, scan_type, report_data) "
                            "VALUES (?, ?, ?, ?)",
                            (
                                sid,
                                e.get("created_at", ""),
                                e.get("scan_type", "unknown"),
                                json.dumps(e.get("report_data") or {}, ensure_ascii=False),
                            ),
                        )
                        imported_ids.add(sid)
                    except Exception:  # noqa: BLE001
                        log.exception("Migration: Eintrag %s uebersprungen", e.get("scan_id"))
            history_file.unlink()
            log.info("Migration: %d Scan(s) aus scan_history.json importiert", len(imported_ids))
        except Exception:  # noqa: BLE001
            log.exception("Migration: scan_history.json konnte nicht gelesen werden")

    # latest_scan.json — nur importieren wenn noch nicht in History
    if latest_file.exists():
        try:
            e   = json.loads(latest_file.read_text(encoding="utf-8"))
            sid = e.get("scan_id", "")
            if sid and sid not in imported_ids:
                conn.execute(
                    "INSERT OR IGNORE INTO scans "
                    "(scan_id, created_at, scan_type, report_data) "
                    "VALUES (?, ?, ?, ?)",
                    (
                        sid,
                        e.get("created_at", ""),
                        e.get("scan_type", "unknown"),
                        json.dumps(e.get("report_data") or {}, ensure_ascii=False),
                    ),
                )
            latest_file.unlink()
        except Exception:  # noqa: BLE001
            log.exception("Migration: latest_scan.json konnte nicht gelesen werden")


def _ensure_db() -> None:
    """Initialisiert Schema und Migration — thread-safe, laeuft nur einmal.

    Double-Checked Locking: minimaler Overhead fuer den Normalfall (bereits
    initialisiert), keine Race Condition beim ersten gleichzeitigen Zugriff.
    """
    global _db_initialized  # noqa: PLW0603
    if _db_initialized:
        return
    with _db_lock:
        if _db_initialized:
            return
        with _db() as conn:
            _create_schema(conn)
            _migrate_legacy_json(conn)
        _db_initialized = True


# ──────────────────────────────────────────────────────────────────────────────
# Oeffentliche API
# ──────────────────────────────────────────────────────────────────────────────

def save_latest_scan(report_data: dict, scan_type: str) -> ScanResult:
    """Speichert einen Scan dauerhaft in der Datenbank.

    Jeder Scan erhaelt eine neue UUID und den aktuellen Zeitstempel.
    Ueberschreitet die History _MAX_HISTORY, werden aelteste Eintraege geloescht.

    Args:
        report_data: Das vollstaendige Report-Dict aus dem Triage-Scan.
        scan_type:   "full" oder "security_only".

    Returns:
        ScanResult mit generierter scan_id und created_at.
    """
    _ensure_db()
    result = ScanResult(
        scan_id    = str(uuid.uuid4()),
        created_at = datetime.now(tz=timezone.utc).isoformat(),
        scan_type  = scan_type,
        report_data= report_data,
    )
    with _db() as conn:
        conn.execute(
            "INSERT INTO scans (scan_id, created_at, scan_type, report_data) "
            "VALUES (?, ?, ?, ?)",
            (result.scan_id, result.created_at, result.scan_type, _serialize(report_data)),
        )
        # History-Begrenzung: aelteste Eintraege loeschen
        conn.execute("""
            DELETE FROM scans
            WHERE scan_id NOT IN (
                SELECT scan_id FROM scans
                ORDER BY created_at DESC
                LIMIT ?
            )
        """, (_MAX_HISTORY,))
    return result


def get_latest_scan() -> ScanResult | None:
    """Gibt den zuletzt gespeicherten Scan zurueck, oder None wenn leer.

    "Zuletzt" = groesstes created_at (neuester ISO-Timestamp).

    Returns:
        ScanResult mit vollstaendigem report_data, oder None.
    """
    _ensure_db()
    with _db() as conn:
        row = conn.execute(
            "SELECT * FROM scans ORDER BY created_at DESC LIMIT 1"
        ).fetchone()
    if row is None:
        return None
    return ScanResult(
        scan_id    = row["scan_id"],
        created_at = row["created_at"],
        scan_type  = row["scan_type"],
        report_data= _deserialize(row["report_data"]),
    )


def list_scans() -> list[ScanResult]:
    """Gibt alle gespeicherten Scans zurueck, neueste zuerst.

    Laedt vollstaendige report_data — benoetigt von der /scan-store Route
    fuer Findings-Count, CVE-Count und Artifact-Count.

    Returns:
        Liste von ScanResult, max. _MAX_HISTORY Eintraege, neueste zuerst.
    """
    _ensure_db()
    with _db() as conn:
        rows = conn.execute(
            "SELECT * FROM scans ORDER BY created_at DESC LIMIT ?",
            (_MAX_HISTORY,),
        ).fetchall()
    return [
        ScanResult(
            scan_id    = r["scan_id"],
            created_at = r["created_at"],
            scan_type  = r["scan_type"],
            report_data= _deserialize(r["report_data"]),
        )
        for r in rows
    ]


def get_scan(scan_id: str) -> ScanResult | None:
    """Gibt einen bestimmten Scan anhand seiner ID zurueck.

    Args:
        scan_id: Die UUID des gesuchten Scans.

    Returns:
        ScanResult mit vollstaendigem report_data, oder None wenn nicht gefunden.
    """
    _ensure_db()
    with _db() as conn:
        row = conn.execute(
            "SELECT * FROM scans WHERE scan_id = ?", (scan_id,)
        ).fetchone()
    if row is None:
        return None
    return ScanResult(
        scan_id    = row["scan_id"],
        created_at = row["created_at"],
        scan_type  = row["scan_type"],
        report_data= _deserialize(row["report_data"]),
    )


def clear_latest_scan() -> None:
    """Loescht alle gespeicherten Scans aus der Datenbank.

    Wird von Tests und der Settings-Seite aufgerufen.
    Initialisiert die DB falls noetig (legt leere DB an).
    """
    global _db_initialized  # noqa: PLW0603
    _ensure_db()
    with _db() as conn:
        conn.execute("DELETE FROM scans")
