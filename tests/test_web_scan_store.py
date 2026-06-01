#!/usr/bin/env python3
"""Tests fuer web_scan_store — SQLite-basierter Scan-Store (DB-1).

Testet:
- Oeffentliche API (save/get/list/get_scan/clear) unveraendert
- SQLite-Persistenz (kein In-Memory-State, kein JSON-File-Sync)
- Datenverlust-Szenarien: restart, concurrent saves, leerer Store
- Migration alter JSON-Dateien (scan_history.json / latest_scan.json)
- Dataclass-Serialisierung (Finding, Evidence)
- list_scans() und get_scan() korrekt
"""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from web_scan_store import (
    ScanResult,
    clear_latest_scan,
    get_latest_scan,
    get_scan,
    list_scans,
    save_latest_scan,
)

# ──────────────────────────────────────────────────────────────────────────────
# Hilfs-Mixin: alle Tests laufen gegen eine temporaere Datenbank
# ──────────────────────────────────────────────────────────────────────────────

class _TempDbMixin:
    """Leitet alle Datenbankzugriffe auf eine temporaere Datei um.

    Schuetzt die echte Produktionsdatenbank vor Test-Schreiboperationen.
    Jede Testklasse erbt diesen Mixin und ruft _setup_temp_db / _teardown_temp_db auf.
    """

    def _setup_temp_db(self) -> None:
        import web_scan_store
        self._orig_db = web_scan_store._DB_FILE
        self._tmp_db  = Path(tempfile.mktemp(suffix=".db"))
        web_scan_store._DB_FILE        = self._tmp_db
        web_scan_store._db_initialized = False
        clear_latest_scan()  # Legt leere Temp-DB an

    def _teardown_temp_db(self) -> None:
        import web_scan_store
        web_scan_store._DB_FILE        = self._orig_db
        web_scan_store._db_initialized = False
        if self._tmp_db.exists():
            self._tmp_db.unlink()
        # WAL-Begleitdateien entfernen
        for suffix in ("-wal", "-shm"):
            sidecar = Path(str(self._tmp_db) + suffix)
            if sidecar.exists():
                sidecar.unlink()


# ──────────────────────────────────────────────────────────────────────────────
# 1. Oeffentliche API — Basisverhalten
# ──────────────────────────────────────────────────────────────────────────────

class TestWebScanStore(_TempDbMixin, unittest.TestCase):
    """Testet die oeffentliche API — identisch zur alten JSON-Store-API."""

    def setUp(self):
        self._setup_temp_db()

    def tearDown(self):
        self._teardown_temp_db()

    def test_get_returns_none_initially(self):
        """Store ist nach clear leer."""
        self.assertIsNone(get_latest_scan())

    def test_save_returns_scan_result(self):
        result = save_latest_scan({}, "security_only")
        self.assertIsInstance(result, ScanResult)

    def test_save_stores_report_data(self):
        data = {"findings": [], "summary": {"findings_total": 3}}
        save_latest_scan(data, "full")
        stored = get_latest_scan()
        self.assertEqual(stored.report_data, data)

    def test_save_stores_scan_type(self):
        save_latest_scan({}, "security_only")
        self.assertEqual(get_latest_scan().scan_type, "security_only")

    def test_save_generates_scan_id(self):
        result = save_latest_scan({}, "full")
        self.assertIsNotNone(result.scan_id)
        self.assertGreater(len(result.scan_id), 8)

    def test_save_scan_ids_are_unique(self):
        """Jeder Scan bekommt eine eindeutige ID."""
        r1 = save_latest_scan({}, "full")
        r2 = save_latest_scan({}, "full")
        self.assertNotEqual(r1.scan_id, r2.scan_id)

    def test_save_sets_created_at(self):
        result = save_latest_scan({}, "full")
        self.assertIsNotNone(result.created_at)
        from datetime import datetime
        try:
            datetime.fromisoformat(result.created_at.replace("Z", "+00:00"))
            valid = True
        except ValueError:
            valid = False
        self.assertTrue(valid, "created_at muss ISO-Format sein")

    def test_get_returns_saved_scan(self):
        save_latest_scan({"key": "value"}, "full")
        result = get_latest_scan()
        self.assertIsNotNone(result)
        self.assertEqual(result.report_data["key"], "value")

    def test_second_save_makes_latest(self):
        """get_latest_scan gibt den zuletzt gespeicherten Scan zurueck."""
        save_latest_scan({"scan": 1}, "security_only")
        r2 = save_latest_scan({"scan": 2}, "full")
        result = get_latest_scan()
        self.assertEqual(result.scan_id, r2.scan_id)
        self.assertEqual(result.report_data["scan"], 2)
        self.assertEqual(result.scan_type, "full")

    def test_clear_removes_saved_scan(self):
        save_latest_scan({}, "full")
        clear_latest_scan()
        self.assertIsNone(get_latest_scan())

    def test_report_data_stored_unchanged(self):
        """report_data wird unveraendert gespeichert."""
        data = {"findings": [{"rule_id": "test"}], "summary": {"total": 1}}
        save_latest_scan(data, "full")
        self.assertEqual(get_latest_scan().report_data, data)


# ──────────────────────────────────────────────────────────────────────────────
# 2. SQLite-Persistenz
# ──────────────────────────────────────────────────────────────────────────────

class TestWebScanStorePersistence(_TempDbMixin, unittest.TestCase):
    """Testet SQLite-Persistenz — Daten ueberleben Server-Neustarts."""

    def setUp(self):
        self._setup_temp_db()

    def tearDown(self):
        self._teardown_temp_db()

    def test_save_creates_db_file(self):
        """save_latest_scan() erzeugt eine SQLite-Datenbankdatei."""
        save_latest_scan({"x": 1}, "full")
        self.assertTrue(self._tmp_db.exists())

    def test_data_survives_db_reinit(self):
        """Daten ueberleben wenn _db_initialized zurueckgesetzt wird (Neustart-Simulation)."""
        import web_scan_store
        result = save_latest_scan({"key": "value"}, "full")
        # Neustart simulieren: DB-Verbindung zuruecksetzen, Datei bleibt
        web_scan_store._db_initialized = False
        loaded = get_latest_scan()
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded.scan_id, result.scan_id)
        self.assertEqual(loaded.scan_type, "full")
        self.assertEqual(loaded.report_data["key"], "value")

    def test_multiple_scans_all_stored(self):
        """Alle gespeicherten Scans sind in der Datenbank."""
        r1 = save_latest_scan({"n": 1}, "full")
        r2 = save_latest_scan({"n": 2}, "security_only")
        scans = list_scans()
        ids = [s.scan_id for s in scans]
        self.assertIn(r1.scan_id, ids)
        self.assertIn(r2.scan_id, ids)

    def test_list_scans_newest_first(self):
        """list_scans() gibt neueste Scans zuerst zurueck."""
        r1 = save_latest_scan({"n": 1}, "full")
        r2 = save_latest_scan({"n": 2}, "security_only")
        scans = list_scans()
        self.assertEqual(scans[0].scan_id, r2.scan_id)
        self.assertEqual(scans[1].scan_id, r1.scan_id)

    def test_clear_removes_all_from_db(self):
        """clear_latest_scan() loescht alle Eintraege aus der Datenbank."""
        save_latest_scan({}, "full")
        save_latest_scan({}, "security_only")
        clear_latest_scan()
        self.assertIsNone(get_latest_scan())
        self.assertEqual(list_scans(), [])

    def test_get_returns_none_when_db_empty(self):
        """get_latest_scan() gibt None zurueck wenn Datenbank leer."""
        self.assertIsNone(get_latest_scan())

    def test_dataclass_findings_are_serialized(self):
        """report_data mit verschachtelten Dataclass-Objekten wird korrekt gespeichert."""
        import web_scan_store
        from findings import Evidence, Finding
        ev = Evidence(source="security_check", check_id="rdp", title="RDP", value="on")
        f = Finding(
            finding_id="F-1", rule_id="rdp_rule", severity="warning",
            confidence="high", category="remote_access",
            title="RDP aktiv", summary="RDP ist aktiv.", recommendation="Deaktivieren.",
            evidence=(ev,),
        )
        save_latest_scan({"findings": [f], "summary": {}}, "security_only")
        web_scan_store._db_initialized = False   # Neustart simulieren
        loaded = get_latest_scan()
        self.assertIsNotNone(loaded)
        findings = loaded.report_data["findings"]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["title"], "RDP aktiv")


# ──────────────────────────────────────────────────────────────────────────────
# 3. list_scans() und get_scan()
# ──────────────────────────────────────────────────────────────────────────────

class TestWebScanStoreListAndGet(_TempDbMixin, unittest.TestCase):
    """Testet list_scans() und get_scan() mit mehreren gespeicherten Scans."""

    def setUp(self):
        self._setup_temp_db()

    def tearDown(self):
        self._teardown_temp_db()

    def test_list_scans_empty_initially(self):
        self.assertEqual(list_scans(), [])

    def test_list_scans_after_one_save(self):
        save_latest_scan({"x": 1}, "full")
        scans = list_scans()
        self.assertEqual(len(scans), 1)

    def test_list_scans_after_three_saves(self):
        for i in range(3):
            save_latest_scan({"i": i}, "full")
        self.assertEqual(len(list_scans()), 3)

    def test_list_scans_contains_scan_metadata(self):
        """list_scans() enthaelt scan_id, scan_type, created_at."""
        result = save_latest_scan({"x": 1}, "security_only")
        scans = list_scans()
        self.assertEqual(len(scans), 1)
        s = scans[0]
        self.assertEqual(s.scan_id, result.scan_id)
        self.assertEqual(s.scan_type, "security_only")
        self.assertIsNotNone(s.created_at)

    def test_list_scans_report_data_available(self):
        """list_scans() liefert report_data (benoetigt von /scan-store Route)."""
        save_latest_scan({"findings": [{"title": "X"}], "summary": {}}, "full")
        scans = list_scans()
        self.assertIsInstance(scans[0].report_data, dict)

    def test_get_scan_by_id(self):
        """get_scan() gibt den richtigen Scan anhand der ID zurueck."""
        r1 = save_latest_scan({"n": 1}, "full")
        save_latest_scan({"n": 2}, "security_only")
        found = get_scan(r1.scan_id)
        self.assertIsNotNone(found)
        self.assertEqual(found.scan_id, r1.scan_id)
        self.assertEqual(found.report_data["n"], 1)

    def test_get_scan_unknown_id_returns_none(self):
        """get_scan() gibt None zurueck wenn die ID nicht existiert."""
        self.assertIsNone(get_scan("nicht-vorhanden-id"))

    def test_get_scan_returns_full_report_data(self):
        """get_scan() gibt vollstaendige report_data zurueck."""
        data = {"findings": [{"rule_id": "test_rule"}], "summary": {"total": 1}}
        result = save_latest_scan(data, "full")
        found = get_scan(result.scan_id)
        self.assertEqual(found.report_data, data)

    def test_list_scans_capped_at_max_history(self):
        """list_scans() gibt maximal _MAX_HISTORY Eintraege zurueck."""
        import web_scan_store
        old_max = web_scan_store._MAX_HISTORY
        web_scan_store._MAX_HISTORY = 5
        try:
            for i in range(8):
                save_latest_scan({"i": i}, "full")
            scans = list_scans()
            self.assertLessEqual(len(scans), 5)
        finally:
            web_scan_store._MAX_HISTORY = old_max

    def test_scan_type_preserved(self):
        """scan_type wird korrekt gespeichert und zurueckgegeben."""
        r = save_latest_scan({}, "security_only")
        found = get_scan(r.scan_id)
        self.assertEqual(found.scan_type, "security_only")


# ──────────────────────────────────────────────────────────────────────────────
# 4. Migration alter JSON-Dateien
# ──────────────────────────────────────────────────────────────────────────────

class TestWebScanStoreMigration(_TempDbMixin, unittest.TestCase):
    """Testet Import alter scan_history.json / latest_scan.json in SQLite."""

    def setUp(self):
        import web_scan_store
        self._orig_db   = web_scan_store._DB_FILE
        self._orig_data = web_scan_store._DATA_DIR
        self._tmp_dir   = Path(tempfile.mkdtemp())
        web_scan_store._DATA_DIR       = self._tmp_dir
        web_scan_store._DB_FILE        = self._tmp_dir / "scans.db"
        web_scan_store._db_initialized = False
        self._tmp_db = web_scan_store._DB_FILE

    def tearDown(self):
        import web_scan_store
        web_scan_store._DATA_DIR       = self._orig_data
        web_scan_store._DB_FILE        = self._orig_db
        web_scan_store._db_initialized = False
        import shutil
        shutil.rmtree(self._tmp_dir, ignore_errors=True)

    def _write_history(self, entries: list) -> None:
        hist = self._tmp_dir / "scan_history.json"
        hist.write_text(json.dumps(entries), encoding="utf-8")

    def _write_latest(self, entry: dict) -> None:
        latest = self._tmp_dir / "latest_scan.json"
        latest.write_text(json.dumps(entry), encoding="utf-8")

    def test_history_json_imported_on_first_access(self):
        """scan_history.json wird beim ersten Zugriff in SQLite importiert."""
        entries = [
            {"scan_id": "AAA", "created_at": "2026-01-01T10:00:00+00:00",
             "scan_type": "full", "report_data": {"x": 1}},
            {"scan_id": "BBB", "created_at": "2026-01-02T10:00:00+00:00",
             "scan_type": "security_only", "report_data": {"x": 2}},
        ]
        self._write_history(entries)
        scans = list_scans()
        ids = [s.scan_id for s in scans]
        self.assertIn("AAA", ids)
        self.assertIn("BBB", ids)

    def test_history_json_deleted_after_migration(self):
        """scan_history.json wird nach dem Import geloescht."""
        self._write_history([
            {"scan_id": "CCC", "created_at": "2026-01-01T10:00:00+00:00",
             "scan_type": "full", "report_data": {}},
        ])
        list_scans()  # triggert Migration
        self.assertFalse((self._tmp_dir / "scan_history.json").exists())

    def test_latest_json_imported_if_not_in_history(self):
        """latest_scan.json wird importiert wenn scan_id nicht in History."""
        self._write_latest({
            "scan_id": "DDD", "created_at": "2026-01-03T10:00:00+00:00",
            "scan_type": "security_only", "report_data": {"y": 99},
        })
        get_latest_scan()  # triggert Migration
        found = get_scan("DDD")
        self.assertIsNotNone(found)
        self.assertEqual(found.report_data["y"], 99)

    def test_latest_json_deleted_after_migration(self):
        """latest_scan.json wird nach dem Import geloescht."""
        self._write_latest({
            "scan_id": "EEE", "created_at": "2026-01-04T10:00:00+00:00",
            "scan_type": "full", "report_data": {},
        })
        get_latest_scan()
        self.assertFalse((self._tmp_dir / "latest_scan.json").exists())

    def test_no_duplicate_if_latest_already_in_history(self):
        """Kein Duplikat wenn scan_id aus latest_scan.json schon in History."""
        entry = {
            "scan_id": "FFF", "created_at": "2026-01-05T10:00:00+00:00",
            "scan_type": "full", "report_data": {},
        }
        self._write_history([entry])
        self._write_latest(entry)
        list_scans()  # Migration
        scans = list_scans()
        fff_count = sum(1 for s in scans if s.scan_id == "FFF")
        self.assertEqual(fff_count, 1)

    def test_migration_does_not_run_twice(self):
        """Migration laeuft nur einmal — nicht bei jedem Aufruf."""
        self._write_history([
            {"scan_id": "GGG", "created_at": "2026-01-06T10:00:00+00:00",
             "scan_type": "full", "report_data": {}},
        ])
        list_scans()  # 1. Aufruf — Migration laeuft
        # Kein JSON mehr vorhanden — 2. Aufruf darf nicht crashen
        list_scans()  # 2. Aufruf — kein Fehler
        scans = list_scans()
        ggg_count = sum(1 for s in scans if s.scan_id == "GGG")
        self.assertEqual(ggg_count, 1)


if __name__ == "__main__":
    unittest.main()
