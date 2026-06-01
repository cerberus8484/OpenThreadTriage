# Changelog

Alle nennenswerten Änderungen an diesem Projekt werden hier dokumentiert.  
Format orientiert sich an [Keep a Changelog](https://keepachangelog.com/).

---

## [0.7.1-dev] — 2026-05-27

### S1 — Scheduled Tasks Security Check (`security_checks.py`)

**Neuer Check:** `check_scheduled_tasks()` — Geplante Aufgaben

- PowerShell `Get-ScheduledTask` liest alle Windows Scheduled Tasks aus
- Normalisierte Felder: `TaskName`, `TaskPath`, `State`, `Author`, `Execute`, `Arguments`
- `_parse_scheduled_tasks()` — verarbeitet PS-JSON; robust gegen `{}` (Single-Task) und `[]` (leer)
- `_is_standard_task()` — Microsoft/Windows-Systempfade (`\Microsoft\`, `\Windows\`) werden nicht bewertet
- `_is_suspicious_task()` — drei Kriterien (OR):
  - `Execute` enthält Benutzer-Pfad (`\AppData\`, `\Temp\`, `\Downloads\`, `\Desktop\`)
  - Nicht-Standard-Task startet `powershell.exe`, `cmd.exe`, `wscript.exe`, `mshta.exe`, `cscript.exe`, `rundll32.exe`, `regsvr32.exe`
  - Nicht-Standard-Task hat keinen `Author`
- Status: `ok` (keine prüfwürdigen Einträge) / `warning` (mindestens 1 prüfwürdiger Task) / `unknown` (PS-Fehler oder kein Windows)
- Kein Malware-Claim — nur prüfwürdige Hinweise
- Als 7. Check in `run_home_security_checks()` integriert
- 12 neue Tests (`TestCheckScheduledTasks`) — 1723 Tests gesamt

**Bewusst ausgelassen in S1:**
- Trigger/Zeitpläne (wann startet der Task) — für Hunt-Regel / Timeline-View vorgesehen (S2)
- Keine Deaktivierung oder Änderung von Tasks — read-only

### S2 — Scheduled Task Hunt Rule (`hunting/scheduled_task_hunt.py`)

**Neue Hunt-Schicht über S1:** prüfwürdige Scheduled Tasks werden als Hunt Findings mit Evidence-Kette sichtbar.

**Neue Datei:** `hunting/scheduled_task_hunt.py`
- `ScheduledTaskHunt(BaseHunt)` — ein Finding pro prüfwürdigem Task
- `rule_id: hunt_suspicious_scheduled_task`
- `severity: warning` / `confidence: medium` / `category: persistence`
- Deduplication per TaskName (case-insensitive)
- Kein Malware-Claim, kein Deaktivieren, kein Trigger

**Erweiterung:** `hunting/artifact_adapters.py`
- `security_results_to_artifacts()` parst `⚠`-Detail-Zeilen aus `scheduled_tasks`-Check
- Format: `⚠ TaskName  |  Execute  [TaskPath]  (reason)` → `CollectedArtifact(artifact_type="scheduled_task")`
- `✓`-Zeilen (ok-Status) und `unknown`-Status werden ignoriert

**Integration:** `hunting/default_engine.py`
- `ScheduledTaskHunt` als 5. Hunt Pack in `build_default_hunt_engine()` registriert

**Tests:** `tests/test_scheduled_task_hunt.py`
- 26 neue Tests — alle 9 Trigger-Fälle, 6 Negativ-Fälle, Evidence-Qualität, Dedup, Forbidden-Words, End-to-End
- 1749 Tests gesamt

**Datenpfad:**
```
check_scheduled_tasks() → security_results_to_artifacts()
  → CollectedArtifact(artifact_type="scheduled_task")
  → ScheduledTaskHunt.hunt()
  → Finding(rule_id="hunt_suspicious_scheduled_task")
  → /findings · /hunt-events · /evidence · /report
```

### N11.1 — User Guide auf 0.7.0 aktualisiert

**Dokumentation `docs/USER_GUIDE.md` + `docs/USER_GUIDE.html`:**
- Web-GUI Übersicht: alle Routen mit URL und Kurzbeschreibung
- Hunt Events Tab 2 (Network Flow Events): vollständige Feldtabelle
- Neue Sektion: **FQDN — Reverse DNS** (PTR-Erklärung, `—` als normales Verhalten)
- Neue Sektion: **GeoIP und ASN — Kontext, kein Beweis**
- Confidence/Severity: Klarstellung — `warning / high` kein Beweis für Kompromittierung
- Evidence & Traceability: konkrete Beweisketten-Tabelle
- Export: Inhalt des Exports klar beschrieben
- Grenzen: Korrektur — Tool kann korrelierte Beweisketten aufbauen und begründeten Verdacht formulieren; kein absoluter forensischer Beweis
- Grenzen: Bytes-Limitation technisch erklärt — OS-API (`GetExtendedTcpTable`) liefert keine Traffic-Zähler, ETW/WFP als einzige Alternative
- Troubleshooting: 5 neue Einträge

### S2-DOC — Scheduled Task Hunt Dokumentation

**Dokumentation aktualisiert:**
- `docs/developer-guide.md` — neuer Abschnitt S2: Datenpfad-Diagramm, rule_id/severity/confidence/category, Evidence-Felder, Deduplication, Test-Struktur (26 Tests)
- `docs/developer-guide.html` — S2-Referenztabelle ergänzt (rule_id, severity, confidence, category, artifact_type)
- `docs/USER_GUIDE.md` — `hunt_suspicious_scheduled_task` in Regel-Übersicht + Evidence-Ketten-Tabelle
- `docs/USER_GUIDE.html` — entsprechende HTML-Ergänzungen

Keine neuen Tests — 1749 Tests gesamt.

### DB-1 — SQLite Scan Store

**Problem:** Scans verschwanden aus dem Scan Store nach dem Speichern.  
Root Cause: Der JSON-basierte Store hatte drei strukturelle Schwachstellen:
1. Nicht-atomares `write_text()` — Absturz mid-write korrumpiert Datei → History verloren
2. In-Memory-Globals + JSON-Sync — nach Server-Neustart ist `_scan_history` leer
3. Silent failures — `try/except` in `_save_to_file()` schluckte alle Fehler inkl. `TypeError` für nicht-serialisierbare Objekte

**Lösung:** `web_scan_store.py` vollständig auf SQLite umgeschrieben:
- `data/scans.db` — einziger persistenter Store, kein In-Memory-State
- ACID-Transaktionen via `@contextmanager _db()` — commit oder rollback, immer `conn.close()`
- WAL-Modus (`PRAGMA journal_mode=WAL`) — parallele Reads während Write möglich
- Double-checked locking in `_ensure_db()` — threadsicher ohne Lock per Operation
- `_MAX_HISTORY = 50` — FIFO-Trim via `DELETE … NOT IN (… ORDER BY created_at DESC LIMIT 50)`
- Migration: `latest_scan.json` + `scan_history.json` werden beim ersten Start importiert, danach gelöscht
- Keine neue Dependency — `sqlite3` ist Python stdlib

**Öffentliche API unverändert:** `save_latest_scan()`, `get_latest_scan()`, `list_scans()`, `get_scan()`, `clear_latest_scan()` — `web_app.py` bleibt unberührt.

**Tests:** `tests/test_web_scan_store.py` komplett neu strukturiert — 34 Tests in 4 Klassen:
- `TestWebScanStore` (11) — öffentliche API
- `TestWebScanStorePersistence` (7) — SQLite-Persistenz, Neustart-Simulation
- `TestWebScanStoreListAndGet` (10) — `list_scans()`, `get_scan()`, `_MAX_HISTORY`-Cap
- `TestWebScanStoreMigration` (6) — JSON-Import, File-Deletion, No-Duplicate, Idempotent

`_TempDbMixin` — Test-Isolation: redirectiert `_DB_FILE` auf temporäre Datei, setzt `_db_initialized = False` zurück.

1767 Tests gesamt (1749 vorher, +18 netto).

### S2-FP — Scheduled Task False Positives reduziert

**Problem:** Live-Scan ergab 2 False Positives:
- `AdobeAcrobatUpdateTask` — Execute in `\Program Files (x86)\Adobe\Acrobat\`
- `NvidiaSelfUpdateTaskS-...` — Execute (mit Anführungszeichen) in `\Program Files\NVIDIA Corporation\`

Beide hatten keinen `Author`-Eintrag — normales Vendor-Verhalten, kein Verdachtsindiz.
Criterion 3 feuerte zu breit.

**Fix in `security_checks.py`:**
- Neue Konstante `_SAFE_EXECUTE_PATHS = ("\\program files\\", "\\program files (x86)\\")`
- Criterion 3 (`not author`) feuert nur noch, wenn der Execute-Pfad **nicht** in `_SAFE_EXECUTE_PATHS` liegt
- `.strip('"')` für `execute_lower` ergänzt — NVIDIA setzt Execute-Pfad in Anführungszeichen
- Criteria 1 (Benutzerpfade: AppData/Temp/Downloads/Desktop) und 2 (Shell-Interpreter) bleiben vollständig unverändert
- Docstring in `_is_suspicious_task()` aktualisiert

**Angepasste Tests:**
- `_no_author_task`-Fixture in `test_security_checks.py`: Execute-Pfad von `C:\Program Files\App\app.exe` auf `C:\SomeApp\bin\app.exe` geändert (Fixture war implizit im False-Positive-Bereich)
- `test_missing_author_creates_finding` in `test_scheduled_task_hunt.py`: Execute auf `C:\SomeApp\vendor\tool.exe` geändert

**3 neue Tests in `test_security_checks.py`:**
- `test_program_files_no_author_is_not_suspicious` — Adobe-Muster, erwartet ok
- `test_program_files_x86_no_author_is_not_suspicious` — NVIDIA-Muster mit Anführungszeichen, erwartet ok
- `test_program_files_with_shell_interpreter_still_warning` — `Program Files\` + `powershell.exe`, erwartet warning (Criterion 2 greift weiterhin)

1770 Tests gesamt (1767 vorher, +3).

### S3 — Structured Evidence for Scheduled Task Hunt

**Problem:** Jedes `hunt_suspicious_scheduled_task`-Finding hatte nur ein kombiniertes Evidence-Objekt — TaskName, Execute-Pfad und Verdachtsgrund in einem Feld zusammengefasst. Kein Analyst konnte auf Anhieb sehen, welcher Teil der Zeile welchem Beleg entspricht.

**Lösung:** `hunting/scheduled_task_hunt.py`
- `_build_evidence(artifact)` ersetzt `_to_evidence()` — gibt `tuple[Evidence, ...]` mit 2–4 strukturierten Objekten zurück:
  - `"Geplante Aufgabe"` → TaskName (immer vorhanden)
  - `"Befehl (Execute)"` → Execute-Pfad (immer vorhanden)
  - `"Verdachtsgrund"` → Reason-String (nur wenn bekannt)
  - `"Task-Pfad"` → Task-Scheduler-Pfad (nur wenn vorhanden)
- `_decode_raw_ref(raw_ref)` — dekodiert JSON-dict aus `raw_ref`; rückwärtskompatibel mit plain-string

**Erweiterung:** `hunting/artifact_adapters.py`
- Scheduled-Tasks-Parser parst nun auch den `(reason)`-Suffix nach `]`
- `raw_ref` ist jetzt `json.dumps({"task_path": ..., "reason": ...})` statt plain-string TaskPath

**Tests:** `tests/test_scheduled_task_hunt.py`
- 6 neue Tests (`TestScheduledTaskHuntStructuredEvidence`) — strukturierte Evidence, Adapter-Propagation, end-to-end
- Tests 16a/16b/16c auf neue Multi-Evidence-API aktualisiert (evidence[0].title → "Geplante Aufgabe")
- 1776 Tests gesamt (1770 vorher, +6)

### H3 — Autorun Registry Hunt (`hunting/autorun_registry_hunt.py`)

**Neue Hunt-Schicht:** prüfwürdige Autostart-Einträge werden als Hunt Findings mit Evidence-Kette sichtbar.

**Neue Datei:** `hunting/autorun_registry_hunt.py`
- `AutorunRegistryHunt(BaseHunt)` — ein Finding pro prüfwürdigem Autostart-Eintrag
- `rule_id: hunt_suspicious_autorun_registry`
- `severity: warning` / `confidence: medium` / `category: persistence`
- Input: `persistence_entry`-Artefakte aus `check_autostart_entries()` via Artifact Adapter
- Deduplication per Entry-Name (case-insensitive)
- Kein Malware-Claim, kein Deaktivieren

**Klassifikationslogik** (`_is_suspicious_autorun()`):
- Shell-Interpreter im Pfad (`powershell`, `wscript`, `cscript`, `mshta`) → prüfwürdig
- Benutzer-/Temp-Pfad (`\AppData\`, `\Temp\`, `\Downloads\`, `\Desktop\`) → prüfwürdig
- Program Files / System32 / Windows (kein Interpreter) → nicht prüfwürdig
- Leerer Pfad → nicht prüfwürdig

**Evidence pro Finding** (2 Objekte):
- `"Autostart-Eintrag"` → Entry-Name (Registry-Key-Name)
- `"Befehl / Pfad"` → Execute-Pfad

**Integration:** `hunting/default_engine.py`
- `AutorunRegistryHunt` als 6. Hunt Pack in `build_default_hunt_engine()` registriert (8 Packs gesamt)

**Smoke-Check bestätigt:**
- 6 unbekannte Autostart-Einträge auf Live-System — alle in `Program Files`/`Program Files (x86)`
- H3 korrekt: 0 Findings (kein Program-Files-Noise)

**Tests:** `tests/test_autorun_registry_hunt.py`
- 26 neue Tests — 8 Trigger-Fälle, 6 Negativ-Fälle, Dedup, Engine-Registrierung, Evidence-Qualität, End-to-End
- 1802 Tests gesamt (1776 vorher, +26)

**Datenpfad:**
```
check_autostart_entries() → security_results_to_artifacts()
  → CollectedArtifact(artifact_type="persistence_entry")
  → AutorunRegistryHunt.hunt()
  → Finding(rule_id="hunt_suspicious_autorun_registry")
  → /findings
```

### SVC-1 — Windows Service Security Check (`security_checks.py`)

**Neuer Check:** `check_windows_services()` — Windows-Dienste (8. Check)

- PowerShell `Get-CimInstance Win32_Service` liest alle Dienste aus
- Normalisierte Felder: `Name`, `DisplayName`, `PathName`, `StartMode`, `State`, `StartName`
- `_parse_windows_services()` — robust gegen `{}` (Single-Dienst) und `[]` (Array), fehlende Felder mit Leerstring aufgefüllt
- `_clean_service_path()` — Anführungszeichen entfernt, lowercase für Vergleiche
- `_is_suspicious_service()` — zwei Kriterien (OR):
  - `PathName` enthält Benutzer-Pfad (`\AppData\`, `\Temp\`, `\Downloads\`, `\Desktop\`)
  - `PathName` enthält Shell-Interpreter (`powershell`, `wscript`, `cscript`, `mshta`, `rundll32`, `regsvr32`)
- `_get_service_reasons()` — Klartext-Gründe für Detail-Zeile
- Detail-Zeilen-Format: `⚠ ServiceName  |  PathName  [StartMode|StartName]  (reason)`
- Status: `ok` / `warning` / `unknown` (PS-Fehler oder nicht-Windows)
- Als 8. Check in `run_home_security_checks()` integriert — vorherige 4 Orchestrator-Tests auf 8 Checks aktualisiert
- Kein Malware-Claim — nur prüfwürdige Hinweise

**Artefakt-Adapter:** `hunting/artifact_adapters.py`
- `windows_service`-Artefakte aus ⚠-Zeilen des `windows_services`-Checks
- `raw_ref = json.dumps({"start_mode": ..., "start_name": ..., "reason": ...})` — vollständige Metadaten
- 9 neue Adapter-Tests

**Tests:** `tests/test_security_checks.py`
- 21 neue Tests (`TestCheckWindowsServices`) — Trigger-Fälle, Negativ-Fälle, Parse-Tests, Qualität, Orchestrator
- 1832 Tests gesamt (1802 vorher, +30 inkl. Adapter)

**Smoke-Check bestätigt:**
- 329 Dienste auf Live-System — alle in Program Files / System32 / Windows
- 0 prüfwürdige BinaryPaths → `ok`-Status, kein false Positive

### H5 — Windows Service Hunt (`hunting/windows_service_hunt.py`)

**Neue Hunt-Schicht:** prüfwürdige Windows-Dienste werden als Hunt Findings mit Evidence-Kette sichtbar.

**Neue Datei:** `hunting/windows_service_hunt.py`
- `WindowsServiceHunt(BaseHunt)` — ein Finding pro prüfwürdigem Dienst
- `rule_id: hunt_suspicious_windows_service`
- `severity: warning` / `confidence: medium` / `category: persistence`
- Input: `windows_service`-Artefakte aus `check_windows_services()` via Artifact Adapter
- Deduplication per Service-Name (case-insensitive)
- Kein Malware-Claim, kein Deaktivieren, keine System-Änderung

**Klassifikationslogik** (`_is_suspicious_path()`):
- Shell-Interpreter im Pfad (`powershell`, `wscript`, `cscript`, `mshta`, `rundll32`, `regsvr32`) → prüfwürdig
- Benutzer-/Temp-Pfad (`\AppData\`, `\Temp\`, `\Downloads\`, `\Desktop\`) → prüfwürdig
- Program Files / System32 / Windows (kein Interpreter) → nicht prüfwürdig
- Leerer Pfad → nicht prüfwürdig

**Evidence pro Finding** (2–5 Objekte):
- `"Windows-Dienst"` → Service-Name (immer vorhanden)
- `"BinaryPath"` → PathName der Executable (immer vorhanden)
- `"Starttyp"` → StartMode aus raw_ref (wenn vorhanden)
- `"Startkonto"` → StartName aus raw_ref (wenn vorhanden)
- `"Verdachtsgrund"` → Reason aus raw_ref (wenn vorhanden)

**Integration:** `hunting/default_engine.py`
- `WindowsServiceHunt` als 7. Hunt Pack in `build_default_hunt_engine()` registriert

**Smoke-Check bestätigt:**
- 329 Dienste auf Live-System, alle in sicheren Pfaden → 0 Findings (kein Noise)
- `windows_services`-Check läuft durch, Status `ok`

**Tests:** `tests/test_windows_service_hunt.py`
- 25 neue Tests — 6 Trigger-Fälle, 5 Negativ-Fälle, Dedup, Evidence-Qualität (8 Tests), End-to-End, Engine-Registrierung
- 1857 Tests gesamt (1832 vorher, +25)

**Datenpfad:**
```
check_windows_services() → security_results_to_artifacts()
  → CollectedArtifact(artifact_type="windows_service")
  → WindowsServiceHunt.hunt()
  → Finding(rule_id="hunt_suspicious_windows_service")
  → /findings
```

### H6 — Unquoted Service Path Hunt (`hunting/unquoted_service_path_hunt.py`)

**Neue Hunt-Schicht:** Windows-Dienste mit Leerzeichen im BinaryPath-Pfadteil ohne Anführungszeichen werden als Hunt Findings sichtbar.

**Neue Datei:** `hunting/unquoted_service_path_hunt.py`
- `UnquotedServicePathHunt(BaseHunt)` — ein Finding pro prüfwürdigem Dienst
- `rule_id: hunt_unquoted_service_path`
- `severity: warning` / `confidence: medium` / `category: persistence`
- Input: `windows_service`-Artefakte aus `check_windows_services()` via Artifact Adapter (wie H5)
- Deduplication per Service-Name (case-insensitive)
- Kein Malware-Claim, kein Deaktivieren, keine System-Änderung
- Komplementär zu H5 — prüft ausschließlich Quoting, nicht Pfad-Klassifikation

**Klassifikationslogik** (`_has_unquoted_space_in_path()`):
- Leerer / Whitespace-Wert → nicht prüfwürdig
- Pfad beginnt mit `"` → korrekt gequotet → nicht prüfwürdig
- Suche erste bekannte Extension (`.exe`, `.dll`, `.sys`, `.bat`, `.cmd`) im Pfad
- Pfadteil = Anfang bis einschließlich Extension — enthält Leerzeichen → prüfwürdig
- Keine erkannte Extension → konservativ, kein Urteil

**Klassifikations-Tabelle:**

| BinaryPath | Prüfwürdig? | Grund |
|------------|-------------|-------|
| `C:\Program Files\Vendor App\svc.exe --run` | ✅ Ja | Leerzeichen im Pfadteil, kein Quote |
| `"C:\Program Files\Vendor App\svc.exe" --run` | ❌ Nein | Korrekt gequotet |
| `C:\Windows\System32\svchost.exe -k netsvcs` | ❌ Nein | Kein Leerzeichen im Pfadteil |
| `C:\Program Files (x86)\Old App\svc.exe` | ✅ Ja | `(x86)` und Name enthalten Leerzeichen |

**Evidence pro Finding** (immer 3, optional 4–5):
- `"Windows-Dienst"` → Service-Name (immer vorhanden)
- `"BinaryPath"` → unquoted Pfad (immer vorhanden)
- `"Verdachtsgrund"` → fester Erklärungstext zum Unquoted-Path-Muster (immer vorhanden)
- `"Starttyp"` → StartMode aus raw_ref (wenn vorhanden)
- `"Startkonto"` → StartName aus raw_ref (wenn vorhanden)

**Integration:** `hunting/default_engine.py`
- `UnquotedServicePathHunt` als 8. Hunt Pack in `build_default_hunt_engine()` registriert
- Import-Reihenfolge via Ruff auto-fix korrigiert

**Smoke-Check bestätigt:**
- Alle 329 Dienste auf Live-System korrekt gequotet oder ohne Pfad-Leerzeichen → 0 Findings
- Kein Crash, kein false Positive
- SVC-1 Status: `ok` — keine `⚠`-Lines → korrekt keine `windows_service`-Artefakte → H6 produziert korrekt 0 Findings

**Tests:** `tests/test_unquoted_service_path_hunt.py`
- 30 neue Tests in 6 Klassen:
  - `TestUnquotedServicePathHuntTriggers` (3) — klassische Unquoted-Path-Muster
  - `TestUnquotedServicePathHuntNoTrigger` (6) — korrekt gequotet, kein Leerzeichen, leer
  - `TestUnquotedServicePathHuntDedup` (2) — Deduplication per Name (case-insensitive)
  - `TestUnquotedServicePathHuntFindingQuality` (7) — rule_id, severity, confidence, category, evidence-Felder, finding_id-Format, Forbidden-Words
  - `TestHasUnquotedSpaceInPath` (9) — Unit Tests für `_has_unquoted_space_in_path()`
  - `TestUnquotedServicePathHuntIntegration` (3) — Engine-Registrierung, End-to-End
- 1887 Tests gesamt (1857 vorher, +30)

**Datenpfad:**
```
check_windows_services() → security_results_to_artifacts()
  → CollectedArtifact(artifact_type="windows_service")
  → UnquotedServicePathHunt.hunt()
  → Finding(rule_id="hunt_unquoted_service_path")
  → /findings
```

### H7 — Service Masquerading Hunt (`hunting/service_masquerading_hunt.py`)

**Neue Hunt-Schicht:** Windows-Dienste, deren ServiceName einen bekannten Windows-Kern-Prozess-Namen imitiert, deren BinaryPath aber nicht unter `C:\Windows\` liegt.

**Neue Datei:** `hunting/service_masquerading_hunt.py`
- `ServiceMasqueradingHunt(BaseHunt)` — ein Finding pro prüfwürdigem Dienst
- `rule_id: hunt_service_masquerading`
- `severity: warning` / `confidence: medium` / `category: defense_evasion`
- Input: `windows_service`-Artefakte aus `check_windows_services()` via Artifact Adapter (wie H5/H6)
- Deduplication per Service-Name (case-insensitive)
- Kein Malware-Claim, kein Deaktivieren, keine System-Änderung
- MITRE ATT&CK T1036.004 — Masquerading: Masquerade Task or Service

**Erkannte Namen** (`_MASQUERADE_NAMES`):
`svchost`, `lsass`, `winlogon`, `csrss`, `wininit`, `services`, `smss`, `spoolsv`, `lsm`, `taskhostw`, `taskhost`

**Klassifikationslogik:**
- `_looks_like_system_name(name)` — exakter Match (case-insensitiv) gegen `_MASQUERADE_NAMES`
  - **Kein Substring-Matching** — `"GamingServices"` ≠ `"services"`, kein false positive
  - **Kein Fuzzing, kein Levenshtein** — nur exakte Treffer
- `_is_system_path(value)` — BinaryPath beginnt mit `C:\Windows\` (nach Quote-Strip)
  - `C:\Windows\Temp\` gilt als System-Pfad (konservativ)

**Klassifikations-Tabelle:**

| ServiceName | BinaryPath | Prüfwürdig? |
|-------------|------------|-------------|
| `svchost` | `C:\Temp\svchost.exe` | ✅ Ja — Name bekannt, Pfad außerhalb Windows |
| `svchost` | `C:\Windows\System32\svchost.exe -k netsvcs` | ❌ Nein — System-Pfad |
| `lsass` | `C:\ProgramData\lsass.exe` | ✅ Ja — Name bekannt, Pfad außerhalb Windows |
| `GamingServices` | `C:\Program Files\...` | ❌ Nein — kein exakter Match |
| `svchost32` | `C:\Temp\svchost32.exe` | ❌ Nein — kein exakter Match |

**Integration:** `hunting/default_engine.py`
- `ServiceMasqueradingHunt` als 9. Hunt Pack in `build_default_hunt_engine()` registriert

**Smoke-Check bestätigt:**
- Alle 329 Dienste auf Live-System: kein Service-Name entspricht exakt einem `_MASQUERADE_NAMES`-Eintrag außerhalb `C:\Windows\`
- `GamingServices` korrekt ignoriert (kein false positive)
- 0 Findings, kein Crash

**Tests:** `tests/test_service_masquerading_hunt.py`
- 46 neue Tests in 7 Klassen:
  - `TestServiceMasqueradingHuntTriggers` (6) — svchost/lsass/csrss/winlogon/spoolsv außerhalb Windows
  - `TestServiceMasqueradingHuntNoTrigger` (8) — System-Pfad, unbekannter Name, GamingServices, falscher Typ
  - `TestServiceMasqueradingHuntDedup` (2) — Deduplication per Name (case-insensitive)
  - `TestServiceMasqueradingHuntFindingQuality` (10) — rule_id, severity, confidence, category, finding_id, Forbidden-Words, Evidence
  - `TestLooksLikeSystemName` (9) — Unit Tests inkl. Substring-Abgrenzung
  - `TestIsSystemPath` (8) — Unit Tests inkl. Quoted-Path, UPPERCASE, Windows/Temp
  - `TestServiceMasqueradingHuntIntegration` (3) — Engine-Registrierung, End-to-End
- 1933 Tests gesamt (1887 vorher, +46)

**Datenpfad:**
```
check_windows_services() → security_results_to_artifacts()
  → CollectedArtifact(artifact_type="windows_service")
  → ServiceMasqueradingHunt.hunt()
  → Finding(rule_id="hunt_service_masquerading")
  → /findings
```

### H8 — Remote Access Tool Hunt (`hunting/remote_access_tool_hunt.py`)

**Neue Hunt-Schicht:** Bekannte Remote-Access-/Remote-Admin-Tools werden in allen relevanten Artefakt-Typen erkannt.

**Neue Datei:** `hunting/remote_access_tool_hunt.py`
- `RemoteAccessToolHunt(BaseHunt)` — ein Finding pro erkanntem Tool
- `rule_id: hunt_remote_access_tool`
- `severity: warning` / `confidence: medium` / `category: remote_access`
- Input: `windows_service`, `persistence_entry`, `scheduled_task`, `process_context` (cross-artifact)
- Deduplication per Tool-Name (case-insensitive) — ein Finding pro Tool, unabhängig vom Artefakt-Typ
- Kein Malware-Claim, kein Deaktivieren, keine System-Änderung — nur Autorisierung prüfen
- Abgrenzung zu `RemoteAccessHunt` (H1): H1 korreliert RDP-Status + Port-Listening; H8 erkennt Tool-Präsenz unabhängig vom Netzwerkstatus
- MITRE ATT&CK T1219 — Remote Access Software

**Erkannte Tools** (`_RAT_TOOLS`, 20 Einträge):
`AnyDesk`, `TeamViewer`, `RustDesk`, `Splashtop`, `Atera`, `ScreenConnect`, `ConnectWise`,
`UltraVNC`, `TightVNC`, `TigerVNC`, `RealVNC`, `MeshCentral`, `Radmin`, `LogMeIn`,
`Bomgar`, `BeyondTrust`, `Parsec`, `Supremo`, `Domotz`, `Tactical RMM`

**Klassifikationslogik** (`_detect_rat_tool(name, value)`):
- Substring-Match (case-insensitiv) gegen alle `_RAT_TOOLS`-Schlüssel
- Durchsucht `name` + `value` des Artefakts kombiniert
- Gibt Display-Name zurück (`"AnyDesk"`) oder `None`

**Fundort-Labels** pro Artefakt-Typ:

| `artifact_type` | Label in Evidence |
|-----------------|-------------------|
| `windows_service` | `Windows-Dienst` |
| `persistence_entry` | `Autostart-Eintrag` |
| `scheduled_task` | `Geplante Aufgabe` |
| `process_context` | `Aktiver Prozess` |

**Integration:** `hunting/default_engine.py`
- `RemoteAccessToolHunt` als 10. Hunt Pack in `build_default_hunt_engine()` registriert

**Smoke-Check bestätigt:**
- Kein bekanntes RAT-Tool auf Live-System installiert → 0 Findings (korrekt)
- Alle 11 anderen Hunt Findings laufen stabil
- Kein Crash, kein false positive

**Tests:** `tests/test_remote_access_tool_hunt.py`
- 40 neue Tests in 6 Klassen:
  - `TestRemoteAccessToolHuntTriggers` (8) — AnyDesk/TeamViewer/RustDesk/VNC in Dienst/Autostart/Task/Prozess
  - `TestRemoteAccessToolHuntNoTrigger` (6) — unbekanntes Tool, irrelevanter Artefakt-Typ, leer
  - `TestRemoteAccessToolHuntDedup` (4) — gleiche Tool in zwei Artefakten = ein Finding, zwei Tools = zwei Findings
  - `TestRemoteAccessToolHuntFindingQuality` (10) — rule_id, severity, confidence, category, finding_id, Forbidden-Words, Evidence, Summary-Text
  - `TestDetectRatTool` (9) — Unit Tests für `_detect_rat_tool()` inkl. Display-Name, case-insensitiv, None
  - `TestRemoteAccessToolHuntIntegration` (3) — Engine-Registrierung, Cross-artifact End-to-End, Clean-System
- 1973 Tests gesamt (1933 vorher, +40)

**Datenpfad:**
```
security_results_to_artifacts() + process_context_to_artifacts()
  → [windows_service | persistence_entry | scheduled_task | process_context]
  → RemoteAccessToolHunt.hunt()  ← _detect_rat_tool(name, value)
  → Finding(rule_id="hunt_remote_access_tool")
  → /findings
```

### H9 — Suspicious Process Path Hunt (`hunting/suspicious_process_path_hunt.py`)

**Neue Hunt-Schicht:** Laufende Prozesse, deren Executable aus einem User-writable oder riskanten Pfad gestartet wurde, werden als Hunt Findings sichtbar.

**Neue Datei:** `hunting/suspicious_process_path_hunt.py`
- `SuspiciousProcessPathHunt(BaseHunt)` — ein Finding pro einzigartigem Executable-Pfad
- `rule_id: hunt_suspicious_process_path`
- `severity: warning` / `confidence: medium` / `category: execution`
- Input: `process_context`-Artefakte aus `process_context_to_artifacts()`
- Pfad-Quelle: `raw_ref` (direkt `exe_path` aus `ProcessContext`) mit Fallback auf `path:` im pipe-separated value
- Deduplication per `exe_path.lower()` — gleicher Prozess mehrfach (mehrere Verbindungen) = ein Finding
- Kein Malware-Claim, kein Prozess-Beenden, keine System-Änderung
- Abgrenzung zu H8: H8 erkennt Tool-Namen, H9 erkennt riskante Pfade — beide können für denselben Prozess feuern

**Riskante Pfade (Trigger):**
- `\AppData\` — Benutzerprofil-Verzeichnis
- `\Temp\` — temporäre Verzeichnisse (inkl. `C:\Windows\Temp\`)
- `\Downloads\` — Downloads-Ordner
- `\Desktop\` — Desktop
- `\Users\Public\` — Public-Verzeichnis

**Sichere Pfade (kein Trigger):**
- `C:\Windows\System32\` / `C:\Windows\SysWOW64\`
- `C:\Program Files\` / `C:\Program Files (x86)\`

**Wichtig:** `C:\Windows\Temp\` ist **nicht** sicher — `\Temp\` wird als riskant erkannt.

**Integration:** `hunting/default_engine.py`
- `SuspiciousProcessPathHunt` als 11. Hunt Pack in `build_default_hunt_engine()` registriert

**Smoke-Check bestätigt:**
- Kein aktiver Prozess aus AppData/Temp/Downloads auf Live-System → 0 Findings (korrekt)
- H8 erkannte TightVNC in `C:\Program Files\TightVNC\` → kein H9-Trigger (Program Files = sicher) — H8/H9 korrekt orthogonal
- 12 Hunt Findings gesamt (11 vorher + TightVNC durch H8 neu erkannt)

**Tests:** `tests/test_suspicious_process_path_hunt.py`
- 45 neue Tests in 7 Klassen:
  - `TestSuspiciousProcessPathHuntTriggers` (6) — AppData, Temp, Downloads, Desktop, Public, Windows/Temp
  - `TestSuspiciousProcessPathHuntNoTrigger` (7) — System32, SysWOW64, Program Files, leer, falscher Typ
  - `TestSuspiciousProcessPathHuntDedup` (3) — gleicher Pfad, case-insensitiv, zwei verschiedene Pfade
  - `TestSuspiciousProcessPathHuntFindingQuality` (9) — rule_id, severity, confidence, category, finding_id, Forbidden-Words, Evidence
  - `TestIsSuspiciousProcessPath` (13) — Unit Tests inkl. C:\Windows\Temp, case-insensitiv, sicher/unsicher
  - `TestExtractExePath` (4) — raw_ref primary, fallback value-parsing, whitespace
  - `TestSuspiciousProcessPathHuntIntegration` (3) — Engine-Registrierung, Mixed-Scenario, H8+H9 orthogonal
- 2018 Tests gesamt (1973 vorher, +45)

**Datenpfad:**
```
enrich_network_processes() → process_context_to_artifacts()
  → CollectedArtifact(artifact_type="process_context", raw_ref=exe_path)
  → SuspiciousProcessPathHunt.hunt()
  → Finding(rule_id="hunt_suspicious_process_path")
  → /findings
```

### H10 — Suspicious Interpreter Hunt (`hunting/suspicious_interpreter_hunt.py`)

**Neue Hunt-Schicht:** Bekannte Script-Interpreter und LOLBins mit verdächtigen Flags oder in auffälligem Kontext werden als Hunt Findings sichtbar.

**Neue Datei:** `hunting/suspicious_interpreter_hunt.py`
- `SuspiciousInterpreterHunt(BaseHunt)` — ein Finding pro einzigartiger Commandline
- `rule_id: hunt_suspicious_interpreter`
- `severity: warning` / `confidence: medium` / `category: execution`
- Input: `process_context`-Artefakte; Commandline-Quelle: `cmd:`-Segment im pipe-value
- Deduplication per Commandline (case-insensitiv) — gleiche Commandline mehrfach = ein Finding
- Kein Malware-Claim, kein Prozess-Beenden, keine System-Änderung
- Abgrenzung zu H9: H9 prüft den Pfad; H10 prüft die Ausführungsart

**Erkannte Muster:**

| Interpreter | Trigger-Bedingung | MITRE |
|-------------|-------------------|-------|
| `powershell.exe` | `-EncodedCommand` / `-Enc` / `-ExecutionPolicy Bypass` / `-WindowStyle Hidden` | T1059.001 |
| `cmd.exe /c` | HTTP-Muster: `http://`, `curl`, `wget`, `iwr`, `Invoke-WebRequest` | T1059.003 |
| `wscript.exe` | Jede Commandline | T1059.005 |
| `cscript.exe` | Jede Commandline | T1059.005 |
| `mshta.exe` | Jede Commandline | T1218.005 |
| `rundll32.exe` | Argument enthält User-Pfad (`\AppData\`, `\Temp\`, ...) | T1218.011 |
| `regsvr32.exe` | Argument enthält `http://` / `https://` (Squiblydoo) | T1218.010 |

**Wichtig — Falsch-Positiv-Kontrolle:**
- `powershell.exe` mit nur `-NoProfile` → **kein** Finding (schwaches Signal allein)
- `cmd.exe /c powershell -c Invoke-WebRequest ...` → cmd-Branch (nicht PS-Branch) — dank `startswith` statt `in`

**Integration:** `hunting/default_engine.py`
- `SuspiciousInterpreterHunt` als 12. Hunt Pack in `build_default_hunt_engine()` registriert

**Smoke-Check bestätigt:**
- Kein verdächtiger Interpreter aktiv auf Live-System → 0 Findings
- H8 TightVNC-Finding weiterhin stabil
- H9/H10 korrekt orthogonal: PowerShell aus AppData → beide feuern

**Tests:** `tests/test_suspicious_interpreter_hunt.py`
- 47 neue Tests in 8 Klassen:
  - `TestSuspiciousInterpreterHuntPowerShell` (7) — -EncodedCommand, -Enc, -Bypass, -Hidden, -NoProfile allein (kein Finding), plain (kein Finding)
  - `TestSuspiciousInterpreterHuntCmdExe` (3) — HTTP, Invoke-WebRequest, dir (kein Finding)
  - `TestSuspiciousInterpreterHuntLOLBins` (6) — wscript, cscript, mshta, rundll32+UserPfad, regsvr32+URL, rundll32+System32 (kein Finding)
  - `TestSuspiciousInterpreterHuntNoTrigger` (4) — leer, falscher Typ, generischer Prozess
  - `TestSuspiciousInterpreterHuntDedup` (3) — gleiche Commandline, verschiedene, case-insensitiv
  - `TestSuspiciousInterpreterHuntFindingQuality` (9) — rule_id, severity, confidence, category, finding_id, Forbidden-Words, Evidence
  - `TestExtractCommandline` (4) — Unit Tests für `_extract_commandline()`
  - `TestDetectSuspiciousInterpreter` (8) — Unit Tests für `_detect_suspicious_interpreter()`
  - `TestSuspiciousInterpreterHuntIntegration` (3) — Engine-Registrierung, Mixed, H9+H10 orthogonal
- 2065 Tests gesamt (2018 vorher, +47)

**Datenpfad:**
```
process_context_to_artifacts()
  → CollectedArtifact(artifact_type="process_context", value=pipe_string)
  → SuspiciousInterpreterHunt.hunt()  ← _extract_commandline() → _detect_suspicious_interpreter()
  → Finding(rule_id="hunt_suspicious_interpreter")
  → /findings
```

### H11 — Network Listener Hunt (`hunting/network_listener_hunt.py`)

**Neue Hunt-Schicht:** Prozesse mit offenem LISTEN-Socket, deren Executable aus einem User-writable Pfad stammt.

**Neue Datei:** `hunting/network_listener_hunt.py`
- `NetworkListenerHunt(BaseHunt)` — ein Finding pro (proc_exe, local_addr)
- `rule_id: hunt_network_listener_suspicious_path`
- `severity: warning` / `confidence: medium` / `category: command_and_control`
- Input: `connection_listen`-Artefakte aus `network_results_to_artifacts()`
- Pfad-Quelle: `raw_ref` (proc_exe direkt aus network_results)
- Dedup per `(proc_exe.lower(), local_addr)` — gleicher Prozess auf gleichem Port = ein Finding
- Kein Malware-Claim, kein Prozess-Beenden, keine System-Änderung

**Scope-Entscheidung:** Direkt auf vorhandenen `connection_listen`-Artefakten — **kein NET-1 nötig.** Die vorhandenen Netzwerk-Artefakte enthalten alle benötigten Felder (`raw_ref=proc_exe`, `value=LISTEN addr`).

**Trigger / Kein Trigger:**

| proc_exe | Trigger? |
|----------|----------|
| `C:\Users\Bob\AppData\Roaming\backdoor.exe` | ✅ Ja |
| `C:\Windows\Temp\dropper.exe` | ✅ Ja (`\Temp\` ist kein sicherer Pfad) |
| `C:\Windows\System32\svchost.exe` | ❌ Nein — Sicherer Prefix |
| `C:\Program Files\RealVNC\vncserver.exe` | ❌ Nein — Sicherer Prefix |

**Abgrenzung:**
- H9 (`SuspiciousProcessPathHunt`): erkennt user-path Prozesse **generell**
- H11 (`NetworkListenerHunt`): erkennt user-path Prozesse **mit LISTEN-Socket** (C2-Indikator)
- H1 (`RemoteAccessHunt`): korreliert RDP-Status + bekannte RAT-Ports
- Backdoor aus AppData mit LISTEN → H9 + H11 feuern (orthogonal, andere Evidence-Perspektive)

**MITRE ATT&CK:** T1571 (Non-Standard Port), T1095 (Non-Application Layer Protocol)

**Integration:** `hunting/default_engine.py` — `NetworkListenerHunt` als 13. Hunt Pack

**Smoke-Check bestätigt:** Kein user-path Listener aktiv → 0 Findings; H8-TightVNC weiterhin stabil

**Tests:** `tests/test_network_listener_hunt.py` — 37 neue Tests in 7 Klassen:
- Triggers (5), NoTrigger (7), Dedup (3), FindingQuality (9), ExtractLocalAddr (4), IsSuspiciousListenerPath (6), Integration (3)
- 2102 Tests gesamt (2065 vorher, +37)

**Datenpfad:**
```
run_network_analysis() → network_results_to_artifacts()
  → CollectedArtifact(artifact_type="connection_listen", raw_ref=proc_exe)
  → NetworkListenerHunt.hunt()
  → Finding(rule_id="hunt_network_listener_suspicious_path")
  → /findings
```

### C1 — Correlation Engine v1 (`hunting/correlation_engine.py`)

**Neue Architektur-Schicht:** Correlation Engine läuft nach der Hunt Engine und erzeugt Compound Findings aus orthogonalen Einzel-Signalen.

**Architektur-Unterschied:**
```
HuntEngine:        CollectedArtifact[] → Finding[]        (Phase 1)
CorrelationEngine: Finding[]           → Compound Finding[] (Phase 2)
```

**`ProcessTrifectaCorrelation` (C1.1):**
- Erkennt wenn H9 + H10 und/oder H11 für denselben Prozessnamen feuern
- Matching: `Evidence(title="Prozessname")` aus allen drei Hunt-Packs
- Dedup per Prozessname (case-insensitiv) — ein Compound Finding pro Prozess

**Severity-Eskalation:**

| Signale | Severity | Confidence |
|---------|----------|------------|
| 2 von 3 (H9+H10 oder H9+H11 oder H10+H11) | `warning` | `high` |
| 3 von 3 (H9+H10+H11 — Process Trifecta) | `critical` | `high` |

**Integration:** `run_default_hunts_safe()` ruft `correlate_findings_safe(findings)` nach N10 auf (crash-sicher, lazy import).

**Smoke-Check bestätigt:** 0 Compound Findings auf clean System (H9/H10/H11 feuern nicht → kein Trifecta möglich — korrekt).

**Tests:** `tests/test_correlation_engine.py` — 27 neue Tests in 5 Klassen:
- `TestProcessTrifectaCorrelationTriggers` (5) — H9+H10, H9+H11, H10+H11, alle 3, case-insensitiv
- `TestProcessTrifectaCorrelationNoTrigger` (6) — einzelnes Signal, verschiedene Prozesse, unbekannte rules
- `TestProcessTrifectaSeverityEscalation` (2) — 2/3 = warning/high, 3/3 = critical/high
- `TestProcessTrifectaDedup` (2) — gleicher Prozess mehrfach, zwei Prozesse
- `TestProcessTrifectaFindingQuality` (7) — rule_id, finding_id C-PTS-XXX, Evidence, Forbidden-Words
- `TestCorrelationEngine` (5) — Engine, correlate_findings_safe, crash-safe, leer
- 2129 Tests gesamt (2102 vorher, +27)

**Datenpfad:**
```
HuntEngine.run() → findings[]
  → correlate_findings_safe(findings)
  → ProcessTrifectaCorrelation.correlate()
  → Finding(rule_id="correlation_process_trifecta", severity="critical")
  → /findings
```

---

## [0.7.0] — 2026-05-27 — Release: GeoIP Fallback + FQDN für Network Flows

> Alle `[0.7.0-dev]`-Einträge unterhalb gehören zu diesem Release.

---

## Upcoming

| Feature | Beschreibung |
|---------|-------------|
| Office CPE Mapping | `Microsoft Office LTSC 2024` → NVD-CPE-Name — 0 CVEs wird aktuell nicht erkannt |
| WMI Software Collector | Win32_Product + Win32_QuickFixEngineering — mehr Pakete als nur Registry |
| ETW/WFP Bytes per Flow | Echte per-Connection Bytes statt `None` — erfordert ETW oder WFP Driver |
| User Guide HTML Update | HTML-Version auf N11+-Stand bringen, wenn neue Features kommen |

---

## [0.7.0-dev] — 2026-05-27 — Release Hardening: GeoIP Fallback + FQDN für Network Flows

### GeoIP Fallback in Hunt Events Page (`web_app.py`)

**Problem:** Wenn der GeoIP-API-Call bei `ip-api.com` zum Scan-Zeitpunkt scheitert
(Rate-Limit, kurze API-Downtime, Proxy), werden Land/Organisation/ASN im Finding-Events-
Detail-Panel als `—` angezeigt — auch wenn ein späterer Lookup Daten liefern würde.

**Fix:** `hunt_events_page()` führt nach dem Laden der Finding Events einen **GeoIP-Fallback**
durch: Für jede Destination IP ohne gespeicherte GeoIP-Daten wird `lookup_geoip()` aufgerufen.
Diese Funktion schlägt intern nach: Memory-Cache → Datei-Cache (24h TTL) → API-Call.
Der API-Call entfällt wenn das Ergebnis bereits gecacht ist.

**Verhaltensregeln (unveraendert):**
- Private IPs werden nicht aufgeloest (`_is_public_ip()` Guard in `lookup_geoip()`)
- "Unknown"-Ergebnisse werden gecacht (Memory-Cache only, kein Datei-Cache)
- GeoIP ist Enrichment — kein Sicherheitsbeweis, kein False-Positive-Risiko
- Fallback ist crash-sicher: Exception → stilles `pass`

### FQDN-Auflösung für Network Flow Events (`network_flow.py`)

**Problem:** `destination_fqdn` in `NetworkFlowHuntEvent` (Network Flow Events Tab, N3) war
immer `""` — `network_results_to_flows()` führte keinen Reverse-DNS-Lookup durch.
Finding Events hatten bereits FQDN via `_resolve_fqdn()` in `hunt_events.py`.

**Fix:** `network_flow.py` hat jetzt `_resolve_fqdn_for_flow(ip)` mit `@lru_cache(maxsize=512)`.
`network_results_to_flows()` löst für jede öffentliche Destination IP den FQDN auf und
übergibt ihn an `network_result_to_flow(destination_fqdn=...)`.

**Eigenschaften:**
- Nur öffentliche IPs werden aufgelöst (`_is_private()` Guard)
- Private / Loopback / LISTEN-Sockets → `destination_fqdn = None`
- Gleiche IP in mehreren Flows → Resolver wird nur einmal aufgerufen (lru_cache)
- DNS-Fehler (`herror`, `gaierror`, `OSError`) → `destination_fqdn = None`, kein Absturz
- Leerer PTR-String → `None` (kein leerer String in den Daten)
- `flows_to_dicts()` serialisiert `None` als `""` (JSON-kompatibel)

**Warum separate Funktionen in `network_flow.py` statt Import aus `hunting/hunt_events.py`:**
`network_flow.py` ist ein Low-Level-Modul — Abhängigkeit von `hunting/` wäre falsche
Richtung im Dependency-Graph. Die Funktion ist trivial (10 Zeilen) — akzeptable Duplikation
für saubere Architektur (SRP, keine zirkuläre Abhängigkeit).

### Tests

**1711 Tests — 100% grün** (+12 neue Tests: `TestFqdnResolution` in `test_network_flow.py`)

| Test | Was |
|------|-----|
| `test_public_ip_sets_destination_fqdn` | Öffentliche IP mit PTR → fqdn gesetzt |
| `test_private_ip_has_no_fqdn` | Private IP → kein Resolver-Aufruf, None |
| `test_loopback_has_no_fqdn` | 127.0.0.1 → None |
| `test_empty_remote_ip_no_fqdn` | LISTEN-Socket → kein Aufruf |
| `test_link_local_has_no_fqdn` | 169.254.x.x → None |
| `test_resolver_herror_gives_none` | Kein PTR → None, kein Absturz |
| `test_resolver_gaierror_gives_none` | Netzwerkfehler → None, kein Absturz |
| `test_resolver_empty_host_gives_none` | Leerer String → None |
| `test_same_ip_resolver_called_once` | 3x gleiche IP → 1 DNS-Aufruf (lru_cache) |
| `test_different_ips_each_resolved_separately` | 2 verschiedene IPs → 2 Aufrufe |
| `test_flows_to_dicts_preserves_fqdn_string` | Serialisierung korrekt |
| `test_flows_to_dicts_none_fqdn_becomes_empty_string` | None → "" in JSON |

---

## [0.7.0-dev] — 2026-05-27 — N11: User Guide Markdown + HTML

### N11 — User Guide (`docs/USER_GUIDE.md` + `docs/USER_GUIDE.html`)

**Vollständige Neufassung** des User Guides — von Stand 2026-05-25 auf N1–N10.

**Abschnitte (13):**
1. Was ist dieses Tool? (Pipeline-Übersicht, Threat Hunting Definition)
2. Was das Tool NICHT tut (explizite Grenzen, kein Malware-Claim)
3. Schnellstart (Web-GUI + CLI)
4. Dashboard verstehen (Attention Score Formel, Stats-Karten, Leerzustand)
5. Triage Run (Scan-Profile, 7 Scan-Schritte, Netzwerkanalyse-Consent)
6. Findings verstehen (Severity, Confidence, Category, Rule ID mit N8/N10 Beispielen)
7. Evidence & Traceability (Pipeline, Evidence-Typen, Evidence-Seite)
8. CVE Review (confirmed/likely/needs_review, Software Updater, False Positives)
9. Hunt Events SOC Viewer (3 Tabs: Finding Events, Network Flow Events, Process Events, N9/N10 Erklärung)
10. Scan Store & Export (Persistenz, JSON/CSV Export)
11. Datenschutz (Privacy by Design, 9 Datenpunkte, GeoIP, Private IPs)
12. Grenzen des Tools (was es kann / nicht kann, explizite Verneinung von Malware-Claims)
13. Troubleshooting (10 häufige Probleme + Lösungen)

**HTML-Design:**
- Dark SOC Theme (bg-primary #080c14, accent-cyan #00d4ff, accent-green #00ff88)
- Linke Sidebar mit ScrollSpy-Navigation und Ankerlinks
- Vollständig offline lesbar — kein CDN, keine externen Ressourcen
- Responsive (Mobile: Sidebar oben statt links)
- Severity/Confidence Badges, Callout-Cards (info/warn/danger/ok), Pipeline-Diagramme, Score-Formel

### Tests

**1699 Tests — 100% grün** (keine neuen Tests für Dokumentation)

---

## [0.7.0-dev] — 2026-05-27 — N10: Started User-Path Process With Network Activity Hunt

### N10 — Process Network Activity Hunt (`hunting/process_network_activity_hunt.py`)

- `hunt_started_user_path_process_with_network(process_network_links)` — korreliert N8 + N9
- Trigger: Process-Network-Link (N9) **und** Prozess-Pfad ist Benutzer-/Temp-Pfad (N8-Logik)
- Finding: `severity=warning · confidence=high · category=process_network_activity`
- `rule_id=hunt_started_user_path_process_with_network`
- Stärker als N8 alleine (medium) — beide Signale bestätigen sich gegenseitig
- Dedup: gleiche `(pid, exe, destination_ip, destination_port)` → nur ein Finding
- Evidence-Kette (bis zu 3 Belege):
  1. `process_snapshot_diff / started_during_scan` — Prozessstart mit Pfad
  2. `network_flow / linked_network_activity` — Zieladresse + Direction
  3. `geoip / geoip_asn` — optional, wenn GeoIP/ASN aus N2 vorhanden
- Allowlist: identisch mit N8 (`_is_user_path()` aus `process_diff_hunt.py` — DRY)
- Kein Malware-Claim, kein Critical: *"Dies ist ein Triage-Hinweis, kein Malware-Beweis"*
- Crash-sicher: defekte Links, None-Felder, None-Destination → kein Absturz, `[]`

### Architektur-Änderungen

- `hunting/default_engine.py`: neuer Parameter `process_network_links: list | None = None`
  - N10-Block nach N8-Block: `if process_network_links: ...`
  - Kein Einfluss auf bestehende Hunt Packs — läuft parallel
- `web_app.py` — `_run_full_job()` umstrukturiert:
  - `network_flows` + `process_network_links` werden **vor** `run_default_hunts_safe()` berechnet
  - N10 bekommt `process_network_links` als Input — keine Doppelberechnung
  - `report_data` schreibt bereits berechnete Werte direkt

### Signal-Stärken-Hierarchie

| Regel | Signal | Confidence |
|-------|--------|------------|
| N8 `hunt_started_user_path_process` | Prozessstart aus Benutzerpfad | medium |
| **N10 `hunt_started_user_path_process_with_network`** | **Prozessstart + Netzwerkaktivität** | **high** |

### Tests

**1699 Tests — 100% grün** (+67 Tests für N10)

---

## [0.7.0-dev] — 2026-05-26 — N1–N9: NetworkFlow + Process Snapshot + Hunt Events + User-Path Hunt + Process-Network Link

### N9 — Process-Network Link (`process_network_linker.py`)

- `link_started_processes_to_network_flows(process_snapshot_diff, network_flows)` → `list[dict]`
- Matching-Strategie: PID-Match bevorzugt, Prozessname-Match als Fallback
- Kein Substring-Match — nur exakte Übereinstimmungen
- Nur `started`-Prozesse werden verknüpft (terminated wird ignoriert)
- Ein Prozess kann mehrere Links haben (mehrere Verbindungen)
- Keine neue Hunt-Regel, kein Alarm — nur Kontext/Evidence-Anreicherung
- Output pro Link: `{ process, flow, match_reason: "pid"|"process_name", linked_at }`
- Integration in `_run_full_job()`: `report_data["process_network_links"]` gespeichert
- Hunt Events Process Detail Panel: Network Context Tab zeigt verknüpfte Flows
  - Mit Link: Destination IP:Port, Direction, Status, Protocol, GeoIP, ASN, Match Reason
  - Ohne Link: "Keine Netzwerkaktivität für diesen gestarteten Prozess"
- Finding/NF Events: Links-Section automatisch ausgeblendet

### N8-Fix — Allowlist-Erweiterung (Live-Validierung)

- `AppData\Local\Packages\` als legitimer MSIX/Windows-Store-App-Pfad in Allowlist aufgenommen
- Live-Validierung: N8 bleibt ruhig bei Brave/TrustedInstaller/TiWorker (alle aus System-/Program-Files-Pfaden)
- N8 feuert korrekt für Software auf Desktop (`C:\Users\<name>\Desktop\...`)

### Tests

**1632 Tests — 100% grün**

---

## [0.7.0-dev] — 2026-05-26 — N1–N8: NetworkFlow + Process Snapshot + Hunt Events + User-Path Hunt

### N8 — Started User-Path Process Hunt (`hunting/process_diff_hunt.py`)

- `hunt_started_user_path_processes(started)` — prüft gestartete Prozesse auf user-writable Pfade
- Trigger: Prozess aus `AppData`, `Temp`/`Tmp`, `Downloads`, `C:\Users\<name>\...`
- Finding: `severity=warning · confidence=medium · category=process_activity`
- `rule_id=hunt_started_user_path_process`
- Summary sachlich, kein Malware-Claim: *"Triage-Hinweis, kein Malware-Beweis"*
- Allowlist (konservativ, kein False-Positive-Risiko):
  - `AppData\Local\Microsoft\WindowsApps` (Store Apps)
  - `AppData\Local\Microsoft\OneDrive`
  - `AppData\Local\Google\Chrome`
  - `AppData\Local\Microsoft\Edge`
  - `AppData\Local\Programs` (typische Installer-Ziele)
- Integration in `run_default_hunts_safe()` via `process_snapshot_diff=proc_diff` Parameter
- `_run_full_job()` berechnet Diff vor dem Hunt → Hunt nutzt frische Daten
- Keine Netzwerk-Verknüpfung in N8 (kommt in N9)
- Crash-sicher: defekte Einträge, None-Felder, fehlende exe/cmdline → kein Absturz

### Tests

**1593 Tests — 100% grün**

---

## [0.7.0-dev] — 2026-05-26 — NetworkFlow N1–N7 + Process Snapshot + Hunt Events Export

### N3 — NetworkFlow → HuntEvent Adapter (`network_flow_events.py`)

- `NetworkFlowHuntEvent` frozen dataclass — normalisierte Flow-Beobachtung als SOC Event
- `network_flows_to_hunt_events(network_flows)` — Batch-Adapter, crash-sicher pro Eintrag
- Event-Typen: `external_connection_seen`, `listening_port_seen`, `local_connection_seen`, `unknown_connection_seen`
- Risk → Severity Mapping: HIGH=warning, alles andere=info
- Titel-Generierung: `process → dest:port` / `process lauscht auf Port:X` / `process → dest (LAN)`
- Kein Enrichment, kein Risk-Score — reine Normalisierung

### N4 — Hunt Events NetworkFlow Tab (`/hunt-events`)

- Zweiter Tab **Network Flow Events** neben Finding Events
- Stats-Karten (8 Karten, 4×2 Grid): Finding Events, NF Events, External Connections, Listening Ports, GeoIP Enriched, Process Started, Process Terminated, Unchanged
- NF-Karten: Direction-Badge (OUTBOUND/LISTEN/LOCAL), Severity, Process, Destination, GeoIP
- Filter: Search, Direction, Event Type, Risk
- Detail Panel adaptiv: Default-Tab Network Context, Source Interface, `Nicht verfügbar im psutil Snapshot-Modus` für Bytes
- FP-Button für NF Events ausgeblendet (nicht rule_id-basiert)
- Auto-Switch zu NF Tab wenn keine Finding Events vorhanden

### N5 — Hunt Events Export (`/hunt-events/export.json`, `/hunt-events/export.csv`)

- `hunt_events_export.py` — reines Normalisierungsmodul, kein Enrichment
- `build_export_rows(flow_events, nf_events, scan_id, scan_type, scan_created_at)` → `list[dict]`
- `rows_to_json(rows)` — None → null in JSON
- `rows_to_csv(rows)` — None → "" in CSV, UTF-8, LF
- `ALL_COLS` — Union aller Spalten (Finding + NF, 29 Felder)
- Content-Disposition mit `scan_id[:8]` im Dateinamen
- 404 ohne Scan (JSON error, kein Traceback)
- Export-Buttons in Topbar (nur sichtbar wenn Scan vorhanden)

### N6 — Process Snapshot Diff (`process_snapshot.py`)

- `ProcessSnapshotEntry` frozen dataclass: pid, name, exe, cmdline, username, parent_pid, created_at + sha256/signed/signer=None (N7+)
- `ProcessSnapshotDiff` frozen dataclass: started, terminated, unchanged
- `collect_process_snapshot()` — psutil.process_iter, crash-sicher (AccessDenied/NoSuchProcess pro Prozess ignoriert)
- `diff_process_snapshots(before, after)` — Matching via `(PID, created_at)`, schützt vor PID-Recycling
- Integration in `_run_full_job()`: Snapshot vor Scan → Snapshot nach Scan → Diff in `report_data["process_snapshot_diff"]`
- `_apply_process_snapshot_diff(report_data, before_snapshot)` — crash-sicher, JSON-serialisierbar
- `unchanged_count` nur als Integer gespeichert (nicht als Liste — Scan Store bleibt kompakt)

### N7 — Process Events Tab auf Hunt Events Page

- Dritter Tab **Process Events** auf `/hunt-events`
- Zeigt `report_data["process_snapshot_diff"].started` und `.terminated` als Karten
- Event-Type-Badges: `STARTED` (grün) / `TERMINATED` (rot)
- Empty States: "Process Snapshot Diff nicht verfügbar" (kein Full Scan) + "Keine Prozessänderungen beobachtet" (leerer Diff)
- Detail Panel für Process Events:
  - Default-Tab: Process Context
  - SHA256/Signed/Signer: **"Nicht gesammelt in N6"** (kursiv, ehrlich)
  - Network Context: Hinweis-Banner "Keine direkte NetworkFlow-Verknüpfung in N7"
  - Evidence: `process_snapshot_diff` als Quelle
- FP-Button ausgeblendet (Process Events sind nicht rule_id-basiert)
- Auto-Switch zu Process Tab wenn keine Finding/NF Events vorhanden

> **Architekturprinzip N3–N7:** Events bewerten nicht — sie normalisieren nur. Kein Risk-Score, kein Malware-Claim. Process Events sind Triage-Hinweise, keine Malware-Beweise.

### Tests

**1542 Tests — 100% grün**

---

## [0.7.0-dev] — 2026-05-26 — N1+N2 NetworkFlow + GeoIP + EventLog Hunt + G11 Scan Progress

### N1 — NetworkFlow Datenmodell (`network_flow.py`)

- `NetworkFlow` frozen dataclass mit vollständigem Kontext: Source/Destination IP/Port/MAC/Interface, Direction, Status, Process, GeoIP
- `bytes_sent/bytes_received = None` — psutil liefert keine per-Connection-Bytes (ehrliche Dokumentation, ETW/WFP geplant)
- `collection_method = "psutil"` — explizite Datenquelle
- `network_result_to_flow()` — Adapter von raw network_results zu NetworkFlow
- `network_results_to_flows()` — Batch-Konvertierung (crash-sicher)
- `flows_to_dicts()` — JSON-Serialisierung für Scan-Persistenz
- `report_data["network_flows"]` — persistiert im Scan Store

### N2 — GeoIP/ASN Enrichment (`collectors/geoip.py`)

- `GeoIPResult` frozen dataclass: country, country_code, city, org, asn
- `lookup_geoip(ip)` — zweistufiger Cache: In-Memory (Session) + Datei `data/geoip_cache.json` (TTL 24h)
- **Privacy by Design:** Kein API-Call für private/loopback/APIPA-IPs
- Backend: ip-api.com (kostenlos, 45 req/min, kein API-Key)
- `enrich_network_results()` — dedupliziert IPs vor Lookup → min. API-Calls
- Hunt Events Network Context: 🌍 GeoIP/ASN-Sektion (Land, Stadt, Org, ASN)
- Full Scan: GeoIP-Enrichment nach Network Analysis, gecacht in `data/geoip_cache.json`

### H6 — EventLog Hunt (17 Regeln)

- `collectors/eventlog/windows_eventlog.py` — Get-WinEvent PowerShell, 17 Event-IDs
- `_parse_structured_fields()` — strukturierte Felder aus Event Messages (regex, list-of-tuples gegen Duplikate)
- `hunting/eventlog_hunt.py` — 17 Regeln mit noise-limiting (max 3-10 pro Regel)
- `_extract_eventlog_context()` — Payload + strukturierte Felder in NetworkFlowEvent
- EventLog Payload-Block (`📋 Event Payload`) im Process Context Tab

### G11 — Scan Progress UX

- `scan_job_store.py` — ScanJob (pending/running/completed/failed), Step-Tracking
- `POST /scan/start/security-only` + `POST /scan/start/full` — Background-Threads
- `GET /scan/status/<id>` — JSON-Polling, `GET /scan/progress/<id>` — Standalone-Seite
- `triage_run.html` — Inline Progress in Stepper Step 4 (kein Page-Wechsel), Polling alle 1s
- `_scan_lock` — verhindert parallele Scans (Race Condition Fix bei Doppelklick)

### False Positive Store

- `false_positive_store.py` — FP-Markierungen per `rule_id`, `data/false_positives.json`
- `POST /api/false-positive` + `DELETE /api/false-positive/<rule_id>` + `GET /api/false-positive`
- Hunt Events: 🚩 FP-Button im Detail-Panel, Karten-Markierung, scan-übergreifende Persistenz

### Scan Persistenz Fix

- `web_scan_store.save_latest_scan()` — lädt History aus Datei vor dem Speichern (verhindert Verlust nach Server-Neustart)
- `report_data["collected_artifacts"]` — EventLog + Process-Artefakte gespeichert
- `report_data["network_flows"]` — NetworkFlow-Dicts gespeichert
- Scan Store `artifacts_count` — zeigt echte Artefakt-Anzahl

### Tests

**1379 Tests — 100% grün** *(Stand zum Zeitpunkt dieser Basis; aktueller Stand: 1542 Tests)*

---

## [0.6.0-dev] — 2026-05-26 — Hunt Events SOC View + Auto-Enrichment

Architektursprung: Hunt Findings werden jetzt als vollständige Netzwerk-Flow-Events
mit Source/Destination/Prozess/Transfer-Kontext dargestellt — SOC Event Viewer statt Findings-Liste.

### Datenpipeline

```
Hunt Finding
    → Evidence (process + network)
    → Auto-Enrichment (Artifact-Pool Matching)
    → NetworkFlowEvent (Source, Destination, Process, Transfer)
    → Reverse-DNS (FQDN) + ARP-Tabelle (MAC) + psutil I/O Bytes
    → SOC Event Viewer (GUI)
```

### Hinzugefügt

#### G9 — Hunt Events Page (`/hunt-events`)

- **SOC Event Viewer** — links die Event-Liste, rechts der Detail-Panel
- **4 Tabs pro Event:** Übersicht, Process Context, Network Context, Evidence
- **Stats-Karten:** Hunt Events, Remote Access, Process Context, High Confidence, Evidence
- **Echtzeit-Filter:** Suche, Category, Severity, Confidence
- **Split-Layout:** 5:6 Ratio (Events:Detail), responsive Grid

#### G10 — Network Snapshot Collector

- **`collectors/network/snapshot.py`** — lokaler Netzwerk-Snapshot Collector
  - Interfaces, DNS-Konfiguration, Routen, aktive Verbindungen, LISTEN-Ports, ARP-Tabelle
- **`hunting/hunt_events.py`** — HuntEvent-Datenmodell
  - `HuntEvent` — typisierte Beobachtung (connection_seen, listening_port_seen, etc.)
  - `NetworkFlowEvent` — vollständiger Flow mit Source/Destination/Process/Transfer-Kontext

#### G11 — Hunt Events SOC View mit vollem Kontext

- **Arrow-Format Parser** — parst `ESTABLISHED 192.168.1.102:53910 -> 34.245.252.231:443`
  korrekt aus Process-Evidence (connection-Feld)
- **Proc + Net Merge** — Process-Evidence und Network-Evidence werden zusammengeführt;
  fehlende Felder werden gegenseitig ergänzt (Fallback-Kette)
- **Auto-Enrichment** — Findings ohne `process_context`-Evidence werden automatisch
  mit dem passenden Artifact aus dem Scan-Pool angereichert
  - Prozessname-Matching über Evidence-Titel und raw_ref
  - Funktioniert generisch für alle Hunt Packs
- **Reverse-DNS** — `socket.gethostbyaddr()` für Destination-FQDN (gecacht via `lru_cache`)
- **ARP-Tabelle** — `arp -a` einmal gelesen, IP→MAC Mapping für Destination-MAC
- **Process I/O Bytes** — `psutil.Process(pid).io_counters()` für Bytes Sent/Received
  - Menschenlesbare Formatierung: 1.33 GB, 9.6 MB, 512.0 KB, 370 B
  - Hinweis: Prozess-Level I/O, nicht per-Flow
- **`destination_mac`** — neues Feld in `NetworkFlowEvent`
- **Network Context Tab** — Source (Host, MAC, IP, Port) + Destination (IP, Port, FQDN, MAC, State, Protocol, Direction) + Transfer (Bytes Sent/Recv)

#### Neue Web-Routen

| Route | Beschreibung |
|-------|-------------|
| `GET /hunt-events` | Hunt Events SOC View — Event-Timeline mit Detail-Panel |
| `GET /hunt-packs` | Hunt Packs Übersicht — registrierte Packs, Regeln, Status |
| `GET /scan-store` | Scan-Store — gespeicherte Scans, Verlauf |

### Qualität
- **1195 Tests** (war 1054), alle grün
- Ruff clean
- Arrow-Format-Parser gegen echte psutil-Daten validiert
- Auto-Enrichment gegen alle Hunt Packs getestet (RemoteAccess, CveNetwork, UnsignedProcess)

---

## [0.5.0-dev] — 2026-05-25 — Web-GUI MVP + Findings Engine

Zwei Meilensteine in einem Release:
- **Web-GUI MVP**: Flask-Dashboard, Scan-Routen, Consent, Report-Viewer, Launcher-Integration
- **Triage Findings Engine**: 6 SOC-Korrelationsregeln, vollständige Beweiskette, 594 Tests

---

### Web-GUI (Commits 10–18)

#### Commits 10–11: Flask-App + Report-Viewer
- Flask Web-App mit `/health`, `/`, `/report`, `POST /scan/security-only`
- Dashboard mit zwei Scan-Modi (Security-Only, Full Scan)
- Report-Viewer mit Testdaten via `render_report_html()`

#### Commit 12: POST /scan/full
- Vollständiger Triage-Scan über Web: Software-Inventar, CVE, Netzwerk, Sicherheitschecks, Findings
- Read-only — kein Patching über Web-GUI

#### Commit 13: Consent + Dashboard UI
- Checkbox-Consent vor Netzwerkanalyse (Privacy by Design)
- Button bleibt deaktiviert bis Consent erteilt

#### Commit 17: Launcher-Integration
- `triage_launcher.py` Menüpunkt `[7] Web-GUI starten`
- Startet `web_app.py` als Subprocess, öffnet Browser automatisch nach 1.5s
- Sauberes Ctrl+C-Handling (terminate → wait → kill)

#### Commit 18: Dashboard-Navigation + Report Back-Link
- `render_report_html(show_back_link=False)` — neuer optionaler Parameter
- Web-Routen rendern mit `show_back_link=True` → `← Zurück zum Dashboard`
- Dashboard-Karten: klare Eigenschaften (lokal, kein Upload, kein Patch, Dauer)
- Fehlerseiten bekommen ebenfalls Zurück-Link

**Web-GUI-Grundsätze:**
- Kein Patching über Web-GUI (read-only)
- Kein automatischer Upload
- Netzwerkanalyse nur mit explizitem Consent
- CLI bleibt unverändert und unabhängig

---

## [0.4.0-dev] — 2026-05-25 — Triage Findings Engine

Architekturmeilenstein: Das Tool korreliert jetzt Scan-Daten zu nachvollziehbaren Findings.  
Kern-Philosophie: **Raw Data → Korrelation → Finding mit Beweiskette → Empfehlung**

### Hinzugefügt

#### Commit 8: Report-Datenmodell (Web-GUI-Vorbereitung)
- **`get_report_data()`** — neue Funktion in `triage.py`
  - Strukturiert alle Scan-Ergebnisse in ein Dictionary für Template-Rendering
  - Parameter: `sys_info`, `packages`, `cve_results`, `network_results`, `security_results`, `findings`, `patchable_names`
  - Gibt Dictionary mit allen Report-Daten + `summary` (Zählungen) zurück
  - Trennt `actionable_cves` (confirmed/likely) von `review_only_cves`
  - **Keine UI-Änderung, keine Templates, keine Flask-Abhängigkeit**
  - Architektur-Vorbereitung für späteren HTML-Template-Renderer (Commit 9) und Web-GUI (Commit 10)
- **10 neue Unit-Tests** in `test_triage.py` für `get_report_data()`
  - Validiert alle erforderlichen Felder
  - Testet Findings-Integration, CVE-Zählung, Security-Checks
  - Testet Separation von actionable/review_only CVEs
- **`generate_html_report()` bleibt unverändert** — CLI-Kompatibilität 100%

### Hinzugefügt

#### Triage Findings Engine (`findings.py`)
- **`Evidence`** — frozen Dataclass: `source`, `check_id`, `title`, `value`, `raw_ref`  
  Jeder Beleg verweist auf eine konkrete Datenquelle (security_check / network / cve)
- **`Finding`** — frozen Dataclass: `finding_id`, `rule_id`, `severity`, `confidence`,  
  `category`, `title`, `summary`, `evidence` (Tuple), `recommendation`
- **`build_findings(security_checks, network_results, cve_results)`** — öffentliche API
- **`build_findings_safe()`** in `triage.py` — try/except Wrapper, Scan crasht nie

#### Regel `remote_access_stacking`
- Trigger: RDP aktiv **UND** bekanntes Remote-Tool im Autostart (TeamViewer, TightVNC, AnyDesk, VNC, …)
- Severity: `warning` — Konfigurationshinweis, kein Angriffsnachweis
- Confidence: `medium` | Category: `remote_access`

#### Regel `av_protection_gap`
- Trigger: Virenschutz `critical` **UND** Windows Update `critical`
- Beide Signale müssen kritisch sein — `warning` allein reicht nicht
- Severity: `critical` — Grundschutz-Ausfall | Category: `baseline_security`
- Confidence: `medium`

#### Triage-Findings-Sektion im HTML-Report
- Neue Sektion zwischen PC-Sicherheitschecks und Software-Inventar
- Severity-Badge (warning/critical/info) + Finding-Titel + Confidence-Label
- Empfehlung pro Finding
- Aufklappbare Evidence-Tabelle mit Check-ID, Bezeichnung und Wert
- Regel-ID sichtbar (Rückverfolgbarkeit)
- Keine Sektion wenn keine Findings → kein leerer Block

#### Regel `unpatched_software_network_active`
- Trigger: CVE-Status `confirmed` oder `likely` (CVSS ≥ 7.0) **UND** betroffene Software aktiv im Netzwerk
- Severity: `critical` (confirmed + CVSS ≥ 9.0) oder `warning` | Confidence: `high`/`medium`
- Category: `vulnerability_exposure`
- Dreistufiges Prozess-Paket-Matching: Alias-Tabelle → normalisierter Name → Installationspfad

#### Commit 14 — Regel `unknown_autostart_communicating` (H2)

- Trigger: Autostart-Check enthält unbekannten Eintrag (⚠) **UND** passender Netzwerkprozess aktiv
- Severity: `warning` | Confidence: `medium` | Category: `persistence_network`
- Matching-Stufen (kein Substring-Match):
  1. Normalisierter Namensvergleich (Autostart-Name vs. Prozessname, Mindestlänge 4)
  2. Exe-Dateiname aus Autostart-Pfad vs. Prozessname (VNC-Fall: `tvncontrol` → `tvnserver.exe`)
  3. Vollständiger Pfadvergleich (case-insensitive)
- Hilfsfunktionen: `_extract_exe_from_path()`, `_parse_unknown_autostart_entries()`, `_process_matches_autostart()`
- Evidence: Autostart-Beleg (Name + Exe-Pfad) + Netzwerk-Beleg (Prozessname + Status + Remote)
- **Kein Malware-Claim** — "unbekannt" bedeutet "prüfen", nicht "bösartig"
- 19 neue Tests in `TestRuleUnknownAutostartCommunicating`

### Qualität
#### Commit 15 — Regel `browser_extension_spread` (H3)

- Trigger: Gleiche Browser-Erweiterung (normalisierter Name) in mindestens 2 Browsern installiert
- Severity: `warning` | Confidence: `medium` | Category: `browser_risk`
- Matching: case-insensitiver Namensvergleich — kein ID-Matching über Browser-Grenzen
  (Firefox- und Chromium-Extension-IDs unterscheiden sich strukturell)
- Parser `_parse_browser_extension_lines()`: Regex parst `"{browser}: {name}  [{id}]"`-Format
  korrekt für Chromium-IDs, Firefox-GUIDs, Namen mit Klammern, `__MSG_*`-Platzhalter
- Evidence: ein Eintrag pro betroffenem Browser mit Browser-Name, Extension-Name, ID
- **Kein Malware-Claim** — browser-übergreifend bedeutet "prüfen", nicht "schädlich"
- Live-Validierung: Regex gegen echte `security_checks.py`-Ausgabe bestätigt
- 20 neue Tests in `TestRuleBrowserExtensionSpread`

### Qualität
- **560 Tests** (war 540), alle grün
- Ruff clean (E, F, W, I, B)
- Test-first für alle Commits und Integrationspunkte

#### Commit 16 — Regel `remote_access_listening` (H4)

- Trigger: Remote-Access-Prozess (TightVNC, AnyDesk, TeamViewer, RustDesk, …) mit LISTEN-Socket
  auf Nicht-Loopback-Adresse
- Severity: `warning` | Confidence: `high` | Category: `remote_access`
- Loopback-Filter: 127.x.x.x, ::1, leer → ignoriert (nur lokal erreichbar)
- ESTABLISHED-Verbindungen werden ignoriert — nur offene Ports sind relevant
- Dedup: ein Finding pro normalisiertem Prozessnamen (mehrere Ports → ein Finding)
- Matching: Keyword-Tabelle gegen normalisierten Prozessnamen UND Exe-Pfad
  (Pfad-Match greift auch wenn Prozessname generisch ist)
- **Kein Malware-Claim, keine "öffentlich erreichbar"-Aussage** — konservative Formulierung
- Live-Validierung: Loopback-Filter und Tool-Matching gegen reale Adressen bestätigt
- 24 neue Tests in `TestRuleRemoteAccessListening`

### Qualität
- **584 Tests** (war 560), alle grün
- Ruff clean (E, F, W, I, B)
- Test-first, Live-Validierung nach jedem neuen Regel-Commit

#### Commit 19 — Regel `user_path_network_process` (H5)

- Trigger: Unbekannter Prozess aus `AppData\` oder `Downloads\` mit ESTABLISHED-Verbindung
  zu einer externen (nicht-privaten) IP-Adresse
- Severity: `warning` | Confidence: `medium` | Category: `process_network`
- Pfad-Filter: `\appdata\` und `\downloads\` (case-insensitive) — Program Files / System32 → ignoriert
- IP-Filter: private Ranges (10.x, 192.168.x, 172.x) und Loopback → ignoriert
  Konsistent mit `analyze_connection()` in `triage.py`
- Allowlist: 18 bekannte legitime AppData-Apps (Discord, Chrome, Spotify, OneDrive, Steam, …)
- Dedup: ein Finding pro normalisiertem Prozessnamen
- **Kein Malware-Claim** — "nicht als bekannte Anwendung erkannt" ≠ "schädlich"
- Live-Validierung: Pfad-, IP- und Allowlist-Check alle korrekt
- 27 neue Tests in `TestRuleUserPathNetworkProcess`

#### GUI-MVP-Validierung (Commit 19 Session)
- 16 automatisierte Route-Checks bestätigt: `/health`, `/`, `/report`,
  `POST /scan/security-only`, `POST /scan/full` (mit/ohne Consent)
- Full Scan lief real durch: 220 Pakete, 99 Verbindungen — kein Crash
- Back-Link `← Zurück zum Dashboard` in allen Web-Reports bestätigt

### Qualität
- **621 Tests** (war 584), alle grün
- Ruff clean (E, F, W, I, B)
- Test-first, Live-Validierung nach jedem neuen Regel-Commit

#### Commit 19b — H5 Allowlist-Nachschärfung
- `claude.exe` (Claude Desktop, Windows Store) zur H5-Allowlist ergänzt
- Echter Full Scan hatte 1 False Positive aufgedeckt — sofort behoben

#### Commit 20 — H6: `browser_extension_spread` Allowlist (Quality-Fix)

Echter Full Scan zeigte 6 H3-Findings, darunter bekannte Security-Extensions.

- Neue Konstante `_TRUSTED_BROWSER_EXTENSION_NAMES` (frozenset, kuratiert)
- Neue Hilfsfunktion `_is_trusted_browser_extension(name)` — Substring-Match auf lowercase
- **Keine generischen Keywords** wie `security`, `guard`, `protect` — absichtlich konservativ,
  um Namens-Spoofing durch Angreifer zu verhindern
- Allowlist-Einträge: VT4Browsers, Malwarebytes Browser Guard
- Nielsen und unbekannte Extensions weiterhin gemeldet (nicht allowgelistet)

Live-Validierung nach H6:
- **Vorher:** 6 browser_extension_spread-Findings
- **Nachher:** 4 Findings — VT4Browsers und Malwarebytes Browser Guard entfernt
- Nielsen Extension bleibt sichtbar ✅ | unbekannte Extension-IDs bleiben sichtbar ✅

5 neue Tests in `TestBrowserExtensionSpreadAllowlist`:
- verhaltenszentriert (nicht produktzentriert)

### Qualität
- **627 Tests** (war 584), alle grün
- Ruff clean (E, F, W, I, B)
- Test-first, Live-Validierung + Noise-Prüfung nach jedem Commit

### Behoben
- **`remote_access_stacking` war im echten Scan blind** — Regel suchte nach
  Check-ID `"rdp_smb"`, aber `security_checks.py` liefert `"smb_rdp"`.
  Unit-Tests waren grün (Testdaten und Regel konsistent falsch), Report war leer.
  Gefunden durch Live-Validierungsdurchlauf. Behoben in `findings.py`,
  `test_findings.py`, `test_triage.py`. (Commit `ba40988`)

---

## Hunt Engine (H1–H4, Commits 22–25)

H1–H4 bauen eine eigenständige Threat-Hunting-Architektur parallel zur Findings Engine.
Kein Refactor, kein Ersatz — neuer Datenpfad für Hypothesen-basiertes Hunting.

```
security_results + network_results + cve_results
      ↓ artifact_adapters
CollectedArtifact[]
      ↓ HuntEngine.run_artifacts()
Finding[]   (aus allen registrierten Hunt Packs)
```

#### Commit 22 — H1: Hunt Engine Skeleton

- **`CollectedArtifact`** — frozen Dataclass: `source`, `artifact_type`, `name`, `value`, `raw_ref`, `timestamp`
- **`BaseCollector`** — ABC mit abstraktem `collect() -> list[CollectedArtifact]`
- **`BaseHunt`** — ABC mit abstraktem `hunt(artifacts) -> list[Finding]`
- Neue Verzeichnisstruktur: `collectors/`, `hunting/`
- 10 Tests in `test_hunt_skeleton.py`

#### Commit 23 — H2: Artifact Adapters

- **`security_results_to_artifacts()`** — ein Artefakt pro Security-Check-Ergebnis;
  bei `status=warning` im Autostart-Check zusätzlich je ein `persistence_entry`-Artefakt
  pro ⚠-Detailzeile (Name + Pfad aus Autostart-Ausgabe)
- **`network_results_to_artifacts()`** — ein Artefakt pro Verbindung,
  `artifact_type="connection_{listen|established}"`
- **`cve_results_to_artifacts()`** — ein Artefakt pro CVE (nicht pro Paket)
- 23 Tests in `test_artifact_adapters.py`

#### Commit 24 — H3: RemoteAccessHunt

Erstes echtes Hunt Pack: erkennt Remote-Zugriffs-Muster aus CollectedArtifact-Daten.

**Hypothese 1: `hunt_remote_access_stacking`**
- Trigger: RDP aktiv (smb_rdp-Artefakt, `"rdp"` + `"aktiv"` im Value)
  **UND** bekanntes Remote-Tool als `persistence_entry`-Artefakt
- Severity: `warning` | Confidence: `medium` | Category: `remote_access`
- Keyword-Tabelle: teamviewer, tightvnc, anydesk, vnc, ultravnc, rustdesk, logmein, radmin, …

**Hypothese 2: `hunt_remote_access_listening`**
- Trigger: `connection_listen`-Artefakt mit Remote-Tool-Keyword
  auf Nicht-Loopback-Adresse (127.x / ::1 / localhost ausgeschlossen)
- Severity: `warning` | Confidence: `high` | Category: `remote_access`
- Dedup: ein Finding pro normalisiertem Tool-Namen

Live-Validierung: Echte Findings auf dem Entwicklungssystem bestätigt.
29 Tests in `test_remote_access_hunt.py`

#### Commit 25 — H4: HuntEngine Orchestrator

- **`HuntEngine`** — zentraler Einstiegspunkt für alle Hunt Packs
- **`run_artifacts(artifacts)`** — führt alle registrierten Hunts aus;
  crashende Hunts werden isoliert (Exception geloggt, nicht nach außen geworfen)
- **`run(security, network, cve)`** — normalisiert Scan-Ergebnisse über Adapter
  zu CollectedArtifact-Liste und delegiert an `run_artifacts()`
- Hunt Packs sind vollständig eigenständig — kein shared state, kein Refactor
- 18 Tests in `test_hunt_engine_orchestrator.py`

#### Commit 27 — H5: Default Hunt Engine Factory + Safe Runner

Zentraler Konfigurationspunkt für die Hunt Engine — kein Plugin-System, kein Registry-Muster.

- **`build_default_hunt_engine() -> HuntEngine`** — erzeugt die Standard-Engine
  mit allen produktiven Hunt Packs. Aktuell registriert: `RemoteAccessHunt`.
  Neue Hunt Packs werden hier als eine Zeile eingetragen — `HuntEngine` und `triage.py`
  bleiben unverändert.
- **`run_default_hunts_safe(security, network, cve) -> list[Finding]`** — crash-sicherer
  Einstiegspunkt: baut Default-Engine, ruft `engine.run()`, isoliert alle Exceptions.
  Gibt `[]` zurück statt eine Exception zu werfen. Fehler in Hunts brechen Triage/GUI nie ab.
- Noch nicht in `triage.py` integriert — bewusst als eigenständige Brücke gehalten
- Jeder Aufruf von `build_default_hunt_engine()` liefert eine neue Engine-Instanz (kein shared state)
- 14 Tests: Factory-Verhalten, Findings bei echten Inputs, Fehlerbehandlung via Patch

### Qualität (Hunt Engine H1–H5)
- **748 Tests** (war 627), alle grün
- Ruff clean (E, F, W, I, B)
- Test-first für alle Hunt-Engine-Commits
- Live-Validierung nach H3 bestätigt: RemoteAccessHunt erzeugt echte Findings

#### Commit 29 — Hunt Engine Findings im Web-Report sichtbar

Hunt Engine ist jetzt für den Analysten sichtbar — als eigene Sektion, bewusst getrennt
von den bestehenden Triage Findings.

- **`get_report_data()`**: neuer optionaler Parameter `hunt_findings: list | None = None`
  — im Rückgabe-Dict als `"hunt_findings"` und `"hunt_findings_total"` in `summary`
- **`report.html`**: neue Sektion `🎯 Threat Hunting Findings` mit "Hunt Engine"-Badge
  — erscheint nur wenn Hunt Findings vorhanden (keine leere Sektion)
  — Darstellung identisch zu Triage Findings: Severity/Confidence/Category, Evidence einklappbar
- **`web_app.py`**: Full Scan ruft `run_default_hunts_safe()` als Schritt 7
  — `hunt_findings` wird an `get_report_data()` übergeben
- **CLI und `generate_html_report()` unverändert** — Hunt Engine ist Web-GUI-only bis auf Weiteres

Report-Struktur nach Commit 29:
```
🔍 Triage Findings          ← bestehende Findings Engine (findings.py)
🎯 Threat Hunting Findings  ← neue Hunt Engine (nur wenn vorhanden)
⚠️  CVE Handlungsbedarf
🔍 CVE Zur Prüfung
PC-Sicherheitschecks
Netzwerk
```

Warum zwei getrennte Sektionen:
- Triage Findings = regelbasierte Korrelation (deterministische Auslöser)
- Threat Hunting Findings = hypothesenbasiertes Hunting (kann mehr/weniger sein)
- Mischung würde die Herkunft eines Findings verdecken — Rückverfolgbarkeit geht verloren

10 neue Tests: `get_report_data` mit hunt_findings, Render-Sektion (zeigt/versteckt),
Full-Scan-Aufruf via Mock. **758 Tests gesamt.**

### Qualität (Hunt Engine H1–H5 + C)
- **758 Tests** (war 627), alle grün
- Ruff clean (E, F, W, I, B)

#### Commit 31 — H6: SuspiciousCveNetworkHunt

Zweites Hunt Pack: erkennt CVE-betroffene Software mit aktiver Netzwerkkommunikation.

- **Regel `hunt_cve_network_exposure`** — artifact-basiert, parallel zu `unpatched_software_network_active` aus findings.py
- **Trigger:** CVE-Artefakt (`confirmed`/`likely`, CVSS ≥ 7.0) + passendes Netzwerk-Artefakt (ESTABLISHED oder LISTEN)
- **Severity/Confidence:** immer `warning`, nie `critical`
  - `confirmed` → `high`
  - `likely` → `medium`
  - `needs_review`, `filtered`, CVSS < 7.0 → ignoriert
- **Matching:**
  - Alias-Tabelle: Microsoft Edge→msedge, Google Chrome→chrome, Firefox, Discord, nvcontainer
  - Exaktes Token-Matching (min. 4 Zeichen) — kein Substring-Match
  - Dedup: ein Finding pro Paket+Prozess-Kombination (auch bei mehreren CVEs)
- **Evidence:** CVE-Artefakt (source=cve) + Netzwerk-Artefakt (source=network) mit `raw_ref`
- Registriert in `build_default_hunt_engine()` — erscheint automatisch im Web-Report
  unter "Threat Hunting Findings", CLI unverändert
- 26 neue Tests in `test_cve_network_hunt.py` + 1 in `test_default_hunt_engine.py`

### Qualität (Hunt Engine H1–H6 + C)
- **785 Tests** (war 627), alle grün
- Ruff clean (E, F, W, I, B)

### Geplant (folgende Commits)
- Live-Validierung: Web Full Scan prüfen, H6 Findings validieren
- GUI v2.0: Dashboard-Redesign (Sidebar, Stats-Karten, SOC-Workflow-Panel)

---

## Web-GUI Phase 2 — G3–G8 (932 Tests)

Vollständige SOC-Dashboard-Erweiterung: Scan-Persistenz, Report-Einbettung, Findings-Seite,
CVE Review, Evidence-Seite, Software Updater und Settings.

### G3a — Scan-Persistenz (`web_scan_store.py`)

- **`ScanResult`** — frozen Dataclass: `scan_id`, `created_at`, `scan_type`, `report_data`
- **`save_latest_scan()`** — schreibt RAM + `data/latest_scan.json`
- **`get_latest_scan()`** — liest RAM, fällt auf JSON-Datei zurück (Server-Neustart-Schutz)
- **`_DataclassEncoder`** — serialisiert Dataclass + Tupel für JSON
- Scans überleben Server-Neustarts; Datei in `.gitignore` (kein PII-Upload)
- 16 neue Tests in `test_web_scan_store.py`

### G3b — Report in App-Shell (`embedded=True`)

- **`render_report_html(embedded=True)`** — gibt nur Body-Content zurück, kein `<html><head>`
- **`app_report.html`** — App-Shell mit Sidebar + Topbar + eingebettetem Report-Content
- CSS aus `/static/style.css` geladen; `.sec-check--ok/warning/critical/unknown` per Klasse

### G4 — Dashboard datengetrieben

- Dashboard liest aus `get_latest_scan()` — keine Fake-Daten
- System-Info-Bar: Hostname, OS, Arch, Scan-Typ, Timestamp, Scan-ID
- 5 Stats-Karten aus echten Scan-Daten

### Score Engine (`score.py`)

- **`calculate_triage_attention_score(summary, findings, hunt_findings) → int`** (0–100)
- Transparente Formel: Critical×25 (max 50) + Warning×10 (max 30) + CVEs×8 (max 20) + Hunt×8 (max 16)
- Kein "System Risk Score" — nur lokale Orientierung
- 15 Tests in `test_score.py`

### G5 — Findings-Seite (`/findings`)

- SOC-Dashboard: Stats-Row, Severity-Distribution (Donut), Engine-Breakdown
- Filter: Suche (Ctrl+F), Severity, Engine, Kategorie
- Aufklappbare Evidence-Tabellen pro Finding
- Triage- und Hunt-Engine-Findings getrennt sichtbar

### G6 — CVE Review (`/cve-review`)

- CVSS-Verteilung als Donut-Chart (CSS conic-gradient)
- Match-Confidence-Bars (confirmed/likely/needs_review)
- Top Affected Products als Balkendiagramm
- `needs_review` immer gedämpft — kein Alarm-Styling
- Regression: `score=None` aus NVD wird sicher als 0 behandelt (`(score or 0)`)

### G7 — Evidence-Seite (`/evidence`)

- Alle Evidence-Objekte aus Findings (Triage + Hunt) als durchsuchbare Tabelle
- Slide-in Detail-Panel rechts (JS) mit vollständiger Beweiskette
- Stats-Karten: Total, Security Checks, Netzwerk, CVE Matches, Hunt Findings
- Source-Breakdown als Balkendiagramm
- Filter: Quelle, Engine, Freitextsuche
- `_collect_evidence_items()` — Helper in `web_app.py`

### G8 — Software Updater + Settings (`/updates`, `/settings`, `config.py`)

#### Software Updater (`/updates`)
- Pakete mit actionable CVEs sortiert nach CVSS-Score (kritischste zuerst)
- winget-Befehl pro Paket mit Copy-Button (JS Clipboard API)
- Aufklappbare CVE-Liste mit NVD-Links
- Read-only Banner: kein Install ohne CLI-Bestätigung
- `_build_update_packages()` — Helper in `web_app.py`

#### Settings (`/settings`)
- NVD API-Key (gespeichert in `data/config.json`)
- Max Pakete, Netzwerk-Consent-Default
- Cache-Info (Dateizahl, Größe) + Cache leeren (POST `/settings/clear-cache`)
- Upload opt-in + Upload API-Key
- Erfolgs-Toast nach Speichern / Cache leeren

#### `config.py` — Settings-Persistenz
- `load_config()` / `save_config()` mit sicheren Defaults
- `get_cache_info()` / `clear_cache()` für Cache-Verwaltung
- `data/config.json` in `.gitignore` (kein API-Key im Repo)

### Qualität (G3–G8)
- **932 Tests** (war 884), alle grün — 48 neue Tests
- Ruff clean
- Regression-Test für `score=None` TypeError (live CVE-Scan-Bug)
- Sidebar vollständig aktiv — kein "bald"-Placeholder mehr

---

## Process Deep Context (P1, Commit 32)

Architektursprung: Netzwerkverbindungen werden jetzt mit vollständigem Prozesskontext angereichert.
Das Tool weiß nicht mehr nur *welche* Verbindung existiert, sondern *wer* sie macht,
*woher* die Datei kommt, *ob* sie signiert ist und *wer* sie gestartet hat.

### Kern-Prinzip

```
Netzwerkverbindung (psutil)
      ↓ enrich_network_processes()
ProcessContext (SHA256, Signatur, Parent, CmdLine, Pfad-Klassifikation)
      ↓ process_context_to_artifacts()
CollectedArtifact[process_context]
      ↓ HuntEngine.run(extra_artifacts=...)
UnsignedProcessNetworkHunt → Finding[]
```

### Hinzugefügt

#### `collectors/process_enrichment.py` — ProcessContext Collector

- **`ProcessContext`** — frozen Dataclass mit 14 Feldern:
  `pid`, `name`, `exe_path`, `sha256`, `is_signed`, `signer`,
  `command_line`, `parent_pid`, `parent_name`, `parent_exe_path`,
  `user`, `start_time`, `is_system_path`, `is_user_path`, `connection_info`
- **`enrich_network_processes(connections)`** — reichert Netzwerkverbindungen an:
  - SHA-256 Hash der Exe-Datei (lokal berechnet, kein Upload)
  - Authenticode-Signaturstatus via PowerShell `Get-AuthenticodeSignature`
  - Parent-Prozess (PID + Name + Pfad)
  - Vollständige Kommandozeile
  - Startzeitpunkt (ISO 8601)
  - Pfad-Klassifikation: System (Program Files, Windows) vs. User (AppData, Downloads, Temp)
- **Crash-safe**: Jeder einzelne `psutil`/`subprocess`-Aufruf ist in `try/except` —
  fehlende Rechte, beendete Prozesse oder gesperrte Dateien ergeben Leerstring, nie Exception
- **Dedup**: Ein ProcessContext pro PID (auch bei mehreren Verbindungen desselben Prozesses)
- Alle Daten lokal, read-only, kein Netzwerkzugriff, kein Upload

#### `hunting/process_context_adapter.py` — Artifact Adapter

- **`process_context_to_artifacts(contexts)`** — wandelt ProcessContext in CollectedArtifact um
- Erzeugt zwei Artefakt-Typen:
  - `process_context` — vollständiger Kontext pro Prozess
  - `unsigned_network_process` — zusätzliches Signal für unsignierte Prozesse
- Value-Format: pipe-separiert (`pid:X | signed:X | signer:X | parent:X | cmd:X | ...`)
  für deterministisches Parsing durch Hunt Packs

#### `HuntEngine.run(extra_artifacts=...)` — Engine-Erweiterung

- Neuer optionaler Parameter `extra_artifacts: list[CollectedArtifact] | None`
- Erweitert den Artifact-Flow ohne bestehende Adapter zu ersetzen
- Bestehende Hunts sehen weiterhin ihre gewohnten Artefakte + zusätzlich Process Context

#### `_enrich_process_context_safe()` in `default_engine.py`

- Crash-sicherer Wrapper: Fehler im Enrichment gibt `[]` zurück
- Hunt Engine läuft ohne Process Context weiter wenn Enrichment fehlschlägt
- Fehler im Enrichment dürfen Triage/GUI nie abbrechen

#### Hunt Pack: `UnsignedProcessNetworkHunt` — 3 Regeln

| Regel | Finding-ID | Trigger | Severity/Confidence |
|-------|-----------|---------|--------------------|
| `hunt_unsigned_outbound` | H-UPO-xxx | Unsignierter Prozess + ESTABLISHED extern + nicht in Allowlist | warning / medium |
| `hunt_suspicious_parent` | H-SPP-xxx | Netzwerkprozess gestartet von cmd.exe, powershell.exe, wscript.exe, mshta.exe, cscript.exe, rundll32.exe, regsvr32.exe, pwsh.exe | warning / medium |
| `hunt_temp_path_process` | H-TPP-xxx | Exe aus \temp\, \tmp\ oder \downloads\ + ESTABLISHED extern | warning / medium |

- **Allowlist** (H-UPO): python, node, java, git, steam, electron, etc.
  Reduziert Noise, ist aber keine Vertrauensgarantie — Allowlist-Prozesse
  erscheinen weiterhin in der Evidence, nur nicht als eigenständiges Finding
- **Kein Malware-Claim** — "pruefenswert" / "manuell prüfen" ist die stärkste Formulierung
- **Dedup**: Ein Finding pro normalisiertem Prozessnamen pro Regel

### Privacy / Consent

- Prozesskontext wird lokal erhoben — keine externen API-Aufrufe
- SHA-256 wird lokal berechnet — kein Upload, kein VirusTotal-Check
- Kein aktiver Netzwerkscan, kein LAN-Scan, kein Banner-Grabbing
- Läuft nur wenn Netzwerkanalyse-Consent erteilt wurde (bestehender Consent-Gate)

### Qualität

- **1054 Tests** (war 932), alle grün
- 122 neue Tests:
  - `test_process_enrichment.py` — ProcessContext, Hash, Signatur, Pfad, Enrichment
  - `test_process_context_adapter.py` — Adapter, Artefakt-Typen, Value-Format
  - `test_unsigned_process_hunt.py` — 77 Tests für 3 Regeln (Parsing, IP-Erkennung, Dedup, Allowlist)
- Alle `psutil`-/`subprocess`-Aufrufe gemockt — Tests laufen ohne Windows
- Ruff clean (E, F, W, I, B)

---

## [0.3.0] — 2026-05-24 — Milestone: CVE Confidence Engine

Qualitätssprung: vom CVE-Scanner zur bewertenden Triage-Engine.  
Kern-Philosophie: **CVE-Kandidat → geprüft → bewertet → eingeordnet**.

### Hinzugefügt

#### CVE-Confidence-Engine (`classify_cve_match`)
- **5-Gate-Bewertungssystem** pro CVE-Treffer:
  1. CPE-Typ-Filter (nur `a`=Application, kein OS/Firmware)
  2. Produkt-Ratio-Regel — Vendor-Wort-Subtraktion + `unmatched < matched`
  3. Platform-Filter (android/ios/ipad → filtered)
  4. Versions-Range-Check (confirmed / filtered)
  5. Alters-Threshold inklusiv: `age >= 8 Jahre + kein Range → needs_review`
- **`CveMatchAssessment`** — frozen Dataclass mit `status`, `confidence`, `reasons`
- **Status-Hierarchie:** `confirmed → likely → needs_review → filtered`
- **Reason-Codes** auf Deutsch im Report: `old_cve`, `no_version_range`, `platform_mismatch`, etc.

#### Report-Struktur
- **Split in zwei Sektionen:**
  - 🟠 *Handlungsbedarf* — confirmed/likely CVEs (zählen für Ampel)
  - 🔍 *Zur Prüfung* — needs_review CVEs (sichtbar, kein Alarm, standardmäßig offen)
- **Ampel** nutzt `confirmed_max_score` statt `max_score` — needs_review-CVEs beeinflussen Farbe nicht
- **`--security-only`** zeigt kein falsches "CLEAN"-Banner mehr
- **Technische Tabelle** in zwei Abschnitte geteilt (Handlungsbedarf / Zur Prüfung)
- **Analyst-Detail-Panel** pro CVE-Zeile (aufklappbar):
  - Veröffentlichungsjahr
  - CVSS-Vektoren: Angriffsvektor, Komplexität, Rechte, User Interaction
  - Impact (Vertraulichkeit / Integrität / Verfügbarkeit)
  - Match-Status + Grund auf Deutsch

#### Netzwerkanalyse (TCPView-Stil)
- LISTEN-Verbindungen zusätzlich zu ESTABLISHED
- PID, vollständiger Prozess-Pfad (`proc_exe`), Nutzer-Account (`proc_user`)
- Lokale Adresse:Port explizit in Tabelle
- ASN, Organisation, Stadt aus GeoIP
- Status-Badge (grün ESTABLISHED / gelb LISTEN)
- Aufklappbares Detail-Panel pro Verbindung
- Flag wenn Prozess auf 0.0.0.0 lauscht

#### Cache-Versionierung
- `_CLASSIFIER_VERSION = 4` — Einträge mit falscher Version werden automatisch verworfen
- Cache speichert `_configurations` (Roh-NVD) für zukünftige In-Memory-Reklassifizierung
- Cache speichert CVSS-Vektorfelder für Analyst-Panel ohne NVD-Requery

#### Konsolenausgabe
- `print_summary()` — crash-sicher bei `score=None` (UNKNOWN CVEs)
- Top 5 nutzt `confirmed_max_score` — needs_review erscheinen nicht mehr als CRITICAL
- "Zur Prüfung: N Pakete" als eigene Zeile

### Behoben (False Positives)
| Paket | CVE | Ursache | Fix |
|-------|-----|---------|-----|
| Copilot (Desktop-App) | CVE-2024-38206, CVE-2024-43610 | `copilot_studio` = Cloud-Service | Ratio-Regel: matched=unmatched=1 → rejected |
| Microsoft Edge | CVE-2015-xxxx | 11 Jahre alt, kein Range | `age >= 8` → needs_review |
| FFmpeg 8.1.1 | CVE-2005-4048 | 21 Jahre alt | needs_review |
| OneDrive | CVE-2018-0592/0593 | 8 Jahre alt, kein Range | `age >= 8` (inklusiv) → needs_review |
| Android Studio | BLU-Firmware-CVEs | CPE-Typ `o` (OS/Firmware) | Gate 1: nur Typ `a` |
| NVIDIA Container | nvidia_container_toolkit | Linux-Runtime ≠ Windows-App | Ratio: toolkit unmatched → filtered |
| OneDrive (Android) | Android-CVEs | CPE target_sw=android | Platform-Filter |
| GitHub Desktop | CVE-2024-9348 (Docker) | Keine CPE-Konfiguration | needs_review |

### Qualität
- **310 Tests** (war 222), alle grün
- Ruff clean (E, F, W, I, B)
- Test-first für alle False-Positive-Fixes

---

## [0.2.0] — 2026-05-24 — Milestone: Local Security Checks v1

### Hinzugefügt
- **PC-Sicherheitscheck** (`--security-only`) — 6 lokale Windows-Checks
  - Windows Update Status
  - Antivirus Status (SecurityCenter2 + Windows Defender Fallback)
  - SMBv1 / RDP Check (Registry + PowerShell)
  - Hosts-Datei Check (DNS-Hijacking-Erkennung)
  - Autostart-Scanner (50+ bekannte Hersteller)
  - Browser-Extensions-Inventar (Chrome, Edge, Brave, Firefox)
- Neuer Menüpunkt `[4] PC-Sicherheitscheck`
- Privatnutzer-Ampel im Report (🔴🟠🔵🟢)
- `find_update_link()` — 28 bekannte Hersteller-Links, nur HTTPS
- `_clean_autostart_path()` mit `os.path.expandvars()` für `%windir%`-Pfade
- Localhost-Loopback-Filter in `check_hosts_file()` (127.0.0.1/::1 sind ok)
- `SecurityHealth` in bekannten Autostart-Vendors
- `breach_check.py` — E-Mail-Datenleck-Check strukturell vorbereitet, deaktiviert

### Qualität
- 222 Unit-Tests, alle grün

---

## [0.1.0] — 2026-05-23 — Release Candidate

### Hinzugefügt
- Cross-platform CVE-Scanner (Windows, Linux, macOS)
- Software-Inventar via Windows Registry, dpkg, rpm, pacman, snap, flatpak, brew
- NVD/NIST CVE-Abgleich mit 24h-Cache
- Versions-Range-Check (`versionEndExcluding`, `versionStartIncluding` etc.)
- CPE-Wort-Match (Steam ≠ Steamcast etc.)
- Netzwerkanalyse mit Consent-Dialog
- C2-Port-Erkennung, Tor-Exit-Node, Bulletproof-Hoster-ASN
- Patch Manager mit winget/apt/brew
- Bestätigungs-Dialog pro Paket
- HTML-Report (offline, dark theme, CVSS-Farben)
- Interaktiver Launcher + `Triage starten.bat`
- Upload zu huntingthreats.de (opt-in, anonymisiert)
- 125 Unit-Tests, 100% grün

### False Positives behoben
- Steam → Steamcast
- Minion → SaltStack
- Discord → Red Discord Bot
- Heimdal Thor 5.3.3 → CVEs für Version < 3.7.0
- Copilot → Performance Copilot IRIX

---

## [Langfristig geplant]

- YARA Light — opt-in, nur ausgewählte Verzeichnisse, Treffer ≠ Malware-Beweis
- Process Hunt — Prozesse aus Temp/AppData, Autostart-Korrelation
- Forensic Export — ZIP mit Report + JSON + Checks für SOC/Support
- SBOM-Unterstützung
- Mehrsprachiger Report (EN/DE)
