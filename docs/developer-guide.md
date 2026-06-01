# Developer Guide — HuntingThreats Security Triage Tool

**Stand:** 2026-05-28 (v0.7.1-dev: N1–N11 + S1–S3 + H3 AutorunRegistryHunt + SVC-1 WindowsServices + H5 WindowsServiceHunt + H6 UnquotedServicePathHunt + H7 ServiceMasqueradingHunt + H8 RemoteAccessToolHunt + H9 SuspiciousProcessPathHunt + H10 SuspiciousInterpreterHunt + H11 NetworkListenerHunt + C1 CorrelationEngine + SQLite DB-1 + GeoIP-Fallback + FQDN für Network Flows, 2129 Tests)  
Ziel: Neuentwickler sind in unter 30 Minuten startklar.

---

## Voraussetzungen

| Anforderung | Version |
|-------------|---------|
| Python | 3.9+ |
| pip | aktuell |
| Windows 10/11 | für vollständige Checks |
| PowerShell | 5.1+ (vorinstalliert auf Windows) |

---

## Setup

```bash
# 1. Repository klonen
git clone https://github.com/cerberus8484/OpenThreadTriage.git
cd OpenThreadTriage

# 2. Laufzeit-Abhängigkeiten
pip install requests psutil jinja2

# 3. Dev-Abhängigkeiten (Linting)
pip install -r requirements-dev.txt

# 4. Tool starten
python triage_launcher.py
# oder direkt:
python triage.py --security-only
```

---

## Projektstruktur

```
triagetool/
├── triage.py               # Hauptorchestrator — CVE-Scan, Klassifizierung, Report, Patch
├── findings.py             # Triage Findings Engine — Korrelation, Evidence-Modell (Commit 7)
├── security_checks.py      # Home Security Checks (lokal, Windows)
├── breach_check.py         # E-Mail-Datenleck-Check (BREACH_PROVIDER="disabled")
├── report_renderer.py      # Template-Renderer — Jinja2 HTML-Rendering (Commit 9)
├── web_app.py              # Flask Web-App — Dashboard, Scan-Routen, Report-Viewer
├── triage_launcher.py      # Interaktives Terminal-Menü (ANSI-Farben)
├── Triage starten.bat      # Doppelklick-Starter für Windows
├── requirements.txt        # requests, psutil, jinja2, flask
├── collectors/
│   ├── __init__.py
│   ├── base_collector.py   # H1: CollectedArtifact (frozen dataclass) + BaseCollector ABC
│   ├── process_enrichment.py # P1: ProcessContext dataclass + enrich_network_processes()
│   ├── geoip.py            # N2: GeoIPResult + lookup_geoip() mit 2-Stufen-Cache (Memory + Datei)
│   └── eventlog/
│       ├── __init__.py
│       └── windows_eventlog.py  # H6: Get-WinEvent, 17 Event-IDs, _parse_structured_fields()
├── hunting/
│   ├── __init__.py
│   ├── base_hunt.py        # H1: BaseHunt ABC — hunt(artifacts) -> list[Finding]
│   ├── artifact_adapters.py # H2: security/network/cve → CollectedArtifact[]
│   ├── remote_access_hunt.py # H3: RemoteAccessHunt — hunt_remote_access_stacking/listening
│   ├── engine.py           # H4: HuntEngine — run()/run_artifacts() Orchestrator
│   ├── default_engine.py   # H5: build_default_hunt_engine() + run_default_hunts_safe()
│   ├── cve_network_hunt.py # H6: SuspiciousCveNetworkHunt — hunt_cve_network_exposure
│   ├── eventlog_hunt.py    # H6: EventLogHunt — 17 Regeln, noise-limited (max 3-10 pro Regel)
│   ├── hunt_events.py      # G10-G11: HuntEvent + NetworkFlowEvent + Auto-Enrichment
│   ├── network_identity.py # G10: LocalInterface, ARP, MAC-Lookup, Flow-Direction
│   ├── unsigned_process_hunt.py    # P1: UnsignedProcessNetworkHunt — 3 Regeln (H-UPO, H-SPP, H-TPP)
│   ├── process_context_adapter.py  # P1: ProcessContext → CollectedArtifact Adapter
│   ├── process_diff_hunt.py        # N8: hunt_started_user_path_processes() — AppData/Temp/Downloads
│   ├── process_network_activity_hunt.py  # N10: hunt_started_user_path_process_with_network() — N8+N9 Korrelation
│   ├── scheduled_task_hunt.py      # S2/S3: ScheduledTaskHunt — hunt_suspicious_scheduled_task
│   ├── autorun_registry_hunt.py    # H3: AutorunRegistryHunt — hunt_suspicious_autorun_registry
│   ├── windows_service_hunt.py     # H5: WindowsServiceHunt — hunt_suspicious_windows_service
│   ├── unquoted_service_path_hunt.py  # H6: UnquotedServicePathHunt — hunt_unquoted_service_path
│   ├── service_masquerading_hunt.py   # H7: ServiceMasqueradingHunt — hunt_service_masquerading
│   ├── remote_access_tool_hunt.py     # H8: RemoteAccessToolHunt — hunt_remote_access_tool
│   ├── suspicious_process_path_hunt.py  # H9: SuspiciousProcessPathHunt — hunt_suspicious_process_path
│   ├── suspicious_interpreter_hunt.py   # H10: SuspiciousInterpreterHunt — hunt_suspicious_interpreter
│   ├── network_listener_hunt.py          # H11: NetworkListenerHunt — hunt_network_listener_suspicious_path
│   └── correlation_engine.py             # C1: CorrelationEngine — correlation_process_trifecta
├── collectors/
│   ├── __init__.py
│   ├── base_collector.py    # H1: CollectedArtifact (frozen dataclass) + BaseCollector ABC
│   ├── process_enrichment.py # P1: ProcessContext — SHA256, Signatur, Parent, Pfad
│   └── network/
│       ├── __init__.py
│       └── snapshot.py      # G10: Network Snapshot — Interfaces, DNS, Routen, ARP
├── network_flow.py         # N1: NetworkFlow dataclass + Adapter von network_results
├── network_flow_events.py  # N3: NetworkFlowHuntEvent + network_flows_to_hunt_events() Adapter
├── hunt_events_export.py   # N5: build_export_rows() + rows_to_json() + rows_to_csv() — kein Enrichment
├── process_snapshot.py     # N6: ProcessSnapshotEntry + ProcessSnapshotDiff + collect/diff Funktionen
├── process_network_linker.py # N9: link_started_processes_to_network_flows() — PID/Name-Match, kein Substring
├── web_scan_store.py       # SQLite-Persistenz — data/scans.db, ACID, WAL, max 50 Scans (DB-1)
├── score.py                # calculate_triage_attention_score() — Prüfbedarf-Formel
├── config.py               # Settings-Persistenz — load/save config.json, Cache-Verwaltung
├── scan_job_store.py       # G11: Background-Job Store — ScanJob (pending/running/completed/failed)
├── false_positive_store.py # FP-Markierungen per rule_id → data/false_positives.json (scan-übergreifend)
├── templates/
│   ├── report.html         # Jinja2-Template — embedded + standalone Report
│   ├── app_report.html     # App-Shell mit eingebettetem Report (G3b)
│   ├── dashboard.html      # SOC-Dashboard — Triage Attention Score, Recent Findings
│   ├── triage_run.html     # Triage Run Workflow — Stepper, Modul-Auswahl
│   ├── findings.html       # Findings-Seite — Triage + Hunt Engine (G5)
│   ├── evidence.html       # Evidence-Seite — alle Artefakte pro Finding, Slide-in Panel
│   ├── cve_review.html     # CVE Review — CVSS-Distribution, Handlungsbedarf (G6)
│   ├── updates.html        # Software Updater — CVE-Pakete + winget-Befehle (read-only)
│   ├── hunt_events.html    # Hunt Events SOC View — 3 Tabs: Finding/NetworkFlow/Process Events (G9-G11, N4, N7)
│   ├── finding_detail.html # Finding Detail — vollständige Finding-Ansicht
│   ├── settings.html       # Settings — NVD API-Key, Cache, Upload opt-in
│   ├── hunt_packs.html     # Hunt Packs Übersicht — registrierte Packs und Regeln
│   ├── scan_store.html     # Scan-Store — gespeicherte Scans, Verlauf
│   └── reports_hub.html    # Reports & Hunt Packs Hub
├── static/
│   └── style.css           # Design-Tokens: Finding, Evidence, Severity, Confidence
├── data/
│   ├── scans.db            # SQLite Scan Store — bis zu 50 Scans (in .gitignore)
│   └── config.json         # Lokale Settings-Persistenz (in .gitignore)
├── docs/
│   ├── arc42.md + .html    # Architekturdokumentation
│   ├── uml.md + .html      # UML-Diagramme (PlantUML + Mermaid)
│   ├── developer-guide.md + .html  # diese Datei
│   └── USER_GUIDE.md + .html       # Nutzeranleitung
└── tests/
    ├── test_triage.py               # Tests für triage.py (CVE, Report, Findings, Rendering)
    ├── test_security_checks.py      # Tests für security_checks.py
    ├── test_breach_check.py         # Tests für breach_check.py
    ├── test_findings.py             # Tests für findings.py
    ├── test_report_renderer.py      # Tests für report_renderer.py
    ├── test_web_app.py              # Tests für web_app.py — Dashboard, Findings, CVE, Score
    ├── test_web_scan_store.py       # Tests für web_scan_store — 34 Tests, 4 Klassen, _TempDbMixin (DB-1)
    ├── test_score.py                # Tests für calculate_triage_attention_score (15 Tests)
    ├── test_config.py               # Tests für config.py (Settings-Persistenz, Cache)
    ├── test_hunt_skeleton.py        # H1: CollectedArtifact + BaseCollector + BaseHunt
    ├── test_artifact_adapters.py    # H2: Artifact Adapter (security/network/cve)
    ├── test_remote_access_hunt.py   # H3: RemoteAccessHunt (2 Regeln, 29 Tests)
    ├── test_hunt_engine_orchestrator.py  # H4: HuntEngine (18 Tests)
    ├── test_default_hunt_engine.py      # H5: Factory + Safe Runner (16 Tests)
    ├── test_cve_network_hunt.py         # H6: SuspiciousCveNetworkHunt (26 Tests)
    ├── test_process_enrichment.py       # P1: ProcessContext Collector (Hash, Signatur, Pfad, Enrichment)
    ├── test_process_context_adapter.py  # P1: Artifact Adapter (Artefakt-Typen, Value-Format)
    ├── test_unsigned_process_hunt.py    # P1: UnsignedProcessNetworkHunt (77 Tests, 3 Regeln)
    ├── test_network_identity.py         # G10-G11: NetworkFlowEvent, Arrow-Parser, I/O Bytes
    ├── test_hunt_events.py             # G9-G11: hunt_findings_to_flow_events, Auto-Enrichment
    ├── test_network_snapshot_collector.py # G10: Network Snapshot Collector
    ├── test_hunt_engine.py             # HuntEngine erweitert (extra_artifacts)
    ├── test_network_flow.py            # N1: NetworkFlow dataclass + Adapter + Serialisierung
    ├── test_network_flow_events.py     # N3: NetworkFlowHuntEvent + event_type/direction/severity
    ├── test_geoip_collector.py         # N2: GeoIPResult + Cache + Privacy-by-Design
    ├── test_hunt_events_export.py      # N5: build_export_rows/rows_to_json/rows_to_csv
    ├── test_process_snapshot.py        # N6: ProcessSnapshotEntry/Diff + collect/diff + web Helfer
    ├── test_process_diff_hunt.py       # N8: _is_user_path + hunt_started_user_path_processes + Integration
    ├── test_process_network_linker.py  # N9: PID-Match, Name-Match, kein Substring, Link-Struktur, Web-Integration
    ├── test_process_network_activity_hunt.py  # N10: Allowlist, Dedup, Evidence, GeoIP, Engine-Integration (67 Tests)
    ├── test_autorun_registry_hunt.py   # H3: AutorunRegistryHunt (26 Tests, Trigger/NoTrigger/Evidence/Engine)
    ├── test_windows_service_hunt.py    # H5: WindowsServiceHunt (25 Tests, Trigger/NoTrigger/Evidence/Engine)
    ├── test_unquoted_service_path_hunt.py  # H6: UnquotedServicePathHunt (30 Tests, Trigger/NoTrigger/UnitTests/Engine)
    ├── test_service_masquerading_hunt.py   # H7: ServiceMasqueradingHunt (46 Tests, exakter Match/NoTrigger/UnitTests/Engine)
    ├── test_remote_access_tool_hunt.py    # H8: RemoteAccessToolHunt (40 Tests, Cross-Artifact/Dedup/UnitTests/Engine)
    ├── test_suspicious_process_path_hunt.py  # H9: SuspiciousProcessPathHunt (45 Tests, Pfad/NoTrigger/Dedup/Engine)
    ├── test_suspicious_interpreter_hunt.py  # H10: SuspiciousInterpreterHunt (47 Tests, PS/cmd/LOLBins/UnitTests/Engine)
    ├── test_network_listener_hunt.py        # H11: NetworkListenerHunt (37 Tests, Listen/NoTrigger/Dedup/Engine)
    └── test_correlation_engine.py           # C1: CorrelationEngine (27 Tests, Trifecta/Severity/Dedup/Quality)
    └── test_launcher.py                # triage_launcher.py Tests
```

**Aktueller Teststand: 2129 Tests — 100% grün**

---

## Hunt Events Page — Drei-Ebenen-Architektur (N3–N7)

Die `/hunt-events` Seite zeigt drei Ebenen von Telemetrie-Daten:

```
Hunt Events
├── Finding Events          (Tab 1)
│   └── Korrelierte Hunt-Engine-Ergebnisse (rule_id-basiert, mit Evidence)
├── Network Flow Events     (Tab 2)
│   └── Rohe Verbindungsbeobachtungen aus network_flows (N1+N2+N3)
└── Process Events          (Tab 3)
    └── Prozessänderungen während des Scans (N6+N7)
```

### Datenpipeline pro Tab

**Finding Events** (immer vorhanden):
```
hunt_findings → hunt_findings_to_flow_events() → NetworkFlowEvent → Template
```

**Network Flow Events** (Full Scan mit Netzwerk):
```
network_results → enrich_network_results() [N2]       # GeoIP: country/org/asn
               → network_results_to_flows() [N1]      # FQDN: _resolve_fqdn_for_flow()
               → flows_to_dicts()
               → report_data["network_flows"]
               → nf_to_events() [N3]
               → NetworkFlowHuntEvent → Template
```

**Process Events + Hunt** (Full Scan):
```
collect_process_snapshot() [N6, vor Scan]
→ [Scan läuft: CVE, Netzwerk, Security, Artefakte]
→ collect_process_snapshot() [N6, nach Scan]
→ diff_process_snapshots() [N6] → ProcessSnapshotDiff → proc_diff

→ network_results_to_flows() → flows_to_dicts() → network_flows_dicts  [N1]
→ link_started_processes_to_network_flows(proc_diff, network_flows_dicts) [N9]
    → PID-Match bevorzugt, Name-Match als Fallback, kein Substring
    → process_network_links

→ run_default_hunts_safe(
      ...,
      process_snapshot_diff=proc_diff,           [N8]
      process_network_links=process_network_links [N10]
  )
    → [N8] hunt_started_user_path_processes(proc_diff["started"])
         → Finding: hunt_started_user_path_process (warning/medium)
    → [N10] hunt_started_user_path_process_with_network(process_network_links)
         → Finding: hunt_started_user_path_process_with_network (warning/high)

→ report_data["process_snapshot_diff"] = proc_diff
→ report_data["network_flows"]         = network_flows_dicts
→ report_data["process_network_links"] = process_network_links
```

**N8/N10 Allowlist** (User-Path-Hunt filtert heraus):
```
AppData\Local\Microsoft\WindowsApps  (Store Apps)
AppData\Local\Packages\              (MSIX / Windows Store)
AppData\Local\Microsoft\OneDrive
AppData\Local\Google\Chrome
AppData\Local\Microsoft\Edge
AppData\Local\Programs               (Installer-Ziele)
AppData\Roaming\Microsoft\Windows\   (Shell-Komponenten)
```

**N10 Signal-Hierarchie:**

| Regel | Signal | Confidence | Anmerkung |
|-------|--------|------------|-----------|
| N8 | Prozessstart aus Benutzerpfad | medium | ein Signal |
| **N10** | **Prozessstart + Netzwerkaktivität** | **high** | zwei Signale |

N10 entsteht nur wenn N9 einen Link erzeugt hat — d. h. wenn ein gestarteter Prozess
auch tatsächlich eine NetworkFlow-Verbindung hatte. Normale Scans ohne suspicious
Aktivität erzeugen 0 N10-Findings.

### Wichtige Architekturprinzipien

| Prinzip | Umsetzung |
|---------|-----------|
| **Events bewerten nicht** | N3–N7 normalisieren nur, kein Risk-Score, kein Malware-Claim |
| **SHA256/Signatur in N6 leer** | `sha256=None, signed=None` — wird in N7+ ergänzt |
| **Process Events ≠ Malware-Beweis** | Sind Triage-Hinweise — ehrlich im Detail-Panel kommuniziert |
| **N8 nutzt Process Diff als Hunt-Input** | `process_snapshot_diff.started` → `hunt_started_user_path_processes()` → Finding |
| **N9 verknüpft Prozesse mit Flows** | `process_snapshot_diff.started` + `network_flows` → `process_network_links` (kein Alert) |
| **N10 korreliert N8+N9** | `process_network_links` → `hunt_started_user_path_process_with_network()` → Finding |
| **N10 berechnet vor Hunt Engine** | `process_network_links` vor `run_default_hunts_safe()` — kein doppelter Lauf |
| **DRY: Allowlist nur in N8** | N10 importiert `_is_user_path()` aus `process_diff_hunt.py` |
| **Keine NetworkFlow-Verknüpfung in N7** | Process Events und Flow Events sind separate Telemetrie-Streams |
| **unchanged_count nur als Integer** | Vermeidet hunderte Zeilen im Scan Store |
| **GeoIP ist Enrichment, kein Beweis** | Land/Org/ASN sind Kontextdaten — kein Sicherheitsurteil |
| **GeoIP Fallback bei Page Load** | `hunt_events_page()` ruft `lookup_geoip()` nach wenn Scan-Lookup fehlschlug |
| **FQDN nur für öffentliche IPs** | Private IPs werden nicht aufgelöst (`_is_private()` Guard) |
| **DNS-Fehler = None, kein Absturz** | `herror`, `gaierror` → `destination_fqdn = None` (leise) |
| **Resolver-Dedup per lru_cache** | Gleiche IP → 1 DNS-Aufruf pro Session (`maxsize=512`) |

### GeoIP und FQDN — Datenpfad und Fehlerverhalten

```
Scan-Zeit (enrich_network_results):
  Öffentliche IP → ip-api.com API → country / org / asn / city
  Gecacht: Memory-Cache (24h) + Datei-Cache geoip_cache.json (24h)
  Fehler / "Unknown" → kein GeoIP in network_flows (keine Exception)

Page-Load-Fallback (hunt_events_page):
  Finding Event ohne GeoIP in _geoip_index
    → lookup_geoip(destination_ip)
    → Memory-Cache → Datei-Cache → API-Call
  Nur öffentliche IPs — _is_public_ip() Guard
  Fehler → stilles pass (kein GeoIP, kein Absturz)

Scan-Zeit (network_results_to_flows / FQDN):
  Öffentliche Destination IP → socket.gethostbyaddr(ip)
  Gecacht: lru_cache(maxsize=512) pro Python-Session
  Kein PTR / DNS-Fehler → destination_fqdn = None
  Leerer PTR-String → None (nie leerer String gespeichert)
  Private IP / LISTEN-Socket → kein Aufruf → None
```

**Privacy-Garantien:**
- Keine privaten IPs werden extern aufgelöst
- GeoIP sendet nur die IP (kein Hostname, kein Nutzername)
- FQDN-Lookup über System-DNS (kein externer Dienst)
- GeoIP ist opt-in über ip-api.com (HTTP, kein API-Key erforderlich)
- Ergebnisse bleiben lokal in `data/geoip_cache.json`

### Export (N5)

```
GET /hunt-events/export.json  →  Finding Events + NF Events als JSON (null für None)
GET /hunt-events/export.csv   →  Finding Events + NF Events als CSV ("" für None)
```

`hunt_events_export.py` ist ein reines Normalisierungsmodul — kein Enrichment, kein Filter.

---

## Dev-Workflow — Pflicht vor Commit

```bash
# 1. Tests (muss grün sein)
python -m unittest tests/test_triage.py tests/test_security_checks.py

# 2. Harter Lint (muss sauber sein)
python -m ruff check .

# 3. Optionaler Warnlauf (zeigt Baustellen, blockiert nie)
python -m ruff check . --select ANN,D,S,C90,PL,TRY --exit-zero
```

Ruff-Konfiguration: `pyproject.toml` — harte Regeln: E,F,W,I,B; ignoriert: E501 (HTML), E701 (Lookup-Stil).

---

## Tests ausführen

```bash
# Alle Tests
python -m unittest discover -s tests -v

# Einzelne Test-Dateien
python -m unittest tests/test_triage.py -v
python -m unittest tests/test_security_checks.py -v
python -m unittest tests/test_findings.py -v

# Hunt Engine Tests
python -m unittest tests/test_hunt_skeleton.py -v
python -m unittest tests/test_artifact_adapters.py -v
python -m unittest tests/test_remote_access_hunt.py -v
python -m unittest tests/test_hunt_engine_orchestrator.py -v

python -m unittest tests/test_config.py -v

# Erwartet: 2129 Tests, 100% grün
```

Kein Windows nötig — alle externen Aufrufe (PowerShell, Registry, Dateisystem, psutil) werden per Mock ersetzt.

---

## CLI-Referenz

```bash
# Nur CVE-Scan (kein Netzwerk, kein Patch)
python triage.py --no-network --no-patch

# CVE-Scan + Patch-Vorschläge
python triage.py --no-network

# Vollständiger Scan (CVE + Netzwerk + Patch)
python triage.py

# Nur lokale PC-Sicherheitschecks
python triage.py --security-only

# NVD-Cache leeren (erzwingt frische API-Abfragen)
python triage.py --clear-cache

# Report-Datei benennen
python triage.py --output mein_report.html

# Anonymisierten Upload aktivieren
python triage.py --upload --api-key DEIN_KEY

# Nur erste N Pakete scannen (schneller Test)
python triage.py --max-packages 20
```

---

## Web-GUI Entwicklung

```bash
pip install flask
python web_app.py
# → http://127.0.0.1:5000
```

### Routen-Übersicht

| Route | Funktion | Template |
|-------|---------|----------|
| `GET /` | Dashboard + Triage Attention Score | dashboard.html |
| `GET /triage-run` | Scan-Workflow | triage_run.html |
| `GET /findings` | Triage + Hunt Findings | findings.html |
| `GET /evidence` | Evidence pro Finding + Slide-in Detail-Panel | evidence.html |
| `GET /cve-review` | CVE-Review mit CVSS-Distribution | cve_review.html |
| `GET /updates` | Software Updater — CVE-Pakete + winget (read-only) | updates.html |
| `GET /report` | Reports & Hunt Packs Hub | reports_hub.html |
| `GET /hunt-events` | Hunt Events SOC View — NetworkFlowEvents mit Detail-Panel | hunt_events.html |
| `GET /hunt-packs` | Hunt Packs Übersicht — registrierte Packs und Regeln | hunt_packs.html |
| `GET /scan-store` | Scan-Store — gespeicherte Scans, Verlauf | scan_store.html |
| `GET /report/latest` | Letzter Scan in App-Shell | app_report.html |
| `GET /settings` | Settings — NVD Key, Cache, Upload | settings.html |
| `POST /settings/save` | Einstellungen speichern → config.json | — (redirect) |
| `POST /settings/clear-cache` | NVD-Cache leeren | — (redirect) |
| `POST /scan/security-only` | Security-Only Scan starten | app_report.html |
| `POST /scan/full` | Vollscan (consent_network=true) | app_report.html |
| `GET /health` | Health-Check | — |

### Scan-Persistenz (SQLite — DB-1)

Alle Web-Scans werden in `data/scans.db` gespeichert (SQLite, kein In-Memory-State).

**Öffentliche API:**

```python
# web_scan_store.py — Kern-API (unverändert gegenüber JSON-Store)
from web_scan_store import save_latest_scan, get_latest_scan, list_scans, get_scan, clear_latest_scan

result = save_latest_scan(report_data, "full")
# → INSERT INTO scans; FIFO-Trim auf _MAX_HISTORY=50; gibt ScanResult zurück

latest = get_latest_scan()
# → SELECT ... ORDER BY created_at DESC LIMIT 1; oder None

scans = list_scans()
# → Liste[ScanResult], neueste zuerst, max 50 Einträge

scan = get_scan(scan_id)
# → ScanResult | None

clear_latest_scan()
# → DELETE FROM scans (alle Einträge)
```

**Interne Architektur:**

```python
_DB_FILE     = _DATA_DIR / "data/scans.db"
_MAX_HISTORY = 50
_db_lock     = threading.Lock()         # für Double-checked locking in _ensure_db()
_db_initialized = False                 # Schema + Migration nur einmal

@contextmanager
def _db() -> Generator[sqlite3.Connection, None, None]:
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
```

- **WAL-Modus** — parallele Reads während Write; kein Datenverlust bei Absturz
- **`_ensure_db()`** — Schema-Erstellung + JSON-Migration nur beim ersten Aufruf (double-checked locking)
- **JSON-Migration** — `latest_scan.json` + `scan_history.json` werden beim ersten Start importiert und danach gelöscht
- **Keine neue Dependency** — `sqlite3` ist Python stdlib

**Test-Isolation (`_TempDbMixin`):**

```python
class _TempDbMixin:
    def setUp_temp_db(self):
        self._tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        web_scan_store._DB_FILE = Path(self._tmp.name)
        web_scan_store._db_initialized = False   # Schema-Init erzwingen

    def teardown_temp_db(self):
        web_scan_store._DB_FILE = _orig_db_file
        web_scan_store._db_initialized = False
        # WAL-Sidecar .db-wal / .db-shm aufräumen
```

Jede Testklasse erbt `_TempDbMixin` und ruft `setUp_temp_db()` in `setUp()` auf — vollständige Isolation ohne globalen State.

### Settings-Persistenz (config.py)

```python
from config import load_config, save_config, get_cache_info, clear_cache

# Lesen (fällt auf Defaults zurück wenn keine config.json)
cfg = load_config()
# → {"nvd_api_key": "", "max_packages": 0, "network_consent_default": False,
#    "upload_enabled": False, "upload_api_key": ""}

# Speichern (nur bekannte Keys, erstellt data/config.json automatisch)
save_config({"nvd_api_key": "mykey", "max_packages": 50})

# Cache-Info
info = get_cache_info()
# → {"exists": True, "file_count": 42, "size_kb": 1024.0}

# Cache leeren — gibt Anzahl gelöschter Dateien zurück
deleted = clear_cache()
```

Settings werden in `data/config.json` gespeichert (in `.gitignore`). Die Datei wird automatisch angelegt.

### Triage Attention Score

```python
from score import calculate_triage_attention_score

score = calculate_triage_attention_score(
    summary={"actionable_cves": 3},
    findings=[{"severity": "warning"}, ...],
    hunt_findings=[{"severity": "warning"}],
)
# → int, 0–100
```

### Report — embedded vs. standalone

```python
# Standalone (CLI): vollständiges HTML mit inline CSS
html = render_report_html(report_data, show_back_link=False)

# Embedded (Web-GUI): nur Body-Content, kein <html><head>
content = render_report_html(report_data, embedded=True)
return render_template("app_report.html", report_content=content, scan_meta=result)
```

### Web-GUI Sicherheitsprinzipien

- **Read-only**: Keine Patch-Installation über Browser
- **Consent Gate**: POST /scan/full erfordert `consent_network=true`
- **Keine Fake-Daten**: Alle Stats aus `get_latest_scan()` — leerer Zustand klar kenntlich
- **score=None sicher**: `(score or 0)` schützt vor NVD-Feldern ohne CVSS-Wert

---

## Implementierte Security Checks — Übersicht

| check_id | Funktion | Status-Werte | Beschreibung |
|----------|----------|-------------|-------------|
| `windows_update` | `check_windows_update_status()` | ok / warning / unknown | Letztes Windows-Update |
| `antivirus` | `check_antivirus_status()` | ok / warning / unknown | Defender Status + Echtzeitschutz |
| `smb_rdp` | `check_smb_rdp_status()` | ok / warning / critical / unknown | SMBv1 deaktiviert, RDP gesichert |
| `hosts_file` | `check_hosts_file()` | ok / warning / unknown | Hosts-Datei auf Auffälligkeiten |
| `autostart` | `check_autostart_entries()` | ok / warning / unknown | Registry Run-Keys + Startup-Ordner |
| `browser_extensions` | `check_browser_extensions()` | ok / warning / unknown | Chrome, Edge, Brave, Firefox |
| `scheduled_tasks` | `check_scheduled_tasks()` | ok / warning / unknown | **S1:** Geplante Aufgaben (siehe unten) |

### S1 — check_scheduled_tasks() — Geplante Aufgaben

PowerShell-basierter Persistence-Check. Liest alle Scheduled Tasks via `Get-ScheduledTask`.

**Erfasste Felder:** `TaskName`, `TaskPath`, `State`, `Author`, `Execute`, `Arguments`

**Bewertungslogik (`_is_suspicious_task()`):**

```python
# Kriterium 1: Benutzer-Pfad (immer suspicious, unabhängig vom TaskPath)
execute enthält \AppData\, \Temp\, \Downloads\, \Desktop\

# Kriterium 2: Shell-Interpreter (nur bei Nicht-Standard-Tasks)
exe in {powershell.exe, cmd.exe, wscript.exe, mshta.exe,
        cscript.exe, rundll32.exe, regsvr32.exe}

# Kriterium 3: Kein Author (nur bei Nicht-Standard-Tasks)
author == ""
```

**Exemption:** `_is_standard_task()` — `TaskPath` beginnt mit `\Microsoft\` oder `\Windows\` → nie als suspicious markiert.

**Bewusst ausgelassen:**
- `Trigger` / Zeitpläne (wann der Task startet) — für S2 Hunt-Regel / Timeline vorgesehen
- Keine Deaktivierung, keine Änderung — read-only

**Wichtig beim Testen:** `_parse_scheduled_tasks()` behandelt PS-JSON-Sonderfall: ein einzelner Task kommt als `{}` (dict) statt `[{}]` (array) — wird intern zu `[{}]` normalisiert.

---

### S2 — ScheduledTaskHunt — Hunt Pack für geplante Aufgaben

`hunting/scheduled_task_hunt.py` — `ScheduledTaskHunt(BaseHunt)`  
Regel: `hunt_suspicious_scheduled_task`

Baut auf S1 auf: Jeder `⚠`-markierte Task aus `check_scheduled_tasks()` wird von
`security_results_to_artifacts()` als `CollectedArtifact(artifact_type="scheduled_task")`
normalisiert. `ScheduledTaskHunt.hunt()` filtert nach diesem Typ und erzeugt ein Finding
pro eindeutigem Task-Namen.

**Datenfluss:**

```
check_scheduled_tasks()          # S1: PowerShell Get-ScheduledTask
  → details: ["⚠ TaskName | Execute [\\Path]", ...]
  → security_results_to_artifacts()   # artifact_adapters.py
  → CollectedArtifact(artifact_type="scheduled_task", name=TaskName, value=Execute, raw_ref=TaskPath)
  → ScheduledTaskHunt.hunt()
  → Finding(rule_id="hunt_suspicious_scheduled_task", severity="warning", confidence="medium")
```

**Detail-Zeilen-Format aus `check_scheduled_tasks()`:**

```
⚠ TaskName  |  Execute  [TaskPath]  (reason)
```

Parsing-Logik in `security_results_to_artifacts()`:
1. Nur `⚠`-Zeilen (suspicious) → `✓`-Zeilen (ok) werden ignoriert
2. Split auf erstes `|` → `TaskName` + `rest`
3. `rfind("[")` auf `rest` → letzten `[`-Block als TaskPath (vermeidet falsche Matches in Execute-Pfaden mit `[`)
4. Alles vor `[` → Execute-Wert
5. Inhalt zwischen `[` und `]` → `raw_ref` (TaskPath im Taskplaner)

**Finding-Felder:**

| Feld | Wert |
|------|------|
| `rule_id` | `hunt_suspicious_scheduled_task` |
| `severity` | `warning` |
| `confidence` | `medium` |
| `category` | `persistence` |
| `finding_id` | `H-ST-001`, `H-ST-002`, … |

**Dedup:** `seen: set[str]` mit `art.name.lower()` — doppelte TaskNames (case-insensitiv) erzeugen nur ein Finding.

**Verbotene Formulierungen:** Die Funktion darf keine Begriffe wie "Malware", "infiziert", "kompromittiert" oder "gefährlich" verwenden — nur "prüfwürdig", "auffällig", "prüfen".

**Teststruktur** (`tests/test_scheduled_task_hunt.py`, 26 Tests):

```python
# Positiv-Trigger (AppData, Temp, Downloads, Desktop, Shell-Interpreter, fehlender Author)
def test_appdata_path_triggers_finding(self): ...

# Kein Trigger (Microsoft-Tasks, disabled, ok-Status, kein ⚠)
def test_microsoft_task_no_finding(self): ...

# Finding-Qualität (Dedup, Evidence-Felder, keine Malware-Vokabel, Metadaten)
def test_duplicate_task_name_deduplicated(self): ...
def test_finding_does_not_claim_malware(self): ...

# Engine-Integration (in build_default_hunt_engine(), end-to-end via run_default_hunts_safe)
def test_engine_contains_scheduled_task_hunt(self): ...
```

### S3 — Structured Evidence im ScheduledTaskHunt

Ab S3 enthält jedes `hunt_suspicious_scheduled_task`-Finding **2–4 strukturierte Evidence-Objekte** statt einem kombinierten.

**`_build_evidence(artifact)`** in `hunting/scheduled_task_hunt.py`:

```python
# Immer vorhanden:
Evidence(title="Geplante Aufgabe", value=TaskName)
Evidence(title="Befehl (Execute)", value=ExecutePfad)

# Nur wenn bekannt:
Evidence(title="Verdachtsgrund", value=reason)  # z.B. "Nutzerpfad", "Interpreter: powershell.exe"
Evidence(title="Task-Pfad",      value=TaskPath, raw_ref=TaskPath)
```

**`raw_ref` im Artefakt:** ab S3 enthält `CollectedArtifact.raw_ref` ein JSON-dict:
```python
{"task_path": "\\SomeVendor\\", "reason": "Interpreter: powershell.exe"}
```
`_decode_raw_ref()` ist rückwärtskompatibel — plain-string → `(raw_ref, None)`.

---

### H3 — AutorunRegistryHunt — Hunt Pack für Autostart-Einträge

`hunting/autorun_registry_hunt.py` — `AutorunRegistryHunt(BaseHunt)`  
Regel: `hunt_suspicious_autorun_registry`

Verarbeitet `persistence_entry`-Artefakte aus `check_autostart_entries()`. Pro prüfwürdigem Eintrag ein Finding — klassifiziert nach Pfad-Inhalt, nicht nach Registry-Quelle.

**Datenfluss:**

```
check_autostart_entries()        # HKCU/HKLM Run-Keys + Startup-Ordner
  → details: ["⚠ Name  |  Pfad  [Registry HKCU]", ...]
  → security_results_to_artifacts()   # artifact_adapters.py
  → CollectedArtifact(artifact_type="persistence_entry", name=Name, value=Pfad)
  → AutorunRegistryHunt.hunt()
  → Finding(rule_id="hunt_suspicious_autorun_registry", severity="warning", confidence="medium")
```

**Klassifikationslogik** (`_is_suspicious_autorun(value)`):

| Kriterium | Beispiel | Ergebnis |
|---|---|---|
| Shell-Interpreter im Pfad | `powershell`, `wscript`, `cscript`, `mshta` | → Finding |
| Benutzer-/Temp-Pfad | `\AppData\`, `\Temp\`, `\Downloads\`, `\Desktop\` | → Finding |
| Program Files (kein Interpreter) | `C:\Program Files\Legit\app.exe` | → kein Finding |
| Leerer Pfad | `""` | → kein Finding |
| Sonstige System-/unbekannte Pfade | `C:\SomeApp\tool.exe` | → kein Finding (konservativ) |

**Finding-Felder:**

| Feld | Wert |
|------|------|
| `rule_id` | `hunt_suspicious_autorun_registry` |
| `severity` | `warning` |
| `confidence` | `medium` |
| `category` | `persistence` |
| `finding_id` | `H-AR-001`, `H-AR-002`, … |

**Evidence pro Finding** (immer 2 Objekte):

| Evidence-Titel | Inhalt |
|---|---|
| `"Autostart-Eintrag"` | Entry-Name (Registry-Key-Name) |
| `"Befehl / Pfad"` | Execute-Pfad des Eintrags |

**Dedup:** `seen: set[str]` mit `art.name.lower()` — doppelte Entry-Namen (case-insensitiv) erzeugen nur ein Finding.

**Teststruktur** (`tests/test_autorun_registry_hunt.py`, 26 Tests):

```python
# Positiv-Trigger (AppData, Temp, Downloads, Desktop, powershell, wscript, mshta, cscript)
def test_appdata_path_creates_finding(self): ...
def test_powershell_creates_finding(self): ...

# Kein Trigger (Program Files, Windows-Systempfad, leerer Pfad)
def test_program_files_no_finding(self): ...
def test_windows_system_path_no_finding(self): ...

# Qualität (Dedup, Metadaten, keine verbotenen Wörter, Evidence-Struktur)
def test_finding_has_correct_metadata(self): ...
def test_finding_no_forbidden_words(self): ...
def test_evidence_contains_entry_name(self): ...

# Integration (Engine-Registrierung, End-to-End via Adapter, Program-Files-FP)
def test_default_engine_contains_autorun_registry_hunt(self): ...
def test_end_to_end_via_adapter(self): ...
```

---

### SVC-1 — check_windows_services() — Windows-Dienste

`security_checks.py` — 8. Security Check  

Liest alle Windows-Dienste via `Get-CimInstance Win32_Service` und klassifiziert BinaryPaths auf prüfwürdige Merkmale.

**Datenfluss:**

```
Get-CimInstance Win32_Service   # PowerShell, read-only
  → _parse_windows_services()   # Array + Single-Dict-robust
  → _is_suspicious_service()    # klassifiziert PathName
  → details: ["⚠ Name  |  PathName  [StartMode|StartName]  (reason)", ...]
  → security_results_to_artifacts()    # artifact_adapters.py
  → CollectedArtifact(artifact_type="windows_service",
                      raw_ref=json.dumps({"start_mode": ..., "start_name": ..., "reason": ...}))
```

**Klassifikationslogik** (`_is_suspicious_service(service)`):

| Kriterium | Beispiel | Ergebnis |
|---|---|---|
| Shell-Interpreter im PathName | `powershell`, `wscript`, `cscript`, `mshta`, `rundll32`, `regsvr32` | → warning |
| Benutzer-/Temp-Pfad | `\AppData\`, `\Temp\`, `\Downloads\`, `\Desktop\` | → warning |
| Program Files / System32 | `C:\Program Files\Vendor\svc.exe` | → ok (kein Finding) |
| Leerer PathName | `""` | → ok (nicht beurteilbar) |

**Detail-Zeilen-Format:**  
```
⚠ ServiceName  |  PathName  [StartMode|StartName]  (reason)
```

**Teststruktur** (`tests/test_security_checks.py`, `TestCheckWindowsServices`, 21 Tests):

```python
# Trigger → warning
def test_appdata_pathname_returns_warning(self): ...
def test_powershell_in_pathname_returns_warning(self): ...

# Kein Trigger → ok
def test_program_files_service_returns_ok(self): ...
def test_system32_svchost_returns_ok(self): ...

# Fehler → unknown
def test_powershell_failure_returns_unknown(self): ...
def test_non_windows_returns_unknown(self): ...

# Parse + Qualität
def test_parse_single_dict_not_array(self): ...
def test_result_id_is_windows_services(self): ...
def test_orchestrator_includes_windows_services(self): ...  # 8 Checks
```

---

### H5 — WindowsServiceHunt — Hunt Pack für Windows-Dienste

`hunting/windows_service_hunt.py` — `WindowsServiceHunt(BaseHunt)`  
Regel: `hunt_suspicious_windows_service`

Verarbeitet `windows_service`-Artefakte aus `check_windows_services()`. Pro prüfwürdigem Dienst ein Finding — klassifiziert nach PathName-Inhalt.

**Datenfluss:**

```
check_windows_services()         # Win32_Service via Get-CimInstance
  → details: ["⚠ Name  |  PathName  [StartMode|StartName]  (reason)", ...]
  → security_results_to_artifacts()   # artifact_adapters.py
  → CollectedArtifact(artifact_type="windows_service",
                      raw_ref=JSON(start_mode, start_name, reason))
  → WindowsServiceHunt.hunt()
  → Finding(rule_id="hunt_suspicious_windows_service", severity="warning", confidence="medium")
```

**Klassifikationslogik** (`_is_suspicious_path(value)`):

| Kriterium | Beispiel | Ergebnis |
|---|---|---|
| Shell-Interpreter im PathName | `powershell`, `wscript`, `cscript`, `mshta`, `rundll32`, `regsvr32` | → Finding |
| Benutzer-/Temp-Pfad | `\AppData\`, `\Temp\`, `\Downloads\`, `\Desktop\` | → Finding |
| Program Files (kein Interpreter) | `C:\Program Files\Vendor\svc.exe` | → kein Finding |
| System32 (kein Interpreter) | `C:\Windows\System32\svchost.exe` | → kein Finding |
| Leerer Pfad | `""` | → kein Finding |

**Finding-Felder:**

| Feld | Wert |
|------|------|
| `rule_id` | `hunt_suspicious_windows_service` |
| `severity` | `warning` |
| `confidence` | `medium` |
| `category` | `persistence` |
| `finding_id` | `H-SVC-001`, `H-SVC-002`, … |

**Evidence pro Finding** (2–5 Objekte, je nach raw_ref-Inhalt):

| Evidence-Titel | Inhalt |
|---|---|
| `"Windows-Dienst"` | Service-Name (`artifact.name`) — immer vorhanden |
| `"BinaryPath"` | PathName der Executable (`artifact.value`) — immer vorhanden |
| `"Starttyp"` | `StartMode` aus `raw_ref` JSON (wenn vorhanden) |
| `"Startkonto"` | `StartName` aus `raw_ref` JSON (wenn vorhanden) |
| `"Verdachtsgrund"` | Klartext-Grund aus Security-Check (wenn vorhanden) |

**Dedup:** `seen: set[str]` mit `art.name.lower()` — doppelte Service-Namen erzeugen nur ein Finding.

**Teststruktur** (`tests/test_windows_service_hunt.py`, 25 Tests):

```python
# Positiv-Trigger (AppData, Temp, Downloads, powershell, wscript, mshta)
def test_appdata_path_creates_finding(self): ...
def test_powershell_in_path_creates_finding(self): ...

# Kein Trigger (Program Files, System32, leerer Pfad, falscher artifact_type)
def test_program_files_no_finding(self): ...
def test_system32_no_interpreter_no_finding(self): ...

# Qualität (Dedup, Metadaten, keine verbotenen Wörter, Evidence-Struktur)
def test_finding_has_correct_metadata(self): ...
def test_evidence_contains_start_mode(self): ...
def test_evidence_contains_start_name(self): ...

# Integration (Engine-Registrierung, End-to-End via Adapter)
def test_default_engine_contains_windows_service_hunt(self): ...
def test_end_to_end_via_adapter(self): ...
```

---

### H6 — UnquotedServicePathHunt — Unquoted Service Path erkennen

`hunting/unquoted_service_path_hunt.py` — `UnquotedServicePathHunt(BaseHunt)`  
Regel: `hunt_unquoted_service_path`

**Datenpfad:**
```
check_windows_services() → security_results_to_artifacts()
  → CollectedArtifact(artifact_type="windows_service",
                      raw_ref=JSON(start_mode, start_name, reason))
  → UnquotedServicePathHunt.hunt()
  → Finding(rule_id="hunt_unquoted_service_path", severity="warning", confidence="medium")
```

**Klassifikationslogik** (`_has_unquoted_space_in_path()`):

| BinaryPath | Prüfwürdig? | Grund |
|------------|-------------|-------|
| `C:\Program Files\Vendor App\svc.exe --run` | ✅ Ja | Leerzeichen im Pfadteil, kein Quote |
| `"C:\Program Files\Vendor App\svc.exe" --run` | ❌ Nein | Korrekt gequotet (beginnt mit `"`) |
| `C:\Windows\System32\svchost.exe -k netsvcs` | ❌ Nein | Kein Leerzeichen im Pfadteil |
| `C:\Program Files (x86)\Old App\svc.exe` | ✅ Ja | `(x86)` und Name enthalten Leerzeichen |

Algorithmus: Suche erste bekannte Extension (`.exe`, `.dll`, `.sys`, `.bat`, `.cmd`) → Pfadteil bis Extension → Leerzeichen darin → prüfwürdig.

**Erkannte Felder pro Finding:**

| Feld | Wert |
|------|------|
| `rule_id` | `hunt_unquoted_service_path` |
| `severity` | `warning` |
| `confidence` | `medium` |
| `category` | `persistence` |
| `finding_id` | `H-USP-{idx:03d}` |

**Evidence-Struktur** (immer 3, optional 4–5):

| Title | Quelle | Pflicht |
|-------|--------|---------|
| `"Windows-Dienst"` | `artifact.name` | ✅ |
| `"BinaryPath"` | `artifact.value` | ✅ |
| `"Verdachtsgrund"` | fester Erklärungstext | ✅ |
| `"Starttyp"` | `raw_ref["start_mode"]` | optional |
| `"Startkonto"` | `raw_ref["start_name"]` | optional |

**Abgrenzung zu H5:**  
H5 (`WindowsServiceHunt`) klassifiziert nach *Pfad-Kategorie* (AppData/Temp/Shell-Interpreter).  
H6 (`UnquotedServicePathHunt`) klassifiziert ausschließlich nach *Quoting* — unabhängig vom Pfad-Typ.  
Beide können für denselben Dienst feuern. Das ist korrekt — zwei unterschiedliche Sicherheitsbedenken.

**Dedup:** `seen: set[str]` mit `art.name.lower()` — doppelte Service-Namen erzeugen nur ein Finding.

**Teststruktur** (`tests/test_unquoted_service_path_hunt.py`, 30 Tests):

```python
# Positiv-Trigger (Leerzeichen im Pfadteil, kein Quote)
def test_space_in_path_no_quotes_creates_finding(self): ...
def test_program_files_x86_creates_finding(self): ...

# Kein Trigger (korrekt gequotet, kein Leerzeichen, leer, keine Extension)
def test_quoted_path_no_finding(self): ...
def test_no_space_in_path_no_finding(self): ...
def test_empty_path_no_finding(self): ...

# Unit Tests _has_unquoted_space_in_path (9 Tests)
def test_classic_unquoted_path(self): ...
def test_quoted_path_is_safe(self): ...
def test_no_space_no_flag(self): ...

# Qualität (rule_id, severity, confidence, category, finding_id, Forbidden-Words, Evidence)
def test_finding_metadata(self): ...
def test_no_forbidden_words(self): ...
def test_evidence_contains_verdachtsgrund(self): ...

# Integration (Engine-Registrierung, End-to-End via Adapter)
def test_default_engine_contains_unquoted_service_path_hunt(self): ...
def test_end_to_end_via_adapter(self): ...
```

---

### H7 — ServiceMasqueradingHunt — Service Masquerading erkennen

`hunting/service_masquerading_hunt.py` — `ServiceMasqueradingHunt(BaseHunt)`  
Regel: `hunt_service_masquerading`

**Datenpfad:**
```
check_windows_services() → security_results_to_artifacts()
  → CollectedArtifact(artifact_type="windows_service",
                      raw_ref=JSON(start_mode, start_name, reason))
  → ServiceMasqueradingHunt.hunt()
  → Finding(rule_id="hunt_service_masquerading", severity="warning", confidence="medium")
```

**Klassifikationslogik:**

| Funktion | Zweck |
|----------|-------|
| `_looks_like_system_name(name)` | Exakter Match (case-insensitiv) gegen `_MASQUERADE_NAMES` — kein Substring |
| `_is_system_path(value)` | Pfad beginnt mit `C:\Windows\` nach Quote-Strip |

**Erkannte System-Namen** (`_MASQUERADE_NAMES`):
`svchost`, `lsass`, `winlogon`, `csrss`, `wininit`, `services`, `smss`, `spoolsv`, `lsm`, `taskhostw`, `taskhost`

**Klassifikations-Tabelle:**

| ServiceName | BinaryPath | Trigger? | Grund |
|-------------|------------|----------|-------|
| `svchost` | `C:\Temp\svchost.exe` | ✅ Ja | Name bekannt, Pfad außerhalb Windows |
| `svchost` | `C:\Windows\System32\svchost.exe` | ❌ Nein | System-Pfad |
| `GamingServices` | `C:\Program Files\...` | ❌ Nein | Kein exakter Match |
| `svchost32` | `C:\Temp\svchost32.exe` | ❌ Nein | Kein exakter Match |

**Erkannte Felder pro Finding:**

| Feld | Wert |
|------|------|
| `rule_id` | `hunt_service_masquerading` |
| `severity` | `warning` |
| `confidence` | `medium` |
| `category` | `defense_evasion` |
| `finding_id` | `H-MSQ-{idx:03d}` |

**Evidence-Struktur** (immer 3, optional 4–5):

| Title | Quelle | Pflicht |
|-------|--------|---------|
| `"Windows-Dienst"` | `artifact.name` | ✅ |
| `"BinaryPath"` | `artifact.value` | ✅ |
| `"Verdachtsgrund"` | fester Erklärungstext | ✅ |
| `"Starttyp"` | `raw_ref["start_mode"]` | optional |
| `"Startkonto"` | `raw_ref["start_name"]` | optional |

**Abgrenzung zu H5/H6:**  
- H5 (`WindowsServiceHunt`): klassifiziert nach Pfad-Kategorie (AppData/Temp/Shell-Interpreter)  
- H6 (`UnquotedServicePathHunt`): klassifiziert nach Quoting  
- H7 (`ServiceMasqueradingHunt`): klassifiziert nach Name-Mimikry — orthogonal zu H5/H6

**MITRE ATT&CK:** T1036.004 — Masquerading: Masquerade Task or Service

**Dedup:** `seen: set[str]` mit `art.name.lower()`.

**Teststruktur** (`tests/test_service_masquerading_hunt.py`, 46 Tests):

```python
# Positiv-Trigger (svchost/lsass/csrss/winlogon/spoolsv außerhalb C:\Windows\)
def test_svchost_in_temp_creates_finding(self): ...
def test_lsass_in_appdata_creates_finding(self): ...

# Kein Trigger (System-Pfad, unbekannter Name, GamingServices-Substring-Abgrenzung)
def test_svchost_in_system32_no_finding(self): ...
def test_gaming_services_substring_no_finding(self): ...  # ← Kern-Abgrenzungstest

# Unit Tests _looks_like_system_name (9 Tests)
def test_svchost_recognized(self): ...
def test_gaming_services_not_recognized(self): ...
def test_svchost32_not_recognized(self): ...

# Unit Tests _is_system_path (8 Tests)
def test_windows_system32_is_safe(self): ...
def test_quoted_windows_path_is_safe(self): ...
def test_case_insensitive(self): ...

# Qualität (rule_id, severity, confidence, category, finding_id, Forbidden-Words, Evidence)
def test_category_is_defense_evasion(self): ...
def test_no_forbidden_words(self): ...

# Integration (Engine-Registrierung, End-to-End, Mixed-Scenario)
def test_default_engine_contains_service_masquerading_hunt(self): ...
def test_mixed_clean_and_suspicious(self): ...
```

---

### H8 — RemoteAccessToolHunt — Bekannte RAT/RMM-Tools erkennen

`hunting/remote_access_tool_hunt.py` — `RemoteAccessToolHunt(BaseHunt)`  
Regel: `hunt_remote_access_tool`

**Datenpfad:**
```
security_results_to_artifacts() + process_context_to_artifacts()
  → [windows_service | persistence_entry | scheduled_task | process_context]
  → RemoteAccessToolHunt.hunt()  ← _detect_rat_tool(name, value)
  → Finding(rule_id="hunt_remote_access_tool", category="remote_access")
```

**Cross-Artifact:** H8 ist der erste Hunt der **vier** Artefakt-Typen kombiniert durchsucht:

| `artifact_type` | Quelle | Fundort-Label |
|-----------------|--------|---------------|
| `windows_service` | `security_check` | `Windows-Dienst` |
| `persistence_entry` | `security_check` | `Autostart-Eintrag` |
| `scheduled_task` | `security_check` | `Geplante Aufgabe` |
| `process_context` | `process_context` | `Aktiver Prozess` |

**Klassifikationslogik** (`_detect_rat_tool(name, value) → str | None`):
- Kombiniert `name + " " + value` → lowercase
- Substring-Match gegen alle Keys in `_RAT_TOOLS` (20 Einträge)
- Gibt Display-Name zurück (`"AnyDesk"`) oder `None`

**Erkannte Tools** (`_RAT_TOOLS`):
`AnyDesk`, `TeamViewer`, `RustDesk`, `Splashtop`, `Atera`, `ScreenConnect`, `ConnectWise`,
`UltraVNC`, `TightVNC`, `TigerVNC`, `RealVNC`, `MeshCentral`, `Radmin`, `LogMeIn`,
`Bomgar`, `BeyondTrust`, `Parsec`, `Supremo`, `Domotz`, `Tactical RMM`

**Erkannte Felder pro Finding:**

| Feld | Wert |
|------|------|
| `rule_id` | `hunt_remote_access_tool` |
| `severity` | `warning` |
| `confidence` | `medium` |
| `category` | `remote_access` |
| `finding_id` | `H-RAT-{idx:03d}` |

**Evidence-Struktur** (immer 3, optional 4):

| Title | Inhalt | Pflicht |
|-------|--------|---------|
| `"Remote-Access-Tool"` | erkannter Tool-Name | ✅ |
| `"Fundort"` | Artefakt-Typ human-readable | ✅ |
| `"Bezeichnung"` | `artifact.name` | ✅ |
| `"Pfad"` | `artifact.value` (wenn vorhanden) | optional |

**Dedup:** `seen_tools: set[str]` mit `tool_name.lower()` — AnyDesk in Dienst + Autostart = **ein** Finding.

**Abgrenzung zu `RemoteAccessHunt` (bestehendes Hunt Pack):**  
`RemoteAccessHunt` korreliert RDP-Status + Port-Listening (Netzwerk-Kontext).  
`RemoteAccessToolHunt` (H8) erkennt Tool-Präsenz in Artefakten, netzwerkstatus-unabhängig.  
Beide können für dasselbe Tool feuern — unterschiedliche Evidenz-Perspektiven.

**MITRE ATT&CK:** T1219 — Remote Access Software

**Teststruktur** (`tests/test_remote_access_tool_hunt.py`, 40 Tests):

```python
# Cross-Artifact Trigger (Dienst, Autostart, Task, Prozess)
def test_anydesk_in_service_name(self): ...
def test_rustdesk_in_process_context(self): ...
def test_screenconnect_in_scheduled_task(self): ...

# Kein Trigger (unbekanntes Tool, irrelevanter Typ, leer)
def test_unknown_tool_no_finding(self): ...
def test_irrelevant_artifact_type_skipped(self): ...
def test_vulnerability_artifact_skipped(self): ...

# Dedup (gleiches Tool cross-artifact = ein Finding)
def test_same_tool_in_service_and_autorun_one_finding(self): ...
def test_two_different_tools_two_findings(self): ...

# Unit Tests _detect_rat_tool (9 Tests)
def test_anydesk_detected(self): ...
def test_returns_display_name(self): ...
def test_unknown_returns_none(self): ...

# Integration (Engine-Registrierung, End-to-End, Clean-System)
def test_default_engine_contains_remote_access_tool_hunt(self): ...
def test_cross_artifact_end_to_end(self): ...
def test_no_rat_in_clean_artifacts(self): ...
```

---

### H9 — SuspiciousProcessPathHunt — Prozesse aus riskanten Pfaden erkennen

`hunting/suspicious_process_path_hunt.py` — `SuspiciousProcessPathHunt(BaseHunt)`  
Regel: `hunt_suspicious_process_path`

**Datenpfad:**
```
enrich_network_processes() → process_context_to_artifacts()
  → CollectedArtifact(artifact_type="process_context", raw_ref=exe_path)
  → SuspiciousProcessPathHunt.hunt()
  → Finding(rule_id="hunt_suspicious_process_path", category="execution")
```

**Pfad-Extraktion** (`_extract_exe_path(artifact)`):

| Quelle | Bedingung |
|--------|-----------|
| `raw_ref` | Primär — direkt `exe_path` aus `ProcessContext` |
| `path:` in `value` | Fallback — parst aus pipe-separated value-String |

**Klassifikationslogik** (`_is_suspicious_process_path(path)`):

| Pfad | Prüfwürdig? | Grund |
|------|-------------|-------|
| `C:\Users\Bob\AppData\Roaming\evil.exe` | ✅ Ja | `\AppData\` Segment |
| `C:\Users\Bob\Downloads\setup.exe` | ✅ Ja | `\Downloads\` Segment |
| `C:\Windows\Temp\dropper.exe` | ✅ Ja | `\Temp\` Segment (kein sicherer Prefix) |
| `C:\Windows\System32\svchost.exe` | ❌ Nein | Sicherer Prefix |
| `C:\Program Files\Chrome\chrome.exe` | ❌ Nein | Sicherer Prefix |

**Erkannte Felder pro Finding:**

| Feld | Wert |
|------|------|
| `rule_id` | `hunt_suspicious_process_path` |
| `severity` | `warning` |
| `confidence` | `medium` |
| `category` | `execution` |
| `finding_id` | `H-PPH-{idx:03d}` |

**Dedup:** `seen_paths: set[str]` mit `exe_path.lower()` — gleicher Prozess mit mehreren Verbindungen = **ein** Finding.

**Abgrenzung zu H8:**  
H8 erkennt bekannte **Tool-Namen** (AnyDesk, TeamViewer...) — unabhängig vom Pfad.  
H9 erkennt **riskante Pfade** — unabhängig vom Tool-Namen.  
AnyDesk aus AppData → beide feuern. TightVNC aus Program Files → nur H8.

**Teststruktur** (`tests/test_suspicious_process_path_hunt.py`, 45 Tests):

```python
# Pfad-Trigger (AppData, Temp, Downloads, Desktop, Public, Windows/Temp)
def test_appdata_roaming_creates_finding(self): ...
def test_windows_temp_creates_finding(self): ...   # ← Temp ist Temp, auch in C:\Windows\

# Kein Trigger (System32, SysWOW64, Program Files, leer, falscher Typ)
def test_system32_no_finding(self): ...
def test_program_files_no_finding(self): ...

# Dedup (gleicher Pfad mehrfach, case-insensitiv)
def test_same_exe_path_twice_one_finding(self): ...

# Unit Tests _is_suspicious_process_path (13 Tests)
# Unit Tests _extract_exe_path (4 Tests)
def test_raw_ref_used_when_present(self): ...
def test_fallback_parses_path_from_value(self): ...

# Integration
def test_h8_h9_orthogonal(self): ...  # ← AnyDesk aus AppData triggert beide
```

---

### H10 — SuspiciousInterpreterHunt — LOLBin/Script-Interpreter-Muster erkennen

`hunting/suspicious_interpreter_hunt.py` — `SuspiciousInterpreterHunt(BaseHunt)`  
Regel: `hunt_suspicious_interpreter`

**Datenpfad:**
```
process_context_to_artifacts()
  → CollectedArtifact(artifact_type="process_context", value=pipe_string)
  → SuspiciousInterpreterHunt.hunt()
      ← _extract_commandline(): parst 'cmd:' aus pipe-value
      ← _detect_suspicious_interpreter(): prüft Muster
  → Finding(rule_id="hunt_suspicious_interpreter", category="execution")
```

**Erkannte Muster** (7 Interpreter, je mit eigenem Trigger):

| Interpreter | Trigger | MITRE |
|-------------|---------|-------|
| `powershell` | `-EncodedCommand`/`-Enc`, `-ExecutionPolicy Bypass`, `-WindowStyle Hidden` | T1059.001 |
| `cmd.exe /c` | `http://`, `https://`, `curl`, `wget`, `iwr`, `Invoke-WebRequest` | T1059.003 |
| `wscript.exe` | jede Commandline | T1059.005 |
| `cscript.exe` | jede Commandline | T1059.005 |
| `mshta.exe` | jede Commandline | T1218.005 |
| `rundll32.exe` | Argument mit User-Pfad (`\AppData\`, `\Temp\`, ...) | T1218.011 |
| `regsvr32.exe` | Argument mit `http://`/`https://` (Squiblydoo) | T1218.010 |

**Wichtige Implementierungsdetails:**
- `startswith("powershell")` statt `in` — verhindert false match bei `cmd.exe /c powershell ...`
- `-NoProfile` allein ist kein ausreichendes Signal — wird ignoriert
- `cmd.exe /c` ohne Download-Muster → kein Finding (z.B. `cmd /c dir`)

**Abgrenzung zu H9:**  
H9 prüft den **Pfad** der Executable (AppData/Temp/...).  
H10 prüft die **Ausführungsart** (Commandline/Flags).  
PowerShell aus AppData → beide feuern. PowerShell aus System32 mit `-enc` → nur H10.

**Teststruktur** (`tests/test_suspicious_interpreter_hunt.py`, 47 Tests):

```python
# PowerShell-Flags (7 Tests)
def test_encoded_command_creates_finding(self): ...
def test_noprofile_alone_no_finding(self): ...  # ← Falsch-Positiv-Kontrolle

# cmd.exe Download-Muster (3 Tests)
def test_cmd_with_invoke_webrequest_creates_finding(self): ...  # cmd /c powershell...

# LOLBins (6 Tests)
def test_regsvr32_squiblydoo_creates_finding(self): ...
def test_rundll32_system_dll_no_finding(self): ...  # ← System32-Pfad = safe

# Unit Tests (12 Tests: _extract_commandline + _detect_suspicious_interpreter)
def test_extracts_cmd_segment(self): ...
def test_cmd_simple_dir_not_detected(self): ...  # ← cmd /c dir = safe

# Integration
def test_h9_h10_orthogonal(self): ...  # ← PowerShell aus AppData triggert beide
```

---

## Hunt Engine v1 — Coverage-Übersicht (Meilenstein)

**Status:** Abgeschlossen (2026-05-29) — 13 Hunt Packs in 5 Kategorien.

### Abgedeckte Angriffsflächen

| Kategorie | Hunt Pack | rule_id | Signal |
|-----------|-----------|---------|--------|
| **Persistence** | H5 `WindowsServiceHunt` | `hunt_suspicious_windows_service` | BinaryPath in Nutzerpfad / Shell-Interpreter |
| **Persistence** | H6 `UnquotedServicePathHunt` | `hunt_unquoted_service_path` | Leerzeichen im Pfad ohne Quotes |
| **Persistence** | H3 `AutorunRegistryHunt` | `hunt_suspicious_autorun_registry` | Run-Key in AppData/Temp/Interpreter |
| **Persistence** | S2 `ScheduledTaskHunt` | `hunt_suspicious_scheduled_task` | Task aus AppData/Temp/Shell-Interpreter |
| **Defense Evasion** | H7 `ServiceMasqueradingHunt` | `hunt_service_masquerading` | ServiceName = bekannter Kernprozess, Pfad außerhalb C:\Windows\ |
| **Remote Access** | H8 `RemoteAccessToolHunt` | `hunt_remote_access_tool` | Cross-artifact: AnyDesk/TeamViewer/VNC in Dienst/Autostart/Task/Prozess |
| **Execution** | H9 `SuspiciousProcessPathHunt` | `hunt_suspicious_process_path` | Prozess-EXE aus AppData/Temp/Downloads/Desktop/Public |
| **Execution** | H10 `SuspiciousInterpreterHunt` | `hunt_suspicious_interpreter` | PowerShell -enc/-bypass, wscript, mshta, Squiblydoo |
| **C2 / Network** | H11 `NetworkListenerHunt` | `hunt_network_listener_suspicious_path` | LISTEN-Socket + proc_exe in riskantem Pfad |
| **Baseline** | `RemoteAccessHunt` | `hunt_remote_access_stacking/listening` | RDP + Remote-Tool-Stacking |
| **Baseline** | `CveNetworkHunt` | `hunt_cve_network_exposure` | CVE ≥ 7.0 + passender Netzwerkprozess |
| **Baseline** | `UnsignedProcessNetworkHunt` | `hunt_unsigned_outbound/temp_path/parent` | Unsigniert + extern / Temp-Pfad / verdächtiger Parent |
| **Baseline** | `EventLogHunt` | `hunt_eventlog_*` | 17 Windows Event-IDs (4625, 4688, 7045, ...) |

### Orthogonale Dimensionen für `process_context`

```
H8   Was ist der Prozess?       → Remote Access Tool Name
H9   Wo läuft er her?           → Riskanter Executable-Pfad
H10  Wie wird er ausgeführt?    → Verdächtige Commandline / Interpreter-Flags
H11  Öffnet er einen Port?      → LISTEN-Socket (C2-Indikator)
```

Jede Dimension ist unabhängig — ein Prozess kann 1–4 Findings erzeugen.  
Bewusste Redundanz: Ein Compound Finding (C1) entsteht wenn mehrere Dimensionen gleichzeitig feuern.

### Was Hunt Engine v1 bewusst NICHT enthält

```
Kein Antivirus-Claim          — kein "Malware gefunden"
Kein Memory Scan              — kein Zugriff auf Prozess-Memory
Kein EDR-Ersatz               — keine automatische Isolation/Kill
Kein YARA / Signatur-Scan     — keine hashbasierte Erkennung
Keine Netzwerk-Payload-Analyse — kein Traffic-Mitschnitt, kein DPI
Keine automatische Änderung   — alles read-only, kein Deaktivieren/Löschen
Keine Garantie vollständiger Erkennung — Threat Hunting ≠ Antivirus
```

### C1 — Correlation Engine v1 (abgeschlossen)

Die Correlation Engine läuft **nach** der Hunt Engine (zweite Phase):
```
HuntEngine: CollectedArtifact[] → Finding[]
CorrelationEngine: Finding[]   → Compound Finding[]
```

**ProcessTrifectaCorrelation** (C1 v1):

| Signale | Severity | Confidence |
|---------|----------|------------|
| 2 von 3 (H9+H10 oder H9+H11 oder H10+H11) | `warning` | `high` |
| 3 von 3 (H9+H10+H11) | `critical` | `high` |

`rule_id: correlation_process_trifecta` · `finding_id: C-PTS-{idx:03d}`

Integration: `run_default_hunts_safe()` ruft `correlate_findings_safe(findings)` nach N10 auf.

---

## Einen neuen Home Security Check hinzufügen

Alle Checks folgen einem festen Muster. Schritte am Beispiel eines neuen "Firewall-Check":

### Schritt 1 — Funktion in `security_checks.py`

```python
def check_firewall_status() -> dict:
    """Prüft ob die Windows-Firewall aktiv ist.

    Bewertung:
        ok       → Firewall aktiv
        critical → Firewall deaktiviert
        unknown  → nicht auslesbar
    """
    ID    = "firewall"
    TITLE = "Windows-Firewall"

    if not _is_windows():
        return _unknown(ID, TITLE, "Nur auf Windows verfügbar.")

    out, ok = _run_powershell(
        "(Get-NetFirewallProfile | Where-Object Enabled -eq True).Count"
    )

    if not ok or not out.strip().isdigit():
        return _unknown(ID, TITLE)

    active_profiles = int(out.strip())

    if active_profiles > 0:
        return _make_check(
            id=ID, title=TITLE, status="ok",
            summary=f"Windows-Firewall ist aktiv ({active_profiles} Profile).",
            details=[f"Aktive Profile: {active_profiles}"],
            recommendation="Keine Aktion erforderlich.",
        )
    return _make_check(
        id=ID, title=TITLE, status="critical",
        summary="Windows-Firewall ist deaktiviert!",
        details=["Kein aktives Firewall-Profil gefunden"],
        recommendation=(
            "Aktiviere die Firewall: Start → Einstellungen → "
            "Windows-Sicherheit → Firewall & Netzwerkschutz."
        ),
    )
```

### Schritt 2 — In `run_home_security_checks()` eintragen

```python
def run_home_security_checks() -> list[dict]:
    checks = [
        check_windows_update_status,
        check_antivirus_status,
        check_smb_rdp_status,
        check_hosts_file,
        check_autostart_entries,
        check_browser_extensions,
        check_scheduled_tasks,   # S1 — Persistence: Geplante Aufgaben
        check_firewall_status,   # ← neu (Beispiel)
    ]
    return [check() for check in checks]
```

### Schritt 3 — Tests schreiben

```python
class TestCheckFirewallStatus(unittest.TestCase):

    @patch("security_checks._is_windows", return_value=False)
    def test_non_windows_returns_unknown(self, _):
        result = sc.check_firewall_status()
        self.assertEqual(result["status"], "unknown")

    @patch("security_checks._is_windows", return_value=True)
    @patch("security_checks._run_powershell", return_value=("3", True))
    def test_active_firewall_is_ok(self, _, __):
        result = sc.check_firewall_status()
        self.assertEqual(result["status"], "ok")

    @patch("security_checks._is_windows", return_value=True)
    @patch("security_checks._run_powershell", return_value=("0", True))
    def test_no_profiles_is_critical(self, _, __):
        result = sc.check_firewall_status()
        self.assertEqual(result["status"], "critical")

    @patch("security_checks._is_windows", return_value=True)
    @patch("security_checks._run_powershell", return_value=("", False))
    def test_powershell_failure_returns_unknown(self, _, __):
        result = sc.check_firewall_status()
        self.assertEqual(result["status"], "unknown")
```

### Schritt 4 — Tests laufen lassen

```bash
python -m unittest tests/test_security_checks.py -v
# Alle Tests müssen grün sein
```

Fertig. Der Check erscheint automatisch im HTML-Report unter "PC-Sicherheitschecks" — keine weiteren Änderungen an `triage.py` oder dem Report nötig.

---

---

## Ein neues Hunt Pack schreiben

Hunt Packs prüfen Hypothesen gegen normalisierte Artefakte. Sie sind vollständig eigenständig
und kennen weder `triage.py` noch `security_checks.py` — nur `CollectedArtifact` und `Finding`.

### Schritt 1 — Klasse anlegen in `hunting/`

```python
# hunting/my_new_hunt.py
from __future__ import annotations
from collectors.base_collector import CollectedArtifact
from findings import Evidence, Finding
from hunting.base_hunt import BaseHunt

class MyNewHunt(BaseHunt):
    def hunt(self, artifacts: list[CollectedArtifact]) -> list[Finding]:
        results: list[Finding] = []
        # Artefakte filtern und Hypothesen prüfen
        for a in artifacts:
            if a.artifact_type == "persistence_entry" and "mein_keyword" in a.value.lower():
                results.append(Finding(
                    finding_id="H-MNH-001",
                    rule_id="my_hunt_rule",
                    severity="warning",
                    confidence="medium",
                    category="my_category",
                    title="Kurzer, klarer Titel",
                    summary="Was wurde beobachtet. Kein Malware-Claim.",
                    evidence=(Evidence(
                        source=a.source, check_id=a.artifact_type,
                        title=a.name, value=a.value, raw_ref=a.raw_ref,
                    ),),
                    recommendation="Was der Nutzer prüfen soll.",
                ))
        return results
```

### Schritt 2 — Tests schreiben (Test-first)

```python
# tests/test_my_new_hunt.py
from hunting.my_new_hunt import MyNewHunt

class TestMyNewHunt(unittest.TestCase):
    def test_empty_artifacts_returns_empty(self):
        self.assertEqual(MyNewHunt().hunt([]), [])

    def test_matching_artifact_creates_finding(self):
        artifact = CollectedArtifact(
            source="security_check", artifact_type="persistence_entry",
            name="MeinTool", value="mein_keyword.exe",
            raw_ref=None, timestamp="2026-05-25T12:00:00",
        )
        result = MyNewHunt().hunt([artifact])
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].rule_id, "my_hunt_rule")

    def test_finding_does_not_claim_malware(self):
        # Kein Finding darf Malware-Vokabular enthalten
        ...
```

### Schritt 3 — In `build_default_hunt_engine()` registrieren

Neue Hunt Packs kommen als eine Zeile in `hunting/default_engine.py`.
`HuntEngine`, `triage.py` und die GUI bleiben unangetastet.

```python
# hunting/default_engine.py
from hunting.my_new_hunt import MyNewHunt
from hunting.remote_access_hunt import RemoteAccessHunt
from hunting.unsigned_process_hunt import UnsignedProcessNetworkHunt

def build_default_hunt_engine() -> HuntEngine:
    return HuntEngine(hunts=[
        RemoteAccessHunt(),
        SuspiciousCveNetworkHunt(),
        UnsignedProcessNetworkHunt(),
        MyNewHunt(),   # ← neu
    ])
```

Wenn das Hunt Pack **zusätzliche Artefakte** braucht (z. B. ProcessContext),
nutze `extra_artifacts` in `engine.run()` — nicht den Adapter-Pfad erweitern.
Siehe `_enrich_process_context_safe()` in `default_engine.py` als Muster.

### Regeln für Hunt Packs

- **Kein Systemcall** — Hunt Packs lesen nur Artefakte, kein `subprocess`, kein Registry-Zugriff
- **Kein Malware-Claim** — "prüfenswert" ist der stärkste zulässige Ausdruck
- **Dedup** — mehrere gleichartige Artefakte → ein Finding (z. B. via `seen: set[str]`)
- **Confidence** korrekt setzen: `high` nur wenn Signal eindeutig (LISTEN-Socket + bekanntes Tool),
  `medium` wenn zwei Indikatoren, `low` wenn ein schwaches Signal
- **Evidence vollständig** — jedes Finding braucht mind. ein Evidence mit `raw_ref`

---

## Das Bewertungsschema

Jeder Check gibt einen der vier Status zurück:

| Status | Wann | Beispiel |
|--------|------|---------|
| `ok` | Alles in Ordnung | Update vor 3 Tagen |
| `warning` | Auffälligkeit, kein Notfall | Update vor 20 Tagen |
| `critical` | Dringender Handlungsbedarf | SMBv1 aktiv |
| `unknown` | Nicht auslesbar | Kein Admin-Recht, kein Windows |

**Regeln:**
- Niemals `ok` wenn nur "nicht geprüft werden konnte"
- Niemals "Malware gefunden" wenn nur ein verdächtiger Eintrag erkannt wurde
- `unknown` ist besser als geraten

---

## PowerShell-Befehle

PowerShell darf nur für read-only Abfragen verwendet werden:

```python
# Korrekte Verwendung
out, ok = _run_powershell("Get-HotFix | Sort-Object InstalledOn -Descending | ...")

# Timeout und Fehler werden automatisch behandelt
# Bei Fehler: out="", ok=False → der Check gibt "unknown" zurück
```

Keine Schreibbefehle (`Set-`, `Disable-`, `Enable-`) ohne ausdrückliche Nutzerbestätigung.

---

## Datenschutz-Checkliste für neue Features

Vor jedem neuen Feature prüfen:

- [ ] Werden persönliche Daten (Namen, Passwörter, Dateipfade) gelesen?
- [ ] Werden externe APIs aufgerufen? → Consent-Dialog nötig
- [ ] Werden Daten hochgeladen? → Opt-in erforderlich
- [ ] Wird die Hosts-Datei / Registry nur gelesen (nicht geschrieben)?
- [ ] Ist der Status `unknown` implementiert für den Fall fehlender Rechte?

---

## Häufige Probleme

**Problem:** `ModuleNotFoundError: No module named 'requests'`  
**Lösung:** `pip install requests psutil`

**Problem:** PowerShell-Checks schlagen fehl (Rechtefehler)  
**Lösung:** Tool als Administrator starten

**Problem:** NVD API antwortet nicht  
**Lösung:** `python triage.py --clear-cache` — Cache leeren und erneut versuchen.  
Alternativ: Der Scan läuft durch, betroffene Pakete werden übersprungen.

**Problem:** Windows-Defender-Check gibt `unknown` zurück  
**Lösung:** `Get-MpComputerStatus` benötigt auf manchen Systemen erhöhte Rechte.

**Problem:** Tests schlagen fehl auf Windows (PermissionError bei Hosts-Datei)  
**Lösung:** Tests verwenden temporäre Dateien — kein echter Hosts-Pfad wird geöffnet.  
Prüfen ob der Test `hosts_path=Path(tempfile...)` übergibt.

---

## CVE-Klassifizierung verstehen

Das CVE-Match-Quality-System verhindert False Positives durch 5 Gates:

```
classify_cve_match(package_name, version, cve_dict)
  │
  ├─ Gate 1: CPE-Typ = 'a' (Application)?        sonst → filtered
  ├─ Gate 2: Produkt-Ratio (unmatched < matched)? sonst → filtered
  │          └─ Vendor-Wörter werden subtrahiert (z. B. "nvidia" aus "nvidia_container_toolkit")
  ├─ Gate 3: Platform-Filter (android/ios)?       sonst → filtered
  ├─ Gate 4: Versions-Range vorhanden?
  │          ├─ Version im Range   → confirmed (CONF_HIGH)
  │          └─ Version außerhalb  → filtered
  └─ Gate 5: CVE-Alter?
             ├─ < 8 Jahre + kein Range → likely (CONF_MEDIUM)
             └─ ≥ 8 Jahre + kein Range → needs_review (CONF_LOW)
```

**Status-Bedeutung für den Report:**
- `confirmed` / `likely` → orangene Karte in "Handlungsbedarf"
- `needs_review` → kollapsibel in "🔍 Zur Prüfung" (kein Alarm)
- `filtered` → unsichtbar im Report

**Cache-Versionierung:** `_CLASSIFIER_VERSION = 2` — bei Änderungen an der Klassifizierungs-Logik erhöhen. Veraltete Cache-Einträge werden beim nächsten Scan automatisch neu von NVD geladen.

---

## Architektur-Entscheidungen (Kurzversion)

Vollständige Begründungen in `docs/arc42.md`.

| Entscheidung | Kurz |
|---|---|
| Einheitliches Check-Format | Neuer Check → kein Report-Umbau |
| Optionaler Import `security_checks.py` | CVE-Scan läuft auch ohne Modul |
| `unknown` statt Raten | Ehrlichkeit vor falscher Sicherheit |
| Keine Auto-Patches | Nutzer bestätigt jeden Patch einzeln |
| CVE 5-Gate-Klassifizierung | Keine "Malware gefunden"-Aussage ohne Beweis |
| Cache `_CLASSIFIER_VERSION` | Logik-Änderungen invalidieren automatisch den Cache |
| breach_check.py disabled | Email-Check opt-in, kein Netzwerk ohne Zustimmung |
| Ruff zwei Stufen | Hart blockiert, weich warnt — Struktur ohne Reibung |
| 1195 Tests | Alle externen Abhängigkeiten gemockt — vollständige Abdeckung |
| Report Data Model (Commit 8) | Strikte Trennung Daten/Rendering — mehrere Renderer möglich |
| Template-Renderer (Commit 9) | Jinja2 + inline CSS → offline-ready, keine externen Dependencies |
| Findings-Regeln konservativ | Kein Malware-Claim ohne Nachweis — "unbekannt" ≠ "bösartig" |
| Hunt Engine parallel | Neuer Datenpfad neben Findings Engine — kein Refactor der bestehenden Logik |
| CollectedArtifact frozen | Unveränderliche Artefakte — Hunt Packs können sich nicht gegenseitig beeinflussen |
| Hunt-Exception-Isolation | Crashendes Hunt Pack stoppt nicht die anderen — Findings bleiben erhalten |
| Artifact Adapters als Grenze | Scan-Rohdaten werden einmalig normalisiert — Hunt Packs arbeiten nur auf Artefakten |
| `build_default_hunt_engine()` als einziger Registrierungspunkt | Neue Hunt Packs als eine Zeile — kein Plugin-System, kein Registry-Muster (YAGNI) |
| `run_default_hunts_safe()` crash-sicher | Fehler in Hunts dürfen Triage/GUI nie abbrechen — `[]` statt Exception |
| Zwei getrennte Finding-Sektionen im Report | Triage Findings (deterministisch) ≠ Threat Hunting Findings (hypothesenbasiert) — Herkunft bleibt rückverfolgbar |
| Hunt Engine Web-only (vorerst) | CLI und `generate_html_report()` unverändert — Hunt Engine optional zugeschaltet ohne Risiko |
| Evidence pro Finding als Flat-List | `_collect_evidence_items()` normalisiert alle Evidence-Objekte — keine eigene Artefakt-DB nötig |
| Software Updater read-only | Web-GUI zeigt winget-Befehle mit Copy-Button — kein echtes Install ohne CLI-Bestätigung |
| config.py als eigenes Modul | Settings-Persistenz sauber getrennt — `load_config()` / `save_config()` mit sicheren Defaults |
| SQLite-Persistenz für Scans | ACID-Transaktionen + WAL — kein Datenverlust bei Absturz/Neustart; max 50 Scans FIFO (`data/scans.db`) |
| JSON-Persistenz für Settings | `data/config.json` — kein API-Key im Code, kein Upload ohne Zustimmung |
| `extra_artifacts` in HuntEngine | Zusätzliche Enrichment-Daten fließen in den Artifact-Flow ein — bestehende Adapter bleiben unverändert |
| Process Context lokal + read-only | SHA-256, Signatur, Parent-Process — kein Upload, kein VirusTotal, kein LAN-Scan |
| Allowlist reduziert Noise, nicht Vertrauen | Allowlisted Prozesse (python, node, java) erscheinen in Evidence, erzeugen nur kein eigenständiges Finding |
| `_enrich_process_context_safe()` crash-sicher | Enrichment-Fehler (psutil, PowerShell, I/O) geben `[]` zurück — Hunt Engine läuft ohne Process Context weiter |
