# Arc42: HuntingThreats Security Triage & Threat Hunting

**Version 0.7.1-dev** — Web-GUI + Hunt Engine + SQLite Scan Store + Scheduled Task Hunt  
**Tests:** 1770 grün | Ruff: clean | Stand: 2026-05-27

---

## 1. Einführung und Ziele

### 1.1 Aufgabenstellung

HuntingThreats ist ein **lokales Security-Triage- und Threat-Hunting-Tool** für Windows. Es sammelt Systemdaten, bewertet Schwachstellen, erkennt verdächtige Zusammenhänge und erstellt **nachvollziehbare Findings mit vollständigen Beweisketten**.

**Kernprinzip:** Threat Hunting = Hypothesen bilden → Daten prüfen → Belege korrelieren → Findings ableiten

**SOC-Workflow:**
```
Raw Data → Enrichment → Correlation → Finding → Next Action → Report
```

### 1.2 Nicht-Ziele

- ❌ Kein Antivirus oder EDR-Ersatz
- ❌ Keine automatische Malware-Erkennung oder -Entfernung
- ❌ Keine Patch-Installation über Web-GUI
- ❌ Kein Upload ohne explizites Opt-in
- ❌ Keine Aussagen: "Malware gefunden", "infiziert", "kompromittiert"

---

## 2. Lösungsstrategie

### 2.1 Fünf-Schichten-Pipeline

```
[Collector Layer]     → CVE-Scan, Security Checks, Network Analysis
        ↓
[Artifact Adapter]   → CollectedArtifact (typed, frozen)
        ↓
[Findings Engine]    → Korrelation via Regeln → Finding + Evidence
        ↓
[Hunt Engine]        → Hypothesen-basierte Findings (parallel)
        ↓
[Report + Web-GUI]   → HTML-Report, Dashboard, Findings, CVE-Review
```

### 2.2 CVE-Confidence-Engine

**5-Gate-Bewertung** pro CVE-Treffer:
1. CPE-Typ-Filter (nur Application)
2. Produkt-Ratio (Vendor-Wort-Subtraktion)
3. Platform-Filter (android/ios → filtered)
4. Versions-Range-Check
5. Alters-Threshold (≥8 Jahre → needs_review)

### 2.3 Triage Findings Engine

Conservative Severity Matrix:

| Match-Status | CVSS | Severity | Confidence |
|---|---|---|---|
| confirmed | ≥ 9.0 | critical | high |
| confirmed | ≥ 7.0 | warning | high |
| likely | ≥ 7.0 | warning | medium |
| likely | < 7.0 | — (ignored) | — |
| needs_review | — | — (ignored) | — |

### 2.4 Hunt Engine

Läuft parallel zur Triage Findings Engine. Crashes der Hunt Engine blockieren nie den Report.

| Hunt Pack | Regeln | Prinzip |
|---|---|---|
| `RemoteAccessHunt` | `hunt_remote_access_stacking`, `hunt_remote_access_listening` | Remote-Zugänge korrelieren |
| `CveNetworkHunt` | `hunt_cve_network_exposure` | CVE ≥ 7.0 + aktive Netzwerkexposition |
| `UnsignedProcessNetworkHunt` | `hunt_unsigned_outbound`, `hunt_suspicious_parent`, `hunt_temp_path_process` | Unsignierter/verdächtiger Prozess + externe Netzwerkaktivität |
| `StartedUserPathProcessHunt` | `hunt_started_user_path_process` | Neuer Prozess aus AppData/Temp/Downloads während Scan (N8) |
| `ProcessNetworkActivityHunt` | `hunt_started_user_path_process_with_network` | N8 + Netzwerkaktivität korreliert → warning/high (N10) |
| `EventLogHunt` | `hunt_new_service`, `hunt_failed_logon`, u.a. | 17 Windows Event-IDs als Hunt Findings (H6) |
| `ScheduledTaskHunt` | `hunt_suspicious_scheduled_task` | Prüfwürdige geplante Aufgabe (AppData/Shell-Interpreter/kein Author ohne Program-Files-Pfad) (S2) |

### 2.5 Triage Attention Score

Transparente Formel — kein "System Risk Score":

```
critical Findings × 25 (max 50)
warning  Findings × 10 (max 30)
actionable CVEs   ×  8 (max 20)
Hunt Findings     ×  8 (max 16)
─────────────────────────────────
Gesamt capped bei 100
```

### 2.6 Web-GUI (ab 0.5.0-dev)

Flask-basiertes SOC-Dashboard. Read-only — keine Patch-Installation über Browser.  
Scan-Daten werden in einer lokalen SQLite-Datenbank persistiert (`data/scans.db`).  
ACID-Transaktionen + WAL-Modus — kein Datenverlust bei Server-Neustart oder Absturz. Bis zu 50 Scans im Verlauf (FIFO).

---

## 3. Bausteinsicht

### 3.1 Kernmodule

| Modul | Verantwortung |
|-------|--------------|
| `triage.py` | Hauptorchestrator — CVE-Scan, Klassifizierung, Report, Dispatch |
| `findings.py` | Triage Findings Engine — Evidence-Modell, Korrelationsregeln |
| `security_checks.py` | 8 lokale Windows-Sicherheitschecks (Read-only); inkl. `check_scheduled_tasks()` (S1) |
| `report_renderer.py` | Jinja2-Template-Renderer — standalone + embedded |
| `web_app.py` | Flask-App — Routen, Scan-Trigger, Template-Rendering |
| `web_scan_store.py` | SQLite-Store (`data/scans.db`) — ACID, WAL, max 50 Scans, JSON-Migration (DB-1) |
| `score.py` | `calculate_triage_attention_score()` — transparente Formel |
| `config.py` | Settings-Persistenz — load/save config.json, Cache-Verwaltung |
| `scan_job_store.py` | Background-Job Store — ScanJob (pending/running/completed/failed) (G11) |
| `false_positive_store.py` | FP-Markierungen per rule_id — scan-übergreifend persistiert |
| `collectors/network/snapshot.py` | Network Snapshot Collector — Interfaces, DNS, Routen, Verbindungen, ARP |
| `collectors/process_enrichment.py` | ProcessContext Collector — SHA256, Signatur, Parent, Pfad-Klassifikation |
| `hunting/hunt_events.py` | HuntEvent + NetworkFlowEvent — typisierte SOC-Events mit vollem Kontext |
| `hunting/network_identity.py` | LocalInterface, MAC-Lookup, Flow-Direction |
| `hunting/process_context_adapter.py` | process_context → CollectedArtifact Adapter |
| `hunting/unsigned_process_hunt.py` | UnsignedProcessNetworkHunt — 3 Regeln (unsigned/parent/temp_path) |
| `hunting/process_diff_hunt.py` | StartedUserPathProcessHunt + ProcessNetworkActivityHunt (N8/N10) |
| `hunting/scheduled_task_hunt.py` | ScheduledTaskHunt — `hunt_suspicious_scheduled_task`, 1 Finding pro Task (S2) |
| `hunting/event_log_hunt.py` | EventLogHunt — 17 Event-IDs als Hunt Findings (H6) |

### 3.2 Hunt Engine Pakete

| Modul | Verantwortung |
|-------|--------------|
| `hunting/base_hunt.py` | BaseHunt ABC — hunt(artifacts) → list[Finding] |
| `hunting/engine.py` | HuntEngine — run() / run_artifacts() Orchestrator |
| `hunting/default_engine.py` | build_default_hunt_engine() + run_default_hunts_safe() — 7 Hunt Packs |
| `hunting/remote_access_hunt.py` | RemoteAccessHunt — 2 Regeln (stacking, listening) |
| `hunting/cve_network_hunt.py` | SuspiciousCveNetworkHunt — CVE ≥ 7.0 + Netzwerk |
| `hunting/unsigned_process_hunt.py` | UnsignedProcessNetworkHunt — 3 Regeln |
| `hunting/process_diff_hunt.py` | StartedUserPathProcessHunt (N8) + ProcessNetworkActivityHunt (N10) |
| `hunting/event_log_hunt.py` | EventLogHunt — 17 Windows Event-IDs (H6) |
| `hunting/scheduled_task_hunt.py` | ScheduledTaskHunt — `hunt_suspicious_scheduled_task` (S2) |
| `hunting/artifact_adapters.py` | security/network/cve/scheduled_task → CollectedArtifact[]; parst ⚠-Zeilen aus `check_scheduled_tasks()` |
| `hunting/process_network_linker.py` | link_started_processes_to_network_flows() — PID/Name-Match (N9) |

### 3.3 Web-Routen

| Route | Template | Datenquelle |
|-------|----------|-------------|
| `GET /` | dashboard.html | get_latest_scan() |
| `GET /triage-run` | triage_run.html | statisch |
| `GET /findings` | findings.html | latest_scan.report_data["findings/hunt_findings"] |
| `GET /evidence` | evidence.html | _collect_evidence_items(findings, hunt_findings) |
| `GET /cve-review` | cve_review.html | latest_scan.report_data["actionable/review_only_cves"] |
| `GET /updates` | updates.html | _build_update_packages(actionable_cves) |
| `GET /report` | reports_hub.html | get_latest_scan() |
| `GET /report/latest` | app_report.html | get_latest_scan() |
| `GET /settings` | settings.html | load_config() + get_cache_info() |
| `POST /settings/save` | — (redirect) | save_config(form_data) |
| `POST /settings/clear-cache` | — (redirect) | clear_cache() |
| `GET /hunt-events` | hunt_events.html | hunt_findings_to_flow_events() |
| `GET /hunt-packs` | hunt_packs.html | build_default_hunt_engine() |
| `GET /scan-store` | scan_store.html | list_scans() |
| `POST /scan/security-only` | app_report.html | run_security_only_web_scan() |
| `POST /scan/full` | app_report.html | run_full_web_scan() + Hunt Engine + ProcessContext |

### 3.4 Datenmodell

```python
@dataclass(frozen=True)
class Evidence:
    source:   str    # "security_check" | "network" | "cve" | "autostart"
    check_id: str    # "smb_rdp", "antivirus", "cve_scan"
    title:    str
    value:    str
    raw_ref:  str | None

@dataclass(frozen=True)
class Finding:
    finding_id:     str
    rule_id:        str    # "remote_access_stacking", "hunt_cve_network_exposure"
    severity:       str    # "critical" | "warning" | "info"
    confidence:     str    # "high" | "medium" | "low"
    category:       str
    title:          str
    summary:        str
    evidence:       tuple[Evidence, ...]
    recommendation: str

@dataclass(frozen=True)
class ScanResult:         # web_scan_store
    scan_id:     str      # UUID
    created_at:  str      # ISO 8601
    scan_type:   str      # "full" | "security_only"
    report_data: dict     # vollständiger get_report_data() Output
```

---

## 4. Laufzeitsicht

### 4.1 Web-Scan-Flow (POST /scan/full)

```
Browser → POST /scan/full (consent_network=true)
    ↓
run_full_web_scan()
    ├─ get_system_info()
    ├─ collect_software()
    ├─ scan_cves(packages)                ← NVD API mit 24h-Cache
    ├─ run_network_analysis()             ← nur mit Consent
    ├─ run_home_security_checks_safe()    ← 8 Checks inkl. check_scheduled_tasks()
    ├─ build_findings_safe()              ← Triage Findings Engine
    └─ run_default_hunts_safe()           ← 7 Hunt Packs (crash-safe)
           └─ ScheduledTaskHunt           ← S2: parst ⚠-Zeilen → 1 Finding pro Task
    ↓
get_report_data(...)
    ↓
save_latest_scan(report_data, "full")     ← SQLite INSERT + FIFO-Trim (data/scans.db)
    ↓
render_report_html(report_data, embedded=True)
    ↓
render_template("app_report.html", report_content=...)
    ↓
Browser zeigt Report in App-Shell (Sidebar + Topbar)
```

### 4.2 Dashboard-Load

```
Browser → GET /
    ↓
get_latest_scan()   ← SELECT * FROM scans ORDER BY created_at DESC LIMIT 1
    ↓
calculate_triage_attention_score(summary, findings, hunt_findings)
    ↓
render_template("dashboard.html",
    scan_result=..., summary=..., sys_info=...,
    findings=..., hunt_findings=..., attention_score=...)
```

---

## 5. Querschnittliche Konzepte

### 5.1 Testing

- **1770 Unit-Tests** (100% grün)
- TDD: Tests zuerst (red → green)
- Kein Windows nötig — alles per Mock
- Regression-Tests für bekannte Live-Bugs (z.B. CVE score=None, S2-FP Adobe/NVIDIA)
- `_TempDbMixin` für SQLite-Test-Isolation (kein Global-State zwischen Test-Klassen)

### 5.2 Datenschutz / Consent

| Prinzip | Umsetzung |
|---------|-----------|
| Privacy by Design | Kein PII, Hostname gehashed |
| Netzwerk nur mit Consent | `skip_consent=True` nur für Web-GUI (transparent) |
| Read-only Web-GUI | Keine Patch-Installation über Browser |
| Lokale Persistenz | `data/scans.db` (SQLite) + `data/config.json` — nicht im Repo |

### 5.3 Fehlerbehandlung

| Fehlerart | Behandlung |
|---|---|
| Hunt Engine Exception | `run_default_hunts_safe()` → gibt `[]` zurück, loggt |
| CVE score=None | `(score or 0)` im Template und Route |
| Scan-Fehler | HTTP 500 mit ruhiger Fehlerseite |
| Kein Scan vorhanden | `get_latest_scan()` → `None`, Dashboard zeigt Leerzustand |
| SQLite-Transaktion fehlgeschlagen | `_db()` Context Manager → `conn.rollback()`, Exception re-raised |
| PowerShell-Fehler in Checks | `_run_powershell()` → `unknown` Status, kein Absturz |

### 5.4 Design-Entscheidungen

| Entscheidung | Rationale |
|---|---|
| Frozen Dataclasses | Immutabilität = Nachvollziehbarkeit |
| Conservative Severity Matrix | Falsch-positive vermeiden |
| "Triage Attention Score" statt "System Risk" | Transparenz, kein Fake-Score |
| needs_review ≠ Alarm | Klare Nutzer-Kommunikation |
| Hunt Engine crash-safe | Findings Engine darf nicht durch Hunt-Fehler blockiert werden |
| SQLite statt JSON (DB-1) | ACID-Transaktionen verhindern Datenverlust; WAL für parallele Reads; keine neue Dependency (stdlib) |
| `_SAFE_EXECUTE_PATHS` in S2 (S2-FP) | Program-Files-Tasks ohne Author sind normales Vendor-Verhalten — kein Verdachtsindiz |
| ScheduledTaskHunt: 1 Finding pro Task | Deduplication per TaskName (case-insensitive) — kein Finding-Flood |
| Kein Malware-Claim in S1/S2 | Scheduled Tasks prüfwürdig ≠ "Malware gefunden" |

---

**Letzte Aktualisierung:** 2026-05-27  
**Tests:** 1770 grün | Ruff: clean | Version: 0.7.1-dev
