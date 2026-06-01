# UML-Diagramme — HuntingThreats Security Triage Tool

**Stand:** 2026-05-27 (v0.7.1-dev: SQLite Scan Store DB-1, Scheduled Task Hunt S1/S2, S2-FP, 1770 Tests)  
Alle Diagramme in PlantUML und Mermaid.

---

## 1. Komponentendiagramm

### PlantUML

```plantuml
@startuml Triage-Komponenten

skinparam componentStyle rectangle
skinparam backgroundColor #0a0f1a
skinparam ComponentBackgroundColor #162030
skinparam ComponentBorderColor #1e3050
skinparam ComponentFontColor #e0e6f0
skinparam ArrowColor #00d4ff
skinparam NoteBackgroundColor #0d1421
skinparam NoteBorderColor #1e3050
skinparam NoteFontColor #7a8a9a

package "triagetool" {
    [triage_launcher.py] <<Launcher>>
    [triage.py]          <<Orchestrator>>
    [security_checks.py] <<8 Checks + S1 Scheduled Tasks>>
    [findings.py]        <<Findings Engine>>
    [web_app.py]         <<Flask App>>
    [web_scan_store.py]  <<SQLite Store DB-1>>
    [score.py]           <<Attention Score>>
    [config.py]          <<Settings-Persistenz>>
    [false_positive_store.py] <<FP-Markierungen>>
    [collectors/network/snapshot.py] <<Network Snapshot>>
    [collectors/process_enrichment.py] <<ProcessContext Collector>>
}

package "Hunt Engine — Events + Context" {
    [hunting/unsigned_process_hunt.py] <<3 Regeln: unsigned/parent/temp>>
    [hunting/hunt_events.py]          <<NetworkFlowEvent + HuntEvent>>
    [hunting/network_identity.py]     <<LocalInterface + MAC + Direction>>
    [hunting/process_context_adapter.py] <<ProcessContext → Artifact>>
    [hunting/process_network_linker.py] <<N9: PID/Name-Match>>
}

package "Hunt Engine — Packs (7 aktiv)" {
    [hunting/base_hunt.py]        <<ABC>>
    [hunting/engine.py]           <<Orchestrator>>
    [hunting/default_engine.py]   <<Factory + Safe Runner>>
    [hunting/remote_access_hunt.py] <<2 Regeln>>
    [hunting/cve_network_hunt.py] <<CVE + Netzwerk>>
    [hunting/artifact_adapters.py] <<Adapter + ⚠-Parser>>
    [hunting/unsigned_process_hunt.py] <<3 Regeln: UPO/SPP/TPP>>
    [hunting/process_diff_hunt.py] <<N8/N10: UserPath + Network>>
    [hunting/event_log_hunt.py]   <<H6: 17 Event-IDs>>
    [hunting/scheduled_task_hunt.py] <<S2: hunt_suspicious_scheduled_task>>
    [hunting/process_context_adapter.py] <<ProcessContext Adapter>>
}

package "Process Enrichment (P1)" {
    [collectors/process_enrichment.py] <<ProcessContext + Enrichment>>
}

package "Rendering" {
    [report_renderer.py]    <<Template Renderer>>
    [templates/report.html] <<standalone + embedded>>
    [templates/dashboard.html] <<SOC Dashboard>>
    [templates/findings.html]  <<Findings Page>>
    [templates/evidence.html]  <<Evidence + Detail Panel>>
    [templates/cve_review.html] <<CVE Review>>
    [templates/updates.html]   <<Software Updater (read-only)>>
    [templates/settings.html]  <<Settings>>
    [templates/app_report.html] <<App Shell>>
    [static/style.css]      <<Design-Tokens>>
}

package "Persistenz" {
    [data/scans.db]    <<SQLite, lokal, nicht im Repo>>
    [data/config.json] <<lokal, nicht im Repo>>
}

package "Extern" {
    [NVD/NIST API]       <<CVE-Daten, 24h-Cache>>
}

package "Windows (lokal)" {
    [Registry]           <<read-only>>
    [PowerShell]         <<read-only>>
}

[triage_launcher.py]  --> [triage.py]
[web_app.py]          --> [triage.py]               : run_full_web_scan()
[web_app.py]          --> [web_scan_store.py]        : save/get_latest_scan()
[web_app.py]          --> [score.py]                 : calculate_triage_attention_score()
[web_app.py]          --> [config.py]                : load_config() / save_config()
[web_app.py]          --> [hunting/default_engine.py] : run_default_hunts_safe()
[config.py]           --> [data/config.json]
[triage.py]           --> [security_checks.py]
[triage.py]           --> [findings.py]
[triage.py]           --> [report_renderer.py]
[web_scan_store.py]   --> [data/scans.db]
[hunting/engine.py]   --> [hunting/remote_access_hunt.py]
[hunting/engine.py]   --> [hunting/cve_network_hunt.py]
[report_renderer.py]  --> [templates/report.html]
[report_renderer.py]  --> [static/style.css]
[triage.py]           ..> [triage_report.html] : (alt: generate_html_report)
[triage.py]           --> [NVD/NIST API]       : CVE-Abfrage
[triage.py]           ..> [huntingthreats.de]  : Upload (opt-in)
[security_checks.py]  --> [Registry]
[security_checks.py]  --> [PowerShell]
[security_checks.py]  --> [Hosts-Datei]
[hunting/default_engine.py] --> [collectors/process_enrichment.py] : enrich_network_processes()
[collectors/process_enrichment.py] --> [PowerShell] : Get-AuthenticodeSignature
[hunting/process_context_adapter.py] --> [collectors/process_enrichment.py] : ProcessContext
[hunting/engine.py]   --> [hunting/unsigned_process_hunt.py]

@enduml
```

### Mermaid

```mermaid
graph TD
    Launcher[triage_launcher.py\nLauncher]
    Triage[triage.py\nOrchestrator]
    Checks[security_checks.py\nHome Security Checks]
    Findings[findings.py\nFindings Engine]
    Breach[breach_check.py\ndisabled by default]
    Renderer[report_renderer.py\nTemplate Renderer]
    WebApp[web_app.py\nFlask App]
    Store["web_scan_store.py\nSQLite Store DB-1"]
    Score[score.py\nAttention Score]
    Config[config.py\nSettings-Persistenz]
    HuntEngine["hunting/default_engine.py\nHunt Engine Factory (7 Packs)"]
    UnsignedHunt["hunting/unsigned_process_hunt.py\n3 Regeln: UPO/SPP/TPP"]
    SchedHunt["hunting/scheduled_task_hunt.py\nS2: hunt_suspicious_scheduled_task"]
    ProcessEnrich["collectors/process_enrichment.py\nProcessContext + Enrichment"]
    ProcessAdapter["hunting/process_context_adapter.py\nProcessContext Adapter"]
    Template[templates/\nJinja2 Templates]
    CSS[static/style.css\nStylesheet]
    ScanDB[data/scans.db\nSQLite, lokal]
    ConfigJSON[data/config.json\nlokal]
    NVD[NVD/NIST API\nextern]
    Upload[huntingthreats.de\nUpload, opt-in]
    Registry[Windows Registry\nread-only]
    PS[PowerShell\nread-only]

    Launcher -->|startet| Triage
    WebApp -->|run_full_web_scan| Triage
    WebApp -->|save/get| Store
    WebApp -->|calculate| Score
    WebApp -->|load/save| Config
    WebApp -->|run_default_hunts_safe| HuntEngine
    Store --> ScanDB
    Config --> ConfigJSON
    HuntEngine -->|hunt| SchedHunt
    Triage -->|optional import| Checks
    Triage -->|korreliert| Findings
    Triage -->|get_report_data| Renderer
    Renderer -->|lädt| Template
    Renderer -->|lädt| CSS
    Triage -.->|opt-in| Breach
    Triage -->|CVE-Abfrage| NVD
    Triage -.->|opt-in| Upload
    Checks --> Registry
    Checks --> PS
    HuntEngine -->|enrich_network_processes| ProcessEnrich
    ProcessEnrich -->|Get-AuthenticodeSignature| PS
    ProcessAdapter -->|ProcessContext| ProcessEnrich
    HuntEngine -->|extra_artifacts| ProcessAdapter
    HuntEngine -->|hunt| UnsignedHunt
```

---

## 2. Klassendiagramm — security_checks.py

### PlantUML

```plantuml
@startuml Security-Checks-Klassen

skinparam classAttributeIconSize 0
skinparam backgroundColor #0a0f1a
skinparam ClassBackgroundColor #162030
skinparam ClassBorderColor #1e3050
skinparam ClassFontColor #e0e6f0
skinparam ArrowColor #00d4ff

note top of CheckResult
  Einheitliches Rückgabeformat
  aller Checks (TypedDict):
  id, title, status, summary,
  details, recommendation
end note

class CheckResult <<TypedDict>> {
  + id : str
  + title : str
  + status : str
  + summary : str
  + details : list
  + recommendation : str
}

note right of CheckResult
  status ∈ {ok, warning,
  critical, unknown}
end note

class "security_checks" <<module>> {
  + run_home_security_checks() : list[CheckResult]
  + check_windows_update_status() : CheckResult
  + check_antivirus_status() : CheckResult
  + check_smb_rdp_status() : CheckResult
  + check_hosts_file(path?) : CheckResult
  + check_autostart_entries() : CheckResult
  + check_browser_extensions(dirs?) : CheckResult
  + check_scheduled_tasks() : CheckResult
  - _USER_PATH_SEGMENTS : tuple[str, ...]
  - _SAFE_EXECUTE_PATHS : tuple[str, ...]
  - _SHELL_INTERPRETERS : tuple[str, ...]
  - _parse_scheduled_tasks(ps_output) : list[dict]
  - _is_standard_task(task) : bool
  - _is_suspicious_task(task) : bool
  - _collect_chromium_extensions(base, name) : list
  - _collect_firefox_extensions(profiles) : list
  - _get_browser_dirs() : dict
  - _read_json_safe(path) : dict | None
  - _is_known_autostart(entry) : bool
  - _check_defender_fallback() : CheckResult
  - _run_powershell(cmd) : tuple[str, bool]
  - _read_registry(hive, path, name) : Any
  - _make_check(...) : CheckResult
  - _unknown(id, title, reason?) : CheckResult
  - _is_suspicious_domain(domain) : bool
  - _is_windows() : bool
}

"security_checks" ..> CheckResult : erzeugt

@enduml
```

### Mermaid

```mermaid
classDiagram
    class CheckResult {
        <<TypedDict>>
        +str id
        +str title
        +str status
        +str summary
        +list details
        +str recommendation
    }

    class security_checks {
        <<module>>
        +run_home_security_checks() list
        +check_windows_update_status() CheckResult
        +check_antivirus_status() CheckResult
        +check_smb_rdp_status() CheckResult
        +check_hosts_file(path) CheckResult
        +check_autostart_entries() CheckResult
        +check_browser_extensions(dirs) CheckResult
        +check_scheduled_tasks() CheckResult
        -_USER_PATH_SEGMENTS tuple
        -_SAFE_EXECUTE_PATHS tuple
        -_SHELL_INTERPRETERS tuple
        -_parse_scheduled_tasks(ps_output) list
        -_is_standard_task(task) bool
        -_is_suspicious_task(task) bool
        -_collect_chromium_extensions(base, name) list
        -_collect_firefox_extensions(profiles) list
        -_get_browser_dirs() dict
        -_read_json_safe(path) dict
        -_is_known_autostart(entry) bool
        -_check_defender_fallback() CheckResult
        -_run_powershell(cmd) tuple
        -_read_registry(hive, path, name) Any
        -_make_check() CheckResult
        -_unknown() CheckResult
        -_is_windows() bool
    }

    security_checks ..> CheckResult : erzeugt
```

---

## 3. Klassendiagramm — triage.py (Kern)

### PlantUML

```plantuml
@startuml Triage-Kern

skinparam classAttributeIconSize 0
skinparam backgroundColor #0a0f1a
skinparam ClassBackgroundColor #162030
skinparam ClassBorderColor #1e3050
skinparam ClassFontColor #e0e6f0
skinparam InterfaceBackgroundColor #0a1f30
skinparam InterfaceBorderColor #00d4ff
skinparam ArrowColor #00d4ff

class CveMatchAssessment <<dataclass, frozen>> {
  + status : str
  + confidence : str
  + reasons : tuple[str, ...]
  -- status-Werte --
  confirmed | likely | needs_review | filtered
}

class "triage" <<module>> {
  ' CVE-Qualitätssystem
  + classify_cve_match(name, ver, cve) : CveMatchAssessment
  + _cpe_product_matches_package(cpe, name) : bool
  + _cve_targets_non_windows_platform(cpe) : bool
  + _extract_cve_year(cve_id) : int
  + _CLASSIFIER_VERSION : int
  --
  ' CVE-Pipeline
  + collect_software() : list
  + scan_cves(packages) : list
  + search_cves_for_package(name, ver) : list
  + _version_in_range(...) : bool
  --
  ' Ampel
  + build_user_summary(results, pkgs) : dict
  + find_update_link(package) : dict
  --
  ' Security Checks
  + run_home_security_checks_safe() : list
  + _run_security_only_mode(args) : None
  --
  ' Netzwerk
  + run_network_analysis(skip_consent) : list
  --
  ' Patch
  + run_patch_manager(cve_results) : tuple
  --
  ' Report
  + generate_html_report(...) : str
  + _build_user_status_section(summary, actionable, patchable, review) : str
  + _build_security_checks_section(checks) : str
  --
  ' Upload
  + upload_report(sys_info, cves, net, key) : None
}

class "security_checks" <<module>>
class "breach_check" <<module>> {
  + check_email_breach(email?, provider?) : BreachCheckResult
  + BREACH_PROVIDER : str = "disabled"
}

"triage" --> "security_checks" : optionaler Import\n(try/except)
"triage" ..> "breach_check" : opt-in
"triage" ..> CveMatchAssessment : erzeugt

@enduml
```

### Mermaid

```mermaid
classDiagram
    class CveMatchAssessment {
        <<dataclass frozen>>
        +str status
        +str confidence
        +tuple reasons
    }

    class triage {
        <<module>>
        +classify_cve_match(name, ver, cve) CveMatchAssessment
        +_cpe_product_matches_package(cpe, name) bool
        +_cve_targets_non_windows_platform(cpe) bool
        +_CLASSIFIER_VERSION int
        +collect_software() list
        +scan_cves(packages) list
        +search_cves_for_package(name, ver) list
        +build_user_summary(results, pkgs) dict
        +run_home_security_checks_safe() list
        +_run_security_only_mode(args) None
        +run_network_analysis(skip_consent) list
        +run_patch_manager(cve_results) tuple
        +generate_html_report() str
        +_build_user_status_section() str
        +upload_report() None
    }

    class security_checks {
        <<module>>
        +run_home_security_checks() list
        +check_windows_update_status() dict
        +check_antivirus_status() dict
        +check_smb_rdp_status() dict
        +check_hosts_file() dict
        +check_autostart_entries() dict
        +check_browser_extensions(dirs) dict
    }

    class breach_check {
        <<module, disabled>>
        +check_email_breach() BreachCheckResult
        +BREACH_PROVIDER str
    }

    triage --> security_checks : optionaler Import
    triage ..> breach_check : opt-in
    triage ..> CveMatchAssessment : erzeugt
```

---

## 4. Sequenzdiagramm — PC-Sicherheitscheck (`--security-only`)

### PlantUML

```plantuml
@startuml Security-Only-Flow

skinparam backgroundColor #0a0f1a
skinparam sequenceArrowColor #00d4ff
skinparam sequenceParticipantBackgroundColor #162030
skinparam sequenceParticipantBorderColor #1e3050
skinparam sequenceParticipantFontColor #e0e6f0
skinparam sequenceLifeLineBorderColor #1e3050

actor Nutzer
participant "triage_launcher" as L
participant "triage.py" as T
participant "security_checks" as SC
participant "Windows" as W
participant "Report" as R

Nutzer -> L : Wählt [4] PC-Sicherheitscheck
L -> T : python triage.py --security-only
T -> T : _run_security_only_mode()
T -> T : get_system_info()

T -> SC : run_home_security_checks()
SC -> W : PowerShell Get-HotFix
W --> SC : letztes Update-Datum
SC -> W : Get-MpComputerStatus
W --> SC : AV-Status
SC -> W : Registry fDenyTSConnections
W --> SC : RDP-Status
SC -> W : Lese hosts-Datei
W --> SC : Datei-Inhalt
SC --> T : [CheckResult × 4]

T -> R : generate_html_report(security_results)
R --> T : HTML-String
T -> T : Datei schreiben
T --> L : Exit 0
L -> Nutzer : "Report öffnen? [ja/NEIN]"

@enduml
```

### Mermaid

```mermaid
sequenceDiagram
    actor Nutzer
    participant L as triage_launcher
    participant T as triage.py
    participant SC as security_checks
    participant W as Windows
    participant R as Report

    Nutzer->>L: Wählt [4] PC-Sicherheitscheck
    L->>T: python triage.py --security-only
    T->>T: _run_security_only_mode()
    T->>SC: run_home_security_checks()
    SC->>W: PowerShell Get-HotFix
    W-->>SC: letztes Update-Datum
    SC->>W: Get-MpComputerStatus
    W-->>SC: AV-Status
    SC->>W: Registry fDenyTSConnections
    W-->>SC: RDP-Status
    SC->>W: Hosts-Datei lesen
    W-->>SC: Datei-Inhalt
    SC-->>T: [CheckResult × 4]
    T->>R: generate_html_report()
    R-->>T: HTML
    T-->>L: Exit 0
    L->>Nutzer: Report öffnen?
```

---

## 5. Sequenzdiagramm — CVE-Scan mit Fehlerfall

### PlantUML

```plantuml
@startuml CVE-Fehlerfall

skinparam backgroundColor #0a0f1a
skinparam sequenceArrowColor #00d4ff
skinparam sequenceParticipantBackgroundColor #162030
skinparam sequenceParticipantBorderColor #1e3050
skinparam sequenceParticipantFontColor #e0e6f0

participant "triage.py" as T
participant "security_checks" as SC
participant "NVD API" as NVD

T -> NVD : CVE-Abfrage (Paket X)
NVD --> T : Timeout / Fehler
T -> T : log.debug(), return []
note right: Paket wird übersprungen\nkein Absturz

T -> SC : run_home_security_checks_safe()
SC -> SC : check_hosts_file()
SC -> SC : PermissionError beim Lesen
SC --> T : {status: "unknown", ...}
note right: Kein Absturz\nEhrliche Aussage

T -> T : generate_html_report()
note right: Report wird trotzdem\nvollständig erzeugt

@enduml
```

### Mermaid

```mermaid
sequenceDiagram
    participant T as triage.py
    participant SC as security_checks
    participant NVD as NVD API

    T->>NVD: CVE-Abfrage
    NVD-->>T: Timeout
    Note right of T: Paket überspringen, kein Absturz

    T->>SC: run_home_security_checks_safe()
    SC->>SC: check_hosts_file()
    Note right of SC: PermissionError
    SC-->>T: status: unknown

    T->>T: generate_html_report()
    Note right of T: Report vollständig trotz Fehler
```

---

## 6. Sequenzdiagramm — Report Rendering Flow (Commit 8 & 9)

### PlantUML

```plantuml
@startuml Report-Rendering

skinparam backgroundColor #0a0f1a
skinparam sequenceArrowColor #00d4ff
skinparam sequenceParticipantBackgroundColor #162030
skinparam sequenceParticipantBorderColor #1e3050
skinparam sequenceParticipantFontColor #e0e6f0

participant "triage.py" as T
participant "findings.py" as F
participant "report_renderer.py" as R
participant "Jinja2" as J
participant "templates/" as TM

T -> T : Scan abgeschlossen
T -> T : get_report_data(\
    sys_info, packages,\
    cve_results, findings)
Note right: Commit 8: Reine Datenstrukturierung\nkeine HTML-Logik

T -> R : render_report_html(report_data)
R -> R : CSS aus style.css laden
R -> J : Environment + autoescape=True
R -> TM : get_template(report.html)
J -> TM : Template laden
TM --> J : template object
R -> J : template.render(\
    data=report_data,\
    css_content=css)
Note right: Commit 9: Template-Renderer\nXSS-Schutz via autoescape

J --> R : HTML-String\n(mit inline CSS)
R --> T : vollständiger HTML
Note right: Offline-ready\nkeine externen Ressourcen

@enduml
```

### Mermaid

```mermaid
sequenceDiagram
    participant T as triage.py
    participant F as findings.py
    participant R as report_renderer.py
    participant J as Jinja2
    participant TM as templates/

    T->>T: Scan abgeschlossen
    T->>T: get_report_data()
    Note right of T: Commit 8: Datenstrukturierung<br/>(sys_info, packages, findings, etc.)
    
    T->>R: render_report_html(report_data)
    R->>R: CSS laden
    R->>J: Environment(autoescape=True)
    R->>TM: get_template(report.html)
    TM-->>J: Template
    R->>J: template.render()
    J-->>R: HTML+CSS inline
    R-->>T: vollständiger HTML-String
    
    Note over T,R: Offline-ready Report<br/>kein Flask, keine externen Dependencies
```

---

## 7. Sequenzdiagramm — Hunt Events SOC View (G9–G11)

### Mermaid

```mermaid
sequenceDiagram
    participant User as Analyst
    participant Web as web_app.py /hunt-events
    participant Store as web_scan_store
    participant HE as hunt_events.py
    participant NI as network_identity.py
    participant DNS as socket Reverse DNS
    participant ARP as arp -a

    User->>Web: GET /hunt-events
    Web->>Store: get_latest_scan()
    Store-->>Web: ScanResult mit hunt_findings und collected_artifacts

    Web->>NI: get_local_network_identities()
    NI-->>Web: LocalInterface[] mit IP MAC Name

    Web->>HE: hunt_findings_to_flow_events(findings, artifacts, identities)

    loop Für jedes Hunt Finding
        HE->>HE: _find_matching_process_artifact
        HE->>HE: _extract_process_context
        HE->>HE: _extract_network_context
        HE->>HE: Merge proc und net
        HE->>NI: find_mac_for_ip(source_ip)
        HE->>DNS: gethostbyaddr(remote_ip)
        DNS-->>HE: FQDN
        HE->>ARP: ARP-Tabelle Lookup
        ARP-->>HE: destination_mac
        HE->>HE: _format_bytes(io_read/io_write)
        HE-->>HE: NetworkFlowEvent erstellen
    end

    HE-->>Web: NetworkFlowEvent[]
    Web-->>User: SOC Event Viewer HTML und JSON
```

### Datenmodell — NetworkFlowEvent

```mermaid
classDiagram
    class NetworkFlowEvent {
        +str event_id
        +str timestamp
        +str rule_id
        +str category
        +str severity
        +str confidence
        +str title
        +str summary
        +str recommendation
        +str source_host
        +str source_ip
        +str source_port
        +str source_mac
        +str destination_ip
        +str destination_port
        +str destination_fqdn
        +str destination_mac
        +str protocol
        +str state
        +str direction
        +str process_name
        +str pid
        +str process_path
        +str user
        +str parent_process
        +str command_line
        +str signed
        +str signer
        +str bytes_sent
        +str bytes_received
        +list evidence
    }

    class HuntEvent {
        +str event_id
        +str event_type
        +str source
        +str title
        +str value
        +str timestamp
        +tuple artifact_refs
        +dict raw
    }

    HuntEvent --> NetworkFlowEvent : wird zu
```
