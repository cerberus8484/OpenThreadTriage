# OpenThreadTriage — Security Triage & Threat Hunting

**Version 0.7.1-dev** · 2129 Tests (100% green) · Ruff clean  
**License:** Apache 2.0 · **Public repo:** [github.com/cerberus8484/OpenThreadTriage](https://github.com/cerberus8484/OpenThreadTriage)

> Local security triage and threat hunting tool for Windows.  
> Collects system data, evaluates vulnerabilities, correlates suspicious patterns,  
> and produces traceable findings with evidence chains and recommended next steps.

**No antivirus. No EDR replacement. No automatic malware removal.**  
Threat Hunting = Form hypotheses, check data, correlate evidence, derive findings.

---

📖 **[User Guide (EN)](docs/USER_GUIDE_EN.md)** · **[User Guide (DE)](docs/USER_GUIDE.md)** · [Developer Guide](docs/developer-guide.md) · [Arc42](docs/arc42.md) · [UML](docs/uml.md)

---

## What it does

```
Raw Data → Enrichment → Correlation → Finding → Next Action → Report
```

| Module | What | Network? |
|--------|------|----------|
| CVE Scan | Cross-reference installed software against NVD/NIST | Yes (NVD API) |
| Security Checks | Windows Update, Antivirus/Defender, SMBv1/RDP, Hosts file, Autostart, Browser Extensions, Scheduled Tasks, Windows Services | No |
| Network Analysis | Active connections & processes | Opt-in |
| **Triage Findings Engine** | Correlates scan data into findings with evidence chain | No |
| **Hunt Engine v1** | Hypothesis-based findings (13 Hunt Packs) | No |
| **Correlation Engine C1** | Process Trifecta: H9+H10+H11 → Compound Finding (critical/high) | No |
| **Hunt Events SOC View** | NetworkFlowEvents with Source/Dest/Process/Transfer + Auto-Enrichment | No |
| **N1 NetworkFlow** | Typed data model: Source/Dest/Direction/Process/GeoIP | No |
| **N2 GeoIP/ASN** | Country + Organization + ASN for public destination IPs (cached, privacy-safe) | Opt-in |
| **N3 NetworkFlow→HuntEvent** | Raw connections as normalized SOC Events + Reverse-DNS FQDN | No |
| **N8 User-Path Process Hunt** | Process start from AppData/Temp/Downloads → warning/medium, no malware claim | No |
| **N10 Process+Network Hunt** | N8+N9 correlated: user-path process + network activity → warning/high | No |
| **H3 Autorun Registry Hunt** | Run-Key entries from AppData/Temp/Desktop/Shell-Interpreter → warning/medium | No |
| **SVC-1 Windows Services** | 8th security check — Win32_Service via Get-CimInstance | No |
| **H5 Windows Service Hunt** | Services with BinaryPath in user/temp paths or shell interpreter → warning/medium | No |
| **H6 Unquoted Service Path** | Service path with spaces and no quotes → warning/medium | No |
| **H7 Service Masquerading** | ServiceName impersonates Windows core process → warning/medium | No |
| **H8 Remote Access Tool Hunt** | Known RAT/RMM tools cross-artifact (AnyDesk, TeamViewer, VNC...) → warning/medium | No |
| **H9 Suspicious Process Path** | Running process from AppData/Temp/Downloads/Desktop/Public → warning/medium | No |
| **H10 Suspicious Interpreter** | LOLBin with suspicious flags (PowerShell -enc, mshta, Squiblydoo...) → warning/medium | No |
| **H11 Network Listener Hunt** | LISTEN socket + proc_exe from risky path → warning/medium (C2 indicator) | No |
| **EventLog Hunt** | 17 Windows Event IDs as Hunt Findings (4625, 4688, 7045, 1102, ...) | No |
| **False Positive Store** | rule_id-based FP flags, persisted across scans | No |
| **Triage Attention Score** | Transparent review-priority indicator (0–100) | No |
| HTML Report | Fully local report | No |
| **Web GUI** | SOC Dashboard in the browser | No |
| **Software Updater** | CVE-affected packages + winget commands (read-only) | No |

---

## Quick Start — CLI

```bash
# Install dependencies
pip install requests psutil jinja2 flask

# Security checks only (~30 sec)
python triage.py --security-only

# Full scan
python triage.py
```

Or via the launcher:

```bash
python triage_launcher.py
```

---

## Web GUI

```bash
python web_app.py
# → http://127.0.0.1:5000
```

### Web Routes

| Route | Description |
|-------|-------------|
| `GET /` | SOC Dashboard — Triage Attention Score, Recent Findings |
| `GET /triage-run` | Scan workflow with stepper and module selection |
| `GET /findings` | Triage + Hunt Engine findings with evidence tables |
| `GET /evidence` | Evidence page — all artifacts per finding, slide-in detail panel |
| `GET /cve-review` | CVE Review: CVSS distribution, actionable, needs review |
| `GET /updates` | Software Updater — CVE-affected packages + winget commands (read-only) |
| `GET /hunt-events` | Hunt Events SOC View — Finding Events, Network Flow Events, Process Events |
| `GET /hunt-events/export.json` | Export all Hunt Events as JSON (N5) |
| `GET /hunt-events/export.csv` | Export all Hunt Events as CSV (N5) |
| `GET /hunt-packs` | Hunt Packs overview — registered packs, rules, status |
| `GET /scan-store` | Scan Store — stored scans, scan history |
| `GET /report/latest` | Last scan report in app shell |
| `GET /settings` | Settings — NVD API key, cache, upload opt-in |
| `POST /scan/security-only` | Start local security check |
| `POST /scan/full` | Start full triage (consent required) |
| `GET /health` | Health check `{"status": "ok"}` |

**Web GUI is read-only** — no patch installation, no upload via browser.

---

## Scan Persistence

All web scans are stored locally in a SQLite database:

```
data/scans.db
```

ACID transactions + WAL mode — no data loss on server restart or crash.  
Up to 50 scans in history (FIFO). The file is in `.gitignore` — no scan data in the repo.

---

## Triage Attention Score

Transparent formula — no fake score:

```
critical Findings × 25  (max 50)
warning  Findings × 10  (max 30)
actionable CVEs   ×  8  (max 20)
Hunt Findings     ×  8  (max 16)
──────────────────────────────────
Score capped at 100
```

**Not a "System Risk Score"** — the score is a local review-priority indicator, not a security verdict.

---

## Hunt Engine v1 + Correlation Engine C1

The Hunt Engine runs after every scan in parallel with the Triage Findings Engine.

**Phase 1 — 13 Hunt Packs:**

| Hunt Pack | Rule | Trigger |
|-----------|------|---------|
| `RemoteAccessHunt` | `hunt_remote_access_stacking` | RDP active + remote tool in autostart |
| `RemoteAccessHunt` | `hunt_remote_access_listening` | Remote tool listening on port 22/3389/5900 |
| `CveNetworkHunt` | `hunt_cve_network_exposure` | CVE ≥ 7.0 + matching network process |
| `UnsignedProcessNetworkHunt` | `hunt_unsigned_outbound` | Unsigned process + external connection |
| `ScheduledTaskHunt` | `hunt_suspicious_scheduled_task` | Scheduled task from unusual path or shell interpreter |
| `AutorunRegistryHunt` | `hunt_suspicious_autorun_registry` | Autorun entry from AppData/Temp/Shell-Interpreter |
| `WindowsServiceHunt` | `hunt_suspicious_windows_service` | Service BinaryPath in user path or shell interpreter |
| `UnquotedServicePathHunt` | `hunt_unquoted_service_path` | Service path with spaces and no quotes |
| `ServiceMasqueradingHunt` | `hunt_service_masquerading` | ServiceName impersonates a Windows core process |
| `RemoteAccessToolHunt` | `hunt_remote_access_tool` | Known RAT/RMM tools in services/autostart/tasks/processes |
| `SuspiciousProcessPathHunt` | `hunt_suspicious_process_path` | Running process from AppData/Temp/Downloads/Desktop/Public |
| `SuspiciousInterpreterHunt` | `hunt_suspicious_interpreter` | PowerShell -enc/-bypass, wscript, mshta, Squiblydoo |
| `NetworkListenerHunt` | `hunt_network_listener_suspicious_path` | LISTEN socket from risky path process |

**Phase 2 — Correlation Engine C1:**

| Rule | Trigger | Severity | Confidence |
|------|---------|----------|------------|
| `correlation_process_trifecta` | 2 of H9+H10+H11 for same process | `warning` | `high` |
| `correlation_process_trifecta` | All 3 of H9+H10+H11 for same process | `critical` | `high` |

Hunt findings appear on `/findings` (separate from Triage findings) and in the full report.

---

## Configuration — NVD API Key

Add your free NVD API key in `triage.py`:

```python
CONFIG = {
    "nvd_api_key": "your-key-here",  # https://nvd.nist.gov/developers/request-an-api-key
    ...
}
```

Or enter it in the Web GUI settings page (`/settings`).

Without an API key the CVE scan works but is rate-limited (slower).

---

## Tests

```bash
# Full test suite
python -m unittest discover -s tests -v
# Expected: 2129 tests, 100% green

# Lint
python -m ruff check .
```

---

## Architecture Principles

| Principle | Implementation |
|-----------|---------------|
| Privacy by Design | No PII, hostname hashed, network only with consent |
| Local enrichment | SHA-256, signature, process context — no upload, no external check |
| Read-only Web GUI | No patch installation via browser |
| Traceability | Every finding has a complete evidence chain |
| No panic messages | No claims like "Malware", "infected", "compromised" |
| Transparency | Score formula visible, needs_review ≠ alarm |
| Test-first | Every new function requires tests before implementation |

---

## Security Notes

- **needs_review** means: worth reviewing, not automatically confirmed vulnerable
- **CVE score=None** from NVD is treated as neutral (low) — no false alarm
- **Network analysis** only with explicit user confirmation
- **Patch installation** only via CLI with per-package confirmation — never automatic

---

## Requirements

```
Python 3.9+
requests
psutil
jinja2
flask
```

```bash
pip install -r requirements.txt
```

Windows 10/11 recommended for full feature support.  
Some checks require Administrator privileges for complete results.
