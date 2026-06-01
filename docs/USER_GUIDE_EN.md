# User Guide — OpenThreadTriage Security Triage & Threat Hunting

**Version:** 2026-05-29 (v0.7.1-dev — Hunt Engine v1, 13 Hunt Packs + Correlation Engine C1)  
**For:** Home users, home-office users, and security analysis beginners.

---

## 1. What is this tool?

OpenThreadTriage is a **local security triage and threat hunting tool for Windows**.  
It collects system data, evaluates vulnerabilities, identifies suspicious patterns,  
and produces traceable findings with a full evidence chain and recommended next steps.

```
Raw Data → Enrichment → Correlation → Finding → Next Action → Report
```

**What the tool does:**

- Check installed programs against known vulnerabilities (CVE database)
- Review local Windows configuration (updates, antivirus, remote access, firewall)
- Analyze active network connections with process attribution (only with your consent)
- Correlate suspicious patterns across multiple data sources
- Observe process activity during the scan
- Produce findings with a complete, traceable evidence chain

**Threat Hunting means:**  
Form hypotheses, check data, correlate evidence — not automatically find malware.

---

## 2. What the tool does NOT do

| The tool does NOT |
|-------------------|
| Directly detect malware |
| Ever claim "Malware found" or "System compromised" |
| Delete or modify any files |
| Install updates without your confirmation |
| Upload any personal data |
| Replace your antivirus |
| Act as an EDR (Endpoint Detection & Response) |
| Perform packet capture or deep packet inspection |
| Guarantee complete detection of all threats |

**When the tool marks something as "suspicious", it means: worth reviewing — not automatically dangerous.**

---

## 3. Quick Start

### CLI

```bash
pip install requests psutil jinja2 flask
python triage.py --security-only    # local checks only, ~30 sec
python triage.py                    # full scan
```

### Web GUI (recommended)

```bash
python web_app.py
# → Browser: http://127.0.0.1:5000
```

**Starting a Triage Run:**

1. Open `http://127.0.0.1:5000`
2. Click **Triage Run**
3. Choose scan profile (Security-Only or Full Scan)
4. For Full Scan: confirm network analysis consent
5. View results on the **Findings** page and **Dashboard**

### Web GUI Overview — all pages

| Page | URL | What you see |
|------|-----|-------------|
| Dashboard | `/` | Triage Attention Score, stats cards, last scan |
| Triage Run | `/triage-run` | Start scan, choose profile, live progress |
| Findings | `/findings` | Triage and Hunt Engine findings with evidence |
| Evidence Detail | `/evidence` | Browse all evidence from all findings |
| CVE Review | `/cve-review` | CVE matches: CVSS, confidence, software version |
| Software Updater | `/updates` | Packages with CVEs, winget commands (read-only) |
| Hunt Events | `/hunt-events` | SOC view: Finding Events, Network Flows, Process Events |
| Hunt Packs | `/hunt-packs` | Registered hunt rules and their status |
| Scan Store | `/scan-store` | Stored scans, history |
| Reports | `/report` | Report hub: last scan as HTML |
| Settings | `/settings` | NVD API key, cache, upload opt-in |

---

## 4. Understanding the Dashboard

The Dashboard (`/`) is your home screen after a scan.

### Triage Attention Score

```
critical Findings × 25  (max 50)
warning  Findings × 10  (max 30)
actionable CVEs   ×  8  (max 20)
Hunt Findings     ×  8  (max 16)
──────────────────────────────────
Score capped at 100
```

**The score is not a risk rating.** It shows how much review is needed after the scan.  
0 means: nothing suspicious detected. 100 means: multiple serious findings requiring attention.  
There is no "infected" or "safe" level — only more or less review needed.

### Stats Cards

The cards give you an instant overview:
- Number of Findings (Triage + Hunt Engine)
- Number of CVEs (total / actionable)
- Number of network connections
- Number of security checks

### Empty State

If no scan has run yet, the dashboard shows "No scan yet" — no fake data, no demo alerts.

---

## 5. Triage Run — Starting a Scan

On the **Triage Run** page (`/triage-run`) you can start a scan.

### Scan Profiles

| Profile | What runs | Duration | When to use |
|---------|-----------|----------|-------------|
| **Security-Only** | Local Windows checks only | ~30 sec | Quick check |
| **Full Triage** | CVE + Network + Security Checks + Hunt Engine | ~3–10 min | Thorough / regular |

### What happens during a Full Scan

1. **System info** — OS, hostname (anonymized), RAM, CPU
2. **Software inventory** — all installed programs from the Windows Registry
3. **CVE scan** — cross-reference with NVD database (internet required)
4. **Network analysis** — active connections and processes (consent required)
5. **Artifacts** — Windows EventLog entries and process context
6. **Findings** — correlate all data into findings with evidence chain
7. **Report** — save and display results

### PC Security Checks — what gets checked

Security-Only and Full scans run these local checks:

| Check | check_id | What is checked |
|-------|----------|----------------|
| Windows Update | `windows_update` | Last installed update — warning if outdated |
| Antivirus / Defender | `antivirus` | Windows Defender active, up-to-date, real-time protection on |
| SMBv1 / RDP | `smb_rdp` | SMBv1 disabled, RDP access secured |
| Hosts file | `hosts_file` | Unusual entries in `C:\Windows\System32\drivers\etc\hosts` |
| Autostart entries | `autostart` | Registry Run-Keys and Startup folder for unknown entries |
| Browser extensions | `browser_extensions` | Chrome, Edge, Brave, Firefox — make extensions visible |
| Scheduled tasks | `scheduled_tasks` | Windows Scheduled Tasks — checks Execute path, interpreter, author |
| Windows services | `windows_services` | Win32_Service — BinaryPath, StartMode, StartName |

**About "Scheduled Tasks":** A `warning` means a task starts from an unusual path (e.g. `AppData`, `Temp`, `Downloads`), uses a shell interpreter (`powershell.exe`, `cmd.exe`, `wscript.exe`), or has no Author. This is a hint to review — not proof of an attack. Microsoft/Windows system paths are not evaluated. The tool never disables or modifies tasks.

### Network Analysis Consent

Before network analysis starts, a confirmation prompt appears.  
**No network analysis runs without your consent.**  
No packet contents are read — only connection metadata (IP, port, process).

---

## 6. Understanding Findings

Findings are the correlated results of the scan — not raw individual data points, but fully evaluated results with an evidence chain.

### Severity

| Severity | Meaning |
|----------|---------|
| **critical** | Urgent action required — check this first |
| **warning** | Suspicious — worth reviewing, but no immediate alarm |
| **info** | Note — no action needed, but worth knowing |

### Confidence

| Confidence | Meaning |
|------------|---------|
| **high** | Multiple independent signals confirm each other |
| **medium** | Single signal, but not conclusively proven |
| **low** | Possible hint, but many alternative explanations exist |

**Example:** A process from a Temp path that also has an external network connection → `warning / high`. Two independent signals together are stronger than either alone.

> **Important:** `warning / high` is not proof of a compromise.  
> It means: this signal deserves attention — not: "The system is infected."  
> `critical` means: prioritize this. Not: "An attacker is active."  
> Confidence describes signal quality, not guilt.

### Category

| Category | Description |
|----------|-------------|
| `remote_access` | Remote access / remote admin tools |
| `patch_gap` | Software with known vulnerabilities |
| `persistence` | Persistence mechanisms (services, autoruns, scheduled tasks) |
| `defense_evasion` | Techniques to evade detection (e.g. service masquerading) |
| `execution` | Suspicious process or interpreter activity |
| `command_and_control` | Potential C2 indicators (e.g. listener from user-path) |
| `process_activity` | Suspicious process activity |
| `process_network_activity` | Process + network activity combined |
| `event_log` | Windows Event Log entries |

### Rule ID

Every finding has a unique `rule_id` — the rule that triggered the finding.  
This ID is reproducible: the same conditions in a new scan will trigger the same rule.

Examples:

| rule_id | Meaning |
|---------|---------|
| `hunt_suspicious_windows_service` | H5: Service BinaryPath in user path or shell interpreter |
| `hunt_unquoted_service_path` | H6: Service path with spaces and no quotes |
| `hunt_service_masquerading` | H7: ServiceName impersonates a Windows core process (e.g. `svchost`) |
| `hunt_remote_access_tool` | H8: Known remote access tool found (AnyDesk, TeamViewer, VNC...) |
| `hunt_suspicious_process_path` | H9: Running process from AppData/Temp/Downloads/Desktop |
| `hunt_suspicious_interpreter` | H10: PowerShell -EncodedCommand/-Bypass, wscript, mshta, Squiblydoo |
| `hunt_network_listener_suspicious_path` | H11: Process from risky path has an open LISTEN socket |
| `correlation_process_trifecta` | C1: 2–3 of the above signals fire for the same process → Compound Finding |
| `hunt_suspicious_scheduled_task` | S2: Scheduled task from unusual path or using a shell interpreter |
| `hunt_started_user_path_process` | N8: New process from user path during scan |
| `hunt_started_user_path_process_with_network` | N10: N8 + network activity combined |
| `hunt_remote_access_listening` | Remote tool listening on a known remote port |

### Recommendation

Every finding contains concrete next steps — what you should review.  
The tool gives recommendations but never acts by itself.

---

## 7. Evidence & Traceability

Evidence is the raw data behind every finding.  
The principle: every finding must be traceable to concrete data.

```
Raw Data (Registry, Network, EventLog)
    ↓
Artifact (collected + enriched)
    ↓
Evidence (Source, Check-ID, Value, Raw Reference)
    ↓
Finding (correlated, evaluated, with recommendation)
```

### Evidence Types

| Source | Meaning |
|--------|---------|
| `security_check` | From local Windows security checks |
| `network` | From network analysis |
| `cve` | From the CVE scan |
| `process_snapshot_diff` | Process changes during the scan |
| `network_flow` | Individual network connection with process attribution |
| `geoip` | Geographic attribution of an IP address |
| `event_log` | Windows Event Log entry |
| `correlation` | Produced by the Correlation Engine (C1) |

### Evidence Page (`/evidence`)

Shows all evidence from all findings as a searchable list.  
Clicking a row opens the full detail panel on the right.  
Filter by source and engine.

**Why this matters:** You don't just see "suspicious" — you see *why* and *where from*.

### Concrete Evidence Chains — Examples

| Raw Data | → Artifact | → Evidence | → Finding |
|----------|------------|-----------|-----------|
| `psutil` connection `python.exe:49200 → 8.8.8.8:443` | NetworkFlow | `network_flow` | `hunt_unsigned_outbound` |
| Process snapshot before/after scan | ProcessDiff | `process_snapshot_diff` | `hunt_started_user_path_process` |
| Both combined | NetworkFlow + ProcessDiff | `network_flow` + `process_snapshot_diff` | `hunt_started_user_path_process_with_network` |
| NVD API → CVE-7045 + process `chrome.exe` | CVE + Network | `cve` + `network` | `hunt_cve_network_exposure` |
| `Get-ScheduledTask` → `⚠ Task` with `AppData` path | ScheduledTask Artifact | `security_check` | `hunt_suspicious_scheduled_task` |
| `Win32_Service` → `AnyDesk` in service + autostart | windows_service + persistence_entry | `security_check` | `hunt_remote_access_tool` |
| Process `evil.exe` from `C:\Users\Bob\AppData\` | process_context | `process_context` | `hunt_suspicious_process_path` |
| `powershell.exe -EncodedCommand AAABBB` | process_context (cmd:) | `process_context` | `hunt_suspicious_interpreter` |
| Process from `AppData\` listens on port 4444 | connection_listen | `network` | `hunt_network_listener_suspicious_path` |
| H9 + H10 + H11 for `evil.exe` | H9 + H10 + H11 Findings | Correlation | `correlation_process_trifecta` (critical) |

The rule_id in each finding always shows which rule triggered. The evidence shows which raw data led to it.

---

## 8. CVE Review

The CVE Review page (`/cve-review`) shows all vulnerability matches from the NVD comparison.

### Confidence Levels

| Confidence | Meaning |
|------------|---------|
| **confirmed** | Installed version is definitely within the known affected version range |
| **likely** | Probable match — version range not fully known |
| **needs_review** | CVE matches the product, but no reliable version attribution possible |

**needs_review is not an alarm.** It means: take a look at this.  
Typical reasons for needs_review:
- CVE is old (≥ 8 years) without a version range
- CVE has no CPE configuration data
- Product name match, but version not verifiable

### Software Updater (`/updates`)

Shows all packages with CVEs and winget commands to copy.  
**The web dashboard does not install updates.** Commands must be run manually in the CLI — each update is confirmed individually there.

### False Positives

Findings can be marked as false positives.  
Marked findings are excluded from the score calculation and remain permanently stored — across scan restarts.

---

## 9. Hunt Events — SOC Event Viewer

The Hunt Events page (`/hunt-events`) is the SOC event viewer of the tool.  
It shows three levels of telemetry in separate tabs.

### Tab 1 — Finding Events

Correlated Hunt Engine findings as an event list:
- Severity badge, rule ID, category, summary
- **Detail panel (right side, click on event):**
  - **Overview** — Severity, Confidence, Summary, Recommendation
  - **Process Context** — PID, exe path, signature, parent process, user
  - **Network Context** — Source (host, MAC, IP, port), Destination (IP, port, FQDN), state, direction
  - **Evidence** — all evidence items with source and value
  - **Network Activity** (N9) — if the process had a NetworkFlow connection

### Tab 2 — Network Flow Events

All active network connections from the last Full Scan.  
Each row is an **observation** — not an automatic finding.

| Field | Meaning |
|-------|---------|
| `source_ip` | Local IP address of the machine |
| `source_mac` | MAC address of the local interface (if known) |
| `destination_ip` | Target IP address |
| `destination_fqdn` | Hostname of the target via PTR/Reverse DNS (if available, otherwise `—`) |
| `geoip_country` | Country of the target IP (public IPs only, if in database) |
| `geoip_org` | Operating organization of the target IP |
| `geoip_asn` | Autonomous System (e.g. `AS16509 Amazon.com`) |
| `direction` | OUTBOUND / LISTEN / LOCAL |
| `status` | ESTABLISHED, LISTEN, TIME_WAIT, CLOSE_WAIT, ... |
| `process` | Process name and PID |
| `protocol` | TCP / UDP |

**Why Bytes Sent/Recv are missing:** The tool does no packet capture.  
psutil only captures connection metadata — no content, no per-connection byte counters.

### FQDN — Reverse DNS

`destination_fqdn` is produced by a **PTR lookup** (Reverse DNS) on the target IP.  
Not every IP has a PTR record — `—` for FQDN is not an error, it is normal behavior.

| Situation | FQDN |
|-----------|------|
| Public IP with PTR record | `lb-140-82-112-25-iad.github.com` |
| Public IP without PTR record | `—` (e.g. many cloud IPs) |
| Private/LAN IP (192.168.x.x, 10.x.x.x) | `—` (no lookup — Privacy by Design) |
| LISTEN socket with no remote | `—` (no target exists) |

Private IPs are **never** resolved externally — neither for GeoIP nor DNS.

### GeoIP and ASN — Context, not proof

GeoIP data (country, city, organization, ASN) is **context information** — not a security judgment.

What GeoIP shows:
- Which country the target IP is registered in (not necessarily where the server is located)
- Which organization operates the IP (often CDN or cloud provider)
- Which ASN number the network operator has

What GeoIP does **not** show:
- Who the actual service behind the IP is
- Whether a connection is good or bad
- Whether a connection to a cloud provider is suspicious

**Example:** `AS16509 Amazon.com` means: the IP belongs to AWS.  
This could be a legitimate update server, a CDN, a SaaS app, or theoretically something else.  
GeoIP alone is not proof of anything.

### Tab 3 — Process Events

Processes that **started or stopped during the scan**:

| Badge | Meaning |
|-------|---------|
| **STARTED** (green) | Process started after the before-snapshot |
| **TERMINATED** (grey) | Process stopped after the before-snapshot |

The tool takes a snapshot before and after the scan. The difference shows what changed.

**Detail panel** shows:
- PID, name, exe path, username, parent PID
- Linked network activity (N9/N10) — if the started process had a connection

**Why this is useful:** A process that starts *during the scan* and simultaneously opens a network connection is a stronger signal than either alone.

### Export (N5)

```
/hunt-events/export.json  →  Finding Events + Network Flow Events as JSON
/hunt-events/export.csv   →  Finding Events + Network Flow Events as CSV
```

The filename includes the scan ID for traceability.

**What the export contains:**
- Finding Events: Severity, Confidence, Category, Rule-ID, Evidence
- Network Flow Events: IPs, ports, FQDN, GeoIP, process, direction, status

**What the export does NOT contain:**
- Packet contents or traffic captures
- Passwords or credentials
- Per-connection byte counters
- Process memory dumps
- Personal files or documents

---

## 10. Scan Store

The Scan Store (`/scan-store`) shows all stored scans.

- All scans are stored in a local **SQLite database** (`data/scans.db`)
- Scans survive server restarts and crashes — ACID transactions, no data loss
- Up to **50 scans** in history (oldest are automatically removed)
- No automatic upload, no cloud backup

**File persistence:**
```
data/scans.db    → SQLite database, all scans (in .gitignore)
data/config.json → Settings (in .gitignore)
```

---

## 11. Privacy

| What | How handled |
|------|-------------|
| Hostname | SHA-256 hashed — never stored or transmitted in plain text |
| Software inventory | Stays local. Upload only with explicit opt-in |
| CVE queries | Only product name + version sent to NVD — no system info |
| Network analysis | Only after your consent. No packet contents, no deep packet inspection |
| GeoIP | Only public IP addresses are looked up. Cached, no repeated uploads |
| Private IPs | 192.168.x.x, 10.x.x.x etc. are never sent to GeoIP services |
| Cache | Stored locally under `~/.huntingthreats/cache/` |
| Process Events | Local collection — no transmission |
| Hunt Findings | Stored locally — not uploaded |
| Email check | Disabled — not queried |

**Privacy by Design:** The tool is built so that privacy is the default — not an option.

---

## 12. Limitations

The tool is transparent about what it can and cannot do.

### What it can do

- Find known CVEs for installed software
- Detect local Windows misconfigurations
- Make active network connections visible
- Correlate multiple independent signals into an evidence chain
- When high-confidence signals converge, formulate a reasoned suspicion of compromise — with explicit confidence indication
- Provide a structured starting point for further investigation

### What it cannot do

- **Detect unknown malware** — the tool only knows what is in the NVD
- **Detect zero-day attacks** — CVEs must be published
- **Provide absolute forensic proof of a compromise** — no court-admissible chain of custody, no memory forensics, no kernel callstack. Multiple converging high-confidence signals do, however, support a reasoned suspicion that justifies investigation.
- **Analyze packet contents** — no packet capture, no DPI
- **Measure bytes per connection** — the OS connection table (`GetExtendedTcpTable` / `/proc/net/tcp`) provides connection status, not traffic counters. `bytes_sent`/`bytes_received` are therefore always empty. Per-flow bytes would require ETW, WFP, or packet capture — which would require admin rights and a kernel driver.
- **Act as SIEM, EDR, or antivirus** — no replacement for professional SIEM/EDR
- **Guarantee no attacker is active** — a clean scan does not rule out active attacks
- **Retroactively enrich old scan data** — FQDN, GeoIP, and Process Events are captured at scan time; old stored scans may have these fields empty
- **Show scheduled task triggers** — when a task fires (daily, at login, every 5 min) is not captured in S1. `Execute`, `Arguments`, `Author`, and `TaskPath` are available; triggers will follow in a later update.

**The tool never says:**  
❌ "Your system is infected"  
❌ "Malware found"  
❌ "Your system was hacked"

**The tool says:**  
✅ "This process start is worth reviewing"  
✅ "This CVE matches your software version"  
✅ "This connection has an external destination IP — please check"

---

## 13. Troubleshooting

### No scan visible — Dashboard empty

No scan has run yet. Go to **Triage Run** and start a scan.

### Full scan takes very long

CVE scan is hitting NVD API rate limits. Solution:  
1. Get a free NVD API key: [nvd.nist.gov/developers/request-an-api-key](https://nvd.nist.gov/developers/request-an-api-key)  
2. Enter key in Settings: `http://127.0.0.1:5000/settings`

### GeoIP shows "Unknown" for many IPs

Private IPs (192.168.x.x, 10.x.x.x) are never resolved — this is correct.  
For public IPs: GeoIP uses a free service — some IPs are not known there.

### Some process fields empty (SHA256, Signature)

SHA256 and signature are only collected for processes with network context.  
Processes without network connections have these fields empty — this is not an error.

### N8/N10 finds nothing — even though I installed new software

N8 and N10 only observe processes that **started during the scan**.  
Software that was already running before the scan does not appear in Process Events.

### Admin rights improve data quality

Without admin rights:
- Some registry keys are not readable
- Hosts file not readable
- Some PowerShell checks fail (Windows Update status, Defender)

With admin rights: complete results.  
Start `web_app.py` in an Administrator terminal for maximum data quality.

### ModuleNotFoundError

```bash
pip install requests psutil jinja2 flask
```

### Antivirus flags the tool

The tool reads the Windows Registry, opens connections to the NVD API, and analyzes running processes.  
Some antivirus programs flag this behavior as suspicious.  
The tool is open source — you can review the source code yourself.  
Add an exception rule in your antivirus for the folder if desired.

### Hosts file "not found" or "Unknown"

Run as Administrator. Or check directly:  
`C:\Windows\System32\drivers\etc\hosts`

### Hunt Events show 0 entries after Security-Only scan

Network Flow Events and Process Events are only available after a **Full Scan**.  
Security-Only scans produce no network data and no process snapshot.

### FQDN shows `—` everywhere

This is normal and not an error. Possible reasons:
- The target IP has no PTR record (very common for cloud/CDN IPs like AWS, Cloudflare, Azure)
- These are private IPs (192.168.x.x, 10.x.x.x) — these are never resolved
- DNS did not respond at scan time

FQDN is determined at scan time, not retroactively. A new Full Scan can yield new FQDNs.

### GeoIP shows `Unknown` or no country

Not every public IP is in the GeoIP database.  
`Unknown` is not an error — it simply means no data is available.  
Private IPs are never resolved.

### No Process Events in Tab 3

Process Events are only generated during a Full Scan with network analysis enabled.  
If the scan runs very quickly, no between-snapshot processes may be captured.

### No Process-Network Links visible

Process-Network Links connect a started process to a network connection.  
If Tab 3 Process Events are empty or none of the started processes had a connection, the link stays empty — this is correct.

### Browser shows old data / old fields empty

If a scan was stored before an update, it is missing newer fields (e.g. `destination_fqdn`).  
Solution: start a new Full Scan. The new scan will populate all current fields.
