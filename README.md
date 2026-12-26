# SOC Home Lab: Splunk SIEM, Sysmon & Attack Detection

A self-built, isolated Security Operations Center (SOC) lab. I built the logging pipeline from scratch, ran **8 attack simulations** mapped to **MITRE ATT&CK**, and wrote **9 Splunk detections** that catch them. Each attack was investigated end to end: attack, then evidence, then gap analysis, then detection.

> All attacks ran inside an isolated virtual network. No real malware was used. Every "payload" was a harmless text file or a path to a file that does not exist.

> **Follow-up project — [AI SOC Analyst](https://github.com/lokeshkalidindi/ai-soc-analyst):** I built a local AI analyst on top of this lab that automatically triages these same Splunk alerts. A small language model (running on-device via Ollama) investigates each detection, checks its evidence against the source logs, maps it to MITRE ATT&CK, and writes a case report for a human to review. Evaluated on a held-out attack set: **100% of attacks escalated, 0 missed.**

---

## Architecture

```
                 VMnet2: isolated host-only network (192.168.50.0/24)
                 No gateway · No internet · No access to home LAN
┌──────────────────────────┬───────────────────────────┬──────────────────────────┐
│ Host "kalidindi"         │ WIN10-VICTIM (VM)         │ Kali Linux (VM)          │
│ 192.168.50.1             │ 192.168.50.10             │ 192.168.50.20            │
│ Splunk Enterprise 9.4.18 │ Windows 10 Home 22H2      │ Kali 2026.1              │
│ SIEM / indexer           │ Sysmon + audit policy     │ Attacker                 │
│ Receives on TCP 9997     │ Splunk Universal Fwd 9.3  │ nmap, NetExec, python    │
└──────────────────────────┴───────────────────────────┴──────────────────────────┘
        ▲                             │
        └──── logs (TCP 9997) ────────┘          Kali ──attacks──► WIN10-VICTIM
```

| Component | Version / detail | Role |
|---|---|---|
| Hypervisor | VMware Workstation 17.6.4 Pro | Runs the VMs |
| SIEM | Splunk Enterprise **9.4.18** (upgraded from 9.2.2), Free license | Indexing, search, detections |
| Forwarder | Splunk Universal Forwarder **9.3.14** | Ships Windows logs to Splunk |
| Endpoint telemetry | Sysmon (Sysinternals) + **sysmon-modular** config | Process, network, file, registry events |
| Parsing | Splunk Add-on for Microsoft Windows 12.0.0, Splunk Add-on for Sysmon 5.0.2 | Field extraction + CIM mapping |
| Victim | Windows 10 Home 22H2 (4 GB RAM, 4 vCPU) | Endpoint under attack |
| Attacker | Kali Linux 2026.1 (2 GB RAM, 2 vCPU) | Attack simulations |
| Host | Windows 11 Home, 16 GB RAM, AMD Ryzen AI 9 HX 370 | Runs Splunk + VMware |

### Log sources collected

| Source | Splunk index | Key events used |
|---|---|---|
| Security | `wineventlog` | 4624, 4625, 4720, 4732, 4740, 4698, 5152, 5157, 1102 |
| System | `wineventlog` | 104 (log cleared) |
| Application | `wineventlog` | — |
| PowerShell/Operational | `wineventlog` | 4104 (script block logging) |
| Windows Defender/Operational | `wineventlog` | 1116, 1117 |
| Sysmon/Operational | `sysmon` | 1, 3, 11, 13 |

---

## Detections

All detections are written in SPL and saved as Splunk reports. Full SPL, logic and tuning notes are in [`detections/`](detections/).

| ID | Detection | MITRE ATT&CK | Data source | Logic (short) |
|---|---|---|---|---|
| [DET-001](detections/DET-001-port-scan.md) | Port scan | T1046 | Security 5152/5157 | ≥20 distinct ports from one source in 5 min |
| [DET-002](detections/DET-002-brute-force.md) | Brute-force logon | T1110 | Security 4625 | ≥5 failed logons from one IP in 5 min |
| [DET-003](detections/DET-003-defender-detection.md) | Defender malware detection | T1105 | Defender 1116/1117 | Threat, severity, action and URL extracted with `rex` |
| [DET-004](detections/DET-004-powershell-download-cradle.md) | PowerShell download cradle | T1105, T1059.001 | Sysmon 1 | PowerShell command line with web-download functions |
| [DET-005](detections/DET-005-encoded-powershell.md) | Encoded PowerShell | T1059.001, T1027 | Sysmon 1 | `-EncodedCommand` (any abbreviation) + Base64 blob |
| [DET-006](detections/DET-006-new-admin-account.md) | New account added to Administrators | T1136.001, T1098 | Security 4720 + 4732 | Correlation on the same account SID |
| [DET-007](detections/DET-007-run-key-persistence.md) | Registry Run key persistence | T1547.001 | Sysmon 13 | Run key set; flags Public/Temp/AppData paths |
| [DET-008](detections/DET-008-scheduled-task.md) | Scheduled task created | T1053.005 | Security 4698 | Extracts command + run-as; flags SYSTEM |
| [DET-009](detections/DET-009-log-cleared.md) | Event log cleared | T1070.001 | Security 1102, System 104 | Any log clearing |

---

## Attack simulations

Full commands and cleanup steps are in [`attacks/README.md`](attacks/README.md).

| # | Attack | From | Result | Detected by |
|---|---|---|---|---|
| 1 | nmap SYN scan, 1000 ports | Kali → victim | All ports filtered by Windows Firewall | DET-001 |
| 2 | SMB password brute force (NetExec) | Kali → victim | **Account locked out** after 10 attempts | DET-002 (+ 4740 lockout) |
| 3a | `certutil -urlcache` download | On victim | **Blocked by Defender** (`Trojan:Win32/Ceprolad.A`) | DET-003 |
| 3b | PowerShell `Invoke-WebRequest` download | On victim | Succeeded (harmless text file) | DET-004 |
| 4 | Base64-encoded PowerShell | On victim | Succeeded; decoded script captured by 4104 | DET-005 |
| 5 | Backdoor admin account `svc_update` | On victim | Succeeded, then removed | DET-006 |
| 6 | Registry Run key `WindowsUpdateHelper` | On victim | Succeeded, then removed | DET-007 |
| 7 | Scheduled task as SYSTEM `WindowsUpdateCheck` | On victim | Succeeded, then removed | DET-008 |
| 8 | Clear the Security log (`wevtutil cl`) | On victim | Log wiped locally; **all evidence already in Splunk** | DET-009 |

Attacks 3b–8 assume the attacker already has a foothold on the victim. This mirrors how most SOC detection work focuses on post-compromise behaviour.

---

## Key findings

**1. You can only detect what you log (port scan).**
The first nmap scan produced only 3 events (5157, ports 135/139/445 with listening services), so it went **undetected**. The other 997 ports were dropped silently, which Windows logs as **5152**, and that auditing was off. After enabling *Filtering Platform Packet Drop* auditing, the second scan produced 2,000 events covering all 1,000 ports and DET-001 fired. (2,000 = 1,000 ports × 2, because nmap retries filtered ports once.)

**2. Antivirus is not enough.**
Defender blocked `certutil` downloads by **command-line pattern**. The same download through `Invoke-WebRequest` succeeded. Detection had to come from Sysmon (DET-004), not antivirus.

**3. Encoding hides commands from people, not from logging.**
The command line showed only `-EncodedCommand VwByAGkA...`, but PowerShell **4104 script block logging** recorded the decoded script `Write-Output "SOC-Lab encoded test"; whoami; hostname`.

**4. Central logging defeats anti-forensics.**
After `wevtutil cl Security`, the victim's Security log held a single event (1102). Every earlier 4625 and 4720 event was still searchable in Splunk.

**5. Evidence chains: process → network → file.**
Sysmon events 1, 3 and 11 shared the same `ProcessGuid`, which proves one PowerShell process ran the download, connected to `192.168.50.20:8080` and wrote `C:\Users\Public\payload.txt`. Sysmon 3 was logged a second *after* the file write, so event order alone can mislead.

**6. Account lockout worked, with a trade-off.**
Windows locked `socadmin` after 10 failed attempts and stopped the brute force. Attackers can abuse the same policy to lock out real users (denial of service).

---
## SOC Overview dashboard

![SOC Overview dashboard](screenshots/07-soc-dashboard.png)

A single-page Splunk Dashboard Studio view that tells the attack story for an analyst at a glance:

- **KPI cards:** total alerts, High-severity alerts (red when above 0), distinct MITRE ATT&CK techniques and the time of the newest alert.
- **Attack story:** each stage in kill-chain order (Discovery → Defense Evasion), with its highest severity, the detections that fired and when the stage was first seen.
- **Latest alerts:** newest first, with a plain-English "what happened" column.
- **Data health:** whether each log source is still sending data, so a silent forwarder is noticed quickly.

How it's built:

| File | Purpose |
|---|---|
| `splunk/macros.conf` | `soc_detection_hits` macro: runs all 9 detections (DET-001 to DET-009) as one search |
| `lookups/detection_catalog.csv` | Adds the detection name, tactic, kill-chain stage and severity to every hit |
| `dashboards/soc-overview.json` | Dashboard Studio source: one base search with chained searches, so the panels share a single query |

To rebuild it: create the macro, upload the lookup (Settings → Lookups → Lookup table files), create a new Dashboard Studio dashboard and paste the JSON into the Source editor.

## Screenshots

### Lab and pipeline
| Isolated network (VMnet2) | Isolation tests from Kali (all blocked) |
|---|---|
| ![VMnet2](screenshots/01-vmnet2-network.png) | ![Isolation tests](screenshots/02-isolation-tests.png) |

| All log sources arriving in Splunk | Sysmon fields parsed by the add-on |
|---|---|
| ![Log sources](screenshots/03-log-sources.png) | ![Sysmon parsing](screenshots/04-sysmon-parsing.png) |

### Detections
**DET-001: Port scan (1,000 ports from Kali)**
![DET-001](screenshots/det-001-portscan.png)

**DET-002: Brute force (15 failures, account lockout)**
![DET-002](screenshots/det-002-bruteforce.png)

**DET-003: Defender blocked the certutil download**
![DET-003](screenshots/det-003-defender.png)

**DET-004: Download chain, process → file → network linked by one ProcessGuid**
![DET-004](screenshots/det-004-download-chain.png)

**DET-005: Encoded command line vs decoded 4104 script**
![DET-005](screenshots/det-005-encoded-vs-4104.png)

**DET-006: New account created and added to Administrators**
![DET-006](screenshots/det-006-new-admin.png)

**DET-007: Registry Run key persistence**
![DET-007](screenshots/det-007-runkey.png)

**DET-008: Scheduled task running as SYSTEM**
![DET-008](screenshots/det-008-schtask.png)

**DET-009: Security log cleared on the victim, but the evidence survived in Splunk**
![DET-009](screenshots/det-009-log-cleared.png)

### Saved detections and snapshots
| Detections saved in Splunk | VM snapshot chain |
|---|---|
| ![Reports](screenshots/05-reports-list.png) | ![Snapshots](screenshots/06-snapshots.png) |

---

## Security design decisions

- **Network isolation:** a dedicated host-only VMnet2, static IPs, no gateway, DHCP off. Isolation was **tested**: Kali could not reach the internet, the home router, or Splunk Web.
- **Least-privilege firewall rules (host):** only ICMP from the lab subnet and **TCP 9997 only from 192.168.50.10**. Splunk Web (8000) is not reachable from the lab, which matters because the Free license has no login.
- **Least-privilege forwarder:** the UF runs as the virtual account `NT SERVICE\SplunkForwarder`, not Local System. It got read access to Sysmon/PowerShell logs only through the built-in **Event Log Readers** group.
- **No real identities on the victim:** the personal Microsoft account was removed; the lab uses a local `socadmin` account. Kali's default password was changed.
- **Supply-chain checks:** every installer was verified by **SHA-512 hash** against the vendor's published value and by **Authenticode signature**, and re-hashed after copying into the VM. See [`hashes.md`](hashes.md).
- **No shared folders** between host and VMs.
- **Snapshots** at each milestone: `00-Baseline-Clean`, `01-Sysmon-AuditPolicy`, `02-Forwarder-Logging`, `03-Attacks-Complete`.

---

## Hardening recommendations found during the lab

| Finding | Current | Recommendation |
|---|---|---|
| Minimum password length | 0 (a 5-character password was accepted) | 14+ characters |
| Password history | None | 24 |
| `allowedDomainList` in Splunk `alert_actions.conf` | Empty (email alerts could go to any domain) | Restrict to company domains |
| Windows 10 | End of support (Oct 2025) | Migrate to a supported OS |
| Packet-drop auditing (5152) | Very noisy in production | Sample it, or use firewall/NDR logs |

---

## Lab limitations

- Splunk runs on the Windows 11 host (a desktop OS), not on a dedicated server. This was chosen to fit 16 GB of RAM.
- **Splunk Free license:** scheduled alerts are disabled, so detections are saved as reports. A Developer license would allow scheduled alerting.
- Windows 10 **Home**: no Group Policy editor (audit policy was set with `auditpol`) and it cannot join an Active Directory domain.
- VMware drag-and-drop/clipboard are enabled for convenience (an accepted host↔VM channel).

---

## Repository structure

```
soc-home-lab/
├── README.md                  ← this file
├── hashes.md                  ← verified installer hashes
├── docs/
│   ├── setup.md               ← how the lab was built, step by step
│   ├── troubleshooting.md     ← real problems hit and how they were solved
│   └── change-log.md          ← Splunk 9.2.2 → 9.4.18 upgrade record
├── detections/                ← one file per detection (SPL + logic + tuning)
├── attacks/README.md          ← attack playbook with commands and cleanup
├── configs/                   ← forwarder inputs.conf / outputs.conf
├── scripts/                   ← audit policy script
└── screenshots/               ← evidence screenshots
```

---

## Future work

- [x] Build an **AI analyst** on top of this lab to auto-triage the alerts — [ai-soc-analyst](https://github.com/lokeshkalidindi/ai-soc-analyst)
- [ ] Install a Splunk Developer license and convert DET-001 to DET-009 into **scheduled alerts**
- [x] Build a SOC overview **dashboard**
- [ ] Move the VMs from D: to E: (D: ran out of space for running-VM snapshots)
- [ ] Add a Windows Enterprise evaluation VM + Active Directory for domain attack scenarios
- [ ] Convert detections to **Sigma** format for SIEM portability
- [ ] Test with **Atomic Red Team** for broader ATT&CK coverage

---

*Built by Lokesh Kalidindi, December 2026.*
