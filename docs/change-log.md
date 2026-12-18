# Change record: Splunk Enterprise 9.2.2 → 9.4.18

**Date:** 2026-12-18
**System:** host `kalidindi` (single standalone Splunk instance)

## Reason for change
1. The Splunk Add-on for Microsoft Windows (all available versions) supports **Splunk 9.3+ only**.
2. Universal Forwarder 9.3.14 was newer than the 9.2.2 indexer. Best practice is **indexer ≥ forwarder**.
3. Splunk 9.2 was past its support window (no security fixes).

## Plan and execution
| Step | Action | Evidence |
|---|---|---|
| 1. Pre-check | `splunk version` | `Splunk 9.2.2 (build d76edf6f0a15)` |
| 2. Backup | Stopped splunkd; copied `C:\Program Files\Splunk\etc` → `E:\SOC-Lab\backup\splunk-etc-9.2.2` | 7,147 files in source = 7,147 in backup ✅ |
| 3. Download + verify | `splunk-9.4.18-6b0beb5c8594-windows-x64.msi` | SHA-512 matched vendor ✅; signature Valid (Splunk LLC) ✅ |
| 4. Upgrade | `msiexec /i <msi> /l*v E:\SOC-Lab\backup\splunk-upgrade-9.4.18.log` (in-place) | Install log kept |
| 5. Post-check | `splunk version`, `list licenser-groups`, web UI | `Splunk 9.4.18 (build 6b0beb5c8594)` ✅, Free still active ✅, service still Manual ✅ |

Upgrade path 9.2 → 9.4 is a supported direct upgrade.

## Post-upgrade messages reviewed
| Message | Assessment | Action |
|---|---|---|
| KV Store upgraded to 7.0 | Informational; expected for 9.4 | None |
| `allowedDomainList` empty in `alert_actions.conf` | Data-exfiltration risk via email alerts | Added to hardening backlog |
| `INSTALLED_FILES_INTEGRITY: FOUND_INTEGRITY_PROBLEMS 41` | Investigated (below) | Closed as benign |

## File integrity investigation
`splunk validate files` listed 41 entries. **All** were *"cannot find the file"* for `api-ms-win-core-*.dll`, `api-ms-win-crt-*.dll` and `ucrtbase.dll`: the **Universal C Runtime**.

- No hash mismatches (the dangerous case: tampering) and no unexpected files.
- On Windows 10/11 the UCRT is part of the OS (`C:\Windows\System32\ucrtbase.dll` exists), so the installer does not place its own copies, while the manifest still lists them.
- Splunk ran normally, which confirms the runtime resolved from the OS.

**Verdict:** benign / environment-related. *Missing* expected files are usually install differences; *changed hashes* are the real red flag.
