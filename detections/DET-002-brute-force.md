# DET-002: Brute-force logon (multiple failed logons from one source)

| | |
|---|---|
| **MITRE ATT&CK** | [T1110 Brute Force](https://attack.mitre.org/techniques/T1110/) |
| **Data source** | Windows Security log: 4625 (failed logon); context from 4624 and 4740 |
| **Required auditing** | `Logon` (success + failure), `Account Lockout` |
| **Triggered by** | Attack #2: `nxc smb 192.168.50.10 -u socadmin -p passwords.txt` |
| **Severity** | Medium (High if followed by a 4624 success from the same IP) |

## Logic
**≥ 5 failed logons** from one IP within **5 minutes**.

## SPL
```spl
index=wineventlog EventCode=4625
| eval event_time=_time
| bin _time span=5m
| stats count as failures, dc(TargetUserName) as users_targeted, values(TargetUserName) as users, values(Status) as status_codes, min(event_time) as first_seen, max(event_time) as last_seen by _time, IpAddress, LogonType
| where failures >= 5
| eval first_seen=strftime(first_seen, "%F %T"), last_seen=strftime(last_seen, "%F %T")
| table first_seen, last_seen, IpAddress, LogonType, users, users_targeted, failures, status_codes
```

## Reading the result
| Field | Meaning |
|---|---|
| `LogonType = 3` | Network logon (SMB) |
| `status_codes = 0xC000006D` | Bad username or password |
| `status_codes = 0xC0000234` | **Account locked out**: the attack triggered lockout |
| `users_targeted > 1` | Password **spraying** (one password, many users) rather than brute force |

## Result in the lab
- 15 × 4625 from `192.168.50.20`, user `socadmin`, LogonType 3
- Attempts 1–10: `STATUS_LOGON_FAILURE`; attempts 11–15: `STATUS_ACCOUNT_LOCKED_OUT`
- **4740** at 18:05:35: `socadmin` locked out by `WIN10-VICTIM$` (the computer account)
- 1 × 4624 `ANONYMOUS LOGON`: NetExec's null-session probe to read the host's name and OS

Lockout policy on the victim (`net accounts`): threshold 10, duration 10 min, observation window 10 min.

## Tuning / false positives
- Users mistyping passwords: raise the threshold or require ≥ 2 distinct accounts for spraying.
- Follow-up search: the same `IpAddress` with a **4624** (success) after the failures means compromise.
