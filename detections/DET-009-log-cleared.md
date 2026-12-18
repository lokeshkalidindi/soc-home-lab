# DET-009: Windows event log cleared

| | |
|---|---|
| **MITRE ATT&CK** | [T1070.001 Indicator Removal: Clear Windows Event Logs](https://attack.mitre.org/techniques/T1070/001/) |
| **Data source** | Security 1102 (audit log cleared), System 104 (any other log cleared) |
| **Required auditing** | None. 1102 is always written |
| **Triggered by** | Attack #8: `wevtutil cl Security` |
| **Severity** | **High**: legitimate log clearing is rare |

## SPL
```spl
index=wineventlog (EventCode=1102 OR (EventCode=104 source="*:System"))
| rex "<SubjectUserName>(?<cleared_by>[^<]+)</SubjectUserName>"
| eval which_log=if(EventCode=1102, "Security", "Other (see System 104)")
| table _time, host, EventCode, which_log, cleared_by
```

## Result in the lab
- On the victim, after clearing: the Security log held a **single event, 1102 at 18:57:28**.
- In Splunk, the earlier evidence was **still there**:

| EventCode | Count | Last seen |
|---|---|---|
| 1102 | 1 | 18:57:28 |
| 4625 | 17 | 18:05:35 |
| 4720 | 2 | 18:52:16 |

(4720 = 2 because the legitimate `socadmin` account was also created that day; 4625 = 17 = 15 brute-force attempts + 2 earlier password typos.)

**This is the core argument for a SIEM:** logs forwarded in real time survive an attacker wiping the endpoint.
