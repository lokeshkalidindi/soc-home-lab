# DET-001: Port scan (many ports from one source)

| | |
|---|---|
| **MITRE ATT&CK** | [T1046 Network Service Discovery](https://attack.mitre.org/techniques/T1046/) |
| **Data source** | Windows Security log: 5152 (packet dropped), 5157 (connection blocked) |
| **Required auditing** | `Filtering Platform Connection` (failure) + `Filtering Platform Packet Drop` (failure) |
| **Triggered by** | Attack #1: `nmap -sS -Pn -n -p 1-1000 192.168.50.10` |
| **Severity** | Medium |

## Logic
One source touching **≥ 20 distinct destination ports** on one host, inbound, within **5 minutes**. Background noise in the lab (SSDP 1900, LLMNR 5355) touched exactly 1 port per source, so 20 gives a wide margin.

## SPL
```spl
index=wineventlog (EventCode=5152 OR EventCode=5157) Direction="%%14592"
| eval event_time=_time
| bin _time span=5m
| stats dc(DestPort) as unique_ports, count as attempts, min(event_time) as first_seen, max(event_time) as last_seen by _time, SourceAddress, DestAddress
| where unique_ports >= 20
| eval first_seen=strftime(first_seen, "%F %T"), last_seen=strftime(last_seen, "%F %T")
| table first_seen, last_seen, SourceAddress, DestAddress, unique_ports, attempts
```
- `Direction="%%14592"` = inbound (Windows message code)
- `event_time` is copied **before** `bin`, otherwise `min`/`max` only return the start of the 5-minute bucket

## Result in the lab
| first_seen | last_seen | SourceAddress | DestAddress | unique_ports | attempts |
|---|---|---|---|---|---|
| 2026-12-18 17:56:40 | 2026-12-18 17:57:01 | 192.168.50.20 | 192.168.50.10 | 1000 | 2006 |

The 21-second window matches nmap's own report (*"scanned in 21.39 seconds"*).

## Coverage gap found
The **first** scan (17:50) went **undetected**: only 5157 was enabled, which fires only for ports with a listening service (135, 139, 445), giving just 3 ports. Enabling 5152 exposed all 1,000 ports.

## Tuning / false positives
- Vulnerability scanners and IT inventory tools will trigger this. Allowlist their IPs.
- 5152 can be very noisy in production. Consider sampling it, or use firewall/NDR logs instead.
