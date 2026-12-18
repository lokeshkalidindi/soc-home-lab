# DET-007: Registry Run key persistence

| | |
|---|---|
| **MITRE ATT&CK** | [T1547.001 Registry Run Keys / Startup Folder](https://attack.mitre.org/techniques/T1547/001/) |
| **Data source** | Sysmon Event ID 13 (registry value set) |
| **Triggered by** | Attack #6: `New-ItemProperty HKCU:\...\CurrentVersion\Run -Name WindowsUpdateHelper -Value C:\Users\Public\updater.exe` |
| **Severity** | Medium (High when `suspicious_path = yes`) |

## Logic
Any value written under a `...\CurrentVersion\Run` / `RunOnce` key. Programs set to start from **Public, Temp or AppData** folders are flagged, because that's where malware typically lives.

## SPL
```spl
index=sysmon EventCode=13 TargetObject="*\\Microsoft\\Windows\\CurrentVersion\\Run*"
| eval value_name=mvindex(split(TargetObject, "\\"), -1)
| eval suspicious_path=if(match(Details, "(?i)\\\\Users\\\\Public\\\\|\\\\Temp\\\\|\\\\AppData\\\\"), "yes", "no")
| table _time, host, Image, value_name, Details, suspicious_path, TargetObject
```

## Result in the lab
| _time | Image | value_name | Details | suspicious_path |
|---|---|---|---|---|
| 18:52:51 | powershell.exe | WindowsUpdateHelper | C:\Users\Public\updater.exe | yes |

`TargetObject` began with `HKU\S-1-5-21-…-1002\...`, the registry hive of `socadmin` (RID 1002). That SID also helped identify `svc_update` as RID 1003 in DET-006.

## Tuning / false positives
OneDrive, Teams and other apps legitimately write Run keys. In production, allowlist known `Image` + `value_name` pairs and focus on writes by scripting engines (`powershell.exe`, `reg.exe`, `wscript.exe`).
