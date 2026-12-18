# DET-005: Encoded PowerShell command

| | |
|---|---|
| **MITRE ATT&CK** | [T1059.001 PowerShell](https://attack.mitre.org/techniques/T1059/001/), [T1027 Obfuscated Files or Information](https://attack.mitre.org/techniques/T1027/) |
| **Data source** | Sysmon Event ID 1; decoded content from PowerShell 4104 |
| **Triggered by** | Attack #4: `powershell.exe -NoProfile -EncodedCommand VwByAGkAdABl...` |
| **Severity** | Medium–High |

## Logic
PowerShell accepts any unambiguous abbreviation of `-EncodedCommand` (`-e`, `-ec`, `-en`, `-enc`, ...). The rule matches all of them case-insensitively and extracts the Base64 blob.

## SPL
```spl
index=sysmon EventCode=1 (Image="*\\powershell.exe" OR Image="*\\pwsh.exe")
| rex field=CommandLine "(?i)\s-(e|ec|en\w*)\s+(?<encoded>[A-Za-z0-9+/=]{16,})"
| where isnotnull(encoded)
| eval encoded_length=len(encoded)
| table _time, host, User, ParentImage, encoded_length, encoded, CommandLine
```

## Investigation: see what actually ran (4104)
```spl
index=wineventlog EventCode=4104 "SOC-Lab encoded test"
| rex "Name='ScriptBlockText'>(?<script>[^<]+)"
| table _time, host, script
```
| View | What the analyst sees |
|---|---|
| Sysmon 1 (command line) | `-EncodedCommand VwByAGkAdABlAC0ATwB1AHQA...` (unreadable) |
| PowerShell 4104 | `Write-Output "SOC-Lab encoded test"; whoami; hostname` (plain text) |

Encoding hides commands from people and simple tools, not from script block logging. `whoami` and `hostname` are typical post-access discovery commands ([T1033](https://attack.mitre.org/techniques/T1033/), [T1082](https://attack.mitre.org/techniques/T1082/)).

**Safe decoding tip:** never run an encoded command to see what it does. Decode it (CyberChef: *From Base64* → *Decode text UTF-16LE*) or search 4104.

## Tuning / false positives
Some management tools (SCCM, some RMM agents) use encoded commands. Allowlist by `ParentImage` and `User`.
