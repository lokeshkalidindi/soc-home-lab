# DET-008: Scheduled task created

| | |
|---|---|
| **MITRE ATT&CK** | [T1053.005 Scheduled Task/Job: Scheduled Task](https://attack.mitre.org/techniques/T1053/005/) |
| **Data source** | Security 4698 (scheduled task created) |
| **Required auditing** | `Other Object Access Events` |
| **Triggered by** | Attack #7: `schtasks /create /tn "WindowsUpdateCheck" /tr "C:\Users\Public\updater.exe" /sc daily /st 09:00 /ru SYSTEM /f` |
| **Severity** | Medium (High when `runs_as_system = yes` from a user folder) |

## Logic
Every new scheduled task, with the **command** and **run-as account** extracted from the task XML embedded in the event.

## SPL
```spl
index=wineventlog EventCode=4698
| rex "(?:<|&lt;)Command(?:>|&gt;)(?<task_command>.+?)(?:<|&lt;)/Command"
| rex "(?:<|&lt;)UserId(?:>|&gt;)(?<run_as>.+?)(?:<|&lt;)/UserId"
| eval runs_as_system=if(run_as="S-1-5-18" OR run_as="SYSTEM", "yes", "no")
| table _time, host, SubjectUserName, TaskName, task_command, run_as, runs_as_system
```
The `rex` patterns accept both `<` and `&lt;` because the task XML is escaped inside the event XML.

## Result in the lab
| _time | SubjectUserName | TaskName | task_command | run_as | runs_as_system |
|---|---|---|---|---|---|
| 18:53:02 | socadmin | \WindowsUpdateCheck | C:\Users\Public\updater.exe | S-1-5-18 | yes |

`S-1-5-18` is the SID of **SYSTEM**, the most privileged local account.

## Tuning / false positives
Software installers and Windows updates create tasks. Allowlist by `TaskName` prefix (e.g. `\Microsoft\`) and known vendors. Prioritise tasks whose command points to user-writable folders.
