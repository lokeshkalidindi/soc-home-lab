# DET-006: New local account added to Administrators

| | |
|---|---|
| **MITRE ATT&CK** | [T1136.001 Create Account: Local](https://attack.mitre.org/techniques/T1136/001/), [T1098 Account Manipulation](https://attack.mitre.org/techniques/T1098/) |
| **Data source** | Security 4720 (account created) + 4732 (member added to a security group) |
| **Required auditing** | `User Account Management`, `Security Group Management` |
| **Triggered by** | Attack #5: `New-LocalUser svc_update` + `Add-LocalGroupMember Administrators svc_update` |
| **Severity** | High |

## Logic: a correlation rule
Either event alone can be normal IT work. The **same account SID** being both **created** (4720) and **added to Administrators** (4732) is a classic backdoor pattern.

4732 does not name the added user, only its SID (`MemberSid`). The rule joins on SID:
- 4720 → `TargetSid` = the new account
- 4732 → `MemberSid` = the account added to the group

## SPL
```spl
index=wineventlog (EventCode=4720 OR (EventCode=4732 TargetUserName="Administrators"))
| eval account_sid=if(EventCode=4720, TargetSid, MemberSid)
| eval new_account=if(EventCode=4720, TargetUserName, null())
| stats min(_time) as first_seen, max(_time) as last_seen, values(EventCode) as event_codes, values(new_account) as new_account, values(SubjectUserName) as performed_by by host, account_sid
| where mvcount(event_codes)=2
| eval minutes_apart=round((last_seen-first_seen)/60, 1), first_seen=strftime(first_seen, "%F %T"), last_seen=strftime(last_seen, "%F %T")
| table first_seen, last_seen, host, new_account, account_sid, performed_by, minutes_apart
```

## Result in the lab
| first_seen | last_seen | new_account | account_sid | performed_by | minutes_apart |
|---|---|---|---|---|---|
| 18:52:16 | 18:52:23 | svc_update | S-1-5-21-…-1003 | socadmin | 0.1 |

The attacker chose an innocent-looking name and description (*"Windows Update Service"*). The detection does not rely on names.

## Baseline
The victim's baseline has exactly **one enabled account (`socadmin`)**. Any new enabled account is worth reviewing.
