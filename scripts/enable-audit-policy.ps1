# enable-audit-policy.ps1
# Run in an elevated (Administrator) PowerShell on the Windows endpoint.
# Windows 10 Home has no Group Policy editor, so auditing is configured with auditpol + registry.
# Each line notes which lab attack / detection it supports.

# Logons: brute force (4625 failed, 4624 success) - DET-002
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
auditpol /set /subcategory:"Account Lockout" /failure:enable

# Account changes: backdoor admin creation (4720, 4732) - DET-006
auditpol /set /subcategory:"User Account Management" /success:enable /failure:enable
auditpol /set /subcategory:"Security Group Management" /success:enable

# Process creation (4688) + include the full command line
auditpol /set /subcategory:"Process Creation" /success:enable
reg add "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f

# Scheduled tasks created (4698) - DET-008
auditpol /set /subcategory:"Other Object Access Events" /success:enable /failure:enable

# Blocked connections (5157) and dropped packets (5152): port scans - DET-001
# 5152 was added after scan #1 went undetected. It is noisy in production.
auditpol /set /subcategory:"Filtering Platform Connection" /failure:enable
auditpol /set /subcategory:"Filtering Platform Packet Drop" /failure:enable

# Changes to the audit policy itself (4719): attackers try to blind the SOC
auditpol /set /subcategory:"Audit Policy Change" /success:enable

# PowerShell Script Block Logging (4104): records the decoded script text - DET-005
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" /v EnableScriptBlockLogging /t REG_DWORD /d 1 /f

# Larger Security log (128 MB) so events are not overwritten quickly
wevtutil sl Security /ms:134217728

# Event 1102 (Security log cleared) is always recorded - DET-009

# Verify
auditpol /get /category:* | Select-String "Logon|Account Lockout|User Account Management|Security Group Management|Process Creation|Other Object Access|Filtering Platform|Audit Policy Change"
