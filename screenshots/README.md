# Screenshots

Add PNG screenshots here (take them with **Win + Shift + S** on the host, not phone photos).
Before uploading, check that **no email addresses, passwords, licence files or public IPs** are visible.

Suggested files (the README links to these names):

| File name | What to capture |
|---|---|
| `01-vmnet2-network.png` | VMware Virtual Network Editor showing VMnet2 (host-only, 192.168.50.0, DHCP off) |
| `02-isolation-tests.png` | Kali terminal: failed ping to 8.8.8.8, failed curl to :8000, failed ping to home router |
| `03-log-sources.png` | Splunk: `stats count by index, host, source` showing all sources from WIN10-VICTIM |
| `04-sysmon-parsing.png` | Splunk: Sysmon EventCode=1 table with User / Image / CommandLine / ParentImage |
| `det-001-portscan.png` | DET-001 result (1000 ports) |
| `det-002-bruteforce.png` | DET-002 result (+ nxc output with STATUS_ACCOUNT_LOCKED_OUT) |
| `det-003-defender.png` | DET-003 result (Trojan:Win32/Ceprolad.A) |
| `det-004-download-chain.png` | Sysmon 1 → 11 → 3 timeline with the same ProcessGuid |
| `det-005-encoded-vs-4104.png` | Encoded command line vs the decoded 4104 script |
| `det-006-new-admin.png` | DET-006 correlation result |
| `det-007-runkey.png` | DET-007 result |
| `det-008-schtask.png` | DET-008 result (runs_as_system = yes) |
| `det-009-log-cleared.png` | Victim with only 1102 vs Splunk still holding 4625/4720 |
| `05-reports-list.png` | Splunk Reports page filtered by `DET` |
| `06-snapshots.png` | VMware Snapshot Manager (00 → 03) |
