# Troubleshooting log

Real problems hit while building the lab, how each was diagnosed and fixed.

| # | Symptom | Root cause | Fix | Lesson |
|---|---|---|---|---|
| 1 | Splunk "Licensed daily volume: 0 MB" | Enterprise **trial had expired** 3 weeks earlier | Switched to the Free license group | Check licensing before onboarding data |
| 2 | Free license selection didn't save in the web UI | — | Set `[license] active_group = Free` in `server.conf` | The UI is a front end for config files |
| 3 | `splunk.exe` CLI: `ospath_fopen failed ... conf_mutator_lock` | PowerShell **not elevated**: no write access to `Program Files` | Re-ran in an Administrator PowerShell | Check privilege level first |
| 4 | Forgot the Splunk admin password | — | Renamed `etc\passwd`, created `user-seed.conf`, restarted, deleted the seed file (plain text) | Never leave passwords in plain-text files |
| 5 | `localhost:8000` refused after restart | Splunk Web still starting | Confirmed with `netstat`: PID on :8000 = splunkd PID | Service → status → port → config → logs |
| 6 | VM → host ping timed out | Host firewall blocks ICMP; ARP showed layer 2 working | Narrow ICMP allow rule | ARP success + ping fail = filtering, not network |
| 7 | Firewall rule "existed" but ping still failed | Commands were run **inside the VM**, not on the host (`Ethernet0` gave it away) | Ran on the host; checked `hostname` first | Always confirm which machine you're on |
| 8 | VMware Tools: "cannot install 32-bit on 64-bit" | The Tools ISO only had `setup.exe` (32-bit) | Official x64 installer from packages.vmware.com | Download only from the vendor's official source |
| 9 | Windows Add-on not compatible with Splunk 9.2 | All Splunkbase versions required 9.3+ | Upgraded Splunk to 9.4.18 | Read compatibility matrices before installing |
| 10 | Sysmon + PowerShell logs not arriving (Security was) | Forwarder's virtual account lacked read access to those channels | Added `NT SERVICE\SplunkForwarder` to **Event Log Readers** | Least privilege needs explicit, minimal grants |
| 11 | nmap crashed: `DNS::ResolverImpl ... Assertion failed` | Reverse-DNS lookup with no DNS server in the lab | `-n` (no DNS resolution) | Missing signal ≠ no activity |
| 12 | First port scan not detected | 5152 (packet drop) auditing was off | Enabled *Filtering Platform Packet Drop* | You can only detect what you log |
| 13 | certutil download: "Access is denied", no Sysmon events | Defender blocked it at launch; Defender log not forwarded | Added the Defender channel to `inputs.conf` | Forward security-tool logs too |
| 14 | `first_seen = last_seen` in detections | `bin _time` ran before `min/max(_time)` | Copy `_time` to `event_time` before `bin` | Understand each SPL command's effect |
| 15 | Brute force locked the only lab account | Windows lockout policy: 10 attempts / 10 min | Waited 10 minutes | Lockout stops guessing but can be abused for DoS |
| 16 | Running-VM snapshot failed: not enough disk space | Live snapshots save RAM (4 GB `.vmsn`) on a nearly full D: | Shut down first; offline snapshot | Plan storage; move VMs to the larger E: drive |
| 17 | Different times on host / VM / Kali | Clocks correct, **time zones** differed (IST, PST, EST) | Set all to India Standard Time | Normalise time zones for clear incident timelines |
