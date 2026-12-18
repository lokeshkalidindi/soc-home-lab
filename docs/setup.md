# How the lab was built

The build followed a pre-project checklist (verify the environment before building), then the project steps.

## Phase A: Host
| Check | Result |
|---|---|
| RAM | 16 GB (LPDDR5, soldered, so RAM is the limiting factor) |
| CPU virtualization | Enabled (AMD Ryzen AI 9 HX 370, 12 cores / 24 threads) |
| VMware | Workstation 17.6.4 Pro |
| Splunk service | `splunkd` set to **Manual** start, so it only runs on lab days |
| Splunk | Upgraded 9.2.2 → **9.4.18** (see [change-log.md](change-log.md)); Free license |

**RAM budget:** host ~5 GB + Splunk ~2 GB + Windows VM 4 GB + Kali 2 GB ≈ 13 GB of 16 GB. This is why Splunk runs on the host instead of a separate VM.

## Phase B: Virtual machines
| VM | OS | RAM / vCPU | Notes |
|---|---|---|---|
| WIN10-VICTIM | Windows 10 Home 22H2 | 4 GB / 1 socket × 4 cores | VMware Tools 64-bit installed from packages.vmware.com; install ISO disconnected |
| Kali | Kali 2026.1 | 2 GB / 1 socket × 2 cores | open-vm-tools built in; default password changed |

## Phase C: Isolated network
VMware Virtual Network Editor → **VMnet2**: Host-only, *Connect a host virtual adapter* ✔, DHCP ✘, subnet `192.168.50.0/24`.

| Device | IP |
|---|---|
| Host (VMware Network Adapter VMnet2) | 192.168.50.1 (assigned by VMware) |
| WIN10-VICTIM | 192.168.50.10/24, no gateway, no DNS |
| Kali | 192.168.50.20/24, no gateway, no DNS |

Kali static IP:
```bash
sudo nmcli con mod "Wired connection 1" ipv4.method manual ipv4.addresses 192.168.50.20/24 ipv4.gateway "" ipv4.dns ""
sudo nmcli con up "Wired connection 1"
```
Narrow firewall rules:
```powershell
# On host AND on the victim: allow ping from the lab only
New-NetFirewallRule -DisplayName "SOC-Lab: Allow ICMP from lab" -Direction Inbound -Protocol ICMPv4 -IcmpType 8 -RemoteAddress 192.168.50.0/24 -Action Allow
# On host: Splunk receiving, only from the victim
New-NetFirewallRule -DisplayName "SOC-Lab: Splunk receiving 9997 from WIN10-VICTIM" -Direction Inbound -Protocol TCP -LocalPort 9997 -RemoteAddress 192.168.50.10 -Action Allow
```
Isolation tests from Kali (all must **fail**): `ping 8.8.8.8`, `curl -m 5 http://192.168.50.1:8000`, `ping 192.168.29.1` (home router). All failed ✅.

## Phase D: Software (downloaded on the host, verified, then copied into the VM)
See [../hashes.md](../hashes.md).

## Phase E: Safety and baseline
- Local account `socadmin` created; the personal Microsoft account was removed from the VM
- Computer renamed to `WIN10-VICTIM` (appears as `host` in every Splunk event)
- Shared Folders disabled on both VMs
- All three machines set to the same time zone (India Standard Time / Asia/Kolkata)
- Snapshot `00-Baseline-Clean`

## Step 3: Splunk (host)
```powershell
$splunk = "C:\Program Files\Splunk\bin\splunk.exe"
& $splunk install app "E:\SOC-Lab\Tools\splunk-add-on-for-microsoft-windows_1200.spl"
& $splunk install app "E:\SOC-Lab\Tools\splunk-add-on-for-sysmon_502.spl"
& $splunk add index wineventlog
& $splunk add index sysmon
& $splunk enable listen 9997
```

## Step 2: Sysmon (victim)
```powershell
C:\Tools\Sysmon\sysmon64.exe -accepteula -i C:\Tools\Sysmon\sysmonconfig.xml
```
`Sysmon64` service: Automatic. `SysmonDrv` driver: **Boot** start.

## Step 2b: Audit policy + PowerShell logging (victim)
See [../scripts/enable-audit-policy.ps1](../scripts/enable-audit-policy.ps1). Snapshot `01-Sysmon-AuditPolicy`.

## Step 4: Universal Forwarder (victim)
Silent install. The random password means no credential appears in any command line (Sysmon logs every command line):
```powershell
Start-Process msiexec.exe -Wait -ArgumentList '/i "C:\Tools\splunkforwarder-9.3.14-02bbaf562558-x64-release.msi" AGREETOLICENSE=Yes RECEIVING_INDEXER="192.168.50.1:9997" GENRANDOMPASSWORD=1 LAUNCHSPLUNK=0 /quiet /l*v C:\Tools\uf-install.log'
```
Inputs: [../configs/inputs.conf](../configs/inputs.conf). Then:
```powershell
Add-LocalGroupMember -Group "Event Log Readers" -Member "NT SERVICE\SplunkForwarder"
Restart-Service SplunkForwarder
```
Verification in Splunk:
```spl
index=wineventlog OR index=sysmon | stats count by index, host, source
```
Snapshot `02-Forwarder-Logging`. After the attacks: `03-Attacks-Complete`.
