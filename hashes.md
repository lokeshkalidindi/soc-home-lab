# Verified installer hashes

Every file was checked before use:
1. **SHA-512** compared with the hash published by the vendor (where available)
2. **Authenticode signature** checked with `Get-AuthenticodeSignature`
3. Re-hashed **after copying into the VM** to confirm it arrived unchanged

| File | Algorithm | Hash | Verified against | Signature |
|---|---|---|---|---|
| `splunkforwarder-9.3.14-02bbaf562558-x64-release.msi` | SHA-512 | `85B46D6A71B166A27847394BF4FB8273B18C6C7548993FF30FB6027F92B3A547A564D3DB95A6629DAC932E115E22B29A9D84D730F78BD129E5C092842559F992` | Splunk download page ✅ (also re-checked inside VM ✅) | Valid, Splunk Inc. (DigiCert), timestamped |
| `splunk-9.4.18-6b0beb5c8594-windows-x64.msi` | SHA-512 | `DC626E00AB38CF46E716B9BC84B32FEA7B5A5CA441C587C4BE49C7DD805D8D1F9C65E8728F716408501751E27167B2B2F721D62F270BFF0988EB343313862962` | Splunk download page ✅ | Valid, Splunk LLC (DigiCert) |
| `Sysmon\sysmon64.exe` | SHA-256 | `B77C0B98FC1BADCC362D2A11DF45F55361D54DC1B73B38E77D29A9BF1DEA9B5A` | Microsoft signature ✅ (re-checked inside VM ✅) | Valid, Microsoft Corporation |
| `Sysmon\sysmonconfig.xml` (sysmon-modular) | SHA-256 | `64BEC37BA849C5F2934A55D2A29E7DDFAE46A30D56F7F2908D1F8A454898797E` | Downloaded from the project's GitHub release (re-checked inside VM ✅) | n/a (config file) |
| `splunk-add-on-for-microsoft-windows_1200.spl` | SHA-256 | _add: `Get-FileHash ... -Algorithm SHA256`_ | Splunkbase (official, Splunk LLC) | n/a |
| `splunk-add-on-for-sysmon_502.spl` | SHA-256 | _add: `Get-FileHash ... -Algorithm SHA256`_ | Splunkbase (official, Splunk LLC) | n/a |

**Notes**
- `sysmon.exe` and `sysmon64.exe` in the Sysmon package have **identical** hashes: the same binary under two names. *The name can lie; the hash can't.*
- The forwarder's signing certificate expired in August 2026 but still shows **Valid**, because the signature was **timestamped** while the certificate was valid.
- The forwarder is signed by "Splunk Inc." and Splunk 9.4.18 by "Splunk LLC". Both certificates carry the same company registration number (`SERIALNUMBER=4109614`, Delaware): the same company after a change of legal form.
