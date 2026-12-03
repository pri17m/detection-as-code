# REVIEW - DAC-MDE-0126 ZeroTier / OpenSSH Server service on Windows

## Attribution
Clean-room behavioural rule written on 3 Dec 2026 (IST). No query text copied.
- Ransom-ISAC, Eclipse ransomware 3.7 ('zt.b64 installs ZeroTier ... installs Microsoft OpenSSH, sets sshd to start automatically and opens TCP 22 ... Detect ZeroTier and sshd as well as the beacon'), 4.8, 1.2: https://ransom-isac.org/blog/eclipse-ransomware-an-affiliates-directory/
- ZeroTier docs: Windows service ZeroTierOneService (https://docs.zerotier.com/faq/cannotconnecttoservice/); service working directory C:\ProgramData\ZeroTier\One (https://docs.zerotier.com/config/). Source also defines ZT_SERVICE_NAME "ZeroTierOneService" (github.com/zerotier/ZeroTierOne windows/ZeroTierOne/ZeroTierOneService.h).
- Microsoft Learn, OpenSSH Server for Windows: service `sshd`, `Set-Service -Name sshd -StartupType 'Automatic'`, firewall rule OpenSSH-Server-In-TCP; 'Beginning with Windows Server 2025, OpenSSH is now installed by default': https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh_install_firstuse
- Service registry tree and Start values: https://learn.microsoft.com/en-us/windows-hardware/drivers/install/hklm-system-currentcontrolset-services-registry-tree
- ServiceInstalled ActionType needs 'Audit Security System Extension': https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-extend-data; Microsoft's Sliver post shows DeviceEvents ServiceInstalled with AdditionalFields ServiceName: https://www.microsoft.com/en-us/security/blog/2022/08/24/looking-for-the-sliver-lining-hunting-for-emerging-command-and-control-frameworks/
- Schemas: https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceregistryevents-table , https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceevents-table
- ATT&CK v19.2: T1219 Remote Access Tools, T1133 External Remote Services, T1543.003 Windows Service, T1021.004 SSH (report Appendix B maps the same four).

## As-is
No rule on any platform mentions ZeroTier or sshd as a server. DAC-MDE-0066 / DAC-CS-0065 / DAC-CS-0106 / DAC-CS-0233 list RMM tools without ZeroTier; DAC-CS-0206 and DAC-MDE-0065 cover ssh/plink *client* reverse tunnels. Splunk 7045 rules (DAC-WIN-0071/0120/0164) filter on Users/Temp/AppData paths, which neither service uses.

## After
New Defender rule DAC-MDE-0126. Registry branch works without extra audit policy; ServiceInstalled branch adds the binary path when the policy is on. One row per device; MeshVpnPlusSshServer flags the combined pattern.

## Bypass research
| bypass | technique | source URL | telemetry OK | noise | decision | reason |
|---|---|---|---|---|---|---|
| sshd already present (Server 2025), only enabled | T1021.004 | https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh_install_firstuse | yes (Start value) | medium | added | Start = 2 branch |
| Portable zerotier-one.exe run as a plain process, no service | T1219 | https://docs.zerotier.com/config/ | yes (process events) | unknown | known gap | Needs a process rule; ZeroTier docs describe the service model only |
| Other mesh VPNs (Tailscale, NetBird) | T1219 | https://attack.mitre.org/techniques/T1219/ | yes | medium | out of scope | Not in the Eclipse report; DAC-CS-0106 has a Tailscale DNS match |
| Different service name for sshd (manual sc create) | T1543.003 | https://learn.microsoft.com/en-us/windows-hardware/drivers/install/hklm-system-currentcontrolset-services-registry-tree | partly (ServiceInstalled FileName sshd.exe) | low | added | FileName match in the ServiceInstalled branch |
| Firewall rule for TCP 22 only | T1685 | https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh_install_firstuse | not checked | unknown | not added | Firewall rule events not checked on this pass |

## FP check
Microsoft supports OpenSSH Server on Windows and installs it by default on Server 2025, so legitimate enablement is expected on some servers (medium noise). ZeroTier is legitimate software (medium, environment dependent). Kept at severity medium; combined flag is the high-confidence cue. Not measured; no tenant data used.

## Unverified ideas
- Exact registry path form for service keys in DeviceRegistryEvents (ControlSet001 vs CurrentControlSet); the regex accepts both.
- RegistryValueData for a REG_DWORD Start value is rendered as the decimal string "2" (assumed from common Defender output, not from a doc).

## Tests / fixtures
Synthetic fixtures under tests/cases/DAC-MDE-0126/ (synthetic, not run).

| Fixture | Expect alert | Python mirror | Result |
|---|---|---|---|
| malicious_zerotier_then_openssh_server | yes | alert | match |
| malicious_server2025_sshd_enabled | yes | alert | match |
| malicious_service_installed_event | yes | alert | match |
| benign_unrelated_service_set_automatic | no | no alert | match |
| near_miss_sshd_set_manual | no | no alert | match |
| near_miss_ssh_agent_client_service | no | no alert | match |

CI validate: see PR checks. Not run in Advanced Hunting.

## Ponytail findings
| # | Finding | Failing input | Fix |
|---|---|---|---|
| 1 | Key-created only misses Server 2025, where sshd exists already | Start 3 -> 2 | Start = 2 branch |
| 2 | 'ssh' substring would hit ssh-agent | Services\ssh-agent | Exact service names after the last backslash |
| 3 | ServiceInstalled alone depends on an audit policy many fleets lack | policy off | Registry branch first |
| 4 | Matching the ZeroTier network ID would be an IOC | 743993800f45436c | Not used |

## Reviewer status
- pending human approval
