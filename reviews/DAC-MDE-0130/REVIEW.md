# REVIEW - DAC-MDE-0130 SafeBoot entry named after its writer

## Attribution
Clean-room behavioural rule written on 3 Dec 2026 (IST). SigmaHQ 1547e27c is prior art for the key path and vendor false positives; no query text copied.
- Ransom-ISAC, Eclipse ransomware 7.7 ('creates HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal\<stem> and ...\Network\<stem> with the value Service ... <stem> is the executable name without extension ... This happens on every elevated run'), 13.2, Appendix A.4: https://ransom-isac.org/blog/eclipse-ransomware-an-affiliates-directory/
- SigmaHQ 1547e27c Registry Persistence via Service in Safe Mode (filters for Sophos SAVService via msiexec, MBAMInstallerService, Hexnode): https://github.com/SigmaHQ/sigma/blob/master/rules/windows/registry/registry_set/registry_set_add_load_service_in_safe_mode.yml
- Atomic Red Team T1112 tests 34/35 (REG ADD ...\SafeBoot\Minimal|Network\AtomicSafeMode /VE /D "Service"): https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1112/T1112.md
- KQL replace_regex: https://learn.microsoft.com/en-us/kusto/query/replace-regex-function; schema: https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceregistryevents-table
- ATT&CK v19.2: T1688 Safe Mode Boot (defense-impairment; T1562.009 is revoked into it), T1112 Modify Registry.

## As-is
CrowdStrike: DAC-CS-0235 (bcdedit safeboot + SafeBoot path on a command line within 1 h) and DAC-CS-0241 (SafeBoot via bcdedit or command line, then shutdown /r). Both need a command line, so an API write by the locker itself is missed. Splunk and Defender: nothing.

## After
New Defender rule DAC-MDE-0130. CrowdStrike registry-event version is left as an open question (needs a documented Falcon registry event for SafeBoot keys).

## Bypass research
| bypass | technique | source URL | telemetry OK | noise | decision | reason |
|---|---|---|---|---|---|---|
| Entry name differs from the executable name | T1688 | https://github.com/SigmaHQ/sigma/blob/master/rules/windows/registry/registry_set/registry_set_add_load_service_in_safe_mode.yml | yes | medium | partly | Still caught if the writer is in a user path or is a script host |
| Writer copied to Program Files first | T1688 | https://github.com/SigmaHQ/sigma/blob/master/rules/windows/registry/registry_set/registry_set_add_load_service_in_safe_mode.yml | yes | medium | known gap | Would need an any-writer rule plus vendor allowlist |
| bcdedit /set safeboot without registry entry | T1688 | https://attack.mitre.org/techniques/T1688/ | yes | low | out of scope | CrowdStrike DAC-CS-0235/0241; Defender bcdedit rule not drafted |
| Write via msiexec custom action | T1688 | https://github.com/SigmaHQ/sigma/blob/master/rules/windows/registry/registry_set/registry_set_add_load_service_in_safe_mode.yml | yes | high | excluded | Vendors use it (Sophos filter) |

## FP check
SigmaHQ's filters show real vendors writing SafeBoot entries from msiexec and from Program Files agents; both are outside the trigger conditions here. Expected noise: low to medium. Not measured; no tenant data used.

## Unverified ideas
- How Defender renders the default value name for the SafeBoot entry ("(Default)" vs empty); the rule keys on the key path only.
- Whether RegistryKeyCreated is recorded for SafeBoot subkeys on all builds; RegistryValueSet is also accepted.

## Tests / fixtures
Synthetic fixtures under tests/cases/DAC-MDE-0130/ (synthetic, not run).

| Fixture | Expect alert | Python mirror | Result |
|---|---|---|---|
| malicious_locker_self_named_minimal_and_network | yes | alert | match |
| malicious_reg_add_atomic_style | yes | alert | match |
| benign_vendor_msiexec_safeboot_entry | no | no alert | match |
| near_miss_program_files_agent | no | no alert | match |
| near_miss_locker_writes_run_key | no | no alert | match |

CI validate: see PR checks. Not run in Advanced Hunting.

## Ponytail findings
| # | Finding | Failing input | Fix |
|---|---|---|---|
| 1 | Any-writer rule fires on AV installers | msiexec -> SAVService | Servicing writers excluded |
| 2 | Name compare with extension never matches | locker vs locker.exe | Extension stripped with replace_regex |
| 3 | Atomic-style reg.exe write is not self-named | reg.exe -> AtomicSafeMode | Script-host condition |
| 4 | Report fallback stem 'buildo' would be an IOC | buildo | Not matched |

## Reviewer status
- pending human approval
