# REVIEW - DAC-MDE-0128 Service created and deleted within 60 seconds

## Attribution
Clean-room behavioural rule written on 3 Dec 2026 (IST). No query text copied.
- Ransom-ISAC, Eclipse ransomware 13.2 ('Remote services ECLIPSE[A-Z]{4} created, started and deleted in seconds. Binary in \\host\C$\ProgramData\'), section 6 (sc.exe \\$pc create $svc binPath= "C:\ProgramData\$name" ... start ... delete): https://ransom-isac.org/blog/eclipse-ransomware-an-affiliates-directory/
- Impacket smbexec.py: hRCreateServiceW with lpBinaryPathName '%COMSPEC% /Q /c ...', hRStartServiceW, then hRDeleteService for every command: https://github.com/fortra/impacket/blob/master/examples/smbexec.py
- sc create / sc delete: https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/sc-create , https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/sc-delete; Services registry tree: https://learn.microsoft.com/en-us/windows-hardware/drivers/install/hklm-system-currentcontrolset-services-registry-tree
- Deleted keys in PreviousRegistryKey (Microsoft ASIM registry parser for Defender maps RegistryKeyDeleted to PreviousRegistryKey; ActionType list): https://learn.microsoft.com/en-us/azure/sentinel/normalization-schema-registry-event
- Schema: https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceregistryevents-table
- ATT&CK v19.2: T1569.002 Service Execution, T1021.002 SMB/Windows Admin Shares, T1543.003 Windows Service.

## As-is
Source-side: DAC-MDE-0007 / DAC-CS-0007 / DAC-CS-0027 fire on any sc create. Name-based: DAC-MDE-0040, DAC-CS-0041, DAC-WIN-0179 (PSEXESVC). Splunk DAC-WIN-0106 lists 7045/4697 with admin-share access but no lifetime. Nothing on the target measures how long a service lived.

## After
New Defender rule DAC-MDE-0128. Not tightening DAC-MDE-0007: it is a source-host command rule and different evidence.

## Bypass research
| bypass | technique | source URL | telemetry OK | noise | decision | reason |
|---|---|---|---|---|---|---|
| Keep the service (no delete) | T1543.003 | https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/sc-create | yes | n/a | out of scope | Becomes persistence; DAC-WIN-0071/0120 and service-path rules own it |
| Delete after 60 s | T1569.002 | https://github.com/fortra/impacket/blob/master/examples/smbexec.py | yes | medium | tunable | MaxLifetimeSec; longer windows bring installer noise |
| Change an existing service's ImagePath, run, restore (no create/delete) | T1543.003 | https://learn.microsoft.com/en-us/windows-hardware/drivers/install/hklm-system-currentcontrolset-services-registry-tree | yes (RegistryValueSet) | unknown | known gap | Needs a 'ImagePath changed twice in N s' rule |
| Kernel driver service (BYOVD) created and removed | T1543.003 | https://learn.microsoft.com/en-us/windows-hardware/drivers/install/hklm-system-currentcontrolset-services-registry-tree | yes | high | excluded | Driver rules own it (DAC-CS-0240) |
| Scheduled task (atexec) instead of service | T1053.005 | https://github.com/fortra/impacket/blob/master/examples/atexec.py | yes | n/a | out of scope | Different object |

## FP check
Short-lived helper services from installers and remote-management tools are the expected noise (medium). PsExec sessions under 60 s also alert and are true remote execution. Not measured; no tenant data used.

## Unverified ideas
- Whether Defender always records the services.exe RegistryKeyDeleted for the service root key (deletion is deferred until handles close, per sc delete docs).
- Adding a 'same ImagePath seen on 3+ devices in 10 minutes' fan-out flag.

## Tests / fixtures
Synthetic fixtures under tests/cases/DAC-MDE-0128/ (synthetic, not run).

| Fixture | Expect alert | Python mirror | Result |
|---|---|---|---|
| malicious_remote_service_programdata_4s | yes | alert | match |
| malicious_smbexec_comspec_service | yes | alert | match |
| benign_long_lived_service_removed_later | no | no alert | match |
| near_miss_short_lived_kernel_driver | no | no alert | match |
| near_miss_created_not_deleted | no | no alert | match |

CI validate: see PR checks. Not run in Advanced Hunting.

## Ponytail findings
| # | Finding | Failing input | Fix |
|---|---|---|---|
| 1 | Deleted key is empty in RegistryKey for deletions | RegistryKey "" | PreviousRegistryKey first |
| 2 | Matching ECLIPSE[A-Z]{4} would be an IOC | ECLIPSEQZKR | Name never matched |
| 3 | Subkeys (Enum, Security) also get deleted | ...\Services\X\Enum | Regex ends at the service name |
| 4 | Driver loaders flood the rule | PROCEXP152.SYS | .sys / \drivers\ excluded |
| 5 | Out-of-order events | delete before set | 0..60 s window, negative excluded |

## Reviewer status
- pending human approval
