# REVIEW - DAC-MDE-0048 vssadmin delete shadows (tighten in place)

## Attribution
Existing rule, ID kept, nothing deleted. Source for this change:
- Ransom-ISAC, Eclipse ransomware 6.4 / 13.2 / Appendix A ('Set-MpPreference with four protections off, then vssadmin delete shadows /all /quiet'): https://ransom-isac.org/blog/eclipse-ransomware-an-affiliates-directory/
- Microsoft Learn, vssadmin delete shadows: https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/vssadmin-delete-shadows
- ATT&CK v19.2 T1490 Inhibit System Recovery (impact): https://attack.mitre.org/techniques/T1490/
- Schema (ProcessVersionInfoOriginalFileName documented): https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table

## As-is
Title 'MDE: vssadmin delete shadows', but the query is byte-for-byte the DAC-MDE-0016 query: any ntdsutil.exe, vssadmin.exe or diskshadow.exe, or 'ntds.dit'/'IFM' on the command line. It fires on 'vssadmin list shadows' and on every ntdsutil run, and never checks for 'delete shadows'.

## After
Query, description, references, required_fields and false_positives changed. vssadmin (name or original file name) with 'delete shadows', or wmic with shadowcopy ... delete. ID, title, severity, tags, status, author and telemetry_validated unchanged. Found during the Eclipse overlap audit: every step of the Eclipse prep sequence already alerts on all three platforms, so no new sequence rule was added.

## Bypass research
| bypass | technique | source URL | telemetry OK | noise | decision | reason |
|---|---|---|---|---|---|---|
| wmic shadowcopy delete | T1490 | https://attack.mitre.org/techniques/T1490/ | yes | low | added | Listed T1490 procedure; CrowdStrike DAC-CS-0047 already has it |
| Renamed vssadmin.exe | T1036.003 | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table | yes | low | added | OriginalFileName |
| PowerShell Win32_ShadowCopy Delete / CIM | T1490 | https://attack.mitre.org/techniques/T1490/ | yes | low | known gap | Splunk DAC-WIN-0335 and CrowdStrike DAC-CS-0047 H4 cover it; Defender variant not added here to keep the change small |
| vssadmin resize shadowstorage to a tiny size | T1490 | https://attack.mitre.org/techniques/T1490/ | yes | medium | known gap | CrowdStrike DAC-CS-0047 H2; not added |
| Locker calls the VSS COM API directly | T1490 | https://attack.mitre.org/techniques/T1490/ | no process event | n/a | not detectable with this log source | |

## FP check
'delete shadows' is rare outside backup maintenance (low). Not measured; no tenant data used.

## Unverified ideas
- Separate Defender rule for PowerShell / CIM shadow-copy deletion, to match DAC-CS-0047 H4.

## Tests / fixtures
Synthetic fixtures under tests/cases/DAC-MDE-0048/ (synthetic, not run).

| Fixture | Expect alert | Python mirror | Result |
|---|---|---|---|
| malicious_vssadmin_delete_shadows_all_quiet | yes | alert | match |
| malicious_renamed_vssadmin | yes | alert | match |
| malicious_wmic_shadowcopy_delete | yes | alert | match |
| benign_vssadmin_list_shadows | no | no alert | match |
| near_miss_ntdsutil_ifm | no | no alert | match |

CI validate: see PR checks. Not run in Advanced Hunting.

## Ponytail findings
| # | Finding | Failing input | Fix |
|---|---|---|---|
| 1 | Query matched its title in name only | vssadmin list shadows | 'delete shadows' required |
| 2 | Fired on ntdsutil IFM (MDE-0016's job) | ntdsutil ifm | removed |
| 3 | Renamed binary | vs.exe | OriginalFileName |

## Reviewer status
- pending human approval
