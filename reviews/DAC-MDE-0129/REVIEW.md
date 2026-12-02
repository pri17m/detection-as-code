# REVIEW - DAC-MDE-0129 GPO scheduled task or executable in SYSVOL

## Attribution
Clean-room behavioural rule written on 3 Dec 2026 (IST). No query text copied.
- Ransom-ISAC, Eclipse ransomware 13.2 ('New GPO System Update Policy linked at the domain root. Payload in \\<domain>\SYSVOL\<domain>\scripts ... ScheduledTasks.xml with runAs="NT AUTHORITY\System" hidden="1". Domain-wide Invoke-GPUpdate -Force'), section 6, 13.1: https://ransom-isac.org/blog/eclipse-ransomware-an-affiliates-directory/
- SYSVOL replication by DFS Replication: https://learn.microsoft.com/en-us/windows-server/storage/dfs-replication/migrate-sysvol-to-dfsr
- Invoke-GPUpdate: https://learn.microsoft.com/en-us/powershell/module/grouppolicy/invoke-gpupdate
- Schema (RequestAccountName, RequestAccountDomain, RequestSourceIP, RequestProtocol documented): https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table
- ATT&CK v19.2: T1484.001 Group Policy Modification (defense-impairment, privilege-escalation; the technique page names ScheduledTasks.xml), T1053.005 Scheduled Task.

## As-is
Splunk: DAC-WIN-0138 (5136/5137 on groupPolicyContainer, which includes gPLink writes) and DAC-WIN-0139 (scripts in SYSVOL). CrowdStrike: DAC-CS-0202 (ScheduledTasks.xml / GptTmpl.inf / GPT.INI / Registry.pol written in SYSVOL). Defender: nothing.

## After
New Defender rule DAC-MDE-0129. GPT.INI and Registry.pol are left out on Defender: GPT.INI changes on every GPO edit (near-miss fixture).

## Bypass research
| bypass | technique | source URL | telemetry OK | noise | decision | reason |
|---|---|---|---|---|---|---|
| Immediate task instead of scheduled task (same ScheduledTasks.xml file) | T1053.005 | https://attack.mitre.org/techniques/T1484/001/ | yes | low | added | Same file name and folder |
| Startup/logon script (scripts.ini, .ps1/.bat) instead of a task | T1484.001 | https://attack.mitre.org/techniques/T1484/001/ | yes | medium | known gap | DAC-WIN-0139 covers scripts on Splunk; scripts are common in SYSVOL |
| Registry.pol or GptTmpl.inf changes (security settings) | T1484.001 | https://attack.mitre.org/techniques/T1484/001/ | yes | high | not added | Normal GPO editing touches them |
| gPLink change on the domain object | T1484.001 | https://ransom-isac.org/blog/eclipse-ransomware-an-affiliates-directory/ | no (needs AD auditing or Defender for Identity) | n/a | not detectable with this log source | DAC-WIN-0138 on Splunk |
| Payload on another share, not SYSVOL | T1484.001 | https://ransom-isac.org/blog/eclipse-ransomware-an-affiliates-directory/ | yes | n/a | known gap | Task XML still alerts |

## FP check
GPP scheduled-task edits are routine but low volume in most domains (medium). Executables in SYSVOL are uncommon outside software-deployment shares. DFSR replica writes are excluded. Not measured; no tenant data used.

## Unverified ideas
- Whether Defender on a DC records SMB-originated writes with InitiatingProcessFileName "System" (assumed; the rule does not depend on it).
- Invoke-GPUpdate -Force -RandomDelayInMinutes 0 across many computers as a source-host companion rule.

## Tests / fixtures
Synthetic fixtures under tests/cases/DAC-MDE-0129/ (synthetic, not run). RequestSourceIP uses the 192.0.2.0/24 documentation range and is context only.

| Fixture | Expect alert | Python mirror | Result |
|---|---|---|---|
| malicious_gpo_scheduled_task_xml | yes | alert | match |
| malicious_payload_exe_in_scripts | yes | alert | match |
| benign_dfsr_replica_on_second_dc | no | no alert | match |
| near_miss_gpt_ini_version_bump | no | no alert | match |
| near_miss_dfsr_staging_copy | no | no alert | match |

CI validate: see PR checks. Not run in Advanced Hunting.

## Ponytail findings
| # | Finding | Failing input | Fix |
|---|---|---|---|
| 1 | Every DC gets a replica write, so one change alerts N times | dfsrs.exe on DC02 | dfsrs.exe and DfsrPrivate dropped |
| 2 | GPT.INI changes on every edit | GPT.INI FileModified | Not a trigger |
| 3 | Matching the GPO display name would be an IOC | System Update Policy | Not used |
| 4 | User-side GPP tasks | ...\User\Preferences\ScheduledTasks\ | machine|user in the regex |

## Reviewer status
- pending human approval
