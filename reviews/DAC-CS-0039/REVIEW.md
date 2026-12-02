# REVIEW - DAC-CS-0039 WmiPrvSE children (tighten in place)

## Attribution
Existing rule, ID kept, nothing deleted. SigmaHQ 8a582fe2 is prior art for the child list and filters; no query text copied.
- Ransom-ISAC, Eclipse ransomware 13.2 / section 6 ('Invoke-WmiMethod -ComputerName $pc -Credential $cred -Class Win32_Process -Name Create -ArgumentList "C:\ProgramData\$name"'; 13.1 'Remote WMI process creation that starts a file under C:\ProgramData'): https://ransom-isac.org/blog/eclipse-ransomware-an-affiliates-directory/
- Microsoft Learn, Win32_Process Create: https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/create-method-in-class-win32-process
- SigmaHQ 8a582fe2 Suspicious WmiPrvSE Child Process (cmd only when chained; WerFault / WmiPrvSE filters): https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_wmiprvse_susp_child_processes.yml
- Schema: https://github.com/CrowdStrike/logscale-community-content/blob/main/Queries-Only/Helpful-CQL-Queries/ProcessRollup2%20Curation.md
- ATT&CK v19.2: T1047 Windows Management Instrumentation (execution).

## As-is
Query `ParentBaseFileName="WmiPrvSE.exe" AND ImageFileName IN ["cmd.exe","powershell.exe","pwsh.exe"]` is not valid LogScale (no IN [...] operator; ImageFileName is a full device path, so equality on a bare name never matches) and covers only three children.

## After
Parent WmiPrvSE.exe plus one of three branches: interpreter or LOLBin child; cmd.exe chaining into one or into ProgramData / Users\Public; any exe from a user-writable path or ProgramData. Title, description, query, references, required_fields and false_positives changed; ID, severity, tags, status, author and telemetry_validated unchanged.

## Bypass research
| bypass | technique | source URL | telemetry OK | noise | decision | reason |
|---|---|---|---|---|---|---|
| Payload in ProgramData (Eclipse) | T1047 | https://ransom-isac.org/blog/eclipse-ransomware-an-affiliates-directory/ | yes | low | added | Path branch |
| cmd /c powershell (WMIExec-style) | T1047 | https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_wmiprvse_susp_child_processes.yml | yes | low | added | cmd chain branch |
| Payload under Program Files or System32 with a benign name | T1036.005 | https://attack.mitre.org/techniques/T1036/005/ | yes | high | known gap | Needs a baseline of WMI-started programs |
| WMI event subscription instead of Win32_Process Create | T1546.003 | https://attack.mitre.org/techniques/T1047/ | yes, different events | n/a | out of scope | Separate persistence rules |
| WinRM / PowerShell Remoting (wsmprovhost parent) | T1021.006 | https://attack.mitre.org/techniques/T1047/ | yes | medium | out of scope | Splunk DAC-WIN-0113 covers wsmprovhost; not part of this rule's title |

## FP check
SigmaHQ marks false positives 'Unknown' at level high for the interpreter list and separates cmd because of noise; this change follows that. Path branch noise: low to medium (agents in ProgramData). Not measured; no tenant data used.

## Unverified ideas
- Adding msiexec (SigmaHQ includes it with a '/i' filter).

## Tests / fixtures
Synthetic fixtures under tests/cases/DAC-CS-0039/ (synthetic, not run).

| Fixture | Expect alert | Python mirror | Result |
|---|---|---|---|
| malicious_wmi_create_programdata_payload | yes | alert | match |
| malicious_wmiexec_cmd_powershell | yes | alert | match |
| malicious_wmi_rundll32 | yes | alert | match |
| benign_wmi_cmd_admin_inventory | no | no alert | match |
| near_miss_werfault | no | no alert | match |
| near_miss_program_files_agent | no | no alert | match |

CI validate: see PR checks. Not run in Falcon LogScale.

## Ponytail findings
| # | Finding | Failing input | Fix |
|---|---|---|---|
| 1 | Interpreter-only list misses a plain exe payload | C:\ProgramData\upd.exe | Path branch |
| 2 | Bare cmd children are noisy | cmd /c ipconfig | cmd only when chained |
| 3 | WerFault children of WmiPrvSE | WerFault.exe -u | excluded |
| 4 | Matching the payload name would be an IOC | $name | Not used |

## Reviewer status
- pending human approval
