# REVIEW: DAC-WIN-0368 — Permissive SMB share (Everyone or Authenticated Users) created over a temp, staging or drive-root path

## As-is
- New rule. No existing DaC rule covered SMB share creation with a permissive grant (repo search on main for `net share`, `New-SmbShare`, `Win32_Share`, `/grant` found none). Companion rules: DAC-CS-0256 (CrowdStrike) and DAC-MDE-0137 (Defender), each in its own PR.
- Platform / log source: Splunk (Windows Security 4688 / Sysmon 1 / PowerShell 4104).
- Schema sources: Security 4688 fields NewProcessName, ParentProcessName, CommandLine: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4688 ; Sysmon Event ID 1 (process creation, full command line): https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon ; 4104 script block event: https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows ; ScriptBlockText field as used by Splunk's own content: https://github.com/splunk/security_content/blob/develop/detections/endpoint/powershell_4104_hunting.yml ; sourcetypes checked against config/sourcetype_map.yaml (not edited).
- ATT&CK v19.2 (checked in enterprise-attack STIX 19.2: both techniques present, not revoked, not deprecated):
  - T1074.001 Local Data Staging (collection): https://attack.mitre.org/techniques/T1074/001/
  - T1021.002 SMB/Windows Admin Shares (lateral-movement): https://attack.mitre.org/techniques/T1021/002/
- Behaviour sources:
  - Mandiant, UNC2596 / Cuba ransomware `shar.bat`: `net share C=C:\ /grant:everyone,FULL` (one line per drive letter): https://cloud.google.com/blog/topics/threat-intelligence/unc2596-cuba-ransomware
  - Microsoft Security Blog, 18 Oct 2022: Cuba actor ran `open.bat` with `net share [C-Z]=[C-Z]:\ /grant:everyone,FULL`, "This shared every drive on the host, granting access to everyone": https://www.microsoft.com/en-us/security/blog/2022/10/18/defenders-beware-a-case-for-post-ransomware-investigations/
  - FalconForce 0xFF1A, public share monitoring (Everyone, Authenticated Users and other broad principals count as public access; 5142/5143 events): https://falconforce.nl/falconfriday-monitoring-for-public-shares-0xff1a/
  - `net share <ShareName>=<drive>:<DirectoryPath> [/grant:<user>,{read | change |full}]`: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/hh750728(v=ws.11)
  - `New-SmbShare ... [-FullAccess <String[]>] [-ChangeAccess <String[]>] [-ReadAccess <String[]>] ... -Path ... -Name`: https://learn.microsoft.com/en-us/powershell/module/smbshare/new-smbshare
  - Win32_Share Create, Access parameter: "If this parameter is not supplied or is NULL, then Everyone has read access to the share": https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/create-method-in-class-win32-share
  - Everyone = S-1-1-0 (World), "A group that includes all users": https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-identifiers

## After
- Alerts when one of four share-creation methods runs and the same command (or, on Splunk, script block) also points at a temp, staging or root path (`\Temp`, `\Tmp`, `\Users\Public`, `\ProgramData`, `\PerfLogs`, `\AppData\`, `$Recycle.Bin`, or `X:\` on its own):
  1. `net.exe` / `net1.exe` `share name=path` with `/grant:Everyone` or `/grant:"Authenticated Users"` and READ, CHANGE or FULL.
  2. `New-SmbShare` with `-FullAccess`, `-ChangeAccess` or `-ReadAccess` (or a prefix of them) listing Everyone or Authenticated Users.
  3. PowerShell command line with `Win32_Share` and `Create` (no grant needed: Microsoft documents Everyone read when Access is omitted).
  4. `wmic share call create` (same default).
- `net1.exe` whose parent is `net.exe` is dropped, so one `net share` command gives one alert. A directly started `net1.exe` still alerts.
- status experimental, telemetry_validated false, author DaC.

## Bypass research
| bypass | technique | source URL | telemetry OK | noise | decision (added/tightened/dropped) | reason |
|---|---|---|---|---|---|---|
| `net share X=C:\ /grant:everyone,FULL` (drive root) | T1074.001 | https://cloud.google.com/blog/topics/threat-intelligence/unc2596-cuba-ransomware ; https://www.microsoft.com/en-us/security/blog/2022/10/18/defenders-beware-a-case-for-post-ransomware-investigations/ | yes | medium | added (tightened) | Needs grant to Everyone/Authenticated Users plus root/staging path |
| `net share X=C:\Temp\... /grant:Everyone,READ` | T1074.001 | https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/hh750728(v=ws.11) | yes | medium | added (tightened) | Same tighteners |
| `net1.exe share ...` started directly | T1074.001 | https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/hh750728(v=ws.11) | yes | medium | added | net1 is matched unless its parent is net.exe |
| `New-SmbShare -FullAccess/-ChangeAccess/-ReadAccess Everyone` | T1074.001 | https://learn.microsoft.com/en-us/powershell/module/smbshare/new-smbshare | yes | medium | added (tightened) | Grant + staging path required |
| WMI `Win32_Share.Create` from PowerShell, no Access descriptor | T1074.001 | https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/create-method-in-class-win32-share | yes | medium | added (tightened) | Default is Everyone read per Microsoft; staging path required |
| `wmic share call create ...` | T1074.001 | https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/create-method-in-class-win32-share | yes | medium | added (tightened) | Bare wmic.exe is not matched; needs `share call create` + staging path |
| Grant to `Authenticated Users` instead of `Everyone` | T1074.001 | https://falconforce.nl/falconfriday-monitoring-for-public-shares-0xff1a/ | yes | medium | added | Listed by FalconForce as public access |
| Grant to Domain Users / BUILTIN\Users / Guests | T1074.001 | https://falconforce.nl/falconfriday-monitoring-for-public-shares-0xff1a/ | yes | high | dropped | Shares for these groups are common for department data; no tightener that keeps detection value |
| Share created inside a .ps1 file (only `powershell -File x.ps1` on the command line) | T1074.001 | https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows ; https://github.com/splunk/security_content/blob/develop/detections/endpoint/powershell_4104_hunting.yml | yes, 4104 ScriptBlockText | low (same grant + path tighteners) | added | 4104 branch applies the net / New-SmbShare / Win32_Share checks to the script text |
| Bare `net share` (list shares) | T1135 | https://attack.mitre.org/techniques/T1135/ | yes | high | dropped | Share discovery, used by admins and many actors; kept as near-miss fixture |
| `net share` without `/grant` over a staging path | T1074.001 | https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/hh750728(v=ws.11) ; https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1070.005/T1070.005.yaml | yes | unknown | dropped (unverified) | Default share permission for net share is not stated in the Microsoft page opened |
| Registry write under `HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Shares` | T1074.001 | https://falconforce.nl/falconfriday-monitoring-for-public-shares-0xff1a/ | different telemetry (registry events) | unknown | dropped (out of scope) | Value format not verified from a primary source; separate rule |
| Renamed `net.exe` / `powershell.exe` | T1036.003 | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table | partly (MDE has ProcessVersionInfoOriginalFileName) | unknown | dropped (unverified) | OriginalFileName values for each binary not verified in an opened source |
| Encoded PowerShell (`-EncodedCommand`) or splatting (`New-SmbShare @p`) | T1027 | https://learn.microsoft.com/en-us/powershell/module/smbshare/new-smbshare | command line hides params | n/a | known gap | Splunk 4104 sees decoded text; other DaC rules cover encoded PowerShell |
| Path outside the staging list (e.g. `D:\Public`, `D:\Exfil`) | T1074.001 | https://learn.microsoft.com/en-us/powershell/module/smbshare/new-smbshare | yes | high | dropped | Everyone-on-any-path is the FalconForce hygiene use case and is noisy; kept as near-miss fixture |

## FP check
- Every added branch is rated medium (admins can share temp folders or drives to Everyone to move files; FalconForce notes any admin can create a public share "with only a few mouse-clicks"), so each is tightened by both a broad grant (or the documented Everyone-read default) and a temp/staging/root path. Rates are not measured; no tenant data was used.

## Unverified ideas
- Localized names for Everyone (non-English Windows) and SID / SDDL forms (`*S-1-1-0`, `-SecurityDescriptor` with `WD`). Not added: no primary source opened that shows which forms `net share /grant` and `New-SmbShare` accept.
- Default permissions of `net share name=path` with no `/grant`.
- A companion Splunk rule on Security 5142 (share added: ShareName, ShareLocalPath, https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5142) and 5143 (share DACL, as FalconForce does) would catch every creation method, including registry and API, but needs File Share auditing. Separate rule; not in this PR.
- CrowdStrike / Defender script-content events for the .ps1 gap (field names not verified in public schema docs).
- Renamed binaries via OriginalFileName.

## Tests / fixtures
- Path: `tests/cases/DAC-WIN-0368/` (14 JSON files). All synthetic (contoso.local hosts, synthetic IDs). Status: synthetic, not run (no Splunk runner exists). The "Python mirror" column is a local Python copy of the rule's regex logic run on the fixtures, not an execution of the query.

| Fixture | Expect alert | Python mirror | Result |
|---|---|---|---|
| malicious_net_share_temp_everyone_read | yes | alert (net_share_grant) | match |
| malicious_net_share_drive_root_everyone_full | yes | alert (net_share_grant) | match |
| malicious_net1_direct_users_public_authenticated_users_change | yes | alert (net_share_grant) | match |
| malicious_new_smbshare_programdata_fullaccess_everyone | yes | alert (new_smbshare_grant) | match |
| malicious_wmic_share_create_perflogs | yes | alert (wmic_share_create) | match |
| malicious_cim_win32_share_create_windows_temp | yes | alert (win32_share_create) | match |
| benign_department_share_named_group_change | no | no alert | match |
| benign_new_smbshare_docs_example_named_accounts | no | no alert | match |
| near_miss_bare_net_share_enumeration | no | no alert | match |
| near_miss_atomic_add_share_no_grant | no | no alert | match |
| near_miss_everyone_read_on_non_staging_path | no | no alert | match |
| near_miss_staging_path_named_group_full | no | no alert | match |
| near_miss_net1_child_of_net_duplicate | no | no alert | match |
| malicious_4104_scriptblock_new_smbshare_windows_temp | yes | alert (new_smbshare_grant) | match |

- CI validate: local `python3 pipelines/validate/validate_repo.py` passed; see PR checks for the `validate` workflow.

## Ponytail findings
| # | Finding | Failing input | Fix |
|---|---|---|---|
| 1 | Matching any `net share` would alert on share discovery | `net share` | Require `share name=` plus `/grant` to a broad principal |
| 2 | A `\Public\` path match would hit the Microsoft Learn example share | `New-SmbShare -Path D:\Public ...` | Match `\Users\Public` only |
| 3 | `\Temp` substring would hit `\Templates` | `C:\Shares\Templates` | `\temp` must be followed by `\`, a quote, a space or end |
| 4 | Drive-root check must not match a deeper path | `C=C:\Temp\x` vs `C=C:\ /grant...` | Root branch needs `X:` or `X:\` followed by a quote, space, comma or end |
| 5 | net.exe starts net1.exe with the same arguments, so one command gives two alerts | `net1 share stage=C:\Temp\stage /grant:Everyone,READ` with parent net.exe | Drop net1.exe whose parent is net.exe; keep direct net1.exe |
| 6 | Win32_Share / wmic create often carries no grant on the command line | `wmic share call create ... "C:\PerfLogs\pl"` | Microsoft: no Access descriptor means Everyone read, so no grant check for these branches; staging path still required |
| 7 | Grant to a named group on a staging path is a normal admin pattern | `/grant:CONTOSO\Backup-Ops,FULL` | Only Everyone / Authenticated Users match |
| 8 | Several principals in one New-SmbShare grant | `-FullAccess 'CONTOSO\Admin','Everyone'` | Grant regex scans to the next `-` parameter, `|` or `;` (so `-NoAccess Everyone` does not match); a principal containing `-` before Everyone (e.g. `CONTOSO\IT-Admins`) stops the scan: documented gap |
| 9 | No counts or FP rates are claimed | n/a | false_positives say "not measured" |

## Reviewer status
- pending human approval
