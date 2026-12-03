# REVIEW - DAC-MDE-0125 MpClient.dll side-load through Defender binaries

## Attribution
Clean-room behavioural rule written on 3 Dec 2026 (IST) from public sources. SigmaHQ 418dc89a / 7002aa10 and the HijackLibs entry are prior art for the folder list; no query text was copied.
- Ransom-ISAC, Eclipse ransomware (10.2: 'MpCmdRun.exe imports [MpClient.dll exports] by name ... This is a DLL sideload disguised as Defender tooling'; 1.2: 'Alert when MpCmdRun.exe loads MpClient.dll from a folder outside the Defender install path. Search %TEMP% for this pair'): https://ransom-isac.org/blog/eclipse-ransomware-an-affiliates-directory/
- SentinelOne, LockBit sideloads Cobalt Strike through MpCmdRun.exe (pair downloaded to c:\windows\help\windows\): https://www.sentinelone.com/blog/living-off-windows-defender-lockbit-ransomware-sideloads-cobalt-strike-through-microsoft-security-tool/
- HijackLibs mpclient.dll (expected locations; four vulnerable EXEs; 'copying (and optionally renaming)'): https://hijacklibs.net/entries/microsoft/built-in/mpclient.html
- SigmaHQ 418dc89a (image load) and 7002aa10 (process): https://github.com/SigmaHQ/sigma/blob/master/rules/windows/image_load/image_load_side_load_windows_defender.yml , https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_mpcmdrun_dll_sideload_defender.yml
- Schemas: https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceimageloadevents-table , https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table (ProcessVersionInfoOriginalFileName is documented).
- ATT&CK v19.2: T1574.001 DLL (stealth, execution); T1036.005 Match Legitimate Resource Name or Location (stealth). T1574.002 is revoked in v19.2.

## As-is
No Defender rule on main looks at DeviceImageLoadEvents for side-loading (only DAC-MDE-0013 uses the table, for LSASS). DAC-MDE-0102 is a file-drop kit rule. CrowdStrike (DAC-CS-0243, DAC-CS-0128) and Splunk (DAC-WIN-0083, DAC-WIN-0171) cover user-writable paths generically, so no rule is added there.

## After
New Defender rule DAC-MDE-0125: two signals, unioned and grouped per host process. (1) MpClient.dll loads from outside the Defender folders, whatever the loader is. (2) A Defender binary that can side-load MpClient.dll runs from outside those folders, matched by name or original file name.

## Bypass research
| bypass | technique | source URL | telemetry OK | noise | decision | reason |
|---|---|---|---|---|---|---|
| Rename MpCmdRun.exe | T1036.003 | https://hijacklibs.net/entries/microsoft/built-in/mpclient.html | yes (ProcessVersionInfoOriginalFileName) | low | added | Original-file-name match in the process branch |
| Stage pair outside user paths (C:\Windows\Help\Windows) | T1574.001 | https://www.sentinelone.com/blog/living-off-windows-defender-lockbit-ransomware-sideloads-cobalt-strike-through-microsoft-security-tool/ | yes | low | added | Folder allowlist, not a user-path blocklist |
| Use NisSrv.exe, MpDefenderCoreService.exe or DlpUserAgent.exe as host | T1574.001 | https://hijacklibs.net/entries/microsoft/built-in/mpclient.html | yes | low | added | All four HijackLibs EXEs listed |
| Rename MpClient.dll is not possible: the host imports it by name | T1574.001 | https://ransom-isac.org/blog/eclipse-ransomware-an-affiliates-directory/ | n/a | n/a | n/a | Report 10.2: MpCmdRun imports the Mp* exports by name |
| Non-Defender process loads the genuine MpClient.dll to drive scans (ShieldBreak, splunk/attack_data) | T1211 | https://github.com/splunk/attack_data/blob/master/datasets/emerging_threats/ShieldBreak/shieldbreak.yml | yes | unknown | out of scope | Different behaviour (genuine DLL, abused API), not a side-load |
| Image-load events dropped or not collected for a load | T1574.001 | https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceimageloadevents-table | partly | n/a | known gap | The process branch still fires when the copied Defender binary starts |

## FP check
Defender itself runs only from the excluded folders. SigmaHQ rates both prior-art rules 'Unlikely' for false positives; HijackLibs says its broader any-loader rule is hunting-grade. Expected noise: low. Not measured; no tenant data used.

## Unverified ideas
- Whether DeviceImageLoadEvents FolderPath holds the folder or the full DLL path in every tenant; the regex anchors on the folder prefix so both work.
- Non-C: system drives are handled by the `[a-z]:` anchor; \\?\ or device paths were not seen in docs.

## Tests / fixtures
Synthetic fixtures under tests/cases/DAC-MDE-0125/ (synthetic, not run).

| Fixture | Expect alert | Python mirror | Result |
|---|---|---|---|
| malicious_mpcmdrun_loads_mpclient_from_temp | yes | alert | match |
| malicious_renamed_mpcmdrun_in_windows_help | yes | alert | match |
| benign_platform_folder_signature_update | no | no alert | match |
| benign_program_files_scan | no | no alert | match |
| near_miss_winsxs_servicing_copy | no | no alert | match |
| near_miss_other_dll_from_temp | no | no alert | match |

CI validate: see PR checks. Not run in Advanced Hunting.

## Ponytail findings
| # | Finding | Failing input | Fix |
|---|---|---|---|
| 1 | A user-path blocklist misses the LockBit staging folder | C:\Windows\Help\Windows\MpCmdRun.exe | Allowlist the Defender folders instead |
| 2 | Name-only host match misses a renamed copy | WinUpd.exe with OriginalFileName MpCmdRun.exe | Original file name checked |
| 3 | Platform folder carries a version suffix | ...\Platform\4.18.25100.9-0\ | Prefix regex ends at `platform(\\|$)` |
| 4 | Case differences | MPCLIENT.DLL, C:\PROGRAM FILES | `=~`, `in~`, tolower() |

## Reviewer status
- pending human approval
