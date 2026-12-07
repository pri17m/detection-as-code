# REVIEW: DAC-MDE-0132 — ClickFix: PowerShell launched by explorer.exe with an inline command writes an EXE under the user profile and starts it

## Attribution
Clean-room behavioural rule written from public sources opened on 7 Dec 2026 (IST) for the Weekly Threat Intel Digest (30 Nov to 7 Dec 2026) gap analysis. No query text copied from any source; nothing from detections.ai; no employer or client data.
- https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-03-ClickFix-Activity-for-Olympic-RAT.txt
- https://www.cynet.com/blog/warden-stealer-changes-up-clickfix-kits/
- https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table
- https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table
- https://attack.mitre.org/techniques/T1204/004/
- https://attack.mitre.org/techniques/T1059/001/
- https://attack.mitre.org/techniques/T1105/
- ATT&CK check: ATT&CK enterprise STIX collection x_mitre_version 20.1 (modified 2026-11-05), local copy /workspace/ti-gskill-dec6/attack.json; none of the IDs used is revoked or deprecated (T1574.002 is revoked, so T1574.001 is used).

## As-is
New rule. Defender had no ClickFix rule: `rg -i 'explorer'` over `detections/defender` on main finds no explorer-to-shell logic. CrowdStrike DAC-CS-0205 (explorer/Run dialog shell with download-exec) needs a download keyword (`downloadstring|invoke-webrequest|iwr|net.webclient|curl|wget`) AND an exec keyword, so the Olympic RAT cache-smuggling command (no network, char-array obfuscation) is missed. DAC-CS-0122 reads RunMRU, which the File Explorer address-bar path does not write (Unit 42). Splunk DAC-WIN-0072 (4104 script block) may see decode strings if script block logging is on; not part of this PR.
- Platform: Defender XDR advanced hunting (KQL), sourcetype tag `mde:advanced_hunting` (same as DAC-MDE-0125).
- ATT&CK: T1204.004 (https://attack.mitre.org/techniques/T1204/004/), T1059.001 (https://attack.mitre.org/techniques/T1059/001/), T1105 (https://attack.mitre.org/techniques/T1105/)

## After
New rule `DAC-MDE-0132`: explorer-launched inline PowerShell writes and starts an EXE (ClickFix, Olympic RAT). Severity high. Status experimental, `telemetry_validated: false`.

```kql
let Lookback = 1d;
let Window = 10m;
let Shells = dynamic(["powershell.exe", "pwsh.exe"]);
// FolderPath may hold the folder or the full path; build the full lower-case path either way
let FullPath = (folder: string, file: string) { tolower(iff(folder endswith file, folder, strcat(trim_end(@"\\", folder), @"\", file))) };
// 1. PowerShell started directly by explorer.exe (Run dialog or File Explorer address bar) with an inline argument.
//    A console opened from Start or Explorer has no argument; a pasted command does.
let Pasted = DeviceProcessEvents
    | where Timestamp > ago(Lookback)
    | where FileName in~ (Shells)
    | where InitiatingProcessFileName =~ "explorer.exe"
    | where ProcessCommandLine matches regex @"(?i)(powershell|pwsh)(\.exe)?""?\s+\S"
    | project DeviceId, DeviceName, AccountName, ShellPid = ProcessId, ShellTime = Timestamp, ShellCommandLine = ProcessCommandLine;
// 2. That PowerShell writes an .exe anywhere under C:\Users\
let Written = DeviceFileEvents
    | where Timestamp > ago(Lookback)
    | where ActionType in ("FileCreated", "FileModified", "FileRenamed")
    | where InitiatingProcessFileName in~ (Shells)
    | where InitiatingProcessParentFileName =~ "explorer.exe"
    | where FileName endswith ".exe"
    | where FolderPath matches regex @"(?i)^[a-z]:\\users\\"
    | project DeviceId, ShellPid = InitiatingProcessId, WriteTime = Timestamp, ExePath = FullPath(FolderPath, FileName);
// 3. The same PowerShell starts that file
let Started = DeviceProcessEvents
    | where Timestamp > ago(Lookback)
    | where InitiatingProcessFileName in~ (Shells)
    | where InitiatingProcessParentFileName =~ "explorer.exe"
    | project DeviceId, ShellPid = InitiatingProcessId, StartTime = Timestamp, ExePath = FullPath(FolderPath, FileName), StartedCommandLine = ProcessCommandLine;
Pasted
| join kind=inner Written on DeviceId, ShellPid
| where WriteTime between (ShellTime .. (ShellTime + Window))
| join kind=inner Started on DeviceId, ShellPid, ExePath
| where StartTime between (WriteTime .. (WriteTime + Window))
| summarize FirstSeen = min(ShellTime), WrittenAndStarted = make_set(ExePath, 10), StartedCommandLines = make_set(StartedCommandLine, 10)
    by DeviceId, DeviceName, AccountName, ShellPid, ShellCommandLine
```

## Telemetry gate
Every column used is listed on the Microsoft Learn schema page cited in `references` (DeviceProcessEvents / DeviceFileEvents / DeviceImageLoadEvents, pages saved 6 Dec 2026 and re-read for this rule). Fields: `Timestamp`, `DeviceId`, `DeviceName`, `AccountName`, `ActionType`, `FileName`, `FolderPath`, `ProcessId`, `ProcessCommandLine`, `InitiatingProcessFileName`, `InitiatingProcessId`, `InitiatingProcessParentFileName`.
No Splunk version: no attack_data payload for this behaviour was identified, and the standing rule is Splunk only on a real payload. No new sourcetype; `config/sourcetype_map.yaml` untouched.

## Bypass research
| bypass | technique | source URL | telemetry OK | noise | decision | reason |
|---|---|---|---|---|---|---|
| Paste into File Explorer address bar instead of Win+R (no RunMRU) | T1204.004 | https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-03-ClickFix-Activity-for-Olympic-RAT.txt | yes | low | covered | Parent is explorer.exe either way; rule does not read RunMRU. |
| No download: payload carved from browser cache (Cache_Data / cache2) | T1027 / T1140 | https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-03-ClickFix-Activity-for-Olympic-RAT.txt | yes | low | covered | Rule keys on write+start of an EXE, not on network or cradle strings. |
| Obfuscated command (char arrays, .NET reflection) | T1027 | https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-03-ClickFix-Activity-for-Olympic-RAT.txt | yes | n/a | covered | No string matching on the command body beyond 'has an argument'. |
| Win+X then I: paste into an interactive Windows Terminal PowerShell (parent is the terminal, command not on the command line) | T1204.004 | https://www.cynet.com/blog/warden-stealer-changes-up-clickfix-kits/ | no (command line empty; needs script block or PowerShell command telemetry) | n/a | known gap | Listed as a separate blocked item (Warden Stealer) in GAP_ANALYSIS.md. |
| Run dialog launches cmd.exe, which then starts PowerShell (shell parent is cmd.exe) | T1204.004 | https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-03-ClickFix-Activity-for-Olympic-RAT.txt | yes | medium | known gap | Adding cmd.exe as a grandparent widens the noise; left for a reviewed follow-up. |
| Payload written outside C:\Users\ (e.g. C:\ProgramData) or started by another process (schtasks, WMI) | T1105 | https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-03-ClickFix-Activity-for-Olympic-RAT.txt | yes | n/a | known gap | Unit 42 path is under %LOCALAPPDATA%; other paths are not cited for this campaign. |

## False positives (checked before implementing)
- A user starting a script through the Run dialog or Explorer (including right-click 'Run with PowerShell') that downloads or builds an EXE into the profile and runs it, for example a portable tool updater. Check the shell command line and the written file's signer.
- Developer or IT one-liners pasted into Win+R that install per-user tools. Rates are not measured; the 10-minute windows are unmeasured starting points.

## Unverified ideas / open questions
- Whether Defender records the explorer.exe address-bar launch with explorer.exe as InitiatingProcessFileName in every Windows 11 build (Unit 42 says powershell is spawned 'directly' by explorer.exe; no Defender sample seen).
- Whether FolderPath in DeviceFileEvents/DeviceProcessEvents holds the folder or the full path in practice; the query normalises both.

## Tests / fixtures
- `tests/cases/DAC-MDE-0132/`: `malicious_explorer_paste_writes_csc_exe_and_starts_it.json` (malicious, expect_alert true), `benign_interactive_console_runs_built_exe.json` (benign, expect_alert false), `near_miss_written_but_not_started.json` (near_miss, expect_alert false)
- Status: synthetic, not run (no KQL runner in this repo). CI `validate` checks schema, IDs, sourcetypes and coverage only; it does not execute detections.

## Ponytail findings
- Interactive PowerShell opened from Start (parent explorer.exe, no args) and a developer runs a freshly built EXE → failing input: `ProcessCommandLine = "C:\\WINDOWS\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"` would match if step 1 had no argument test → fix: require at least one argument after the binary name (regex in step 1)
- PID reuse: a later unrelated PowerShell with the same PID writes and starts an EXE → failing input: second shell, same DeviceId and ShellPid, 3 hours later → fix: time bounds: write within 10m of the pasted shell start, start within 10m of the write
- Shell writes C:\Users\a\x.exe but starts C:\Users\a\y.exe → failing input: written x.exe, started y.exe → fix: join on the full lower-cased path, not just the PID

## Reviewer status
- Pending Detection Reviewer and Debarshi's approval. Not merged, not deployed.
