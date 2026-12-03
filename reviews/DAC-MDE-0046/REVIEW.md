# REVIEW - DAC-MDE-0046 (kept) / DAC-MDE-0045 (duplicate, tagged needs-review)

## Attribution
Existing rules, no ID deleted, no query changed. Found during the Eclipse overlap audit (Ransom-ISAC, 'Set-MpPreference with four protections off' step): https://ransom-isac.org/blog/eclipse-ransomware-an-affiliates-directory/
- Set-MpPreference (DisableRealtimeMonitoring and other -Disable* parameters): https://learn.microsoft.com/en-us/powershell/module/defender/set-mppreference
- WinDefend is the main Defender Antivirus service: https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus
- Sense is the Defender for Endpoint service (`sc query sense`): https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-onboarding
- ATT&CK v19.2 T1685 Disable or Modify Tools (T1562.001 is revoked in v19.2): https://attack.mitre.org/techniques/T1685/

## As-is
DAC-MDE-0045 ('attempt stop WinDefend or Sense service') and DAC-MDE-0046 ('Set-MpPreference disable realtime') carry the same query, character for character: DeviceProcessEvents where the command line has any of Set-MpPreference, DisableRealtimeMonitoring, WinDefend, Sense AND any of Disable, stop, delete. Both fire on the same events, so every Defender-tamper command raises two alerts. Both are wave-a stubs, severity high, status experimental, same ATT&CK mapping.

## After
- **Kept: DAC-MDE-0046.** Reasons: (1) the query's first condition and its second condition are driven by Set-MpPreference / DisableRealtimeMonitoring / 'Disable', which are the Microsoft Learn parameter names; (2) its metadata is clean, while 0045 carries `parity:DAC-MDE-0005`, a pointer to the netsh firewall rule, which is wrong; (3) 0045's title names only the service half. Neither title covers the whole query, so the kept rule's description now states both halves. References added: T1685 and the Set-MpPreference Learn page.
- **Duplicate: DAC-MDE-0045.** Not deleted, ID kept. Tag `needs-review` added and the description says it duplicates DAC-MDE-0046. Query, severity, status and the other tags untouched.
- No query change on either rule, so detection behaviour is the same. Alert routing should use DAC-MDE-0046 only.

## Bypass research
No query change, so none added. Existing weaknesses stay as they were: the 'Sense' and 'stop' keywords match many benign lines (`net stop` of any service whose command line contains the text), and Add-MpPreference -ExclusionPath is not matched (separate Defender-tamper rules cover it, see DAC-MDE-0079).

## FP check
Not measured; no tenant data used. Unchanged from the stubs: 'Tune after baselining'.

## Unverified ideas
- Narrow the shared query (Set-MpPreference with -Disable*=$true, or sc/net stop/config of WinDefend or Sense) in a later PR, once it can be checked against telemetry.
- Decide whether DAC-MDE-0045 should later get a deprecated status; the schema change is not part of this PR.

## Tests / fixtures
No query change, so no new fixtures. Identity check: the two `query.defender` strings compared byte-equal with a script before this change. validate_repo.py passes.

## Ponytail findings
| # | Finding | Failing input | Fix |
|---|---|---|---|
| 1 | Two identical rules double-alert | `Set-MpPreference -DisableRealtimeMonitoring $true` | 0045 tagged needs-review, points to 0046 |
| 2 | 0045 `parity:DAC-MDE-0005` tag points at the firewall rule | n/a | not removed here (metadata outside this scope); noted for reviewer |
| 3 | Neither title covers the full query | `sc stop WinDefend` vs `Set-MpPreference` | description of the kept rule states both |

## Reviewer status
- pending human approval (approved for merge by Debarshi in chat, 3 Dec 2026)
