# REVIEW: DAC-MDE-0139 — Python ASGI/WSGI web worker starts recon, download or reverse-shell tooling

## As-is
- New rule. Existing coverage: Nginx/httpd (DAC-CS-0211), Java/Tomcat (DAC-CS-0208, DAC-CS-0252, DAC-MDE-0106), PHP (DAC-CS-0245, DAC-MDE-0096). Open PR #121 (DAC-MDE-0099) lists `gunicorn` and `uwsgi` as `InitiatingProcessFileName`. A gunicorn or uvicorn worker's image is the Python interpreter, so a filename match on `gunicorn` misses it. The SigmaHQ rule `proc_creation_lnx_susp_webserver_child_process` has the same limitation (`ParentImage|endswith: '/gunicorn'`).
- Platform: Defender XDR `DeviceProcessEvents` (Linux) (https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table). `InitiatingProcessCommandLine` gives the worker's command line on the child row, so no join is needed.
- ATT&CK v19.2 (checked in `enterprise-attack-19.2.json`, none revoked): T1190, T1059.004 Unix Shell, T1059.006 Python, T1033 System Owner/User Discovery, T1082 System Information Discovery.

## After
- Worker identified by its command line. It alerts on a recon/transfer binary child, or on a shell child running recon/transfer/reverse-shell/IMDS content. `uname -p` is excluded.

## Public threat evidence
| Fact used | Source |
|---|---|
| CVE-2025-3248: unauthenticated code execution in Langflow; user-supplied code reaches `exec()`. Observed payloads: `exec('raise Exception(__import__("subprocess").check_output("whoami", shell=True))')` and the same with `printenv`, then download and run of the Flodrix botnet | https://www.trendmicro.com/en_us/research/25/f/langflow-vulnerability-flodric-botnet.html |
| CISA KEV listing and active exploitation; national CERT alert | https://nvd.nist.gov/vuln/detail/CVE-2025-3248 , https://www.csa.gov.sg/alerts-and-advisories/alerts/al-2025-059/ |
| Flodrix post-exploitation: shell, recon, malware download, 745 compromised hosts seen via the C2's NFS share | https://censys.com/blog/poking-the-flodrix-botnet/ |
| `langflow run` uses Gunicorn on Linux (forked workers inherit the `langflow run` command line) and uvicorn directly on Windows/macOS | https://github.com/langflow-ai/langflow/blob/main/src/backend/base/langflow/__main__.py |
| Python `platform.processor()` falls back to `subprocess.check_output(['uname', '-p'])` | https://github.com/python/cpython/blob/3.12/Lib/platform.py |

## Bypass research
| bypass | technique | source URL | telemetry OK | noise | decision | reason |
|---|---|---|---|---|---|---|
| `subprocess(..., shell=True)` running recon (`/bin/sh -c whoami`) | T1059.004 / T1033 | Trend Micro | yes | low/medium | added (shell branch) | Exact public payload |
| `subprocess` with list args running the tool directly (no shell) | T1059.006 | Python subprocess docs (list args = no shell) | yes | medium | added (binary branch) | Same outcome without `sh` |
| Server started by a launcher that is not in the token list (custom `main.py` calling `uvicorn.run()`) | T1190 | Langflow source shows programmatic Gunicorn/uvicorn start | yes | n/a | partly covered (`langflow run` added); other custom launchers are not | Generic `python app.py` would cover every Python script and is high FP. Add launchers per estate |
| Pure-Python payload with no child process (socket reverse shell, urllib download, `os.environ` dump) | T1059.006 | Trend Micro payloads run through `exec()` | process: no; network: DeviceNetworkEvents | unknown | not detectable with process events | Needs a network-side companion rule (Unverified) |
| `os.execv` replacing the worker image | T1059 | Python os docs | unverified: how MDE records an exec without a fork | n/a | not added | Behaviour of MDE for exec-without-fork not confirmed |
| Recon via `cat /proc/self/environ` or `env` | T1082 | Generic | yes | `env` is a common launcher (high FP) | `env` dropped; `/proc/*/environ` not added | FP from `/usr/bin/env` launchers; environ read listed as an idea |
| Tool names hidden by quote splicing (`who''ami`) inside a `sh -c` string | T1027 | stress-test checklist B2 (S6) | yes | n/a | shell branch misses; the binary row (`whoami` started by `sh`) has the shell, not Python, as parent | Documented gap: second-hop children are not covered (see Unverified) |

## Unverified ideas
- A second-hop branch (Python worker → sh → recon binary) via `InitiatingProcessParentFileName`. The child row's grandparent column is only the file name (python3.x), not the worker's command line, so it cannot be scoped to web workers without a join.
- DeviceNetworkEvents companion: a Python web worker connecting to 169.254.169.254 or to a new external IP soon after start.
- Which other ASGI launchers are common (granian, bjoern, `python -m uvicorn` is already covered by `\buvicorn\b`).

## Tests / fixtures
- `tests/cases/DAC-MDE-0139/`: 8 files, synthetic, not run by CI (no Defender runner). A local TypeScript stand-in of the KQL regexes and logic gave the expected result for all 8:
  - malicious ×4: Langflow `sh -c whoami`, Langflow `sh -c printenv`, uvicorn `curl | bash`, gunicorn setproctitle `wget`: 1 row each
  - benign ×2: `uname -p` from platform.py, `sh -c ffmpeg ...`: 0
  - near miss ×2: Celery worker running curl, and `--grep=user-id` (word `id` not in command position): 0
- CI `validate`: see PR checks. Local `validate_repo.py` passed.

## Stress-testing gate
- **A:** Columns documented in the DeviceProcessEvents schema. Precondition: MDE for Linux on the app host or node. Containers without a sensor are blind.
- **B:** Shell chaining (`;`, `&&`, `|`, `$(`, backtick) is handled by the command-position anchor. Renamed binaries are a gap (FileName-based). Quote splicing is a gap in the shell branch (table).
- **C (KQL):** `matches regex` is RE2. `(?i)` makes it case-insensitive. Double quotes in the verbatim string are doubled (`""`). No `has` on paths. No join.
- **D:** 4 malicious, 2 benign, 2 near-miss rows.
- **E:** Anchor = interpreter-hosted web worker by command line plus child behaviour. It does not depend on the CVE.

## Ponytail findings
| # | Finding | Failing input | Fix |
|---|---|---|---|
| 1 | Parent-image match misses Python workers | `InitiatingProcessFileName=python3.12`, cmd `.../uvicorn main:app` | Match the worker by `InitiatingProcessCommandLine` |
| 2 | Langflow's own launcher has no gunicorn/uvicorn token | `python3.11 /usr/local/bin/langflow run --host 0.0.0.0` | `\blangflow\s+run\b` added (KEV product) |
| 3 | Python stdlib calls `uname -p` | platform.processor() under uvicorn | Exact `uname -p` exclusion |
| 4 | Bare-word `id` matches inside arguments | `sh -c git log --grep=user-id` | Command-position anchor (`^`, `;&|(``, or after `-c`) |
| 5 | `env` as a recon binary is a launcher FP | `/usr/bin/env node build.js` | `env` left out; `printenv` kept |
| 6 | Shell-only matching misses list-arg subprocess | `subprocess.run(["wget", ...])` | Binary branch |

## Reviewer status
- pending human approval
