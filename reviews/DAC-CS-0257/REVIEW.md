# REVIEW: DAC-CS-0257 — Cloud instance metadata credential path in a process command line

## As-is
- New rule. Existing coverage: DAC-MDE-0090 (Node/Bun only, DeviceNetworkEvents, needs two of IMDS/ECS/Vault). DAC-AWS-0050/0051 (CloudTrail `ec2RoleDelivery 1.0`, so IMDSv1 only, seen after the fact on the AWS side). There was no rule for GCP or Azure metadata, and no CrowdStrike rule at all.
- Platform: CrowdStrike Falcon LogScale, `#event_simpleName=ProcessRollup2`. Field names (`CommandLine`, `ImageFileName`, `ParentBaseFileName`, `ParentProcessId`, `TargetProcessId`, `aid`, `ComputerName`, `event_platform`) come from public CrowdStrike logscale-community-content (https://github.com/CrowdStrike/logscale-community-content/blob/main/Queries-Only/Helpful-CQL-Queries/ProcessRollup2%20Curation.md). CrowdStrike's own schema docs are login-gated.
- ATT&CK v19.2 (checked in `enterprise-attack-19.2.json`, not revoked): T1552.005 Cloud Instance Metadata API (https://attack.mitre.org/techniques/T1552/005/).

## After
- Alerts on any process, on any OS, whose command line contains one of four credential-returning metadata paths. `MetadataTarget` labels which cloud.

## Public threat evidence
| Fact used | Source |
|---|---|
| TeamTNT `aws2.sh` queries 169.254.169.254 to harvest the role's access key, secret key and session token, then exfiltrates them with curl | https://www.sysdig.com/blog/teamtnt-aws-credentials |
| SCARLETEEL: from a compromised pod, a bash script queried IMDSv1 for the worker node role's AccessKeyId, SecretAccessKey and token, then enumerated AWS | https://sysdig.com/blog/cloud-breach-terraform-data-theft/ |
| AWS credential path `latest/meta-data/iam/security-credentials/<role>`, including the documented IMDSv2 curl one-liner | https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instance-metadata-security-credentials.html |
| ECS task credentials at 169.254.170.2 plus `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`, which the SDKs read | https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-iam-roles.html , https://docs.aws.amazon.com/sdkref/latest/guide/feature-container-credentials.html |
| GCP: `curl "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token" -H "Metadata-Flavor: Google"` | https://cloud.google.com/compute/docs/access/authenticate-workloads |
| Azure: `GET http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=...` with header `Metadata: true` | https://learn.microsoft.com/en-us/entra/identity/managed-identities-azure-resources/how-to-use-vm-token |

## Bypass research
| bypass | technique | source URL | telemetry OK | noise | decision | reason |
|---|---|---|---|---|---|---|
| curl/wget of the AWS role credential path (IMDSv1 or v2) | T1552.005 | Sysdig TeamTNT, SCARLETEEL; AWS docs | yes (CommandLine) | medium (admins following docs) | added | Core |
| IP recoding (decimal 2852039166, hex, `instance-data` alias, IPv6 `fd00:ec2::254`) | T1552.005 | AWS IMDS docs (IPv6 endpoint); recoding per checklist B3 (S19, S43) | yes | none extra | covered | The rule matches the path, not the host |
| GCP and Azure equivalents | T1552.005 | GCP and Microsoft docs | yes | medium | added | Cross-cloud parity |
| ECS task role endpoint | T1552.005 | AWS ECS docs | yes | medium | added, only with the host plus `/v2/credentials` or the variable | A host-only match would hit the documented iptables setup (benign fixture) |
| Fetch from inside a script file, or in-process (python urllib, Go, `/dev/tcp` written in a file) | T1552.005 | TeamTNT aws2.sh is a script file; its curl child is still caught, but a pure-language fetch is not | no URL in the command line | n/a | not detectable from ProcessRollup2 command lines | A network-event companion is needed (NetworkConnectIP4 to 169.254.169.254 by unexpected images). See Unverified |
| SSRF through a web app (Capital One-style) | T1552.005 | AWS IMDS docs (IMDSv2 defends against SSRF) | the request comes from the app's own process with no command line | n/a | not detectable here | Covered on the AWS side for IMDSv1 by DAC-AWS-0050/0051 |
| URL-encoded path segments (`meta-data%2Fiam`) | T1027 | none found | yes | n/a | not added | Whether IMDS decodes `%2F` in the path is unverified |
| `/proc/<pid>/environ` read of SDK-cached credentials | T1552.001 | n/a | different event | n/a | out of scope | Different technique |

## Unverified ideas
- A NetworkConnectIP4 companion for 169.254.169.254 / 169.254.170.2 by images outside the cloud agents. Needs a verified list of agent image names per cloud.
- Whether Falcon fills `CommandLine` for every Linux container process (it depends on the sensor deployment mode). Precondition noted below.

## Tests / fixtures
- `tests/cases/DAC-CS-0257/`: 10 files, synthetic, not run by CI (no LogScale runner). A local TypeScript stand-in of the CQL regex gave the expected result for all 10:
  - malicious ×6: TeamTNT-style curl, IMDSv2 token then creds (1 of 2 rows), decimal IP, GCP token, Azure PowerShell, ECS unexpanded variable
  - benign ×2: instance-id lookup, ECS iptables setup
  - near miss ×2: `meta-data/iam/info`, and a script file with no URL (known gap)
- CI `validate`: see PR checks. Local `validate_repo.py` passed.

## Stress-testing gate
- **A:** Fields come from community-documented ProcessRollup2. Precondition: the Falcon sensor captures the command line, including in containers or nodes (Kubernetes/ECS sensor mode). Not verified per deployment mode.
- **B:** Host recoding covered. Repeated slashes covered by `\/+`. Case covered by `/i`. Quote splicing inside `sh -c` (`'meta-''data'`) would break the literal path in the shell's row, but curl's own row receives the joined argument and still matches.
- **C (CQL):** A single regex filter with no `groupBy` or `join`, so no group or row limits apply. A `table()` output with no `sort()` avoids the 200-row sort default (S38). Field-regex syntax per https://library.humio.com/data-analysis/syntax-fields.html.
- **D:** 6 malicious, 2 benign, 2 near-miss rows.
- **E:** Anchor = the credential-returning path, which the attacker must request to get credentials. It is independent of the tool.

## Ponytail findings
| # | Finding | Failing input | Fix |
|---|---|---|---|
| 1 | A host-only match is noisy and easy to evade | `curl http://169.254.169.254/latest/meta-data/instance-id` (noise); `curl http://2852039166/...` (evasion) | Match credential paths only |
| 2 | A host-only ECS match hits the documented agent setup | `iptables -t nat ... -d 169.254.170.2 ...` | Require `/v2/credentials` or `$AWS_CONTAINER_CREDENTIALS_RELATIVE_URI` after the host |
| 3 | The IMDSv2 token PUT alone is not credential access | `curl -X PUT .../latest/api/token` | Not matched. Only the credential GET row alerts |
| 4 | The Node-only scope of DAC-MDE-0090 misses shells and PowerShell | TeamTNT `curl` and Azure `Invoke-RestMethod` | No image filter |
| 5 | Doubled slashes in hand-built URLs | `latest/meta-data//iam//security-credentials` | `\/+` between segments |

## Reviewer status
- pending human approval
