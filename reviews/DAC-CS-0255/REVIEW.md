# REVIEW - DAC-CS-0255 Falcon: AWS CLI to a non-AWS S3 endpoint

## Attribution
Clean-room behavioural rule written on 3 Dec 2026 (IST). Parity with DAC-MDE-0127. No query text copied.
- Ransom-ISAC, Eclipse ransomware 3.6 / 1.2: https://ransom-isac.org/blog/eclipse-ransomware-an-affiliates-directory/
- Wasabi docs (--endpoint-url): https://docs.wasabi.com/docs/how-do-i-use-aws-cli-with-wasabi; AWS endpoint precedence: https://docs.aws.amazon.com/sdkref/latest/guide/feature-ss-endpoints.html; aws s3 sync: https://docs.aws.amazon.com/cli/latest/reference/s3/sync.html
- LogScale regex() (field, flags, strict) and lower(): https://library.humio.com/crowdstrike-query-language/functions-regex.html , https://library.humio.com/crowdstrike-query-language/functions-lower.html; ProcessRollup2 fields: https://github.com/CrowdStrike/logscale-community-content/blob/main/Queries-Only/Helpful-CQL-Queries/ProcessRollup2%20Curation.md
- ATT&CK v19.2: T1567.002, T1048.

## As-is
CrowdStrike exfiltration-tool coverage is rclone (DAC-CS-0223); nothing matches the AWS CLI.

## After
New CrowdStrike rule DAC-CS-0255, command-line only.

## Bypass research
| bypass | technique | source URL | telemetry OK | noise | decision | reason |
|---|---|---|---|---|---|---|
| Endpoint set in ~/.aws/config or AWS_ENDPOINT_URL, not on the command line | T1567.002 | https://docs.aws.amazon.com/sdkref/latest/guide/feature-ss-endpoints.html | MDE: yes (RemoteUrl); Falcon: not in this rule | medium | MDE added; CS known gap | DeviceNetworkEvents branch; CS rule is command-line only |
| awscli-plugin-endpoint profile (--profile wasabi) | T1567.002 | https://docs.wasabi.com/docs/how-do-i-use-aws-cli-with-wasabi | same as above | medium | same as above | Same reason |
| Python SDK (boto3) script or rclone instead of aws.exe | T1567.002 | https://docs.wasabi.com/docs/how-do-i-use-aws-cli-with-wasabi | yes | medium | known gap / covered | rclone is DAC-MDE-0078 / DAC-CS-0223 / DAC-WIN-0345; boto3 scripts need a separate rule |
| aws s3api put-object instead of s3 cp | T1567.002 | https://docs.aws.amazon.com/cli/latest/reference/s3/sync.html | yes | low | added | s3api put-object in the transfer regex |
| Endpoint given as an IP literal | T1567.002 | https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-endpoints.html | yes | medium | added (by design) | Any non-AWS host alerts; the IP is never matched on |
| Bandwidth cap, 4 threads, 8 MB/s to stay under volume alerts | T1030 | https://ransom-isac.org/blog/eclipse-ransomware-an-affiliates-directory/ | n/a | n/a | not needed | Rule does not use volume |

## FP check
Same as DAC-MDE-0127: legitimate third-party S3 backups with the AWS CLI are documented by Wasabi (medium noise). Not measured; no tenant data used.

## Unverified ideas
- A Falcon DnsRequest join (aws.exe resolving a non-AWS host) would close the profile-endpoint gap; ContextProcessId join not built on this pass.
- `lower()` as an assignment expression follows the repo precedent in DAC-CS-0047; the docs show it as a function with `as=`.

## Tests / fixtures
Synthetic fixtures under tests/cases/DAC-CS-0255/ (synthetic, not run).

| Fixture | Expect alert | Python mirror | Result |
|---|---|---|---|
| malicious_sync_share_to_wasabi_endpoint_flag | yes | alert | match |
| malicious_cp_to_eu_wasabi_region | yes | alert | match |
| benign_backup_to_amazon_s3 | no | no alert | match |
| near_miss_fips_endpoint_on_aws | no | no alert | match |
| near_miss_profile_endpoint_not_visible | no | no alert | match |

CI validate: see PR checks. Not run in Falcon LogScale.

## Ponytail findings
| # | Finding | Failing input | Fix |
|---|---|---|---|
| 1 | `=` and space forms of the flag | --endpoint-url https://... | `[=\\s]+` in the regex |
| 2 | Quoted URLs | --endpoint-url "https://..." | optional quote in the regex |
| 3 | Falcon ImageFileName is a device path | \Device\HarddiskVolume3\...\aws.exe | match on the trailing file name only |
| 4 | Profile-only endpoint is invisible | --profile w | documented gap, near-miss fixture |

## Reviewer status
- pending human approval
