# REVIEW - DAC-MDE-0127 AWS CLI to a non-AWS S3 endpoint

## Attribution
Clean-room behavioural rule written on 3 Dec 2026 (IST). No query text copied.
- Ransom-ISAC, Eclipse ransomware 3.6 ('The operators install AWS CLI from a genuine MSI and set the Wasabi credentials through a profile or environment variables. Each job copies one local or UNC path into a bucket for that victim with aws s3 sync'), 4.8, 1.2: https://ransom-isac.org/blog/eclipse-ransomware-an-affiliates-directory/
- Wasabi docs, AWS CLI with Wasabi (--endpoint-url, or a profile with awscli-plugin-endpoint): https://docs.wasabi.com/docs/how-do-i-use-aws-cli-with-wasabi
- AWS SDK and tools reference, service-specific endpoints (AWS_ENDPOINT_URL, endpoint_url in config; --endpoint-url takes precedence): https://docs.aws.amazon.com/sdkref/latest/guide/feature-ss-endpoints.html ; https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-endpoints.html
- aws s3 sync reference: https://docs.aws.amazon.com/cli/latest/reference/s3/sync.html; AWS CLI v2 install (MSI): https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html
- Schemas: https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table , https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table
- ATT&CK v19.2: T1567.002 Exfiltration to Cloud Storage; T1048 Exfiltration Over Alternative Protocol.

## As-is
Exfiltration-tool rules on main cover rclone only (DAC-MDE-0078, DAC-CS-0223, DAC-WIN-0345). DAC-MDE-0120 is curl/wget POSTs from server processes. Cloud-side AWS rules read CloudTrail, which never sees a Wasabi bucket.

## After
New Defender rule DAC-MDE-0127: command-line branch plus network branch, grouped per device and endpoint host, with a 30-day 'new on this device' flag. CrowdStrike parity rule DAC-CS-0255 (command-line branch only) in a separate PR.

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
Wasabi and AWS both document the AWS CLI against third-party endpoints as a normal setup, so legitimate backups will alert (medium noise, environment dependent). The 'not AWS' design keeps Amazon S3 traffic out entirely. Not measured; no tenant data used.

## Unverified ideas
- RemoteUrl population for aws.exe HTTPS connections (Defender fills it from DNS/SNI for many, not all, connections).
- Watchdog scheduled task (report 3.6) as a separate correlation: aws.exe whose grandparent is the Task Scheduler service. Shown as GrandParent column only.

## Tests / fixtures
Synthetic fixtures under tests/cases/DAC-MDE-0127/ (synthetic, not run).

| Fixture | Expect alert | Python mirror | Result |
|---|---|---|---|
| malicious_sync_share_to_wasabi_endpoint_flag | yes | alert | match |
| malicious_profile_endpoint_seen_on_connection | yes | alert | match |
| benign_backup_to_amazon_s3 | no | no alert | match |
| near_miss_fips_endpoint_on_aws | no | no alert | match |
| near_miss_list_only_on_wasabi | no | no alert | match |

CI validate: see PR checks. Not run in Advanced Hunting.

## Ponytail findings
| # | Finding | Failing input | Fix |
|---|---|---|---|
| 1 | Matching wasabisys.com would be an IOC and miss B2/MinIO | s3.us-west-002.backblazeb2.com | Match 'not AWS' instead |
| 2 | Command-line-only misses profile endpoints (report: 'through a profile or environment variables') | --profile w | Network branch on RemoteUrl |
| 3 | `\.amazonaws\.com$` misses the bare apex | amazonaws.com | `(^|\.)` anchor |
| 4 | List/describe calls are not exfiltration | aws s3 ls --endpoint-url | Transfer verbs only |

## Reviewer status
- pending human approval
