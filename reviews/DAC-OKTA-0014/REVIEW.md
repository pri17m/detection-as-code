# REVIEW: DAC-OKTA-0014 — Okta: rotating-proxy password spray (one user agent, many IPs and ASNs)

## As-is
- New rule. No existing rule on `main` covers this. Open PR #72 (DAC-OKTA-0007) counts failed users per single `client.ipAddress`. That rule is bypassed by rotating the source IP per attempt, which is what Okta and Cisco Talos reported in the April 2024 and March 2024 campaigns.
- Platform: Splunk, sourcetype `OktaIM2:log` (Splunk Add-on for Okta Identity Cloud, https://splunk.github.io/splunk-add-on-for-okta-identity-cloud/Sourcetypes/). This is the same sourcetype as merged DAC-OKTA-0011. No `index=`.
- ATT&CK v19.2 (checked against `enterprise-attack-19.2.json`, neither ID is revoked or deprecated): T1110.003 Password Spraying (https://attack.mitre.org/techniques/T1110/003/) and T1110.004 Credential Stuffing (https://attack.mitre.org/techniques/T1110/004/), tactic credential-access.

## After
- user.session.start rows in 10-minute bins. Per user agent and user, the rule keeps users that had ≥1 `FAILURE`/`INVALID_CREDENTIALS` and no `SUCCESS` in the bin. It alerts when one user agent has ≥10 such users, ≥5 distinct IPs, ≥3 distinct ASNs and ≤3 users per IP.
- Output: users, failures, src_ips, asns, proxied_users (`securityContext.isProxy`), user list, IP list and AS orgs.

## Public threat evidence
| Fact used | Source |
|---|---|
| Okta, April 2024: "All recent attacks we have observed ... rely on requests being routed through anonymizing services such as TOR. Millions of the requests were also routed through a variety of residential proxies." The attacks are automated with scripting tools | https://www.helpnetsecurity.com/2024/04/29/okta-credential-stuffing/ (quotes Okta's advisory) |
| Okta guidance on blocking anonymizers and residential proxies | https://sec.okta.com/articles/blockanonymizers/ |
| Cisco Talos, from 18 March 2024: brute force from TOR exit nodes and proxy services (VPN Gate, IPIDEA, BigMama, Space Proxies, Nexus, Proxy Rack) | https://blog.talosintelligence.com/large-scale-brute-force-activity-targeting-vpns-ssh-services-with-commonly-used-login-credentials/ |
| Field paths and values: eventType, outcome.result, outcome.reason INVALID_CREDENTIALS, actor.alternateId, client.ipAddress, client.userAgent.rawUserAgent, securityContext.asNumber / asOrg / isProxy | https://media.githubusercontent.com/media/splunk/attack_data/master/datasets/attack_techniques/T1110.003/okta_multiple_users_from_ip/okta_multiple_users_from_ip.log (13 events, 10 `user.session.start` FAILURE INVALID_CREDENTIALS, 10 users, 1 IP) |
| Single-IP baseline pattern (>9 users per IP per 5 min) | https://github.com/splunk/security_content/blob/develop/detections/application/okta_multiple_users_failing_to_authenticate_from_ip.yml |

## Bypass research
| bypass | technique | source URL | telemetry OK | noise | decision | reason |
|---|---|---|---|---|---|---|
| Rotate source IP per attempt through residential proxies (beats DAC-OKTA-0007) | T1110.003 / T1110.004 | Okta via helpnetsecurity; Talos (links above) | yes: client.ipAddress, securityContext.asNumber, isProxy in the payload | medium | added (the pivot is the user agent; ASN floor ≥3) | This is the gap the rule exists for |
| Randomise the user agent per request | T1110.003 | Not cited as observed in the Okta or Talos posts | yes | n/a | not covered, fixture `near_miss_bypass_random_user_agent_per_request` | Pivoting on `debugContext.debugData.deviceFingerprint` (present in the payload) could close this, but its stability across proxies is unverified |
| Spread the spray thinner than 10 users per 10 minutes per user agent (low and slow) | T1110.003 | ATT&CK T1110.003 page (spray avoids lockout by going slow) | yes | n/a | not covered | A longer window raises FP; leave to a UEBA or baseline rule |
| Spray against the Okta API or legacy auth paths that log a different eventType | T1110.003 | https://developer.okta.com/docs/okta-event-types.csv | partly | unknown | not added | Which eventTypes each path emits is not confirmed from a payload. Listed under Unverified |
| Okta Customer Identity Cloud cross-origin auth stuffing (`fcoa`/`scoa` events) | T1110.004 | https://sec.okta.com/articles/2024/05/detecting-cross-origin-authentication-credential-stuffing-attacks/ | no: Auth0/CIC log schema, not OktaIM2 | n/a | not detectable with this log source | Different product and log format |

## Unverified ideas
- Use `deviceFingerprint` as a second pivot (union of UA and fingerprint groups). Needs a payload that shows fingerprint behaviour under proxy rotation.
- Raise severity when `proxied_users/users` ≥ 0.5. Okta's isProxy accuracy against residential proxies is not documented.
- The thresholds (10 users / 5 IPs / 3 ASNs / 10 min) are not measured. Tune them against your tenant's baseline.
- A spray that straddles a 10-minute bin boundary is split across two bins (see Ponytail #4).

## Tests / fixtures
- `tests/cases/DAC-OKTA-0014/`: 6 files, all synthetic, `expect_alert` set. They are not run by CI because the repo has no Splunk runner. A local TypeScript stand-in of the SPL logic gave the expected result for all 6:
  - `malicious_twelve_users_six_proxy_ips_one_user_agent.json`: 1 row
  - `malicious_spray_with_one_success.json`: 1 row (the successful user is excluded, the rest still alert)
  - `benign_remote_staff_mistype_then_succeed.json`: 0
  - `near_miss_single_ip_payload_shape.json`: 0 (the attack_data payload replayed; DAC-OKTA-0007's job)
  - `near_miss_two_asns_only.json`: 0
  - `near_miss_bypass_random_user_agent_per_request.json`: 0 (known recall gap)
- CI `validate`: see PR checks. `python3 pipelines/validate/validate_repo.py` passed locally.

## Stress-testing gate (playbooks/2026-12-23-detection-stress-testing-checklist.md)
- **A (telemetry):** every field is in the attack_data payload. Precondition: the Okta add-on is ingesting the System Log. JSON booleans (`isProxy`) are compared with `lower(...)="true"` so both `true` and `"true"` match.
- **B (evasion):** IP rotation is covered. User-agent rotation and low-and-slow are documented gaps (table above).
- **C (engine):** two-stage `stats` and no `join` or subsearch, so the 50k-row join and 10k subsearch limits do not apply. Dotted field names are single-quoted inside `eval`. `dc()` over a multivalue field counts each value.
- **C4 (timing):** schedule every 10 minutes over the last 20 minutes and throttle on `ua`. Okta System Log ingestion delay through the add-on is not measured.
- **D:** 3 classes plus a precondition-off case: the single-IP near miss shows that the rule is not a duplicate of DAC-OKTA-0007.
- **E:** anchor = many failing users on one client fingerprint across many networks. That anchor costs the attacker effort to change, unlike a single IP.

## Ponytail findings
| # | Finding | Failing input | Fix |
|---|---|---|---|
| 1 | A per-IP count misses a rotating-proxy spray | 12 users, 1 try each, 6 IPs (2 users per IP) | Group on the user agent and require ≥5 IPs |
| 2 | Users who mistype and then sign in look like spray victims | 12 remote staff fail once and then succeed | Count a user only when the bin has no SUCCESS for them |
| 3 | A corporate NAT pair looks like "many IPs" | 10 users across 5 IPs in 2 ASNs | `asns>=3` |
| 4 | Bin edges split one burst | Spray from 10:08 to 10:12 | Run every 10 minutes over 20 minutes. Accepted residual: a burst that is exactly split can fall below 10 users in each bin |
| 5 | A missing user agent would drop rows in `stats by` | API failures with no `rawUserAgent` | `coalesce(...,"unknown")` keeps them grouped (FP noted) |
| 6 | One user hammered from many IPs (brute force, not spray) could inflate src_ips | 1 user, 20 IPs | `users>=10` and `users_per_ip<=3` |

## Reviewer status
- pending human approval
