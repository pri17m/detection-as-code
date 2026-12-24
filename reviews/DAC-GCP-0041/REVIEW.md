# REVIEW: DAC-GCP-0041 — GKE: exec into a pod, or list secrets, by system:anonymous or a Kubernetes service account

## As-is
- New rule. There was no Kubernetes audit rule in the repo. DAC-GCP-0029 covers the GKE control-plane calls getCredentials and legacy ABAC enable, not Kubernetes API calls inside the cluster. Existing GCP rules use `protoPayload.*` paths with `gcp:audit`. This rule uses the Splunk Add-on for GCP sourcetype `google:gcp:pubsub:message`, where Splunk's own content reads `data.protoPayload.*`, and coalesces both shapes.
- Platform: Splunk. The sourcetype is from Splunk's macro `google_gcp_pubsub_message` (https://github.com/splunk/security_content/blob/develop/macros/google_gcp_pubsub_message.yml). No `index=`. The repo allowlist only enforces Windows-family sourcetypes. `config/sourcetype_map.yaml` is not edited.
- ATT&CK v19.2 (checked in `enterprise-attack-19.2.json`, none revoked): T1552.007 Container API (https://attack.mitre.org/techniques/T1552/007/), T1609 Container Administration Command (https://attack.mitre.org/techniques/T1609/), T1613 Container and Resource Discovery (https://attack.mitre.org/techniques/T1613/).

## After
- One row per project, cluster and principal, with `scope` (pod_exec, secrets_list_cluster_wide, secrets_list_anonymous, secrets_list_other_namespace, secrets_list_own_namespace) and the authorization decision.

## Public threat evidence
| Fact used | Source |
|---|---|
| RBAC Buster: initial access through an API server allowing anonymous requests with privileges; "The attacker sent a few HTTP requests to list secrets", then created a ClusterRole, a `kube-controller` ServiceAccount in kube-system and a ClusterRoleBinding | https://www.aquasec.com/blog/leveraging-kubernetes-rbac-to-backdoor-clusters/ |
| "List Kubernetes secrets" and "Exec into container" are attacker techniques | https://microsoft.github.io/Threat-Matrix-for-Kubernetes/techniques/List%20K8S%20secrets/ , https://microsoft.github.io/Threat-Matrix-for-Kubernetes/techniques/Exec%20into%20container/ |
| Usernames: `system:anonymous` for anonymous requests; service accounts authenticate as `system:serviceaccount:(NAMESPACE):(SERVICEACCOUNT)` | https://kubernetes.io/docs/reference/access-authn-authz/authentication/ |
| GKE methodName `io.k8s.core.v1.pods.exec.create`, resource.type `k8s_cluster`, resourceName `core/v1/namespaces/<ns>/pods/<pod>/<action>` | https://github.com/panther-labs/panther-analysis/blob/main/rules/gcp_k8s_rules/gcp_k8s_exec_into_pod.py (and `get_k8s_info` in global_helpers/panther_gcp_helpers.py) |
| `io.k8s.core.v1.pods.exec.get`; Elastic's GKE exec rule excludes `system:*` callers | https://github.com/elastic/detection-rules/blob/main/rules/integrations/gcp/execution_gcp_gke_user_exec_into_pod.toml |
| `io.k8s.core.v1.secrets.list`, resource names `core/v1/secrets` and `core/v1/namespaces/<ns>/secrets` | https://github.com/elastic/detection-rules/blob/main/rules/integrations/gcp/credential_access_gcp_gke_secrets_list_unusual_source_asn.toml |
| Data Access audit logs are off by default and must be enabled; Admin Activity cannot be disabled | https://docs.cloud.google.com/kubernetes-engine/docs/how-to/audit-logging , https://docs.cloud.google.com/kubernetes-engine/docs/concepts/audit-policy |
| Splunk pub/sub field shape `data.protoPayload.*`, `src_user=system:anonymous` | https://github.com/splunk/security_content/blob/develop/removed/detections/kubernetes_gcp_detect_suspicious_kubectl_calls.yml |

## Bypass research
| bypass | technique | source URL | telemetry OK | noise | decision | reason |
|---|---|---|---|---|---|---|
| Anonymous secrets listing (RBAC Buster) | T1552.007 | Aqua | yes (Data Access enabled) | low | added | Core |
| Stolen pod SA token used for exec or secrets list | T1609 / T1552.007 | Threat Matrix; K8s authn doc | yes | medium (operators, CI runners) | added, with kube-system controllers excluded for secrets.list only | Workloads rarely exec. Listing is noisy for operators, so it is documented and needs an allowlist |
| `get` each secret by name instead of `list` | T1552.007 | Sigma secrets enumeration rule uses list only | yes | high (apps read their own secret by name) | not added | Needs a count/distinct-name threshold and a baseline. Listed under Unverified |
| `watch` on secrets (informer) | T1552.007 | K8s API semantics | methodName `...secrets.watch` not confirmed from a public GKE sample | unknown | not added | Unverified method name |
| Attacker uses a human user's stolen kubeconfig | T1078.004 | Elastic human-exec rule | yes | n/a | out of scope | Other vendors' human-exec rules cover this. Adding humans here would duplicate them |
| Create a pod with hostPath or privileged instead of exec | T1610 | Threat Matrix | yes (Admin Activity) | n/a | out of scope | Separate rule |
| Hide in kube-system by creating an SA there (RBAC Buster `kube-controller`) | T1098 | Aqua | yes | n/a | pods/exec by kube-system SAs still alerts; secrets.list by them does not | Accepted trade-off, documented (Ponytail #4) |

## Unverified ideas
- Whether `io.k8s.core.v1.pods.exec.create` is written as Admin Activity (always on) or Data Access in GKE. The "admin write" description suggests Admin Activity, but no GKE sample confirms it.
- Exact GKE methodName for `watch` on secrets.
- A distinct-secret-name threshold for `secrets.get` bursts by one SA.
- The `labels.authorization.k8s.io/decision` label path is taken from Splunk's removed rule. Confirm it on a real GKE entry.

## Tests / fixtures
- `tests/cases/DAC-GCP-0041/`: 8 files, synthetic, not run by CI (no Splunk runner). A local TypeScript stand-in of the SPL logic gave the expected result for all 8:
  - malicious ×4: anonymous cluster-wide list, SA exec into another namespace's pod, SA forbidden list of kube-system secrets, bare LogEntry shape
  - benign ×2: human admin exec, kube-system controller list
  - near miss ×2: SA `secrets.get` of one secret, anonymous `version` probe
- CI `validate`: see PR checks. Local `validate_repo.py` passed.

## Stress-testing gate
- **A:** Precondition: Data Access audit logs for the Kubernetes Engine API (for secrets.list). Without them only exec rows can appear. This is listed as a precondition-off case.
- **B:** Evasion by get-instead-of-list and by human credentials is documented above.
- **C (SPL):** No join, subsearch or transaction. Dotted and slashed field names are single-quoted in `eval`. Null-safe comparisons use `coalesce` (Ponytail #3).
- **D:** 4 malicious, 2 benign, 2 near-miss rows.
- **E:** Anchor = caller identity class (anonymous or workload) × sensitive API.

## Ponytail findings
| # | Finding | Failing input | Fix |
|---|---|---|---|
| 1 | Pub/Sub data is wrapped in `data.` but other ingestion paths are bare | A bare LogEntry with `protoPayload.methodName` | `coalesce('data.protoPayload.*', 'protoPayload.*')` |
| 2 | Vendor GKE exec rules exclude `system:*` | SA `system:serviceaccount:shop:default` exec | This rule keeps only anonymous and SA callers |
| 3 | A null `sa_namespace` makes `NOT(... AND sa_namespace="kube-system")` null, and `where` drops the anonymous row | `system:anonymous` lists `core/v1/secrets` | `coalesce(sa_namespace, "")="kube-system"` |
| 4 | Excluding all of kube-system would hide RBAC Buster-style SAs | `system:serviceaccount:kube-system:kube-controller` exec | Exclusion applies to secrets.list only |
| 5 | Forbidden attempts dropped would hide probing | SA list of kube-system secrets → `forbid` | No decision filter; decision shown |

## Reviewer status
- pending human approval
