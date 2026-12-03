# Limitations

## Resolved
| Former limitation | Resolution |
|---|---|
| Bucket / Lambda resource policies only warned about | Evaluated with same-account semantics; explicit Deny anywhere wins; grants to `*`, a user ARN, a role ARN or a session ARN are modelled. |
| Permission boundaries not modelled | Discovered and enforced. Grants naming a **role ARN** used by a session are limited by the boundary and session policy; grants naming a user ARN or the session ARN are not (AWS documented behaviour). |
| Session policies ignored | Inline session policies passed to `AssumeRole` are captured from CloudTrail and limit that session. |
| SCPs ignored | SCPs attached to the lab account are discovered (when readable) and must allow every action; unreadable SCPs are reported, never assumed absent. |
| Only two IAM Conditions supported | Condition engine with String / Arn / Bool / Null / Date operators, `…IfExists`, AWS missing-key semantics, and the keys `aws:PrincipalArn/Account/Type/Tag/*`, `aws:ResourceTag/*`, `aws:ResourceAccount`, `aws:RequestedRegion`, `aws:username`, `aws:userid`, `aws:SecureTransport`, `aws:TokenIssueTime` (ABAC supported). Trust-policy conditions use the same engine. |
| Bucket policies could not be remediated or reset | Allowlisted `RESTORE_APPROVED_POLICY` for application bucket policies (never the CloudTrail bucket), combined identity + bucket restore, rollback support, and lab reset restores bucket policies. Bucket-policy changes are detected by R03 (with a public-grant indicator). |
| Disruption based only on a hand-written dependency file | Every strategy is also checked against **observed legitimate usage** (distinct successful operations from the event history, excluding incident evidence); calls that would start failing are reported per strategy. |
| Fixed thresholds, no tuning help | Data-driven R06 suggestions from the busiest non-incident window per identity (raise / tighten / consistent / insufficient history), plus analyst-feedback suggestions. Nothing is applied automatically. |
| Small synthetic evaluation | 46 labelled cases: 4 containment scenarios, 8 robustness cases and 34 seeded randomized variants, plus an R06 sensitivity sweep. |
| Missed event delivery invisible | AWS-mode monitoring health: CloudTrail `IsLogging` / delivery errors, EventBridge rule state, SQS backlog. |
| Model checked only against itself | AWS-mode **independent oracle**: first-hop permissions on every critical path are re-evaluated by AWS's IAM policy simulator and agreement is reported. |
| Terraform never validated | Terraform 1.17.2 installed; `terraform fmt -check` and `terraform validate` pass; provider lock file (aws 5.100.0, archive 2.8.1) committed with hashes for Windows, Linux and macOS. `terraform plan` still needs your AWS profile. |
| Unobserved sessions | Precautionary revocation strategies; warnings now include the role's `RoleLastUsed` time from discovery. |
| No API protection / synthetic-only latency / stale fixture state / out-of-order misattribution | Resolved earlier (CSRF header + optional token, measured processing latency, baseline-change rebuild, superseding). |

## Remaining limitations (cannot be removed in code alone)
- **Live AWS integration has not been executed** – it needs your dedicated lab account and human-approved provisioning (Phase 9). All AWS adapters, including the oracle and monitoring health, are tested with mocked AWS responses only.
- **Organisation-level SCPs** inherited from OUs/root are only visible from the management account; AegisTwin reads SCPs attached directly to the lab account and says so when it cannot read them.
- **Cross-account access** and **policy variables** (`${aws:username}` inside policies) are not resolved; they evaluate as no-match or UNKNOWN, never as safe allows. KMS key policies and S3 ACLs are out of scope.
- **Attacker-controlled condition keys** (`aws:SourceIp`, MFA, request tags, VPC endpoints, …) are inherently unknowable for a hypothetical attacker request and stay UNKNOWN by design.
- **Fixture verification is model-based** – the oracle that removes this circularity exists only in AWS mode, because only AWS can act as ground truth.
- **Synthetic data** – randomized variants broaden coverage but are still derived from scenarios the rules were designed for; they do not establish real-world detection accuracy.
- **Observed-usage impact depends on history** – with little legitimate history it reports "no history yet"; it cannot see usage that never produced events.
- **Heuristic severity** – deliberately rule-based and explainable (no ML per project scope).
- **No production readiness / no recovery guarantee** – single-user local tool; containing modelled access does not prove credentials were recovered.
