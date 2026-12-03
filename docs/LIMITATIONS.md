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
| Live AWS integration never executed | Live lab provisioned (52 resources, ap-southeast-2); Scenario 3 run end to end with real detection, approved remediation, real verification probes, rollback and reset — see EVALUATION.md. |
| Organisation SCPs unreadable from a member account | Organization denials reported by AWS's IAM policy simulator are modelled as an account guardrail, so attack paths and simulations respect SCPs the account cannot read. |
| Policy variables not resolved | `${aws:username}`, `${aws:userid}`, `${aws:PrincipalTag/*}`, `${aws:ResourceTag/*}` and the literal forms `${*}` `${?}` `${$}` are resolved in resources and condition values; missing keys never match; attacker-controlled variables stay UNKNOWN. |
| Live false positives (service role assumption, fixture networks) | Fixed after the live run: AWS service principals are labelled platform activity; expected networks are configurable per deployment. |
| Unobserved sessions | Precautionary revocation strategies; warnings now include the role's `RoleLastUsed` time from discovery. |
| No API protection / synthetic-only latency / stale fixture state / out-of-order misattribution | Resolved earlier (CSRF header + optional token, measured processing latency, baseline-change rebuild, superseding). |

## Region-restricted accounts
Organizations often restrict member accounts to one region with an SCP. AegisTwin then runs the whole lab in that region:
regional events arrive through EventBridge → SQS (near real time), global IAM events are read from the multi-region trail's
S3 log files (minutes of delay), and configuration-drift detection raises R03 evidence even when no event arrives (actor
unknown). Detection of IAM policy changes is therefore slower than in us-east-1, but not lost.

## Remaining limitations
- **Only Scenario 3 has been run live.** Scenarios 1, 2 and 4 are validated in fixture mode and with mocked AWS calls;
  running them live needs your approval for each controlled change.
- **SCPs are learned, not read.** Organization denials are only known for the permissions the simulator was asked about
  (first hops of critical paths); other guardrails are invisible to a member account. Cross-account access is not modelled.
- **Attacker-controlled condition keys** (`aws:SourceIp`, MFA, request tags, VPC endpoints, …) are inherently unknowable for
  a hypothetical attacker request and stay UNKNOWN by design. KMS key policies and S3 ACLs are out of scope.
- **IAM events in a non-us-east-1 lab** arrive through the trail's S3 logs (minutes of delay); the drift check closes the gap
  for policy changes within about a minute but cannot name the actor.
- **Fixture verification is model-based**; only AWS mode (probes plus the IAM-simulator oracle) is ground truth.
- **Synthetic data** – randomized variants and one live run do not establish real-world detection accuracy.
- **Observed-usage impact depends on history**; **expected networks** must be updated if the operator's public IP changes.
- **Heuristic severity** (deliberately rule-based, no ML per project scope); **no production readiness / recovery guarantee.**
