# Limitations

> Historical AWS-era material: This document describes the retired AWS implementation and may not apply to GCP. See [GCP architecture](ARCHITECTURE.md), [GCP setup](GCP_SETUP.md), and [migration status](GCP_MIGRATION_STATUS.md).

## Current limitations (universal workflow, December 2026)

- **No genuine Live AWS validation yet.** All four scenarios pass end to end in Fixture mode and against a *mocked* Live
  AWS backend (injected test adapter, scripted CloudTrail). The real lab is blocked by unreadable Organizations
  guardrails, missing operator read permissions and an unset operator secret (see `LIVE_AWS_VALIDATION.md`).
- **Single process.** Ownership is persisted (reservation, mutation lock, fencing tokens, intent journal) but the backend
  enforces one worker (`WEB_CONCURRENCY=1`) and an in-process listener; multiple backend processes are unsupported.
- **Shared operator secret.** Operator sign-in uses a shared secret and is recorded honestly as
  `auth_method="shared_operator_secret"`; it is not federated SSO or per-user MFA.
- **Recovery requires a human.** Uncertain operations are never retried automatically; only an authorized Lab Reset
  clears them, and its own verification depends on the live probes being available.
- **CloudTrail precision.** Attribution prefers the run's recorded request IDs; events without a recorded request ID that
  fall in two adjacent runs' windows within the same second stay unclassified (never guessed).
- **Graph stability is checked in unit tests**, not by pixel/position assertions in the browser suite.
- **Mocked browser runs compress time.** Back-to-back runs complete in seconds, which exercises boundary edge cases more
  aggressively than a live lab but does not model IAM propagation delays or CloudTrail delivery latency.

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
| SCPs learned only for attack-path hops | Guardrail sweep: every identity-side lab permission is checked with AWS's IAM policy simulator (cached per revision, `/api/monitoring/guardrail-sweep`); live: 6/6 permissions, 100 % agreement. |
| Cross-account access not modelled | Cross-account and public grants in trust, bucket and Lambda policies become external entry points; exposure of critical assets from outside the account is computed and shown (Overview, Cloud Twin). `sts:ExternalId`-style conditions stay UNKNOWN. |
| Expected networks break when the operator's IP changes | `AEGIS_EXPECTED_SOURCE_CIDRS=auto` learns (and persists) the public networks the authorized operator calls AWS from. |
| Unobserved sessions | Precautionary revocation strategies; warnings now include the role's `RoleLastUsed` time from discovery. |
| No API protection / synthetic-only latency / stale fixture state / out-of-order misattribution | Resolved earlier (CSRF header + optional token, measured processing latency, baseline-change rebuild, superseding). |

## Region-restricted accounts
Organizations often restrict member accounts to one region with an SCP. AegisTwin then runs the whole lab in that region:
regional events arrive through EventBridge → SQS (near real time), global IAM events are read from the multi-region trail's
S3 log files (minutes of delay), and configuration-drift detection raises R03 evidence even when no event arrives (actor
unknown). Detection of IAM policy changes is therefore slower than in us-east-1, but not lost.

## Remaining limitations
Only these remain; each is either awaiting your approval or inherent to the problem, not a missing feature.
- **Scenarios 1, 2 and 4 have not been run live** – each needs your approval for its controlled IAM change in the lab.
- **Organization guardrails are only visible for lab permissions.** The sweep covers every permission AegisTwin models;
  SCP effects on unrelated services cannot be observed from a member account (and do not affect the lab model).
- **The external side of cross-account access is assumed attacker-controlled** (worst case), because the other account's
  policies cannot be read. Cross-account *sessions* from external accounts are not tracked as starting identities.
- **Attacker-controlled condition keys** (`aws:SourceIp`, MFA, request tags, VPC endpoints, …) cannot be known for a
  hypothetical attacker request; they stay UNKNOWN by design so nothing is ever assumed safe. KMS key policies and S3 ACLs are out of scope.
- **IAM events outside us-east-1** arrive via the trail's S3 logs (minutes); drift detection closes the gap within ~1 minute but cannot name the actor.
- **Fixture mode is a simulation** – its verification is model-based by definition; AWS mode (probes + guardrail sweep) is ground truth.
- **Evaluation size** – synthetic variants plus one live run do not establish real-world detection accuracy.
- **Auto networks trust the operator's machine** – if that machine is compromised, its network is still treated as expected.
- **Heuristic severity** (rule-based by project scope, no ML); **no production readiness / recovery guarantee.**
