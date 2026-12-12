# AegisTwin remaining work

This is an implementation and validation checklist for the two supplied requests. It distinguishes simulated checks from actual AWS evidence. See `LIVE_AWS_VALIDATION.md` for findings and the live result matrix.

## Blocking implementation

- [ ] Build the persisted live universal workflow from Overview. The current full-workflow executor explicitly rejects AWS live mode; the existing manual live scenario flow is still separate.
- [ ] Implement one bounded, auditable Overview authorization with the validated operator, account, region, expiry, exact activation plan and a reviewable containment/disruption envelope. Preserve the existing operation-token, revision, allowlist and protected-identity checks. The current activation scope is review-only and does not authorize execution.
- [ ] Join activation, evidence waiting, analysis, simulation, scoped strategy selection, containment, independent verification and reporting to that workflow. Persist progress and recovery; never retry an uncertain mutation after interruption.
- [ ] Integrate workflow ownership across the live stages without blocking CloudTrail ingestion, and provide a shared lease before supporting multiple backend processes. A process-local ownership lease and atomic worker handoff are now exercised by fixture execution. Recheck authorization, evidence, operation scope and revisions at the live mutation boundary. The existing evidence observer, wait helper and containment checker are separate components, not a live executor.
- [ ] Complete live-mode Overview disclosure and progress, remove repeated normal-flow launch/approval controls, and synchronize all seven pages to the same persisted live workflow. Preserve explicit recovery and historical access.

## Acceptance testing

- [ ] Complete mocked live end-to-end tests for all scenarios, including delayed evidence, timeout, drift, out-of-scope operations, interruption, duplicate requests and failure recovery. Existing individual safety tests are not equivalent to an end-to-end live workflow test.
- [ ] Complete browser acceptance across all four fixture and rehearsal scenarios, including navigation, in-progress refresh, strategy exploration, graph consistency, reports and duplicate execution. One fixture and one mocked rehearsal scenario have been inspected in a browser.
- [ ] Verify effective running configuration, full baseline and monitoring pipeline, including real event correlation and global IAM event delivery. Existing read-only preflight and two legitimate service probes are documented but do not establish end-to-end delivery.
- [ ] Resolve organizational guardrail uncertainty before automatic live containment. Both configured lab profiles were denied `organizations:ListParents` and `organizations:ListPoliciesForTarget`; the lab account is not the organization's management account. An appropriately authorized management-account or delegated-administrator read path is needed to inspect the account's root/OU ancestry and policies at each level; do not assume that adding ordinary member-account permissions alone is sufficient. See AWS documentation for [ListParents](https://docs.aws.amazon.com/organizations/latest/APIReference/API_ListParents.html), [ListPoliciesForTarget](https://docs.aws.amazon.com/organizations/latest/APIReference/API_ListPoliciesForTarget.html), and [SCP evaluation](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps_evaluation.html). Access is not requested or changed by this checklist.
- [ ] Prepare the final exact laboratory execution scope and record the scope-specific workflow authorization before any live configuration mutation or scenario activity. The user has explicitly instructed the agent to run all four live lab scenarios; the application has not yet recorded an exact authorized workflow scope.
- [ ] Run all four scenarios in order from Overview, verifying baseline and reset between runs; collect real evidence, containment operations, independent service/security checks, graphs, reports and measurements. Stop on unknown or out-of-scope changes.
- [ ] Verify all 28 scenario/page combinations and the requested live navigation, refresh, recovery, graph and strategy checks. Record actual results and unresolved limitations without substituting fixture or rehearsal data.

## Completed or partially completed

- Fixture one-click orchestration and AWS dry-run rehearsal exist; rehearsal outputs are explicitly simulated and isolated from live runs. The rehearsal now stores a redacted normalized discovery snapshot as well as its source revision.
- Live activation review, evidence correlation and observation, bounded waiting and containment-scope checks are implemented separately. They are not sufficient by themselves to authorize or execute a live workflow.
- Configured attack snapshots, graph selection, Lambda function-error verification, controlled activity completeness and mutation-result checks have local regressions. Their live behavior remains unverified.
- The last full backend run recorded in `LIVE_AWS_VALIDATION.md` passed 376 tests; frontend tests and build passed as recorded there. These checks cannot establish AWS outcomes.
