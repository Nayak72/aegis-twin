# AegisTwin remaining work

> Historical AWS-era material: This document describes the retired AWS implementation and may not apply to GCP. See [GCP architecture](ARCHITECTURE.md), [GCP setup](GCP_SETUP.md), and [migration status](GCP_MIGRATION_STATUS.md).

Updated 13 December 2026 after the universal-workflow refactor. Mocked AWS results are listed separately and are never
counted as Live AWS validation. Full results: `IMPLEMENTATION_REPORT.md`; live status: `LIVE_AWS_VALIDATION.md`.

## Blocked on genuine AWS prerequisites (not code)

- [ ] **Organizations guardrails.** The lab account's SCP/RCP ancestry is unreadable (`AccessDeniedException`), so every
  Live AWS workflow ends `BLOCKED (authorization_guardrails_unknown)` by design. Provide an `AEGIS_ORG_READ_PROFILE` in
  the management or a delegated-administrator account (optionally `AEGIS_EXPECTED_ORG_ID`). Member-account permissions
  alone are not sufficient.
- [ ] **Operator read permissions.** Review `terraform plan` and apply the proposed read-only additions in
  `terraform/iam.tf` (`cloudtrail:GetEventSelectors`, `events:ListTargetsByRule`, `lambda:GetFunctionConfiguration`).
  Until then monitoring health reports these checks as UNKNOWN.
- [ ] **Operator authentication.** Set `AEGIS_OPERATOR_SECRET` in `.env` (a value you choose); Live AWS mutations fail
  closed without it.
- [ ] **Genuine Live AWS runs of all four scenarios**, with explicit scope-specific authorization in the UI, Lab Reset
  between runs, real evidence, containment, independent verification and reports. Record actual results only.
- [ ] Clear or acknowledge the stale SQS backlog observed in preflight (28–30 visible messages) before the first live run.

## Implementation follow-ups (non-blocking)

- [ ] Multi-process deployments would need a shared lock service; the app enforces a single worker today.
- [ ] Per-user operator identities (SSO/MFA) instead of the shared operator secret.
- [ ] Browser-level assertion of Cytoscape node-position stability (currently covered by unit tests of graph updates).
- [ ] `context_revision` monotonicity across a backend restart is covered by backend tests (persisted `lab_sequences`),
  not by the browser suite.

## Completed in this refactor

- Two canonical modes (`fixture`, `aws`); `AEGIS_DRY_RUN` is a fail-closed guard. Rehearsal mode, routes and UI retired
  (routes return 410; historical `scenario_rehearsals` rows kept read-only).
- Central LabController: persistent workflow reservation + short mutation lock with persisted fencing tokens,
  write-ahead operation intents, startup reconciliation, coordinated reset takeover, eligibility matrix, atomic lab
  context with monotonic revision.
- Universal 19-stage workflow for both modes with activation and containment authorization gates
  (`WAITING_* → VALIDATING_* → mutation`), revalidation before every external mutation, separate status/outcome/
  security/availability/report fields, immutable workflow-keyed reports (run_id optional).
- Operator sessions (HttpOnly cookie, CSRF, Origin/Referer, rate limit, expiry, revocation) distinct from the AWS principal.
- Hierarchical SCP (principal hierarchy) and RCP (resource-owner hierarchy) evaluation; `ListRoots` tri-state policy
  types; read-profile validation against the authorized organization.
- Durable 11-stage Lab Reset, read-only Baseline Reverify, Rollback under the same ownership contract, recovery banner.
- Evidence correctness fixes: verification windows close at the next run start; attributed events keep their run's
  exercise; recorded request IDs resolve same-second run-boundary ties.
- WAL-safe migration fix for populated legacy databases with explicit indexes.
- React: single authoritative context poller, single-flight polling, global workflow timeline, run/authorization/sign-in
  dialogs, historical view with Return to Active Run, workflow-based Reports with retry, manual step controls removed.
- Playwright suite (system Chrome) for Fixture and mocked Live AWS.
