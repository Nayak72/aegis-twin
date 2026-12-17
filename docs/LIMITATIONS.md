# Current GCP limitations

The migration remains subject to the results and open items in [migration status](GCP_MIGRATION_STATUS.md). The historical AWS limitations document is preserved in [the archive](archive/aws/LIMITATIONS.md).

- **Real-cloud validation is outstanding.** Fixture and mocked-GCP tests do not establish the behavior of a provisioned project. Live IAM etags across multiple operations, audit delivery, propagation, service probes, reset and temporary-credential expiry require confirmation in the target environment.
- **Live principal-boundary discovery is incomplete.** Project ancestry cannot prove that a principal has no PAB bindings. Live discovery therefore reports partial guardrail visibility and blocks live mutations until applicable boundary bindings can be resolved; do not interpret an empty list as absent policies.
- **Authorization modeling is bounded.** The evaluator supports a defined subset of IAM conditions, permissions and guardrail semantics. Missing ancestry, unreadable policies or unsupported conditions can yield `UNKNOWN`; absence of evidence is not evidence of permission or denial.
- **Some live IAM operations are unsupported.** The current GCP adapter rejects conditional IAM binding mutation and reports IAM Deny policy mutation as unsupported. Existing deny policies can be modeled where discovered; this is not a claim that AegisTwin can create or modify them live.
- **Temporary tokens are not durable.** A known credential can remain usable after its issuing binding is removed. If the original in-memory token is unavailable after restart, an independent residual-token probe may be unavailable; the system must not mint a substitute and call it the same verification.
- **Workflow execution is stateful.** Concurrent workflows and interrupted mutations require the controller's reservation, locking and recovery handling. A protected or unverified baseline can require operator review before another exercise.
- **Evaluation data is synthetic.** Local detection and performance results apply to the fixture dataset and mocked flows, not to real-world accuracy or production workloads.
- **Provisioning is separate from testing.** Live use requires a dedicated project, project number, appropriate billing and APIs, keyless authentication, separate Terraform state and reviewed staged plans. See [GCP setup](GCP_SETUP.md).
