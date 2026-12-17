# GCP laboratory safety

AegisTwin is intended for a dedicated lab project and synthetic data. Fixture mode operates on local simulated state; Live GCP mode can make real changes and must be configured and reviewed according to [GCP setup](GCP_SETUP.md). Current validation and known gaps are recorded in [migration status](GCP_MIGRATION_STATUS.md). The AWS-era safety guide is preserved in [the archive](archive/aws/SAFETY.md).

## Controls in the implementation

- Live mutations require an authenticated application operator session, separate from the GCP execution identity. Scenario and containment authorizations bind the approved scope and are revalidated before mutation. `AEGIS_DRY_RUN=true` blocks live mutation.
- Discovery and safety checks verify the configured project and execution identity and check derived operations against controlled laboratory resources, service accounts and approved bindings. The controller and document runtime service accounts are protected. Scenario-controlled roles and targets are bounded by the configured lab model.
- Unknown or incomplete discovery, IAM conditions or inherited guardrails are represented as uncertainty; they must not be reported as a verified allow or verified containment. The live adapter currently rejects conditional binding mutation and does not implement IAM Deny policy mutation.
- The controller records reservations, mutation locks and operation intents. Uncertain interrupted changes require recovery instead of blind automatic retries. Reset and rollback are coordinated with workflow ownership and keep historical run evidence.
- Live containment depends on attributed live evidence and independent verification. Model predictions, fixture probes and mocked outcomes must not be presented as live verification. A failed or unavailable legitimate-service probe is not reported as a verified baseline.
- Removing an impersonation binding does not revoke an already minted short-lived credential. Scenario transitions and reset preserve temporary protection while known credentials remain active; the original token is not stored in the database or replaced to manufacture a verification result.
- Secrets and credentials are redacted from normalized evidence. GCP service account impersonation and Application Default Credentials avoid shipping long-lived service-account keys with the lab.

These are implementation controls, not proof of real-cloud behavior. The staged Terraform plans, live identity and permissions, event delivery, policy propagation and recovery behavior still require authorized validation in the target project.
