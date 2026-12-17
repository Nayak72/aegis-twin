# GCP IAM model and ownership

This document describes the model implemented in this checkout, not a certification of a deployed GCP project. Fixture mode evaluates synthetic local state. The mocked-GCP tests exercise the controller with test doubles. Neither proves a live IAM decision or a successful deployment. See [migration status](GCP_MIGRATION_STATUS.md) and [the runbook](GCP_RUNBOOK.md).

## Identity and baseline

The approved lab baseline is [baseline_permissions.json](../data/baseline_permissions.json), rendered using the configured lab names. It grants the reports service account object-viewer access to the report bucket; the protected document runtime account object-viewer access to the sensitive bucket; the document runtime and analytics accounts Firestore viewer access at project scope; and the document-caller account Cloud Run invoker access to the private Document Service. The analytics account has no scenario impersonator in the baseline.

The controller and document runtime accounts are protected from direct scenario containment. The controller orchestrates discovery, workflow mutations, reset and verification; reports, analytics and document-caller are controlled identities for the scenarios. The Cloud Run service runs as document. An invoker grant permits invoking the service; it does not itself grant direct access to the runtime service account or its data permissions.

## Evaluation and evidence

The [IAM evaluator](../backend/app/core/permissions.py) models allow bindings and role expansion, supported CEL condition expressions, deny policies, Principal Access Boundary (PAB) policies and organization constraints, along with service-account state and service-specific behavior. Applicable PAB resource eligibility is additive; an unsupported enforcement version or incomplete visibility preserves uncertainty. It returns `ALLOW`, `DENY` or `UNKNOWN`. Unsupported conditions, incomplete discovery and unreadable guardrails can make a conclusion `UNKNOWN`; they must not be interpreted as a verified allow or verified containment. A known explicit applicable deny can produce `DENY`.

Live discovery reads the configured lab resources and paginates project-level deny policies. For a confirmed standalone project whose controlled service accounts all belong to that project, it searches and paginates PAB bindings on the project principal set. Only a complete, readable, empty result confirms absence for this scope. Existing bindings, unreadable results, external controlled accounts and organization or folder ancestry remain unknown and block live mutation. The live Policy Troubleshooter call is supplementary, not a substitute for resolving those gaps; the new search has not yet been verified against genuine GCP.

Live audit evidence uses Cloud Logging and the configured Pub/Sub subscription, with a Cloud Logging fallback. The workflow requires attributable live evidence before live containment; replayed Fixture events and mocked audit records are not live proof. Only explicitly identified controller policy reads are treated as read-only; token minting is security-relevant.

## Four controlled scenarios

| Scenario | Controlled deviation or activity | Containment consideration |
| --- | --- | --- |
| Excessive Storage access | Grant reports object viewer on the sensitive bucket and read synthetic objects. | Remove the unauthorized lab binding while preserving the document runtime's required access. |
| Risky service-account impersonation | Grant reports Token Creator on analytics, mint a short-lived credential and read synthetic Firestore records. | Removing the grant prevents new impersonation but does not invalidate an already-issued token. Track its expiry and any temporary protection. |
| Unauthorized Cloud Run invocation | Grant reports invoker on the private Document Service and invoke it. | Remove the unauthorized invoker binding while preserving the legitimate caller. |
| Abnormal data collection | The legitimate document caller makes a bounded burst of invocations; setup has no IAM change. | Removing or disabling the legitimate caller can disrupt the Document Service. Review the predicted disruption and required authorization. |

## Ownership and live mutation limits

Terraform manages the stable resources and protected or administrative bindings, including controller access, report-bucket access for reports, sensitive-bucket access for the document runtime, and the document and analytics project-level Firestore viewer grants. See [storage.tf](../terraform/storage.tf), [firestore.tf](../terraform/firestore.tf), and [iam.tf](../terraform/iam.tf). The [Cloud Run configuration](../terraform/cloud_run.tf) leaves the `document-caller` invoker binding under AegisTwin control so Terraform reconciliation does not undo Scenario 4 containment. AegisTwin also manages bounded scenario deviations and restores approved managed bindings during reset. Preserve unrelated and system-managed IAM members; do not use Terraform to recreate scenario-controlled bindings during an exercise.

The live adapter uses read-modify-write and etag checks for supported IAM mutations. Multiple operations against one policy and propagation delays still require live validation. Conditional IAM binding mutations and IAM Deny policy mutations are currently rejected or unsupported by the live adapter; the evaluator's ability to model a policy does not imply it can mutate it. Do not infer a successful live action from a simulation or a mocked test.
