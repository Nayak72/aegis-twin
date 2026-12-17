# Threat Model

> Historical AWS-era material: This document describes the retired AWS implementation and may not apply to GCP. See [GCP architecture](ARCHITECTURE.md), [GCP setup](GCP_SETUP.md), and [migration status](GCP_MIGRATION_STATUS.md).

## Scope
- **One isolated, dedicated AWS lab account** in one region (default `us-east-1`). Nothing outside the Terraform-defined allowlist is discovered, analysed or changed.
- **Authorized controlled identities**: `lab-reports-user`, `lab-document-user` (each with one *designated* controlled access key created manually by the operator), `lab-analytics-role`, `lab-lambda-role` (protected). The backend uses a restricted operator identity; Terraform uses a separate provisioning profile.
- **Dummy data only**: 5 synthetic documents, 5 synthetic report files, 10 synthetic customer records (`lab/sample_data.json`).

## Adversary assumption
A lab identity's credentials are treated as *potentially* compromised. AegisTwin never proves theft; it reports suspicious behaviour, potential reach and containment options.

## Supported permission relationships
| Relationship | Modelled as |
|---|---|
| Identity policy allows `s3:GetObject` on designated objects | `CAN_READ` → bucket |
| Allows `dynamodb:GetItem/Query/Scan` on the table | `CAN_READ` → table |
| Allows `lambda:InvokeFunction` | `CAN_INVOKE` → function |
| Allows `sts:AssumeRole` **and** role trust permits the caller (or same-account root) | `CAN_ASSUME` → role |
| Lambda implementation returns data its execution role can read | `EXPOSES_DATA` → bucket/table |
| Lambda / service uses an identity | `RUNS_AS` (not attacker-traversable) |
| Legitimate dependency | `REQUIRES` (not attacker-traversable) |

Explicit Deny in any SCP, identity policy, permission boundary, session policy or resource policy overrides Allow. SCPs (if present) must allow. Access is then allowed by an identity-policy Allow that the boundary and (for sessions) the session policy also allow, **or** by a resource-policy grant: grants naming a user ARN or a session ARN are not limited by boundaries/session policies, grants naming a role ARN are limited for that role's sessions. Conditions: String/Arn/Bool/Null/Date operators (with IfExists and AWS missing-key semantics) on `aws:PrincipalArn/Account/Type`, `aws:PrincipalTag/*`, `aws:ResourceTag/*`, `aws:ResourceAccount`, `aws:RequestedRegion`, `aws:username`, `aws:userid`, `aws:SecureTransport`, `aws:TokenIssueTime`. Invoking Lambda never grants the caller the execution role.

**Unsupported → UNKNOWN**: attacker-controlled or request-specific condition keys (source IP, MFA, request tags, VPC, service-specific keys), set operators, NotAction/NotResource/NotPrincipal, cross-account trust; policy variables do not resolve (no match). KMS key policies and S3 ACLs are out of scope.

## Known role sessions
Sessions observed in incident evidence (successful `AssumeRole` + later use of the issued credential) become additional **starting identities**. Because sessions issued outside the evidence window cannot be seen, the simulator also offers *precautionary* revocation for every role the identity can assume and warns on strategies that would leave such sessions alive. Removing permission to assume a role does not revoke them; disabling the caller's long-term key does not revoke them. They are contained only by a role-side Deny conditioned on `aws:TokenIssueTime` (or by expiry).

## Supported containment mechanisms
| Mechanism | AWS calls | Executable |
|---|---|---|
| RESTORE_APPROVED_POLICY | put/delete user/role inline policy; restore approved role trust policy; restore approved application bucket policy (`s3:PutBucketPolicy`, never the CloudTrail bucket) | yes |
| DISABLE_LAB_ACCESS_KEY (designated key only) | `iam:UpdateAccessKey` Inactive | yes |
| APPLY_TARGETED_DENY (incl. revoke older sessions) | put inline Deny policy `aegistwin-containment-*` | yes |
| Combined plan | sequence of the above | yes |
| STOP_APPLICATION_CLIENTS | – | **simulation only** |

## Controlled scenarios
| # | ID | Deviation | Critical target |
|---|---|---|---|
| 1 | excessive_s3_access | reports user granted read on sensitive bucket | S3 sensitive data |
| 2 | risky_role_assumption | reports user granted AssumeRole on analytics role; session used | DynamoDB |
| 3 | unauthorized_lambda_permission | reports user granted Invoke on Document Service | S3 + DynamoDB via Lambda |
| 4 | abnormal_data_collection | none – legitimate path used abnormally | S3 + DynamoDB via Lambda |

## Model limitations
See [LIMITATIONS.md](LIMITATIONS.md).
