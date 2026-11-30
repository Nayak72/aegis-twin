# Threat Model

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

Explicit Deny overrides Allow. Wildcards in Action/Resource are supported. The only supported Condition is `DateLessThan aws:TokenIssueTime` (AWS session revocation). Invoking Lambda never grants the caller the execution role.

**Unsupported → UNKNOWN**: other Conditions, NotAction/NotResource, cross-account trust, SCPs, permission boundaries, resource-policy grants (bucket / Lambda resource policies are discovered and warned about), session policies, ABAC.

## Known role sessions
Sessions observed in incident evidence (successful `AssumeRole` + later use of the issued credential) become additional **starting identities**. Removing permission to assume a role does not revoke them; disabling the caller's long-term key does not revoke them. They are contained only by a role-side Deny conditioned on `aws:TokenIssueTime` (or by expiry).

## Supported containment mechanisms
| Mechanism | AWS calls | Executable |
|---|---|---|
| RESTORE_APPROVED_POLICY | put/delete user/role inline policy; restore approved role trust policy | yes |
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
