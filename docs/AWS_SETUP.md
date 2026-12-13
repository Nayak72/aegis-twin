# AWS Setup (human-supervised)

> AegisTwin never asks for, stores or prints AWS secrets. Everything below is done by **you** in your own terminal. Nothing in this repository has been provisioned or tested against a real AWS account yet.

## 1. Prerequisites
- A **dedicated, empty AWS lab account** (never a production or shared account).
- AWS CLI v2 (`aws --version`) and Terraform ≥ 1.6 (`terraform -version`).
- A **budget alert** (Billing → Budgets, e.g. USD 5/month). Expected cost is small (CloudTrail data events, Lambda, on-demand DynamoDB, S3, SQS – typically well under a few dollars for a lab), but verify with the AWS pricing pages for your usage.

## 2. Named profiles (stored by the AWS CLI, not in this repo)
```bash
aws configure --profile aegistwin-provisioner     # admin-capable identity in the LAB account, used only for terraform
aws sts get-caller-identity --profile aegistwin-provisioner   # confirm the account ID
```

## 2b. Region and organization guardrails
If the account belongs to an AWS Organization, a service control policy (SCP) may restrict it to one region. Check before
planning — the IAM policy simulator reports SCP decisions and changes nothing:
```powershell
aws iam simulate-principal-policy --policy-source-arn <provisioner-user-arn> --action-names s3:CreateBucket lambda:CreateFunction cloudtrail:CreateTrail --context-entries "ContextKeyName=aws:RequestedRegion,ContextKeyValues=<region>,ContextKeyType=string" --profile aegistwin-provisioner
```
Set `region` in `terraform.tfvars` (and `AWS_REGION` in `.env`) to a region where these are `allowed`.

The trail is **multi-region** and includes global service events, so IAM changes (emitted in us-east-1) land in the
trail bucket even when the lab runs elsewhere. EventBridge only receives IAM events in us-east-1, so the backend also
**reads global events from the trail's S3 log files** (`CLOUDTRAIL_GLOBAL_REGIONS=us-east-1`, typically 5–15 minutes
behind) and runs a **configuration-drift check** each cycle that catches policy changes even without an event.

## 3. Review and provision
```bash
cd terraform
cp example.tfvars terraform.tfvars      # set account_id, unique_suffix (git-ignored)
terraform init                          # uses the committed .terraform.lock.hcl (aws 5.100.0, archive 2.8.1)
terraform fmt -check && terraform validate
terraform plan -var-file=terraform.tfvars -out=lab.tfplan
```
Review every resource in the plan (≈ 40 resources: 3 IAM users, 2 roles, inline policies, 3 buckets + objects, table + 10 items, Lambda + log group, trail, 2 rules, targets, queue + policy). **Apply only after approving the plan**: `terraform apply lab.tfplan`.

## 4. Restricted operator and controlled test credentials
Terraform creates users but **no access keys** (keeps secrets out of state). Create them yourself:
```bash
aws iam create-access-key --user-name aegistwin-lab-operator     --profile aegistwin-provisioner
aws iam create-access-key --user-name aegistwin-lab-reports-user  --profile aegistwin-provisioner
aws iam create-access-key --user-name aegistwin-lab-document-user --profile aegistwin-provisioner
aws configure --profile aegistwin-operator          # paste operator key locally
aws configure --profile aegistwin-reports-test      # paste reports-user key locally
aws configure --profile aegistwin-document-test     # paste document-user key locally
```
Put only the **access key IDs** (not secrets) of the two lab users into `.env` as `REPORTS_USER_ACCESS_KEY_ID` / `DOCUMENT_USER_ACCESS_KEY_ID` – these mark the *designated* controlled keys.

## 5. Configure AegisTwin
```bash
cd terraform && terraform output -json > ../data/runtime/tf_outputs.json && cd ..
python scripts/configure_aws.py data/runtime/tf_outputs.json --verify
```
Then in `.env`: `AEGIS_MODE=aws`, `AWS_PROFILE=aegistwin-operator`, and `AEGIS_OPERATOR_SECRET=<a secret you choose>`
(operator sign-in for every Live AWS mutation; without it mutations fail closed). `AEGIS_DRY_RUN=true` is a fail-closed
guard: workflows, containment, rollback and Lab Reset are refused until you set it to `false`.

**Organizations guardrails.** Live AWS execution is blocked unless the lab account's SCP/RCP ancestry (Root → OU(s) →
Account) is readable. A member account normally cannot read it: set `AEGIS_ORG_READ_PROFILE` to a read-only profile in
the management or a delegated-administrator account (`organizations:ListRoots`, `ListParents`, `ListPoliciesForTarget`,
`DescribePolicy`, `DescribeOrganization`, `DescribeAccount`) and optionally `AEGIS_EXPECTED_ORG_ID`. The profile's own
account need not be the lab account; it is accepted only if it can describe the lab account inside the expected
organization. Policy types are read from `ListRoots` `PolicyTypes`; a confirmed-disabled type does not block.

**Proposed operator read permissions** (`terraform/iam.tf`, not applied automatically): `cloudtrail:GetEventSelectors`,
`events:ListTargetsByRule`, `lambda:GetFunctionConfiguration`. Review `terraform plan` and apply yourself. The import also fills `EVENTBRIDGE_RULE_NAMES` (used by the monitoring-health check). The operator policy includes read-only `iam:SimulatePrincipalPolicy` (independent oracle), `cloudtrail:GetTrailStatus`, `events:DescribeRule` and `organizations:ListPoliciesForTarget/DescribePolicy` (SCPs; harmless if the account is not in an Organization).

## 6. Bring-up checklist (in order)
1. Start backend; `/api/status` shows `aws_connection: connected` and a discovery timestamp; `/api/monitoring/health` shows the trail logging and rules enabled.
   Set `AEGIS_EXPECTED_SOURCE_CIDRS=auto` (optionally plus fixed CIDRs) so your own network is learned, and run `POST /api/monitoring/guardrail-sweep` to cross-check every lab permission (and learn SCP denials) with AWS's IAM policy simulator.
2. Cloud Twin shows the baseline graph with no critical exposure for the reports user.
3. Run a harmless read with a test profile (`aws s3 cp s3://<report-bucket>/reports/report-2026-01.csv - --profile aegistwin-reports-test`) and wait a few minutes for the event to appear (monitoring source `sqs`).
4. Preview a scenario in dry-run; confirm no change happened.
5. Only then set `AEGIS_DRY_RUN=false`, restart, and run one approved scenario → detection → simulation → approved remediation → verification → rollback/reset.
6. Record measured results in `docs/EVALUATION.md` (AWS section).

## 7. Cleanup
- Normal reset: dashboard **Lab reset…** or `python scripts/reset_lab.py` (restores baseline policies, removes scenario/containment policies, re-enables designated keys after approval).
- Full teardown: delete the manually created access keys, then `terraform destroy -var-file=terraform.tfvars`.
