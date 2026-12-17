# Historical AWS lab decommission checklist

The GCP migration and its offline tests do not delete AWS resources. Treat AWS decommissioning as a separate, explicitly authorized activity, after identifying the exact account, region, resources, dependencies, owners and retention requirements. Preserve the historical AWS Terraform state, configuration, backups and evidence until the responsible owner approves their retention or disposal. Archived historical documentation is under [archive/aws](archive/aws/).

1. Inventory the original AWS account and region, Terraform backend and state, resources, IAM identities, monitoring and log delivery, data stores, secrets and any other applications that depend on them. Verify ownership and take an approved backup of state and required evidence.
2. Confirm the GCP lab meets the intended acceptance criteria and that any historical data or evidence that must be retained is available. Record unresolved gaps and obtain the owner's approval for the exact AWS resources and state to be changed.
3. Prepare a resource-specific decommission plan, including cost, data retention, recovery and rollback implications. Review the AWS Terraform plan against the historical AWS state; do not point GCP Terraform at that state. Resolve shared resources or unexpected changes before proceeding.
4. Only after approval, carry out the reviewed changes in the correct AWS account and region. Do not disable logging, revoke credentials, delete resources, remove state or destroy infrastructure merely because the GCP tests passed.
5. Independently verify the approved scope, remaining dependencies, retained evidence and billing after the work. Record the outcome and any resources deliberately retained.

No AWS resource has been decommissioned by this checklist.
