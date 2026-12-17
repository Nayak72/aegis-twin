# AegisTwin GCP cost planning

Fixture and mocked-GCP tests run locally and do not provision or call GCP. Live mode uses a dedicated GCP project and can incur charges. Eligibility, free allowances, regions, quotas and prices vary by service, billing account and time; review the current [Google Cloud Free Program](https://docs.cloud.google.com/free/docs/free-cloud-features) and the pricing pages for every service before provisioning. No configuration in this repository guarantees free usage.

## Controls before deployment

1. Identify the dedicated lab project and billing account, verify the configured project and region, and review the estimated charges for the staged Terraform plan. Review Cloud Run, Artifact Registry, Cloud Storage, Firestore, Cloud Logging, Pub/Sub and any build, networking or egress charges separately.
2. Configure a project-scoped billing budget with alert recipients who can act. [Alerts-only budgets](https://docs.cloud.google.com/billing/docs/how-to/budgets) notify but do not automatically stop usage or cap charges; usage and billing reports can lag. Investigate any applicable spend-cap feature separately for its service coverage and eligibility.
3. Start with the smallest practical synthetic dataset and bounded lab activity. Review service quotas, service usage and billing reports during the experiment. Quotas and budget notifications are controls, not a guarantee of zero charges.
4. Review both Terraform stages and changes to audit logging before applying. Data Access logging is enabled for selected services in `terraform/monitoring.tf`; actual log volume and retention can affect cost.

The configured Cloud Run service uses request-based billing with zero minimum and one maximum instance, but builds, image storage, requests, data access, logs and other services can still cost money. Terraform configures one-day Pub/Sub message retention; verify the costs and retention of other storage and logging resources separately.

After testing, inspect the project for continuing usage and follow the separately reviewed cleanup plan. Do not destroy resources, Terraform state, audit evidence or AWS resources as an automatic cost-control step. The setup and ownership sequence is in [GCP_SETUP.md](GCP_SETUP.md).
