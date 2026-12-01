locals {
  p    = var.resource_prefix
  tags = { aegistwin = "lab" }

  names = {
    reports_user     = "${local.p}-reports-user"
    document_user    = "${local.p}-document-user"
    analytics_role   = "${local.p}-analytics-role"
    lambda_role      = "${local.p}-lambda-role"
    sensitive_bucket = "${local.p}-sensitive-data-${var.unique_suffix}"
    report_bucket    = "${local.p}-report-assets-${var.unique_suffix}"
    trail_bucket     = "${local.p}-cloudtrail-logs-${var.unique_suffix}"
    table            = "${local.p}-customers"
    function         = "${local.p}-document-service"
    trail            = "${local.p}-trail"
    queue            = "${local.p}-security-events"
  }

  # Policy templates shared with the backend (data/baseline_permissions.json) - rendered here so the
  # Terraform baseline and the AegisTwin approved baseline are the SAME documents.
  baseline     = jsondecode(file("${path.module}/../data/baseline_permissions.json"))

  sample = jsondecode(file("${path.module}/../lab/sample_data.json"))
}

# Render a template by replacing each placeholder in its JSON text.
locals {
  render = {
    for ident, cfg in local.baseline.identities : ident => {
      for pname, doc in cfg.inline_policies : pname => replace(replace(replace(replace(replace(replace(replace(replace(replace(replace(
        jsonencode(doc),
        "$${account}", var.account_id), "$${region}", var.region), "$${reports_user}", local.names.reports_user),
        "$${document_user}", local.names.document_user), "$${analytics_role}", local.names.analytics_role),
        "$${lambda_role}", local.names.lambda_role), "$${sensitive_bucket}", local.names.sensitive_bucket),
        "$${report_bucket}", local.names.report_bucket), "$${table}", local.names.table), "$${function}", local.names.function)
    }
  }
  render_resource = {
    for logical, doc in local.baseline.resource_policies : logical => replace(replace(jsonencode(doc),
    "$${sensitive_bucket}", local.names.sensitive_bucket), "$${report_bucket}", local.names.report_bucket)
  }
  trust_analytics = replace(jsonencode(local.baseline.identities["lab-analytics-role"].trust_policy), "$${account}", var.account_id)
  trust_lambda    = jsonencode(local.baseline.identities["lab-lambda-role"].trust_policy)
}
