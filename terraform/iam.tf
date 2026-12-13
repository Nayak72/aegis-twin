# ---- Lab application identities (least-privilege baseline). No access keys are created here:
# controlled test keys are created manually by the operator so no secret lands in Terraform state.

resource "aws_iam_user" "reports" {
  name = local.names.reports_user
  tags = local.tags
}

resource "aws_iam_user" "document" {
  name = local.names.document_user
  tags = local.tags
}

resource "aws_iam_user_policy" "reports_read" {
  name   = "aegistwin-reports-read"
  user   = aws_iam_user.reports.name
  policy = local.render["lab-reports-user"]["aegistwin-reports-read"]
}

resource "aws_iam_user_policy" "document_invoke" {
  name   = "aegistwin-document-invoke"
  user   = aws_iam_user.document.name
  policy = local.render["lab-document-user"]["aegistwin-document-invoke"]
}

resource "aws_iam_role" "analytics" {
  name               = local.names.analytics_role
  assume_role_policy = local.trust_analytics
  tags               = local.tags
}

resource "aws_iam_role_policy" "analytics_read" {
  name   = "aegistwin-analytics-read"
  role   = aws_iam_role.analytics.id
  policy = local.render["lab-analytics-role"]["aegistwin-analytics-read"]
}

resource "aws_iam_role" "lambda" {
  name               = local.names.lambda_role
  assume_role_policy = local.trust_lambda
  tags               = local.tags
}

resource "aws_iam_role_policy" "lambda_data" {
  name   = "aegistwin-lambda-data"
  role   = aws_iam_role.lambda.id
  policy = local.render["lab-lambda-role"]["aegistwin-lambda-data"]
}

# ---- Restricted AegisTwin operator (used by the backend). Can only read the lab and change inline
# policies / designated key status on the three remediable lab identities.
resource "aws_iam_user" "operator" {
  name = var.operator_user_name
  tags = local.tags
}

data "aws_iam_policy_document" "operator" {
  statement {
    sid       = "Identity"
    actions   = ["sts:GetCallerIdentity"]
    resources = ["*"]
  }
  statement {
    sid = "DiscoverLabIdentities"
    actions = ["iam:GetUser", "iam:ListUserTags", "iam:ListUserPolicies", "iam:GetUserPolicy", "iam:ListAttachedUserPolicies",
      "iam:ListAccessKeys", "iam:GetRole", "iam:ListRolePolicies", "iam:GetRolePolicy", "iam:ListAttachedRolePolicies",
    "iam:GetPolicy", "iam:GetPolicyVersion"]
    resources = [aws_iam_user.reports.arn, aws_iam_user.document.arn, aws_iam_role.analytics.arn, aws_iam_role.lambda.arn,
    "arn:aws:iam::${var.account_id}:policy/*"]
  }
  statement {
    sid       = "RemediateLabIdentitiesOnly"
    actions   = ["iam:PutUserPolicy", "iam:DeleteUserPolicy", "iam:UpdateAccessKey"]
    resources = [aws_iam_user.reports.arn, aws_iam_user.document.arn]
  }
  statement {
    sid       = "RemediateAnalyticsRoleOnly"
    actions   = ["iam:PutRolePolicy", "iam:DeleteRolePolicy", "iam:UpdateAssumeRolePolicy"]
    resources = [aws_iam_role.analytics.arn]
  }
  statement {
    sid       = "DiscoverLabResources"
    actions   = ["s3:GetBucketTagging", "s3:GetBucketPolicy", "s3:ListBucket"]
    resources = [aws_s3_bucket.sensitive.arn, aws_s3_bucket.reports.arn, aws_s3_bucket.trail.arn]
  }
  statement {
    sid       = "ReadTrailLogFiles" # global (IAM) events are read from the trail's log files
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.trail.arn}/AWSLogs/${var.account_id}/CloudTrail/*"]
  }
  statement {
    sid       = "RestoreAppBucketPoliciesOnly" # never the CloudTrail bucket
    actions   = ["s3:PutBucketPolicy"]
    resources = [aws_s3_bucket.sensitive.arn, aws_s3_bucket.reports.arn]
  }
  statement {
    sid = "OracleAndMonitoringHealth"
    actions = [
      "iam:SimulatePrincipalPolicy",
      "cloudtrail:GetTrailStatus",
      "cloudtrail:DescribeTrails",
      "cloudtrail:GetEventSelectors",
      "events:DescribeRule",
      "events:ListTargetsByRule",
    ]
    resources = ["*"]
  }
  statement {
    sid = "ReadAccountGuardrails"
    actions = [
      "organizations:DescribeOrganization",
      "organizations:ListRoots",
      "organizations:ListParents",
      "organizations:ListPoliciesForTarget",
      "organizations:DescribePolicy",
    ]
    resources = ["*"]
  }
  statement {
    sid = "DiscoverTableAndFunction"
    actions = [
      "dynamodb:DescribeTable",
      "dynamodb:ListTagsOfResource",
      "lambda:GetFunction",
      "lambda:GetFunctionConfiguration",
      "lambda:GetPolicy",
    ]
    resources = [aws_dynamodb_table.customers.arn, aws_lambda_function.document.arn]
  }

  # NOTE: Reading organization-wide SCP/RCP hierarchy (`ListRoots`, `ListParents`,
  # `ListPoliciesForTarget` on OUs/Root) from a member lab account may still be denied
  # unless the organization management account delegates read permissions (or configures a
  # dedicated cross-account read-only role referenced via AEGIS_ORG_READ_PROFILE).
  # Never modify organization policies or apply Terraform automatically without review.
  dynamic "statement" {
    for_each = var.enable_monitoring ? [1] : []
    content {
      sid       = "ConsumeSecurityEvents"
      actions   = ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"]
      resources = [aws_sqs_queue.events[0].arn]
    }
  }
}

# Customer-managed policy: the operator statements exceed the 2,048-character limit for inline user policies.
resource "aws_iam_policy" "operator" {
  name        = "aegistwin-operator"
  description = "AegisTwin backend: read the lab, remediate allowlisted lab identities/bucket policies, consume events"
  policy      = data.aws_iam_policy_document.operator.json
  tags        = local.tags
}

resource "aws_iam_user_policy_attachment" "operator" {
  user       = aws_iam_user.operator.name
  policy_arn = aws_iam_policy.operator.arn
}
