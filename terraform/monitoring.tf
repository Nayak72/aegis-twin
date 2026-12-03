# ---- CloudTrail with narrowly scoped data events -> EventBridge (default bus) -> SQS
resource "aws_cloudtrail" "lab" {
  count          = var.enable_monitoring ? 1 : 0
  name           = local.names.trail
  s3_bucket_name = aws_s3_bucket.trail.id
  # Multi-region so global IAM events (emitted in us-east-1) are written to this trail's bucket even when the lab runs
  # in another region. The backend reads them from S3 because EventBridge only receives IAM events in us-east-1.
  is_multi_region_trail         = true
  include_global_service_events = true
  enable_log_file_validation    = true

  advanced_event_selector {
    name = "Management events"
    field_selector {
      field  = "eventCategory"
      equals = ["Management"]
    }
  }
  advanced_event_selector {
    name = "Lab S3 object reads"
    field_selector {
      field  = "eventCategory"
      equals = ["Data"]
    }
    field_selector {
      field  = "resources.type"
      equals = ["AWS::S3::Object"]
    }
    field_selector {
      field       = "resources.ARN"
      starts_with = ["${aws_s3_bucket.sensitive.arn}/", "${aws_s3_bucket.reports.arn}/"]
    }
  }
  advanced_event_selector {
    name = "Lab DynamoDB table"
    field_selector {
      field  = "eventCategory"
      equals = ["Data"]
    }
    field_selector {
      field  = "resources.type"
      equals = ["AWS::DynamoDB::Table"]
    }
    field_selector {
      field  = "resources.ARN"
      equals = [aws_dynamodb_table.customers.arn]
    }
  }
  advanced_event_selector {
    name = "Lab Lambda function"
    field_selector {
      field  = "eventCategory"
      equals = ["Data"]
    }
    field_selector {
      field  = "resources.type"
      equals = ["AWS::Lambda::Function"]
    }
    field_selector {
      field  = "resources.ARN"
      equals = [aws_lambda_function.document.arn]
    }
  }
  depends_on = [aws_s3_bucket_policy.trail]
  tags       = local.tags
}

resource "aws_sqs_queue" "events" {
  count                      = var.enable_monitoring ? 1 : 0
  name                       = local.names.queue
  message_retention_seconds  = 86400
  visibility_timeout_seconds = 60
  receive_wait_time_seconds  = 20
  sqs_managed_sse_enabled    = true
  tags                       = local.tags
}

# Rule 1: IAM and STS security events (management events; read-only ones such as AssumeRole need the
# ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS state).
resource "aws_cloudwatch_event_rule" "iam_sts" {
  count       = var.enable_monitoring ? 1 : 0
  name        = "${local.p}-iam-sts-events"
  description = "AegisTwin: IAM policy/key changes and STS role assumption for lab identities"
  state       = "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS"
  event_pattern = jsonencode({
    source        = ["aws.iam", "aws.sts"]
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail = {
      eventName = ["PutUserPolicy", "DeleteUserPolicy", "PutRolePolicy", "DeleteRolePolicy", "UpdateAssumeRolePolicy", "UpdateAccessKey", "AssumeRole", "GetCallerIdentity"]
    }
  })
  tags = local.tags
}

# Rule 2: application data access (S3 / DynamoDB / Lambda data events)
resource "aws_cloudwatch_event_rule" "data_access" {
  count       = var.enable_monitoring ? 1 : 0
  name        = "${local.p}-data-access-events"
  description = "AegisTwin: data events on the lab buckets, table and function"
  event_pattern = jsonencode({
    source        = ["aws.s3", "aws.dynamodb", "aws.lambda"]
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail = {
      eventName = ["GetObject", "ListObjects", "ListObjectsV2", "GetItem", "Query", "Scan", "Invoke", "PutBucketPolicy", "DeleteBucketPolicy"]
    }
  })
  tags = local.tags
}

locals {
  rules = var.enable_monitoring ? {
    iam_sts     = aws_cloudwatch_event_rule.iam_sts[0]
    data_access = aws_cloudwatch_event_rule.data_access[0]
  } : {}
}

resource "aws_cloudwatch_event_target" "sqs" {
  for_each = local.rules
  rule     = each.value.name
  arn      = aws_sqs_queue.events[0].arn
}

data "aws_iam_policy_document" "queue" {
  count = var.enable_monitoring ? 1 : 0
  statement {
    sid       = "OnlyAegisTwinRules"
    actions   = ["sqs:SendMessage"]
    resources = [aws_sqs_queue.events[0].arn]
    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }
    condition {
      test     = "ArnEquals"
      variable = "aws:SourceArn"
      values   = [for r in local.rules : r.arn]
    }
  }
}

resource "aws_sqs_queue_policy" "events" {
  count     = var.enable_monitoring ? 1 : 0
  queue_url = aws_sqs_queue.events[0].id
  policy    = data.aws_iam_policy_document.queue[0].json
}
