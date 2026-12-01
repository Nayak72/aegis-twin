# ---- Application buckets (private, encrypted, synthetic data only)
resource "aws_s3_bucket" "sensitive" {
  bucket        = local.names.sensitive_bucket
  force_destroy = true
  tags          = local.tags
}

resource "aws_s3_bucket" "reports" {
  bucket        = local.names.report_bucket
  force_destroy = true
  tags          = local.tags
}

resource "aws_s3_bucket" "trail" {
  bucket        = local.names.trail_bucket
  force_destroy = true
  tags          = local.tags
}

locals {
  app_buckets = { sensitive = aws_s3_bucket.sensitive.id, reports = aws_s3_bucket.reports.id, trail = aws_s3_bucket.trail.id }
}

resource "aws_s3_bucket_public_access_block" "all" {
  for_each                = local.app_buckets
  bucket                  = each.value
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "all" {
  for_each = local.app_buckets
  bucket   = each.value
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_object" "documents" {
  for_each     = local.sample.sensitive_documents
  bucket       = aws_s3_bucket.sensitive.id
  key          = each.key
  content      = jsonencode(each.value)
  content_type = "application/json"
  tags         = local.tags
}

resource "aws_s3_object" "reports" {
  for_each     = local.sample.report_files
  bucket       = aws_s3_bucket.reports.id
  key          = each.key
  content      = each.value
  content_type = "text/csv"
  tags         = local.tags
}

# CloudTrail log delivery policy (protected monitoring bucket - never a remediation target)
data "aws_iam_policy_document" "trail_bucket" {
  statement {
    sid       = "AWSCloudTrailAclCheck"
    actions   = ["s3:GetBucketAcl"]
    resources = [aws_s3_bucket.trail.arn]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = ["arn:aws:cloudtrail:${var.region}:${var.account_id}:trail/${local.names.trail}"]
    }
  }
  statement {
    sid       = "AWSCloudTrailWrite"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.trail.arn}/AWSLogs/${var.account_id}/*"]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "s3:x-amz-acl"
      values   = ["bucket-owner-full-control"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = ["arn:aws:cloudtrail:${var.region}:${var.account_id}:trail/${local.names.trail}"]
    }
  }
}

resource "aws_s3_bucket_policy" "trail" {
  bucket = aws_s3_bucket.trail.id
  policy = data.aws_iam_policy_document.trail_bucket.json
}

# Deny any non-TLS access to the application buckets. Same template as data/baseline_permissions.json
# (resource_policies), modelled by the AegisTwin evaluator through the aws:SecureTransport condition.
resource "aws_s3_bucket_policy" "sensitive" {
  bucket     = aws_s3_bucket.sensitive.id
  policy     = local.render_resource["aegis-sensitive-data"]
  depends_on = [aws_s3_bucket_public_access_block.all]
}

resource "aws_s3_bucket_policy" "reports" {
  bucket     = aws_s3_bucket.reports.id
  policy     = local.render_resource["aegis-report-assets"]
  depends_on = [aws_s3_bucket_public_access_block.all]
}
