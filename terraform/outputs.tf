output "account_id" { value = var.account_id }
output "region" { value = var.region }

output "reports_user_name" { value = aws_iam_user.reports.name }
output "reports_user_arn" { value = aws_iam_user.reports.arn }
output "document_user_name" { value = aws_iam_user.document.name }
output "document_user_arn" { value = aws_iam_user.document.arn }
output "analytics_role_name" { value = aws_iam_role.analytics.name }
output "analytics_role_arn" { value = aws_iam_role.analytics.arn }
output "lambda_role_name" { value = aws_iam_role.lambda.name }
output "lambda_role_arn" { value = aws_iam_role.lambda.arn }
output "operator_user_name" { value = aws_iam_user.operator.name }

output "sensitive_bucket_name" { value = aws_s3_bucket.sensitive.id }
output "sensitive_bucket_arn" { value = aws_s3_bucket.sensitive.arn }
output "report_bucket_name" { value = aws_s3_bucket.reports.id }
output "report_bucket_arn" { value = aws_s3_bucket.reports.arn }
output "cloudtrail_bucket_name" { value = aws_s3_bucket.trail.id }

output "dynamodb_table_name" { value = aws_dynamodb_table.customers.name }
output "dynamodb_table_arn" { value = aws_dynamodb_table.customers.arn }
output "lambda_function_name" { value = aws_lambda_function.document.function_name }
output "lambda_function_arn" { value = aws_lambda_function.document.arn }

output "sqs_queue_url" { value = var.enable_monitoring ? aws_sqs_queue.events[0].id : "" }
output "sqs_queue_arn" { value = var.enable_monitoring ? aws_sqs_queue.events[0].arn : "" }
output "cloudtrail_name" { value = var.enable_monitoring ? aws_cloudtrail.lab[0].name : "" }
output "eventbridge_rules" { value = [for r in local.rules : r.name] }
