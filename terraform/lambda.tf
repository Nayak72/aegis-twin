data "archive_file" "lambda" {
  type        = "zip"
  source_file = "${path.module}/../lab/lambda_function.py"
  output_path = "${path.module}/build/document_service.zip"
}

resource "aws_cloudwatch_log_group" "lambda" {
  name              = "/aws/lambda/${local.names.function}"
  retention_in_days = var.log_retention_days
  tags              = local.tags
}

resource "aws_lambda_function" "document" {
  function_name    = local.names.function
  role             = aws_iam_role.lambda.arn
  handler          = "lambda_function.lambda_handler"
  runtime          = "python3.12"
  filename         = data.archive_file.lambda.output_path
  source_code_hash = data.archive_file.lambda.output_base64sha256
  timeout          = 10
  memory_size      = 128

  environment {
    variables = {
      TABLE_NAME      = aws_dynamodb_table.customers.name
      DOCUMENT_BUCKET = aws_s3_bucket.sensitive.id
    }
  }
  depends_on = [aws_cloudwatch_log_group.lambda, aws_iam_role_policy.lambda_data]
  tags       = local.tags
}
