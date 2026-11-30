resource "aws_dynamodb_table" "customers" {
  name         = local.names.table
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "customer_id"

  attribute {
    name = "customer_id"
    type = "S"
  }
  tags = local.tags
}

# Ten synthetic customer records (no real data)
resource "aws_dynamodb_table_item" "customers" {
  for_each   = { for c in local.sample.customers : c.customer_id => c }
  table_name = aws_dynamodb_table.customers.name
  hash_key   = aws_dynamodb_table.customers.hash_key
  item = jsonencode(merge(
    { for k, v in each.value : k => { S = tostring(v) } if v != null },
    { for k, v in each.value : k => { NULL = true } if v == null }
  ))
}
