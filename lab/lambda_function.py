"""AegisTwin lab Document Service Lambda.

Accepts ONLY a predefined customer identifier (CUST001-CUST010), reads the
synthetic DynamoDB record and its synthetic S3 document, and returns a small
structured response. It never accepts bucket names, table names, object paths
or commands from the caller, and never returns credentials or role details.
"""
import json
import os
import re

CUSTOMER_ID_PATTERN = re.compile(r"^CUST0(0[1-9]|10)$")
SERVICE_NAME = "document-service"

_clients = {}


def _client(name):
    if name not in _clients:
        import boto3  # available in the Lambda runtime

        _clients[name] = boto3.client(name)
    return _clients[name]


def _error(status, message):
    return {"success": False, "status": status, "error": message, "service": SERVICE_NAME}


def lambda_handler(event, context, dynamodb=None, s3=None):
    table_name = os.environ.get("TABLE_NAME")
    bucket_name = os.environ.get("DOCUMENT_BUCKET")
    if not table_name or not bucket_name:
        return _error(500, "service not configured")

    customer_id = event.get("customer_id") if isinstance(event, dict) else None
    if not isinstance(customer_id, str) or not CUSTOMER_ID_PATTERN.match(customer_id):
        return _error(400, "invalid customer_id")

    dynamodb = dynamodb or _client("dynamodb")
    s3 = s3 or _client("s3")

    item = dynamodb.get_item(TableName=table_name, Key={"customer_id": {"S": customer_id}}).get("Item")
    if not item:
        return _error(404, "customer not found")
    record = {k: list(v.values())[0] for k, v in item.items()}

    document = None
    doc_name = record.get("document")
    if isinstance(doc_name, str) and re.match(r"^customer0(0[1-9]|10)\.json$", doc_name):
        body = s3.get_object(Bucket=bucket_name, Key=f"documents/{doc_name}")["Body"].read()
        document = json.loads(body)

    return {
        "success": True,
        "customer_id": customer_id,
        "customer_record": record,
        "document": document,
        "service": SERVICE_NAME,
    }
