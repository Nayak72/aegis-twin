"""Legitimate-service and authorization probes executed with controlled lab identities (AWS mode).

Every function takes Boto3 clients created from the *intended* test identity -
never operator/administrator credentials - and classifies the outcome so that a
network failure is never mistaken for successful containment.
"""
from __future__ import annotations

import json

DENIED = {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "AuthorizationError"}
INVALID_CRED = {"InvalidClientTokenId", "InvalidAccessKeyId", "UnrecognizedClientException", "SignatureDoesNotMatch",
                "InvalidToken"}
EXPIRED = {"ExpiredToken", "ExpiredTokenException", "RequestExpired"}
THROTTLED = {"Throttling", "ThrottlingException", "TooManyRequestsException", "SlowDown", "RequestLimitExceeded",
             "ProvisionedThroughputExceededException"}
MISSING = {"NoSuchKey", "NoSuchBucket", "ResourceNotFoundException", "NoSuchEntity"}


def classify_error(exc: Exception) -> tuple[str, str]:
    """Map a botocore exception to a probe outcome."""
    from botocore.exceptions import (ClientError, ConnectTimeoutError, EndpointConnectionError, NoCredentialsError,
                                     ProfileNotFound, ReadTimeoutError)

    if isinstance(exc, ClientError):
        code = exc.response.get("Error", {}).get("Code", "")
        if code in DENIED:
            # keep AWS's explanation (which policy type denied: identity, SCP, resource, boundary...)
            message = exc.response.get("Error", {}).get("Message", "")
            return "ACCESS_DENIED", f"{code}: {message[:300]}" if message else code
        if code in INVALID_CRED:
            return "INVALID_CREDENTIAL", code
        if code in EXPIRED:
            return "SESSION_EXPIRED", code
        if code in THROTTLED:
            return "THROTTLED", code
        if code in MISSING:
            return "MISSING_RESOURCE", code
        return "UNEXPECTED_ERROR", code or "ClientError"
    if isinstance(exc, (EndpointConnectionError, ConnectTimeoutError, ReadTimeoutError)):
        return "NETWORK_ERROR", type(exc).__name__
    if isinstance(exc, (NoCredentialsError, ProfileNotFound)):
        return "NO_TEST_CREDENTIALS", type(exc).__name__
    return "UNEXPECTED_ERROR", type(exc).__name__


def s3_get(s3, bucket: str, key: str) -> dict:
    try:
        result = s3.get_object(Bucket=bucket, Key=key)
        body = result["Body"].read()
        return {"outcome": "ALLOWED", "detail": f"GetObject {key} succeeded", "response": {"bytes": len(body)},
                "request_id": result.get("ResponseMetadata", {}).get("RequestId")}
    except Exception as exc:  # noqa: BLE001 - classified below
        outcome, detail = classify_error(exc)
        return {"outcome": outcome, "detail": detail}


def dynamodb_get(dynamodb, table: str, customer_id: str = "CUST001") -> dict:
    try:
        result = dynamodb.get_item(TableName=table, Key={"customer_id": {"S": customer_id}})
        return {"outcome": "ALLOWED", "detail": "GetItem succeeded", "response": {"found": bool(result.get("Item"))},
                "request_id": result.get("ResponseMetadata", {}).get("RequestId")}
    except Exception as exc:  # noqa: BLE001
        outcome, detail = classify_error(exc)
        return {"outcome": outcome, "detail": detail}


def assume_role(sts, role_arn: str) -> dict:
    try:
        sts.assume_role(RoleArn=role_arn, RoleSessionName="aegistwin-verification", DurationSeconds=900)
        return {"outcome": "ALLOWED", "detail": "AssumeRole succeeded (credentials discarded)"}
    except Exception as exc:  # noqa: BLE001
        outcome, detail = classify_error(exc)
        return {"outcome": outcome, "detail": detail}


def invoke_document_service(lambda_client, function_name: str, customer_id: str = "CUST001") -> dict:
    try:
        resp = lambda_client.invoke(FunctionName=function_name, InvocationType="RequestResponse",
                                    Payload=json.dumps({"customer_id": customer_id}).encode())
    except Exception as exc:  # noqa: BLE001
        outcome, detail = classify_error(exc)
        return {"outcome": outcome, "detail": detail}
    if resp.get("FunctionError"):
        return {"outcome": "FUNCTION_ERROR", "detail": f"FunctionError: {resp['FunctionError']}"}
    try:
        payload = json.loads(resp["Payload"].read())
    except (ValueError, KeyError):
        return {"outcome": "FUNCTION_ERROR", "detail": "unparseable Lambda response"}
    if not payload.get("success") or payload.get("customer_id") != customer_id:
        return {"outcome": "FUNCTION_ERROR", "detail": f"invalid response: {payload.get('error')}"}
    return {"outcome": "ALLOWED", "detail": "Invoke succeeded and returned the expected structured response",
            "response": {"success": True, "customer_id": customer_id, "has_record": bool(payload.get("customer_record")),
                         "has_document": payload.get("document") is not None},
            "request_id": resp.get("ResponseMetadata", {}).get("RequestId")}
