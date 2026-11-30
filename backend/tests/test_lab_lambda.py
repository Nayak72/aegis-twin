import io
import json

from app.adapters.fixture import load_lambda_module


class _Ddb:
    def get_item(self, TableName, Key):
        return {"Item": {"customer_id": {"S": Key["customer_id"]["S"]}, "document": {"S": "customer001.json"}}}


class _S3:
    def __init__(self):
        self.keys = []

    def get_object(self, Bucket, Key):
        self.keys.append(Key)
        return {"Body": io.BytesIO(json.dumps({"ok": True}).encode())}


def test_lambda_validates_customer_id(monkeypatch):
    monkeypatch.setenv("TABLE_NAME", "t")
    monkeypatch.setenv("DOCUMENT_BUCKET", "b")
    mod = load_lambda_module()
    for bad in ["CUST011", "../etc", "CUST001; rm", None, 5, "arn:aws:s3:::other/x"]:
        assert mod.lambda_handler({"customer_id": bad}, None, dynamodb=_Ddb(), s3=_S3())["status"] == 400


def test_lambda_returns_structured_response(monkeypatch):
    monkeypatch.setenv("TABLE_NAME", "t")
    monkeypatch.setenv("DOCUMENT_BUCKET", "b")
    s3 = _S3()
    out = load_lambda_module().lambda_handler({"customer_id": "CUST001", "bucket": "evil"}, None, dynamodb=_Ddb(), s3=s3)
    assert out["success"] and out["service"] == "document-service" and out["document"] == {"ok": True}
    assert s3.keys == ["documents/customer001.json"]  # caller cannot choose bucket or path
    assert "role" not in json.dumps(out).lower()
