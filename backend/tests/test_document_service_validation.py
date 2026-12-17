"""Document-service regressions migrated from the retired Lambda implementation."""
from fastapi.testclient import TestClient

from lab.document_service.main import create_app


class Store:
    def __init__(self):
        self.customer_ids = []
        self.keys = []

    def get_customer(self, customer_id):
        self.customer_ids.append(customer_id)
        return {"customer_id": customer_id, "document": "customer001.json"}

    def get_document(self, key):
        self.keys.append(key)
        return {"ok": True}


def test_document_service_validates_customer_id():
    store = Store()
    with TestClient(create_app(store)) as client:
        for bad in ["../etc", "CUST001; rm", None, 5, "gs://other/x"]:
            assert client.post("/process", json={"customer_id": bad}).status_code in (400, 422)
    assert not store.customer_ids and not store.keys


def test_document_service_does_not_accept_caller_selected_bucket_or_path():
    store = Store()
    with TestClient(create_app(store)) as client:
        response = client.post("/process", json={"customer_id": "CUST001", "bucket": "evil", "document": "evil"})
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok" and body["service"] == "aegistwin-document-service" and body["document"] == {"ok": True}
    assert store.customer_ids == ["CUST001"] and store.keys == ["documents/customer001.json"]
