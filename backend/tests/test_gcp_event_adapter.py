"""Pub/Sub ingestion contract with no credentials or network access."""
import json
from types import SimpleNamespace

import pytest

from app.adapters.gcp_events import PubSubEventConsumer


class Subscriber:
    def __init__(self, records):
        self.records = records
        self.acknowledged = []

    def pull(self, **kwargs):
        return SimpleNamespace(received_messages=[
            SimpleNamespace(ack_id=f"ack-{i}", message=SimpleNamespace(message_id=f"message-{i}", data=data))
            for i, data in enumerate(self.records)
        ])

    def acknowledge(self, request, **kwargs):
        self.acknowledged.extend(request["ack_ids"])


def _consumer(subscriber, ingest, failures):
    return PubSubEventConsumer(subscriber_client=subscriber, subscription_path="projects/lab/subscriptions/audit",
                               project_id="lab", on_records=ingest, on_failure=lambda msg, reason: failures.append((msg, reason)),
                               monitor_state={})


def test_pubsub_acknowledges_only_after_durable_ingestion():
    record = {"logName": "projects/lab/logs/audit", "insertId": "first"}
    subscriber = Subscriber([json.dumps(record).encode()])
    def ingest(records):
        assert not subscriber.acknowledged
        assert records == [record]
    assert _consumer(subscriber, ingest, []).poll_once() == 1
    assert subscriber.acknowledged == ["ack-0"]


def test_pubsub_does_not_ack_when_ingestion_fails():
    subscriber = Subscriber([b'{"logName":"projects/lab/logs/audit"}'])
    def fail(_records):
        raise RuntimeError("database unavailable")
    with pytest.raises(RuntimeError):
        _consumer(subscriber, fail, []).poll_once()
    assert not subscriber.acknowledged


def test_pubsub_rejects_malformed_and_cross_project_messages():
    subscriber = Subscriber([b'invalid-json', b'{"logName":"projects/other/logs/audit"}'])
    failures = []
    assert _consumer(subscriber, lambda records: pytest.fail("unexpected ingestion"), failures).poll_once() == 2
    assert subscriber.acknowledged == ["ack-0", "ack-1"]
    assert failures[0][1].startswith("malformed:")
    assert failures[1][1] == "cross_project_ignored:other"
