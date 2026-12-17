from datetime import datetime, timedelta, timezone

import pytest

from app.adapters.gcp_events import CloudLoggingPoller


class Page:
    def __init__(self, entries, token):
        self.entries = entries
        self.next_page_token = token

    def __iter__(self):
        return iter(self.entries)


class LoggingClient:
    def __init__(self):
        self.calls = []

    def list_entries(self, **kwargs):
        self.calls.append(kwargs)
        if kwargs["page_token"] is None:
            return Page([{"insertId": "first"}], "next")
        return Page([{"insertId": "second"}], None)


def test_poller_resumes_fixed_window_after_durable_page():
    client = LoggingClient()
    old = datetime.now(timezone.utc) - timedelta(hours=1)
    state = {"last_timestamp": old.isoformat()}
    ingested = []

    def save(checkpoint):
        state.clear()
        state.update(checkpoint)

    poller = CloudLoggingPoller(logging_client=client, project_id="lab", on_records=ingested.extend,
                                monitor_state={}, load_checkpoint=lambda: dict(state), save_checkpoint=save)
    assert poller.poll_once() == 1
    assert state["page_token"] == "next"
    assert (old - timedelta(seconds=60)).isoformat() in client.calls[0]["filter_"]
    assert poller.poll_once() == 1
    assert client.calls[0]["filter_"] == client.calls[1]["filter_"]
    assert client.calls[1]["page_token"] == "next"
    assert [entry["insertId"] for entry in ingested] == ["first", "second"]
    assert "page_token" not in state and "last_timestamp" in state


def test_poller_does_not_checkpoint_failed_ingestion():
    client = LoggingClient()
    checkpoints = []

    def fail(_records):
        raise RuntimeError("database unavailable")

    poller = CloudLoggingPoller(logging_client=client, project_id="lab", on_records=fail,
                                monitor_state={}, save_checkpoint=checkpoints.append)
    with pytest.raises(RuntimeError):
        poller.poll_once()
    assert checkpoints == []
