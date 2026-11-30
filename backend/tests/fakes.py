"""Test doubles: an 'aws'-mode adapter backed by fixture state that records mutating calls."""
from app.adapters.fixture import FixtureLab, ProbeResult


class RecordingAwsLikeAdapter(FixtureLab):
    mode = "aws"

    def __init__(self, settings, account="111122223333", fail_after=None):
        super().__init__(settings)
        self.mutations = []
        self.account = account
        self.fail_after = fail_after

    def caller_account(self):
        return self.account

    def allowed_account(self):
        return "111122223333"

    def apply_changes(self, ops, dry_run=True):
        if dry_run:
            return [{"op": o.op, "target": o.target, "policy_name": o.policy_name, "status": "dry_run"} for o in ops]
        results = []
        for i, op in enumerate(ops):
            if self.fail_after is not None and i >= self.fail_after:
                results.append({"op": op.op, "target": op.target, "status": "failed", "error": "AccessDenied"})
                break
            self.mutations.append(op)
            results += super().apply_changes([op])
        return results


class ScriptedProbeAdapter:
    """Probe adapter returning fixed outcomes per probe kind/principal."""

    def __init__(self, outcomes):
        self.outcomes = outcomes
        self.calls = 0

    def probe(self, spec):
        self.calls += 1
        key = spec.get("service") or spec["kind"]
        return ProbeResult(self.outcomes.get(key, "ACCESS_DENIED"), "scripted", source="test")
