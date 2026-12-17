"""Test doubles: a 'gcp'-mode adapter backed by fixture state that records mutating calls."""
from app.adapters.fixture import FixtureLab, ProbeResult


class RecordingGcpLikeAdapter(FixtureLab):
    mode = "gcp"

    def __init__(self, settings, project_id="aegistwin-gcp-test", fail_after=None):
        super().__init__(settings)
        self.mutations = []
        self.project_id = project_id
        self.fail_after = fail_after

    def caller_project(self):
        return self.project_id

    def allowed_project(self):
        return "aegistwin-gcp-test"

    def validate_operator(self):
        return {
            "status": "PASS",
            "caller_principal": f"aegistwin-controller@{self.project_id}.iam.gserviceaccount.com",
            "effective_principal": f"aegistwin-controller@{self.project_id}.iam.gserviceaccount.com",
            "project_id": self.project_id,
            "project_number": "123456789012",
            "impersonated": True,
            "detail": f"Mocked GCP controller in {self.project_id}",
        }

    def apply_changes(self, ops, dry_run=True):
        if dry_run:
            return [{"op": o.op, "target": o.target, "role": o.role, "status": "dry_run"} for o in ops]
        results = []
        for i, op in enumerate(ops):
            if self.fail_after is not None and i >= self.fail_after:
                results.append({"op": op.op, "target": op.target, "status": "failed", "error": "PermissionDenied"})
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
