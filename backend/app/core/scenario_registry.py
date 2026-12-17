"""Scenario registry: the four canonical Firebase Spark scenarios, loaded and validated once."""
from __future__ import annotations

import json
from pathlib import Path

CANONICAL_IDS = (
    "excessive_firestore_access",
    "risky_privileged_session",
    "unauthorized_document_invocation",
    "abnormal_data_collection",
)

LEGACY_SCENARIO_ID_MAP = {
    "excessive_s3_access": "excessive_firestore_access",
    "excessive_storage_access": "excessive_firestore_access",
    "excessive_firestore_permissions": "excessive_firestore_access",
    "risky_role_assumption": "risky_privileged_session",
    "risky_service_account_impersonation": "risky_privileged_session",
    "privilege_escalation_residual_session": "risky_privileged_session",
    "unauthorized_lambda_permission": "unauthorized_document_invocation",
    "unauthorized_cloud_run_invocation": "unauthorized_document_invocation",
    "unauthorized_document_service_invocation": "unauthorized_document_invocation",
    "abnormal_data_collection": "abnormal_data_collection",
}

REQUIRED_FIELDS = (
    "id",
    "number",
    "title",
    "description",
    "affected_identity",
    "critical_targets",
    "expected_result",
    "setup_operations",
    "events_file",
    "controlled_activity",
    "expected_evidence_categories",
    "reset_requirements",
)


class RegistryError(RuntimeError):
    pass


class ScenarioRegistry:
    def __init__(self, fixture_dir: Path):
        found = []
        for path in sorted(Path(fixture_dir).glob("scenario_*.json")):
            data = json.loads(path.read_text(encoding="utf-8"))
            missing = [f for f in REQUIRED_FIELDS if f not in data]
            if missing:
                raise RegistryError(f"{path.name}: missing fields {missing}")
            found.append(data)
        found.sort(key=lambda s: s["number"])
        ids = tuple(s["id"] for s in found)
        if len(found) != 4 or ids != CANONICAL_IDS:
            raise RegistryError(f"expected exactly the 4 canonical Firebase Spark scenarios {CANONICAL_IDS} in order, found {ids}")
        if [s["number"] for s in found] != [1, 2, 3, 4]:
            raise RegistryError("scenario numbers must be 1..4")
        self._by_id = {s["id"]: s for s in found}

    @property
    def ids(self) -> tuple[str, ...]:
        return CANONICAL_IDS

    def get(self, scenario_id: str) -> dict | None:
        return self._by_id.get(scenario_id)

    def resolve_legacy(self, scenario_id: str | None) -> str | None:
        if not scenario_id:
            return None
        return LEGACY_SCENARIO_ID_MAP.get(scenario_id, scenario_id)

    def all(self) -> list[dict]:
        return [self._by_id[i] for i in CANONICAL_IDS]

    @staticmethod
    def public(sc: dict) -> dict:
        return {k: v for k, v in sc.items() if k != "setup_operations"} | {"setup_operation_count": len(sc["setup_operations"])}


_cache: dict[str, ScenarioRegistry] = {}


def get_registry(fixture_dir: Path) -> ScenarioRegistry:
    key = str(Path(fixture_dir).resolve())
    if key not in _cache:
        _cache[key] = ScenarioRegistry(Path(fixture_dir))
    return _cache[key]
