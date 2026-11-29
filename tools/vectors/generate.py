#!/usr/bin/env python3
"""Generate canonical record bytes and digests with the Python standard library."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "fixtures" / "canonical" / "approval-binding-v1.json"
TASK_REQUIREMENTS_FIXTURE = ROOT / "fixtures" / "canonical" / "task-requirements-v1.json"
WORKFLOW_CONTRACT = ROOT / "fixtures" / "workflows" / "change-review-1.json"
WORKFLOW_CONTRACT_FIXTURE = ROOT / "fixtures" / "canonical" / "workflow-contract-v1.json"
RECORD_DIGESTS_FIXTURE = ROOT / "fixtures" / "canonical" / "record-digests-v1.json"
MAX_INTEGER = 2**53 - 1
RECORD_DIGEST_DOMAINS = {
    "grant": "task-runtime.authority-grant",
    "policy": "task-runtime.policy",
}
ZERO_DIGEST = "sha-256:" + "0" * 64


def utf16_key(value: str) -> bytes:
    """Return the RFC 8785 property sort key."""
    return value.encode("utf-16-be")


def canonical(value: Any) -> str:
    """Serialize the integer-only RFC 8785 subset used by runtime records."""
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        return canonical_integer(value)
    if isinstance(value, float):
        raise TypeError("floating-point values are not allowed")
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    if isinstance(value, list):
        return "[" + ",".join(canonical(item) for item in value) + "]"
    if isinstance(value, dict):
        if not all(isinstance(key, str) for key in value):
            raise TypeError("object keys must be strings")
        members = (
            canonical(key) + ":" + canonical(value[key])
            for key in sorted(value, key=utf16_key)
        )
        return "{" + ",".join(members) + "}"
    raise TypeError(f"unsupported value type: {type(value).__name__}")


def canonical_integer(value: int) -> str:
    """Serialize an integer only when binary64 preserves it exactly."""
    if value < -MAX_INTEGER or value > MAX_INTEGER:
        raise ValueError("integer is outside the canonical safe range")
    return str(value)


def digest(value: Any) -> str:
    """Return the prefixed SHA-256 digest of one canonical value."""
    encoded = canonical(value).encode("utf-8")
    return "sha-256:" + hashlib.sha256(encoded).hexdigest()


def approval_context_preimage(references: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Reduce context references to the approval-relevant canonical preimage."""
    selected = (
        reference
        for reference in references
        if reference["authority_relevance"] == "invalidates_approval"
    )
    return [
        {
            "context_ref_id": reference["context_ref_id"],
            "kind": reference["kind"],
            "version": reference["version"],
            "content_digest": reference["content_digest"],
        }
        for reference in sorted(selected, key=lambda item: item["context_ref_id"])
    ]


def set_pointer(value: Any, pointer: str, replacement: Any) -> None:
    """Replace one existing JSON pointer location."""
    parts = pointer.lstrip("/").split("/")
    parent = value
    for part in parts[:-1]:
        parent = parent[int(part)] if isinstance(parent, list) else parent[part]
    field = parts[-1]
    if isinstance(parent, list):
        parent[int(field)] = replacement
    else:
        parent[field] = replacement


def task_requirements_cases() -> list[dict[str, Any]]:
    """Return the task requirement inputs; list order is significant and is kept."""
    return [
        {
            "name": "minimal",
            "value": {
                "task_class": "change-review",
                "consequence_class": "reversible-low",
                "data_class": "internal-code",
                "tools": [],
                "action_classes": [],
                "needs_human_approval": False,
                "runtime": {},
            },
        },
        {
            "name": "full",
            "value": {
                "task_class": "change-review",
                "consequence_class": "reversible-low",
                "data_class": "internal-code",
                "tools": ["read_file", "merge_change", "comment"],
                "action_classes": ["repository-write", "issue-comment"],
                "needs_human_approval": True,
                "runtime": {
                    "runtime": "process",
                    "operating_system": "linux",
                    "model": "modèle-ü",
                    "architecture": "x86_64",
                },
            },
        },
    ]


def task_requirements_preimage(value: dict[str, Any]) -> dict[str, Any]:
    """Return the task requirements with the schema domain member."""
    preimage = dict(value)
    preimage["domain"] = "task-runtime.task-requirements"
    return preimage


def write_task_requirements() -> None:
    """Write the task requirement canonical preimages and digests."""
    cases = task_requirements_cases()
    for case in cases:
        preimage = task_requirements_preimage(case["value"])
        case["canonical"] = canonical(preimage)
        case["digest"] = digest(preimage)
    TASK_REQUIREMENTS_FIXTURE.write_text(
        json.dumps({"version": 1, "cases": cases}, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def workflow_contract_preimage(value: dict[str, Any]) -> dict[str, Any]:
    """Return the workflow contract with the schema domain member."""
    preimage = dict(value)
    preimage["domain"] = "task-runtime.workflow-contract"
    return preimage


def write_workflow_contract() -> None:
    """Write the shipped workflow contract canonical preimage and digest."""
    value = json.loads(WORKFLOW_CONTRACT.read_text(encoding="utf-8"))
    preimage = workflow_contract_preimage(value)
    case = {
        "name": "change-review-1",
        "value": value,
        "canonical": canonical(preimage),
        "digest": digest(preimage),
    }
    WORKFLOW_CONTRACT_FIXTURE.write_text(
        json.dumps({"version": 1, "cases": [case]}, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def with_domain(value: dict[str, Any], domain: str) -> dict[str, Any]:
    """Return a record object with its schema domain member."""
    preimage = dict(value)
    preimage["domain"] = domain
    return preimage


def profile_ref() -> dict[str, Any]:
    """Return the execution profile reference used by the record samples."""
    return {
        "id": "prof_00000000000000000000000000000001",
        "version": "1.0.0",
        "schema_version": "1.0",
        "digest": ZERO_DIGEST,
    }


def versioned_ref(identifier: str) -> dict[str, Any]:
    """Return a versioned reference with a placeholder digest."""
    return {"id": identifier, "version": 1, "digest": ZERO_DIGEST}


def record_reference_cases() -> list[dict[str, Any]]:
    """Return one sample record for each record type named by a versioned reference."""
    return [
        {
            "name": "execution-profile-acceptance",
            "domain": "task-runtime.record.execution-profile-acceptance",
            "value": {
                "schema_version": "1.0",
                "acceptance_id": "acc_00000000000000000000000000000001",
                "acceptance_version": 1,
                "execution_profile_ref": profile_ref(),
                "decision": "accepted",
                "reason_code": "ACCEPTED",
                "decided_at": "2026-09-16T12:00:00.000+00:00",
                "expires_at": "2026-09-17T12:00:00.000+00:00",
                "decided_by": "operator",
                "decision_method": "local",
                "trust_source_ref": "trust/1",
                "trust_source_version": 1,
                "trust_source_digest": ZERO_DIGEST,
                "publisher_provenance_result": "not_required",
                "withdrawal_ref": None,
                "withdrawal_version": 0,
                "withdrawal_effective_at": None,
                "withdrawal_checked_at": "2026-09-16T12:00:00.000+00:00",
                "evidence_refs": [],
            },
        },
        {
            "name": "execution-admission-evidence",
            "domain": "task-runtime.record.execution-admission-evidence",
            "value": {
                "schema_version": "1.0",
                "admission_id": "adm_00000000000000000000000000000001",
                "org_id": "org_00000000000000000000000000000001",
                "task_id": "task_00000000000000000000000000000001",
                "run_epoch": 1,
                "execution_profile_ref": profile_ref(),
                "execution_profile_acceptance_ref": versioned_ref(
                    "acc_00000000000000000000000000000001"
                ),
                "task_requirements_digest": ZERO_DIGEST,
                "host_subject": "host-a",
                "workspace_subject": "workspace-a",
                "boot_generation": 5,
                "configuration_generation": 6,
                "runtime_identity": {"id": "runtime-a", "version": "1.0.0", "digest": ZERO_DIGEST},
                "model_identity": {"id": "model-a", "version": "1.0.0", "digest": ZERO_DIGEST},
                "adapter_identities": [
                    {"id": "merge_change", "version": "1.0.0", "digest": ZERO_DIGEST}
                ],
                "observations": [
                    {
                        "evidence_type": "host",
                        "source": "operator-file",
                        "subject": "host-a",
                        "observed_at": "2026-09-16T12:00:00.000+00:00",
                        "valid_from": "2026-09-16T12:00:00.000+00:00",
                        "valid_until": "2026-09-16T13:00:00.000+00:00",
                        "value": None,
                        "digest": ZERO_DIGEST,
                        "verifier_result": "pass",
                        "evidence_ref": "evidence/1",
                        "assurance_origin": "trusted_operator_report",
                    }
                ],
                "lifecycle_status_ref": "lifecycle/status/7",
                "lifecycle_generation": 7,
                "trusted_time_ref": "trusted-time/1",
                "admitted_at": "2026-09-16T12:00:00.000+00:00",
                "valid_until": "2026-09-16T13:00:00.000+00:00",
                "admission_result": "admitted",
                "reason_code": "ADMITTED",
            },
        },
        {
            "name": "execution-lease",
            "domain": "task-runtime.record.execution-lease",
            "value": {
                "schema_version": "1.0",
                "lease_id": "lease_00000000000000000000000000000001",
                "org_id": "org_00000000000000000000000000000001",
                "task_id": "task_00000000000000000000000000000001",
                "run_epoch": 1,
                "execution_admission_ref": versioned_ref("adm_00000000000000000000000000000001"),
                "grant_refs": [versioned_ref("grant_00000000000000000000000000000001")],
                "policy_ref": versioned_ref("pol_00000000000000000000000000000001"),
                "issued_at": "2026-09-16T12:00:00.000+00:00",
                "not_after": "2026-09-16T12:15:00.000+00:00",
                "trusted_time_ref": "trusted-time/1",
                "boot_generation": 1,
                "running_work_mode": "terminate",
                "local_enforcement_subject": "local-guard",
                "stop_condition": "stop-workspace",
                "lifecycle_generation": 1,
                "drain_state": "none",
                "drain_requested_at": None,
                "stopped_at": None,
                "reason_code": "LEASE_ACTIVE",
                "evidence_refs": [],
            },
        },
    ]


def write_record_digests() -> None:
    """Write the record reference canonical preimages and digests."""
    cases = record_reference_cases()
    for case in cases:
        preimage = with_domain(case["value"], case["domain"])
        case["canonical"] = canonical(preimage)
        case["digest"] = digest(preimage)
    RECORD_DIGESTS_FIXTURE.write_text(
        json.dumps({"version": 1, "cases": cases}, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def main() -> None:
    """Regenerate canonical strings and digests without using runtime output."""
    fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
    required = None
    for case in fixture["cases"]:
        case["canonical"] = canonical(case["value"])
        case["digest"] = digest(case["value"])
        if case["name"] == "required":
            required = case["value"]
    if required is None:
        raise ValueError("required fixture case is missing")

    for case in fixture["record_digest_cases"]:
        preimage = with_domain(case["value"], RECORD_DIGEST_DOMAINS[case["name"]])
        case["canonical"] = canonical(preimage)
        case["digest"] = digest(preimage)

    reduction = fixture["context_reduction"]
    preimage = approval_context_preimage(reduction["references"])
    reduction["canonical"] = canonical(preimage)
    reduction["digest"] = digest(preimage)
    reduction["empty_digest"] = digest([])

    for mutation in fixture["mutations"]:
        changed = copy.deepcopy(required)
        set_pointer(changed, mutation["path"], mutation["new_value"])
        mutation["digest"] = digest(changed)

    FIXTURE.write_text(
        json.dumps(fixture, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    write_task_requirements()
    write_workflow_contract()
    write_record_digests()


if __name__ == "__main__":
    main()
