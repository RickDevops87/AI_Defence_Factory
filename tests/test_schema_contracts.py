import json
from pathlib import Path


SCHEMA_DIR = Path(__file__).parents[1] / "schemas"


def test_all_phase_zero_schemas_are_closed_and_versioned():
    schemas = list(SCHEMA_DIR.glob("*.schema.json"))
    assert {path.stem for path in schemas} == {
        "session.schema",
        "provenance.schema",
        "event.schema",
        "approval.schema",
        "evidence.schema",
        "finding.schema",
        "tool-manifest.schema",
        "skill-manifest.schema",
        "capability-grant.schema",
        "worker-identity.schema",
        "lease.schema",
        "execution-receipt.schema",
        "policy.schema",
    }
    for path in schemas:
        schema = json.loads(path.read_text())
        assert schema["$schema"].endswith("draft/2020-12/schema")
        assert schema["$id"].endswith(".v1.json")
        assert schema["additionalProperties"] is False
        assert schema["type"] == "object"
        assert schema["required"]


def test_human_verified_is_not_a_session_state():
    session = json.loads((SCHEMA_DIR / "session.schema.json").read_text())
    statuses = session["$defs"]["status"]["enum"]
    assert "human_verified" not in statuses


def test_finding_schema_requires_evidence_references():
    finding = json.loads((SCHEMA_DIR / "finding.schema.json").read_text())
    assert "evidence_refs" in finding["required"]
    assert "human_verification_ref" in finding["properties"]


def test_evidence_schema_requires_custody_lineage_fields():
    evidence = json.loads((SCHEMA_DIR / "evidence.schema.json").read_text())
    assert {
        "source",
        "target_id",
        "target_revision",
        "worker_id",
        "tool_id",
        "tool_version",
        "tool_manifest_hash",
        "provenance_ref",
        "provenance_hash",
        "approval_ref",
        "parent_artifact_refs",
        "record_hash",
        "audit_event_ref",
        "audit_event_hash",
    } <= set(evidence["required"])


def test_artifact_created_event_requires_evidence_reference():
    event = json.loads((SCHEMA_DIR / "event.schema.json").read_text())
    assert "evidence_ref" in event["properties"]
    assert "execution_receipt_created" in event["properties"]["event_type"]["enum"]
    assert event["allOf"][0]["then"]["required"] == ["evidence_ref"]


def test_tool_manifest_can_declare_bounded_scanner_execution():
    tool = json.loads((SCHEMA_DIR / "tool-manifest.schema.json").read_text())
    assert {
        "executable",
        "argv_template",
        "environment_allowlist",
        "timeout_seconds",
        "require_seccomp",
    } <= set(tool["properties"])


def test_execution_receipt_requires_run_identity_and_evidence_binding():
    receipt = json.loads((SCHEMA_DIR / "execution-receipt.schema.json").read_text())
    assert {
        "run_id",
        "manifest_hash",
        "executable_hash",
        "capability_grant_id",
        "lease_id",
        "target_revision",
        "launcher_hash",
        "execution_mode",
        "seccomp_profile_hash",
        "seccomp_mode",
        "argv_hash",
        "launched_argv_hash",
        "env_hash",
        "evidence_ids",
        "receipt_hash",
    } <= set(receipt["required"])


def test_policy_schema_declares_tool_scope_and_network_controls():
    policy = json.loads((SCHEMA_DIR / "policy.schema.json").read_text())
    assert {
        "allowed_tools",
        "allowed_scopes",
        "network",
        "credential_access",
        "retention_days",
    } <= set(policy["required"])


def test_provenance_schema_requires_behavioral_control_plane():
    provenance = json.loads((SCHEMA_DIR / "provenance.schema.json").read_text())
    required = set(provenance["required"])
    assert {
        "agent_role_id",
        "base_model_id",
        "provider",
        "system_policy_hash",
        "doctrine_version",
        "skill_set_hash",
        "tool_manifest_hash",
        "memory_context_source_set",
        "session_parent",
        "lineage",
        "operator_authorization",
    } <= required
