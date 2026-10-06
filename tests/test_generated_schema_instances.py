import json
from pathlib import Path

from jsonschema import Draft202012Validator

from tests.test_scanner import context


ROOT = Path(__file__).parents[1]


def validate(schema_name, instance):
    schema = json.loads((ROOT / "schemas" / schema_name).read_text())
    Draft202012Validator(schema).validate(instance)


def test_generated_artifact_receipt_and_audit_records_validate_against_published_schemas(tmp_path):
    adapter, request, store, _, _ = context(tmp_path, script="print('{}')")
    result = adapter.run(request)

    validate("evidence.schema.json", result.artifact.record())
    validate("execution-receipt.schema.json", result.receipt.record())
    for event in store.audit_chain.events:
        validate("event.schema.json", event.record())
