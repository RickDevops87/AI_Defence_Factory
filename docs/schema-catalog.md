# Phase 0 schema catalog

All schemas are versioned JSON Schema Draft 2020-12 documents under
`schemas/`. The initial contract is deliberately small and explicit.

| Schema | Purpose |
|---|---|
| `session.v1` | Session identity, target, status, policy, authorization, and provenance references |
| `provenance.v1` | Behavioral control plane and trusted-baseline inputs |
| `event.v1` | Append-only audit event chain |
| `approval.v1` | Scoped, expiring human approval |
| `evidence.v1` | Content-addressed artifacts and verification limits |
| `finding.v1` | Finding lifecycle and evidence references |

Audit events are linked by the derived SHA-256 of each canonical event record;
`previous_event_hash` must match the preceding event, and a durable store should
retain the committed tip hash so truncation is detectable during reload.

Evidence records are custody records, not unqualified files. Each artifact binds
its content hash, session, target revision, worker, exact tool/version and
tool-manifest hash, provenance manifest, optional approval, parent artifacts, and
the `artifact_created` audit event. Verification rejects hash changes, missing or
cross-session parents, stale approvals, unauthorized workers, and orphaned audit
references before scanner output can be treated as evidence.

The tool manifest contract also supports the deterministic scanner fields:
executable identity, an argument template, an environment allowlist, and a
bounded timeout. These fields are inputs to the capability grant's exact
invocation hash, not merely descriptive report metadata.

`execution-receipt.v1` is the single structured execution claim. Its hash covers
the run identity, manifest/executable, grant/lease, target revision, launcher,
argv/environment hashes, timing, exit state, timeout state, and produced
evidence IDs. An audit event binds the receipt hash and receipt ID to the same
session chain.

## Contract rules

- `schema_version` is required and immutable for a record.
- Unknown properties are rejected.
- Hashes use the canonical `sha256:<lowercase-hex>` form.
- IDs are opaque and must not contain secrets or source content.
- Timestamps are RFC 3339 date-time strings.
- Schemas define shape; state-machine guards define whether a transition is
  authorized.
- A valid schema does not make an untrusted claim true; evidence status and
  provenance still govern acceptance.

## State/result distinction

Session lifecycle is defined in [`state-machine.md`](state-machine.md).
Finding/evidence statuses are deliberately separate from session status so a
successful run can contain inconclusive or blocked work without overstating
the result.
