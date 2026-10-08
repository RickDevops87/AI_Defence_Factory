# Phase 0 durable control plane

`core.persistence.SQLiteControlPlane` is the first durable control-plane layer.
It stores sessions, provenance manifests, policies, approvals, and audit events
in one local SQLite database with foreign-key enforcement and transactional
writes.

## Invariants

- Session, provenance, policy, and approval records are schema-validated before
  insertion.
- Cross-session references and target/policy mismatches are rejected.
- Provenance `canonical_hash` is recomputed, not accepted as display metadata.
- Session, provenance, policy and approval records are content-hashed and
  rechecked on load. Supervisor observations are checked against their payload
  hashes, audit bindings and embedded execution ownership.
- Persisted audit events are schema-validated, hash-checked, and rehydrated into
  a complete `AuditChain` before use.
- Session transitions update the durable session record and append a state event
  in one SQLite transaction.
- Any invalid fact, invalid transition, tampered record, or broken audit chain
  fails closed.

The database is local Phase 0 infrastructure, not a multi-process service.
The accepted supervisor adds real-process restart reconciliation and a durable
output/receipt commit boundary; see `supervisor-reconciliation.md` and the
qualification evidence in `phase-zero-acceptance.md`. Retention is recorded in
policy metadata; automated retention cleanup is not implemented.
