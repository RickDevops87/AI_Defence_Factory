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
- Stored records are content-hashed and rechecked on load.
- Persisted audit events are schema-validated, hash-checked, and rehydrated into
  a complete `AuditChain` before use.
- Session transitions update the durable session record and append a state event
  in one SQLite transaction.
- Any invalid fact, invalid transition, tampered record, or broken audit chain
  fails closed.

The database is local Phase 0 infrastructure, not yet a multi-process service.
The next persistence hardening step is explicit crash/restart testing around
SQLite recovery and a supervisor-owned transaction boundary.
