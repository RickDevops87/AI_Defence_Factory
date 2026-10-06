# Phase 0 crash and restart recovery

Execution authority is durable and recovery is explicit.

## Execution states

```text
prepared → running → committing → completed
     │         │          │
     └─────────┴──────────┴── restart → recovery_required
```

An interrupted `prepared`, `running`, or `committing` run is never resumed
automatically. `recover_incomplete()` changes it to `recovery_required`, records
the reason, and appends an `execution_recovery_required` audit event. A new lease,
capability decision, and operator review are required before any future attempt.

Completion requires a receipt ID and unique evidence IDs. Duplicate completion,
duplicate run creation, and terminal-state rewrites are rejected.

SQLite transactions cover state updates and audit-event insertion. Injected
exceptions, including `KeyboardInterrupt`, roll back the transaction. This keeps
partial execution state visible without leaving a false completed receipt or
orphaning an audit transition.

This layer records execution recovery state; it does not infer that a process
completed merely because a worker disappeared.

Production process inspection, verified group termination and transactional
handoff into this recovery flow are provided by
[`supervisor-reconciliation.md`](supervisor-reconciliation.md). The existing
recovery semantics are preserved; a supervisor narrows a handoff to the run whose
OS identity/containment has been reconciled.
