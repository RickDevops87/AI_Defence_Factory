# Secure Harness session state machine

The table below describes the application-level lifecycle requirements. The
implemented `transition()` is a pure guard over caller-supplied `SessionFacts`; it
does not itself collect external receipts,
terminate processes, persist approvals or implement a general resume service.
Production process ownership and restart recovery are enforced by the supervisor
path described in `supervisor-reconciliation.md`.

## States

```text
created → authorized → running
                         ├── paused → running
                         ├── awaiting_approval → running
                         ├── completed
                         ├── blocked
                         ├── failed
                         ├── cancelled
                         └── expired
```

## Transition rules

| From | Event | To | Required guard |
|---|---|---|---|
| `created` | authorization accepted | `authorized` | Target scope, operator authorization, policy, and provenance manifest validate |
| `authorized` | worker lease granted | `running` | Workspace identity created; baseline hashes match; authorization unexpired |
| `running` | pause requested | `paused` | Current event committed; active tool terminated or safely checkpointed |
| `paused` | resume requested | `running` | Revalidate provenance, policy, authorization expiry, target revision, tool manifest, and workspace integrity |
| `running` | approval needed | `awaiting_approval` | Approval request persisted before any gated action |
| `awaiting_approval` | approval granted | `running` | Approval scope matches exact requested action and remains unexpired |
| `awaiting_approval` | approval denied/expired | `blocked` | Decision event committed |
| `running` | workflow finished with valid evidence | `completed` | Required artifacts exist; no unresolved drift; terminal result is explicit |
| `running` | policy/scope prevents action | `blocked` | Denial and reason committed; no fallback action |
| `running` | unrecoverable execution error | `failed` | Error and partial artifacts preserved |
| `running`/`paused` | operator cancellation | `cancelled` | Cancellation event committed; cleanup attempted and recorded |
| any non-terminal | authorization expires | `expired` | No new tool action; partial evidence preserved |

## Terminal result states

Session state and finding state are separate. A completed session may contain
`confirmed`, `disproved`, `inconclusive`, `blocked`, or `failed` findings. A
session is not clean merely because it completed.

`human_verified` is not a model or session state. It is an evidence transition
that requires an authorized human-led verification record. The harness rejects
any agent or automated workflow attempt to create that state.

## Fail-closed invariants

- Unknown state or transition: reject the operation. The pure guard does not
  itself persist a new `failed` state.
- Missing or invalid provenance: do not start or resume a worker.
- Provenance drift: pause before consequential action and require explicit
  re-authorization.
- Expired authorization: do not refresh silently; transition to `expired`.
- Invalid custom validation result: preserve prior artifacts and mark the
  workflow `inconclusive` or `failed`; never fall back silently.
- Incomplete coverage: findings remain `unknown`/`inconclusive`; never mark a
  missing finding resolved.
- Missing evidence: no `confirmed`, `fixed`, or `human_verified` transition.
- Lost worker: preserve completed artifacts, mark the active operation
  `failed` or `inconclusive`, and make resume explicit.
- Duplicate event sequence or invalid previous-event hash: halt audit append.

## Resume contract

A resumed session must create a new event and revalidate, at minimum:

1. operator authorization and expiry;
2. target identity, revision, and scope;
3. system policy hash;
4. doctrine and skill-set hashes;
5. tool manifest hash and tool versions;
6. model/provider identity and data policy;
7. memory/context source set;
8. workspace and environment identity;
9. pending approvals and their scopes;
10. prior event-chain integrity.

Any mismatch pauses the session for explicit review rather than inheriting
authority from the previous run.
