# Phase 0 local supervisor reconciliation

`core.supervisor.ExecutionSupervisor` owns real process creation, monitoring,
exit observation and restart reconciliation. Production `ScannerAdapter` runs
require this supervisor and a durable `SQLiteControlPlane`; they cannot replace
process creation with their own callback or use a test supervisor.

## Normal execution

1. The supervisor reserves a fresh run in the existing `prepared` state. It
   rejects unresolved executions, reused run IDs and previously used lease/grant
   IDs. The scanner validates its existing manifest and exact capability.
2. Immediately before launch, the supervisor independently checks the durable
   session, audit chain, policy, target/scope, authority expiry, grant and lease.
   It validates the exact Bubblewrap command and sealed seccomp FD custody.
3. The supervisor creates the actual process in a new OS session/process group
   and opens a pidfd. It reads `/proc/<pid>/stat`, using the closing delimiter of
   the comm field rather than naively splitting the whole record.
4. In one transaction, process-start/identity events and their full payloads are
   persisted and the accepted recovery layer records the run as `running`.
5. The supervisor collects stdout/stderr and observes the exit code. Timeout
   cleanup pins and verifies the leader before terminating its private group,
   then verifies no live group members remain.
6. Exit information and stream hashes are committed before evidence processing.
7. Scanner reports include the supervisor's process identity. The supervisor
   validates reports/receipts against the actual identity, stream hashes and exit
   observation. Real artifact bytes, evidence/receipt records, audit extension
   and execution completion are persisted together in SQLite.

The original recovery tables/state machine are retained. The supervisor adds
`supervisor_observations` (full hashed payloads linked to audit events) and
`supervised_outputs`. Nested SQLite savepoints allow accepted recovery/state
methods to participate in a larger supervisor transaction.

## Durable identity

Every supervised execution reaching `running` records:

- host boot ID;
- host PID and process-group ID;
- OS session ID;
- procfs start-time ticks;
- launcher ID and binary hash;
- actual launched argv hash.

Pidfds pin a process during the live supervisor lifetime and during termination.
They are never serialized or treated as restart identity. No signal is authorized
by PID alone. Signal targets must match the complete saved OS identity and belong
to a private process group/session whose leader is the recorded PID. Group
members must belong to that session and not predate its leader.

Observation ownership is also an integrity boundary. The SQL `run_id` column is
an index, not authority: every observation lookup requires the requested run ID,
the row's owner, and the `run_id` in the verified, audit-hashed payload to agree.
Column-only reassignment is rejected even when the audit chain remains valid.
This applies to all observation kinds, including identity, termination intent,
termination observation, and exit observation. The writer rejects a supplied
payload that names a different run rather than silently relabeling it.

An ownership mismatch blocks lookup, restart reconciliation and startup before
process inspection or signaling; it does not hand the affected run to recovery
using another execution's identity. The unresolved execution continues to block
new launches pending explicit operator review of the corrupt record.

## Restart

Construction takes a single-supervisor file lock and reconciles all nonterminal
runs before accepting work. The canonical database path is used for the lock.

| Condition | Decision |
|---|---|
| Prepared, with no process identity | Recovery-required; no launch |
| Committing, with no active process | Recovery-required; no inferred completion |
| Boot ID differs | Record mismatch, never signal current PID, recovery handoff |
| PID absent and no live group remains | Record absence, recovery handoff |
| Start ticks, PGID or OS session differs | Record PID reuse/identity mismatch, no signal |
| Complete identity matches a surviving process/group | Persist termination intent, pin/recheck leader, kill verified group, observe death, recovery handoff |
| Running identity missing/corrupt, ambiguous containment, or failed termination | Fail closed; unresolved run blocks all new launches |
| Completed/failed/recovery-required | No restart action |

Reconciliation does not refresh grants, issue leases, resume workers or reuse run
IDs. Historical lease/grant IDs also block a differently named retry. Fresh
authorization is required. Successful reconciliation is idempotent; repeated
blocked decisions do not duplicate identical audit entries.

Termination intent is distinct from observed termination. OS effects cannot be
rolled back: after a crash between the two, the next supervisor rereads the OS
and reports what it can actually observe. Audit decisions and recovery handoffs
are transactional; injected exceptions roll back both.

## Parent-death race

Real tests found that Bubblewrap's `--die-with-parent` can miss parent death before
its own initialization. The launch plan therefore includes a fixed system-Python
bootstrap that installs `PR_SET_PDEATHSIG(SIGKILL)` and compares its parent PID to
the supervisor PID captured before process creation. If that parent is already
gone, the bootstrap kills itself instead of launching Bubblewrap. It then execs
the unchanged sandbox plan, retaining Bubblewrap's own `--die-with-parent`.
The bootstrap and expected parent are covered by the actual launched argv hash.

Real SIGKILL tests cover immediate Popen return, identity capture, a running
sandbox, and the actual ScannerAdapter before/after the running-state commit.
No surviving live execution group is accepted as a successful outcome.

## QC targets and limitations

Run `tests/test_supervisor.py` and the full suite in the project venv. Try:

- reuse a PID with changed start ticks, including between procfs read and pidfd
  acquisition;
- change the saved boot ID/PGID or alter the hashed observation;
- refuse termination and then request another launch;
- crash after termination intent or during recovery handoff;
- reuse old lease/grant IDs with a new run ID;
- substitute a scanner subprocess callback or run without a durable supervisor;
- SIGKILL the real supervisor immediately around process creation;
- contradict the observed process identity/streams/exit in the report or receipt.

This is Linux-local, single-supervisor infrastructure. It requires readable
procfs, pidfd support and functioning Bubblewrap namespaces. Permission failures
or inaccessible identity/containment are operator-review failures, not absence
claims. Zombies count as exited, not as live workers; only child processes can
be reaped by this supervisor. Database custody assumes the trusted local control
plane and inherits the existing audit store's trust model. No distributed
coordination, automatic retries or comprehensive cgroup/resource scheduler is
introduced.
