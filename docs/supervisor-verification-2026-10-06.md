# Supervisor layer verification — 2026-10-06

Historical implementation verification; independent Forge QC subsequently passed
the supervisor and cross-run ownership repair, as confirmed by the user before
final Phase 0 qualification. The recorded commands/timings below remain the
original results, not the fresh qualification run. Seccomp's accepted
profile generation, seals and FD validation remain unchanged. The launcher plan
adds a parent-death bootstrap before the existing Bubblewrap/seccomp command.

## Exact full-suite command

From `/home/forge/defense_factory`:

```bash
source .venv/bin/activate && PYTHONDONTWRITEBYTECODE=1 python -m pytest -p no:cacheprovider -q -ra
```

Result: **117 passed in 10.63s**, exit code 0. No tests skipped.

## Coverage of the requested conditions

`tests/test_supervisor.py` includes:

| Condition | Test |
|---|---|
| Real production identity persists across SQLite reopen; observed exit precedes evidence | `test_production_identity_survives_reopen_and_exit_precedes_output_commit` |
| Disappeared execution | `test_disappeared_process_is_recovery_required_without_a_termination_claim` |
| PID reuse, boot mismatch, PGID mismatch; unrelated worker remains alive | `test_pid_reuse_boot_and_group_mismatch_never_signal_unrelated_live_process` |
| Surviving private group, including descendants | `test_surviving_verified_group_is_terminated_and_death_observed`, `test_verified_group_termination_removes_descendants_not_just_leader` |
| Real surviving Bubblewrap group | `test_reconciliation_terminates_a_real_surviving_bubblewrap_execution` |
| Prepared restart; no launch; repeated restart is idempotent | `test_prepared_restart_does_not_launch_and_is_idempotent` |
| Committing restart; no inferred completion | `test_committing_restart_never_infers_completion_from_disappearance` |
| Historical lease/grant IDs and recovered run ID cannot authorize a retry | `test_old_authority_and_run_id_cannot_authorize_retry` |
| Completed runs ignored | `test_completed_execution_is_ignored_even_if_its_old_pid_is_now_unrelated` |
| Transaction rollback during handoff | `test_injected_reconciliation_crash_rolls_back_audit_and_handoff` |
| Crash after irreversible OS termination: intent survives, no fabricated observed termination | `test_crash_after_real_termination_preserves_intent_and_rechecks_os` |
| SIGKILL immediately after Popen, during identity capture, and during sandbox execution | `test_real_bwrap_die_with_parent_on_supervisor_sigkill` |
| SIGKILL during actual ScannerAdapter launch before identity commit and after durable running commit | `test_actual_scanner_supervisor_sigkill_reopens_into_recovery` |
| PID reuse while acquiring a pidfd | `test_pid_reuse_during_pidfd_acquisition_never_sends_signal` |
| Cannot terminate/verify worker; block all new launches | `test_unverifiable_or_unterminable_worker_blocks_new_launch` |
| Missing/tampered identity | `test_running_without_identity_fails_closed`, `test_tampered_process_identity_fails_before_signaling` |
| Shared group never signaled | `test_nonprivate_process_group_is_never_signaled` |
| No production launch without supervisor | `test_production_scanner_cannot_launch_without_supervisor` |
| One live supervisor per database | `test_only_one_live_supervisor_can_own_database` |

OS boot changes and deterministic PID reuse are modeled. The processes whose
survival/non-survival is checked are real. Bubblewrap execution, kernel seccomp,
supervisor SIGKILL, descendant termination and SQLite reopen are exercised on the
host rather than through mocked subprocess implementations.

The initial real parent-death tests exposed a pre-initialization race in using
`--die-with-parent` by itself. The fixed expected-parent/PDEATHSIG bootstrap is
included in the launched command hash; the same crash points now pass.

## QC remediation: column-only observation ownership reassignment

Independent Forge QC reproduced reassignment of a valid observation by changing
only `supervisor_observations.run_id`. The payload and audit hashes remained valid
but the old reader failed to compare their embedded run ID with the row owner.

The reader now requires equality between requested run ID, SQL owner, and the
run ID inside the verified payload. The writer also rejects contradictory
embedded run IDs. Existing valid observation records need no migration.

New regression tests:

- `test_column_only_observation_reassignment_rejected_before_reconciliation`
  (identity, termination request, termination observation, and exit observation);
- `test_observation_writer_rejects_contradictory_embedded_run_id`.

The reassignment tests change only the SQL owner, prove the audit chain is still
valid, and require lookup, reconciliation and startup rejection before any OS
inspection/signaling. Run B remains prepared; it cannot inherit A's identity or
permit another launch. No destructive wrong-process signal is needed.

Exact focused command, from `/home/forge/defense_factory`:

```bash
source .venv/bin/activate && PYTHONDONTWRITEBYTECODE=1 python -m pytest -p no:cacheprovider tests/test_supervisor.py -k 'column_only_observation_reassignment or contradictory_embedded_run_id' -q
```

Result: **5 passed, 26 deselected in 0.33s**, exit code 0.

Exact complete-suite command:

```bash
source .venv/bin/activate && PYTHONDONTWRITEBYTECODE=1 python -m pytest -p no:cacheprovider -q
```

Result: **122 passed in 10.44s**, exit code 0. No tests skipped.
