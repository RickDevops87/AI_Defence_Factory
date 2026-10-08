# Phase 0 closure and Phase 1 session handoff

## Official status — 2026-10-07

The user explicitly confirmed: **Phase 0 is officially done and passed.**
This records the user's project acceptance following independent Forge QC and
final repository qualification. Scanner artifacts retain their recorded statuses;
project acceptance does not promote them to `human_verified`.

Project: `/home/forge/defense_factory`.
Accepted implementation commit: `a19dc10abfedd06e97fb27a09a5bbc2a826c9e3e`
(`Phase 0 supervisor reconciliation QC accepted`).

## Accepted foundation

- Canonical contracts, guarded session lifecycle, scoped capabilities and leases.
- Provenance, policy/approval custody, tamper-evident audit and evidence lineage.
- Durable SQLite execution state and transactional output/receipt custody.
- Real supervised Bubblewrap execution, sealed seccomp profile and observed
  process identity/streams/exit.
- Parent-death handling, fail-closed startup reconciliation, explicit interrupted
  recovery and rejection of cross-run observation reassignment.

Final qualification: **122 passed, zero failures/errors/skips**; connected real
production execution and SIGKILL/reopen recovery passed. No implementation blocker
was observed. The complete scope, environment and limitations are in
[`phase-zero-acceptance.md`](phase-zero-acceptance.md).

Phase 0 remains feature-frozen. Phase 1 builds on the accepted execution/custody
boundary and follows the existing evidence gates.

## Preserved evidence and working-tree state — original Phase 0 handoff

- Project copy: `runs/phase0-qualification-a19dc10/` (owner-only, Git-ignored).
- Original workspace: `/tmp/omnirush/phase0-qualification-a19dc10/`.
- The project copy contains both databases, test XML, summaries, original
  qualification drivers, an acceptance-report snapshot and `SHA256SUMS`.
- All 11 evidence files were verified against their originals; both copied
  databases passed integrity checks and retained their audit tips/state.
- Qualification documentation and this handoff are uncommitted. At this handoff,
  implementation, schemas, tests and dependency metadata match the accepted SHA.
- Existing untracked `.env.example` and generated egg-info, plus ignored local
  development files, were preserved. Inspect current Git status before editing.

The evidence snapshot is historical; its report/checksums need not track later
documentation revisions. The original drivers expect their documented checkout
paths and fresh databases when reconstructing an execution.

## Revised direction and current ledger

Read project instructions, [`../PLAN.md`](../PLAN.md), the acceptance report and
[`deterministic-scanner.md`](deterministic-scanner.md) before starting the next
bounded vertical slice.

The original Phase 1 roadmap specified a deterministic scanner runner. Its three
adapter implementations exist, but the three-scanner qualification was not
completed. The user's architecture correction now prioritizes target-grounded
AI-system mapping, behavioral experiments and an evidence-linked intelligence
corpus. The review and proposed replacement gates are in
[`ai-assessment-direction.md`](ai-assessment-direction.md). Phase 1 overall is
pending; scope deferral is not qualification or acceptance.

Current ledger:

- Gitleaks Slice 1 — **PRIMARY QC PASS**.
- Semgrep Slice 2 — **REAL BOUNDED RUN PASS; full qualification pending**;
  optional supporting static-analysis lane.
- Trivy Slice 3 — **REAL BOUNDED RUN PASS; full qualification pending**;
  the complete offline database worked through the current adapter.
- Downloaded Trivy database — preserved input with fresh bounded-run evidence;
  not a fully qualified production input.
- Original full scanner qualification — incomplete, preserved as historical scope.
- Revised AI-assessment acceptance contract — proposed for Rick + Primary review.
- Phase 1 overall — **PENDING**.

The user endorsed **Phase 1A capability harvest → Phase 1B investigation contract
→ Phase 1C one real investigation → Phase 1D validated-observation corpus seed**.
The first read-only source-linked harvest is in
[`ai-capability-harvest.md`](ai-capability-harvest.md), using Activation Monitor,
AI Security Assessment and KaliBench quarantine as component candidates. Review
those mechanisms and Codex's ongoing assessment results before execution integration.
The Phase 1B intake and investigation contract templates are
[`ai-assessment-intake.md`](ai-assessment-intake.md) and
[`ai-investigation-contract.md`](ai-investigation-contract.md); they are templates,
not authorization to test a target.
The tool-bridge design is in
[`phase-one-b-integration-design.md`](phase-one-b-integration-design.md).
Fresh real-binary scanner evidence and remaining promotion gates are in
[`ai-tool-qualification-plan.md`](ai-tool-qualification-plan.md).
The original scanner-only qualification sequence is retained in
[`phase-one-qualification-plan.md`](phase-one-qualification-plan.md), superseded
as the active critical path. Slice handoffs are in
[`phase-one-semgrep-verification.md`](phase-one-semgrep-verification.md) and
[`phase-one-trivy-verification.md`](phase-one-trivy-verification.md).

The current working tree includes the separately requested single-file CA mount
repair in `core/scanner.py` and `tests/test_scanner.py`. The latest reported full
regression was 185 passing tests; this is regression evidence, not Phase 1
acceptance. Earlier statements of implementation identity describe historical
checkpoints, not the current tree. No acceptance or commit decision is implied.

User preferences: project venvs, intended-use and adversarial verification,
evidence-backed claims, and **“Evidence is authority.”**
