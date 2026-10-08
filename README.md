# Forge Defense Factory

An isolated, human-reviewed security harness for repositories and services
that we own or are explicitly authorized to assess. Phase 0 is feature-frozen;
the qualified scope and evidence are in
[`docs/phase-zero-acceptance.md`](docs/phase-zero-acceptance.md).

## Local development environment

Create a project-local virtual environment and install the project in editable
mode so the top-level `core` package resolves regardless of the working
directory:

```bash
cd /home/forge/defense_factory
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e ".[test]"
python -m pytest -q
```

Running `python tests/test_evidence.py` directly is not the supported test
invocation. Use `python -m pytest` from the project root or install the project
editable as shown above.

The current product direction is target-grounded AI-system assessment: source and
configuration mapping, controlled behavioral observation, boundary perturbation,
reproduction and evidence-backed human judgment. The reusable harness draws on
the investigated Defense Factory control-plane patterns. Conventional scanners
are supporting sensors; they do not establish model/agent behavioral security.
The review and proposed revised gates are in
[`docs/ai-assessment-direction.md`](docs/ai-assessment-direction.md).

## Planned factory workflow

1. **Phase 1A:** harvest capabilities from the existing Forge AI projects.
2. **Phase 1B:** define the investigation contract, evidence taxonomy and custody bridge.
3. **Phase 1C:** map and investigate one real authorized AI system, one property
   and one boundary; preserve baseline, perturbations, actual effects and reproduction.
4. **Phase 1D:** seed the corpus from human-validated observations of that investigation.

The source-linked first harvest is in
[`docs/ai-capability-harvest.md`](docs/ai-capability-harvest.md). It places
Activation Monitor's events/sensors, AI Security Assessment's source/runtime mapping
and KaliBench's capability benchmark in explicit roles. These are integration
candidates, not installed or production-qualified Defense Factory components.
The existing projects remain separate; provider/target execution is later work.
The Phase 1B intake and investigation contract templates are
[`docs/ai-assessment-intake.md`](docs/ai-assessment-intake.md) and
[`docs/ai-investigation-contract.md`](docs/ai-investigation-contract.md).
The tool-bridge design is documented in
[`docs/phase-one-b-integration-design.md`](docs/phase-one-b-integration-design.md).
Component qualification gates are documented in
[`docs/ai-tool-qualification-plan.md`](docs/ai-tool-qualification-plan.md).
The synthetic ChatGPT Forge stability assessment is documented in
[`docs/forge-stability-test-plan.md`](docs/forge-stability-test-plan.md).

## Safety boundary

The first implementation is local-only and read-mostly. No production
credentials, network-wide scanning, autonomous exploitation, automatic merge,
or automatic deployment is part of the MVP.

See [`docs/security-boundaries.md`](docs/security-boundaries.md) and
[`docs/mvp.md`](docs/mvp.md).

The factory follows the human-AI verification doctrine in
[`docs/verification-doctrine.md`](docs/verification-doctrine.md). Agent
agreement is supporting evidence; consequential findings require a separate
human-led verification path.

The planned open-source, Pro, and Enterprise boundary is documented in
[`docs/product-tiers.md`](docs/product-tiers.md).

The completed investigation comparison is documented in
[`docs/investigation-results.md`](docs/investigation-results.md). The comparison
gate was accepted before Phase 0 design/build; later capabilities retain their
own evidence gates.

Phase 0's control substrate includes the canonical contracts in
[`docs/schema-catalog.md`](docs/schema-catalog.md) and the fail-closed lifecycle
in [`docs/state-machine.md`](docs/state-machine.md).
Evidence/artifact custody is bound to the audit chain; see
[`docs/evidence-lineage.md`](docs/evidence-lineage.md).
The first deterministic scanner execution boundary is documented in
[`docs/deterministic-scanner.md`](docs/deterministic-scanner.md).
Its tamper-evident execution claim is documented in
[`docs/execution-receipts.md`](docs/execution-receipts.md).

### Conventional scanner implementation and historical QC

The model-free CLI now scans one exact local Git commit with pinned Gitleaks,
using a private committed-tree snapshot and the accepted production supervisor.
It produces reproducible sanitized reports and durable execution evidence.
Run `.venv/bin/python -m factory.cli --help`; the invocation, input limits,
operator-declared authority and evidence files are documented in
[`docs/phase-one-runner.md`](docs/phase-one-runner.md). This slice requires Git,
Gitleaks at `/usr/bin/gitleaks`, Bubblewrap and the Phase 0 Linux prerequisites.
Gitleaks Slice 1 has passed primary QC. Semgrep and Trivy have implementation QC
passes with connected qualification pending. Trivy integration is not an
AI-assessment critical-path item, while remaining a retained conventional security
capability of the broader defense platform. Its complete official database has
been acquired, accepted by Trivy offline, and exercised through a real
Bubblewrap/seccomp adapter smoke. Full independent qualification remains pending.
The original three-scanner qualification was not completed. Phase 1 remains pending,
and its proposed replacement acceptance contract requires Rick + Primary review.
The Semgrep and Trivy contracts are documented in
[`docs/phase-one-semgrep-slice.md`](docs/phase-one-semgrep-slice.md) and
[`docs/phase-one-trivy-slice.md`](docs/phase-one-trivy-slice.md).
The historical scanner runtime evidence-closure gates are documented in
[`docs/phase-one-qualification-plan.md`](docs/phase-one-qualification-plan.md).
The accepted Phase 0 SHA remains the historical baseline. The current tree includes
the separately requested narrow CA-bundle mount fix in `core/scanner.py` and its
focused tests; that change is not a new Phase 0 or Phase 1 acceptance decision.

### Accepted control-plane documentation

The durable Phase 0 control plane and containment proof are documented in
[`docs/phase-zero-persistence.md`](docs/phase-zero-persistence.md) and
[`docs/isolation-proof.md`](docs/isolation-proof.md).
Crash/restart and interrupted-execution handling is documented in
[`docs/recovery.md`](docs/recovery.md).
Production process ownership and fail-closed restart inspection are documented
in [`docs/supervisor-reconciliation.md`](docs/supervisor-reconciliation.md).

The orchestration layer will follow a Claude-harness-style structure: a
supervisor starts bounded sessions, skills describe repeatable workflows,
tools are explicitly allowlisted, and every run produces inspectable state and
audit events. See [`docs/harness.md`](docs/harness.md).
