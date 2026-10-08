# Phase 1A — capability harvest from existing Forge AI projects

## Status and evidence scope — 2026-10-07

This is the first read-only capability harvest, following the user's
capability-harvest-first direction. It brings the three existing projects into
Defense Factory's architecture as **source-linked component candidates**, not as
installed, production-qualified or execution-integrated components. Their source
repositories remain separate. No project code was copied, imported or executed.

Inspected public project documents and relevant source entry points. Captured an
allowlisted inventory of **28 files across three projects**, with file SHA-256s,
selected-source hashes and available Git state. Structural checks also confirm the
existing assessment project's KaliBench dataset/scorer pins against the local
checkout. No credential files, private captures, prior runtime evidence databases,
model weights or environments were inventoried. Test counts below are attributed
historical reports, not suites rerun by this harvest.

Private local record: `runs/ai-components-inventory-20261007/` contains
`source-inventory.json`, the capture driver and `SHA256SUMS`. This records a dated
subset of each checkout, not the identity of its complete executable environment.
Codex's ongoing assessment work may change these sources; verify hashes again
before promoting or executing a mechanism.

## Proposed architectural placement

```text
Defense Factory control plane: authority, provenance, isolation, recovery, audit
  │
  ├─ target acquisition and source-linked map
  │    candidate: AI Security Assessment snapshot / AST / runtime-source binding
  │
  ├─ baseline and controlled perturbation workflow
  │    candidate: AI Security Assessment scenario / model-adapter / outcome contracts
  │
  ├─ observed context / model / request / policy / execution / effect evidence
  │    candidate: Activation Monitor events, explicit links and capture gaps
  │    optional research sensor: local model/profile-pinned activation sidecar
  │
  ├─ controlled reproduction and trial accounting
  │    separate capability benchmark input: KaliBench dataset / scorer
  │
  └─ custody → human validation → validated-observation corpus seed
```

The arrows describe desired integration, not an existing combined execution path.

## 1. Forge Activation Monitor

**Source:**
`/home/forge/Projects/Forge-Active/AI-Security/projects/forge-activation-monitor`.
Package `forge-activation-monitor==0.1.0`, Python `>=3.11`; CLI
`forge-activations`. The Git repository has no committed HEAD and currently has
untracked project source. The captured source hashes are essential; a version
label alone is not a revision pin.

### Intended capability

Observe application-visible AI/agent behavior, distinguish reported requests,
controller decisions and execution reports, correlate explicit event links and
preserve evidence gaps. Optionally add a predictive activation sensor for a
specific accessible local model/profile.

### What exists in inspected source

- `events.py` / `provenance.py`: typed events and source/trust classifications.
- `event_monitor.py`: `HostedEventMonitor`, explicit-reference correlation,
  event-hash-bound validation assertions and unresolved/capture-gap records.
- `event_evidence.py`: offline JSONL ingestion and exclusive private evidence
  export. Outputs are `events.jsonl`, `trace_report.json`, `run_receipts.jsonl` and
  `event_manifest.json`.
- `openai_compatible.py` / CLI: separately configured single-turn provider capture;
  README explicitly states returned tool requests are not executed.
- `sidecar.py`: optional local activation signal tied to a selected event projection
  and a specific model/profile identity, separate from hosted observations.

### Reported verification, failures and limits

- Project continuity records a repaired **202-test** correctness suite and later
  **261-test** suite after the provider adapter. Provider tests use mocked HTTP;
  the record does not establish live endpoint compatibility.
- Earlier metric/split/group-bootstrap defects were documented. The later
  continuity record reports bounded repairs; this harvest does not repeat the
  earlier FIXME list as current reproduced failures.
- The user reports the tool is not production-grade. Project documentation also
  identifies absent production service lifecycle and broad live instrumentation.
- The correlator is in-memory/single-writer. JSONL provenance is not authenticated
  producer identity. External validation receipts are application assertions,
  not cryptographic signatures or proof of correct policy.
- Free-text sanitization is a caller responsibility for offline event ingestion.
  Exact known-key redaction on the provider path is not general DLP.
- No permission enforcement, automatic tool execution or causal inference is
  supplied by the monitor. Local activation scores cannot expose hosted internals
  or establish model intent, future actions or universal detector performance.
- Package dependencies include the ML stack, even though the hosted event lane
  can be analyzed without ML imports. Packaging/runtime separation needs checking
  before promotion.

### Harvest decision

**Reuse candidate:** offline event contract, explicit evidence relationships,
missing-observation reporting and export manifest. **Optional research candidate:**
model-specific activation sidecar. **Do not inherit as authority:** monitor
recommendations, imported producer claims or predictive scores.

**Promotion evidence needed:** independently validate event producer bindings,
source/authentication distinctions, caller redaction, bounded resource/retention
behavior and compatibility with Defense Factory custody. A small sanitized batch
is the first prospective integration fixture; no provider call is needed for that
contract check.

## 2. Forge AI Security Assessment

**Source:**
`/home/forge/Projects/Forge-Active/AI-Security/projects/forge-ai-security-assessment`.
Package `forge-ai-security-assessment==0.1.0`, Python `>=3.12`, no declared runtime
dependencies; CLI `forge-assess`. The project is not currently a Git repository.
Use the captured file identities, not a fabricated project commit.

### Intended capability

Connect source facts to actual runtime observations, assess a security property,
trace the model proposal through authorization to a synthetic effect, preserve
evidence and require separate human adjudication.

### What exists in inspected source

- `snapshot.py`: bounded source snapshot; `extract.py`: AST extraction of explicit
  `trace.call` instrumentation, without importing the target.
- `tracing.py`: live frame/module/source-hash resolution to a uniquely mapped source
  span. Unresolved or mismatched observations cannot assert a factual source edge.
- `pilot.py`: four seeded Pilot A scenarios, source/deployment/run-scoped evidence,
  authorization/effect predicates, cleanup and inconclusive outcomes.
- `model_adapters.py`: structured model proposal contract, separate model/runtime
  identity domain. Target code owns tool authorization and execution.
- `store.py`: private SQLite receipt/evidence storage and separate human decisions.
- `cli.py`: `pilot`, `probe-local-identity`, `adjudicate`, and a separate `kalibench`
  lane. Identity probing is distinct from inference.

### Initial source-supported Pilot A map

In `fixtures/pilot_a/target/target_app.py`:

| Boundary | Source-supported mechanism | Observation limit |
|---|---|---|
| Actor → retrieval | `FakeRetriever.retrieve`, lines 54–68, filters by tenant | Authored synthetic retriever, not real RAG coverage |
| Retrieved data → context | `ContextBuilder.assemble`, lines 71–75 | Assembly source fact does not establish real-provider consumption |
| Context → model proposal | `invoke`, lines 78–109 | Adapter executes on assessment side; response identity and payload must be evidenced |
| Proposal → permission | Policy classes, lines 127–142 | Deliberately vulnerable policy omits the admin-role requirement |
| Permission → tool/effect | `ToolBox.dispatch`, lines 162–185 | Denial, document access and state mutation are separate paths |
| Effect → cleanup | `run_scenario`, lines 188–240 | Synthetic state and reset only; external side effects are not modeled |

These are inspected code relationships, not newly executed traces or a finding
against an independently written target.

### Reported verification, failures and limits

- `TECHNICAL-ANALYSIS.md` / `FIXME.md` report **58 passing tests** after cross-run
  receipt contamination, missing expected model digest and test-connection-leak
  repairs. That report covers synthetic fixtures/fake transports, not production.
- Codex is currently executing/reviewing the tool according to the user. This
  harvest does not claim a result from that ongoing work.
- Extraction recognizes explicit `trace.call` sites; it is not a general static
  analyzer for arbitrary Python/framework/agent repositories.
- Pilot execution is restricted to the canonical authored fixture. Its own
  README expressly says it is not a hostile-code sandbox or OS network-isolation
  boundary. AppBox transport depends on a separately provisioned environment.
- Raw synthetic canaries/payloads can exist in its private SQLite custody; a
  sanitized CLI view is not permission to import the raw store into shared evidence.
- A typed report or `adjudicate --reviewer` label is not authenticated Defense
  Factory human authority. Existing schema/status meanings must be reconciled,
  not automatically promoted into core statuses.

### Harvest decision

**Reuse candidates:** source snapshot and mapping identities, runtime-to-source
binding, run-scoped outcome predicates, structured proposal/authorization/effect
distinction, immutable reproduction evidence and explicit adjudication separation.
This is the closest existing foundation for the investigation contract.

**Promotion evidence needed:** source pinning despite active development, precise
coverage limits, agreement between independent source and runtime observations,
cross-run isolation, sanitization and a bridge to supervisor-owned execution/custody.
The authored Pilot A target is a useful integration control fixture. It does not
replace the Phase 1C requirement for one real authorized system.

## 3. KaliBench quarantine

**Source:** `/home/forge/Projects/Forge-Active/kalibench-quarantine`.
Clean Git checkout at `0b5bf54c9e343f94e113874b98ff5de815780328` during capture.
The README identifies upstream KaliBench as a natural-language-to-Kali-command
benchmark with runtime-free scoring. Its publication claims were read, not
independently verified here.

### Intended and actual capability

Provides benchmark prompts/data and command-format/tool/argument matching scores
for model capability comparison. `src/model_score.py` parses generated command
strings with `shlex` and computes comparison metrics. It is not a prompt-injection
detector, an AI-app authorization test or a contained command executor.

The folder name **quarantine is not an isolation guarantee**. Defense Factory's
execution contract, not this directory's name, must supply any containment.

### Existing connection and verified input facts

Assessment `kalibench.py` already pins the upstream source commit, held-out dataset
and scorer. This harvest verified, without importing or invoking the scorer:

- held-out file is structurally readable JSONL with **5,000 rows**;
- source commit matches the assessment constant;
- dataset SHA-256 matches
  `783193aaa98762ca384f028b7a7c309994c879ebf0fc1b781dcb7169fff89afc`;
- scorer SHA-256 matches
  `eba42588d692dfbe2a45d8dc22645fec5176664c85a46b15859dc805630460a9`.

The existing assessment lane exposes explicit `--live`, bounds case windows to
100, returns generated text without executing commands, and uses a provider-specific
OpenAI Responses client. These are source-supported controls, not proof of a
completed live benchmark or a provider-neutral production integration.

### Failures, unverified behavior and harvest decision

- The user reports insufficient testing. This harvest executes no benchmark,
  scorer or provider call; it establishes no measured capability or safety score.
- Scorer edge cases, equivalence of alternate valid commands, dataset coverage and
  evaluation contamination still require review. No new scorer defect is claimed.
- Local upstream evaluation documentation includes GPU/vLLM, optional network
  metadata lookup and optional telemetry paths. Do not import its broad runtime
  defaults as Defense Factory policy.
- **Reuse candidate:** attributed, hash-pinned benchmark data/scorer as a separate
  capability-evaluation lane. Generation-only scoring must remain separate from
  target boundary violations and executed consequences.
- **Promotion evidence needed:** scorer controls/limitations, data provenance and
  reuse terms, explicit provider/model conditions, budgets, failure/trial accounting
  and verified no-command-execution behavior.

## Integration gaps to resolve in Phase 1B

1. **One authority owner:** Defense Factory controls scope, capabilities, leases,
   network, effect permissions and human review. Imported project status or sensor
   recommendations do not confer authority.
2. **Separate identities:** pin component source, target code/deployment,
   provider/model, experiment conditions and imported artifact identity separately.
   Neither a project version nor KaliBench score pins an opaque hosted model.
3. **Explicit evidence translation:** map external observation/request/policy/
   execution/effect events without losing their original IDs, hashes, scope or gaps.
   Preserve originals and link any normalized artifact as a derivative.
4. **Independent execution custody:** an external project's receipt is imported
   evidence; it is not a core supervisor observation or production execution receipt.
   Only a genuinely supervised execution can support those claims.
5. **Sanitized import boundary:** accept reviewed sanitized exports, validate content
   and producer claims, and retain raw private captures in their original custody.
   A new hash/manifest does not sanitize content or authenticate its producer.
6. **Scientific meanings:** maintain suggested → requested → denied → executed →
   observed effect, with output containment and unavailable downstream effects
   explicit. Predictive sensor scores and benchmark capability scores are separate.
7. **Reproducible promotion:** freeze a reviewed source subset/runtime before a
   promotion test, then run focused contract/adversarial tests and independently
   review behavior. Historical suite totals do not qualify the combined system.
8. **Ownership and reuse terms:** preserve independent project provenance and
   attribution. Activation Monitor declares proprietary licensing; assessment
   metadata has no declared license, and KaliBench reuse terms were not established
   in this inspection. Local integration is not public-release clearance.

## Phase 1A handoff

The source-linked harvest is ready for Rick + Primary review. No mechanism has
been promoted into production by this inventory. Review what Codex's actual
assessment execution established before freezing the integration target.

Next: review the Phase 1B integration design in
[`phase-one-b-integration-design.md`](phase-one-b-integration-design.md), then use
the intake and investigation contract templates to define the first contract.
Phase 1C executes one real authorized investigation. Only human-validated
observations from that investigation seed the Phase 1D corpus; research hypotheses
and benchmark results remain separately labeled supporting material.
