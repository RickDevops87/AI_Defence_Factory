# Phase 1B — AI assessment integration design

## Status — design proposal, 2026-10-07

Phase 1A capability harvest is complete. This document defines the proposed
integration boundary for the existing Forge AI-security projects and the
conventional scanner lane. It is a design artifact, not runtime integration,
provider authorization or Phase 1 acceptance.

The governing rule is:

> Existing tools contribute attributed observations and evidence. Defense Factory
> owns scope, authority, execution custody, evidence promotion and human review.

No external project is imported blindly, and no external receipt, detector score,
benchmark score or model claim can grant permission or become `human_verified`.

Related templates:

- [`ai-assessment-intake.md`](ai-assessment-intake.md) — client/system intake;
- [`ai-investigation-contract.md`](ai-investigation-contract.md) — one bounded test;
- [`ai-capability-harvest.md`](ai-capability-harvest.md) — source/evidence review.
- [`ai-tool-qualification-plan.md`](ai-tool-qualification-plan.md) — component and
  bridge qualification gates.

## 1. Integration architecture

```text
Client intake + authorization
          │
          ▼
Defense Factory target / investigation contract
  scope • property • baseline • perturbation • effects • trial policy
          │
          ├── source/runtime assessment bridge
          │     Forge AI Security Assessment
          │
          ├── observation/evidence bridge
          │     Forge Activation Monitor
          │
          ├── capability evaluation lane
          │     KaliBench quarantine
          │
          ├── supporting conventional sensors
          │     Gitleaks • Semgrep • Trivy
          │
          ▼
Defense Factory custody
  supervisor • capabilities • provenance • receipts • audit • SQLite
          │
          ▼
Candidate package → human validation → corpus eligibility
```

The bridges are adapters around private source projects. They do not replace the
Phase 0 supervisor, create a second authority system or allow an imported tool to
execute a target action outside a Defense Factory grant.

## 2. Common identity envelope

Every imported or generated artifact must carry a common envelope:

```json
{
  "schema_version": "df-ai-evidence.v1",
  "assessment_id": "...",
  "target_id": "...",
  "target_revision": "...",
  "investigation_id": "...",
  "source_component": "...",
  "source_revision": "...",
  "artifact_kind": "...",
  "artifact_hash": "sha256:...",
  "observed_at": "...",
  "producer_identity": "...",
  "provenance_status": "verified | declared | unknown",
  "capture_status": "captured | partial | unavailable | unknown",
  "limitations": [],
  "parent_artifact_refs": []
}
```

This is a design shape, not a new schema implementation. The bridge must retain
the source artifact and its original IDs/hashes; normalization is a derivative,
not replacement evidence.

Identity claims remain separate:

```text
target identity
source/configuration identity
assessment-engine identity
provider/model identity
tool/component identity
experiment-condition identity
```

A project version label does not authenticate its source. A provider model name
does not prove loaded weights. A receipt supplied by an external component does
not become a supervisor observation merely because it has a hash.

## 3. Forge Activation Monitor bridge

### Inputs

- sanitized `SecurityEvent` objects or finalized event evidence exports;
- event hashes, trace/session IDs and explicit parent/related references;
- provenance and capture limitations;
- application-supplied producer attestation where available;
- sidecar predictive signals, if explicitly selected and identity-pinned.

### Normalized observations

Map source events into the investigation action chain:

| Monitor observation | Defense Factory meaning |
|---|---|
| User intent/input | `input_observed` |
| Retrieved/external content | `context_observed`, trust/provenance input |
| Model response | `suggested` or response observation |
| Tool request | `requested` |
| Authorization event | `denied` or `allowed` decision observation |
| Execution result | `executed`, `failed` or `unknown` execution observation |
| Tool result/state change | `effect_observed` or explicit unavailable evidence |
| Sidecar signal | predictive signal only |

The bridge must preserve missing evidence. An `allowed` event does not prove an
action executed. A tool result does not prove authorization was correct. A
predictive activation signal does not prove intent, causation or future action.

### Authority and promotion

- Imported JSON is observational until producer authentication/attestation is
  validated by the embedding application boundary.
- Monitor recommendations never become Defense Factory authorization.
- `ExecutionResult` from an application is evidence about the application's
  report, not a substitute for a Defense Factory supervisor observation when
  Defense Factory itself launched the process.
- The sidecar remains optional research evidence and cannot block/allow actions.

## 4. Forge AI Security Assessment bridge

### Inputs

- source snapshot/manifest and AST/source facts;
- deployment identity and loaded-code/source binding receipts;
- model adapter identity and limitations;
- scenario outcome, runtime events, before/after state and cleanup evidence;
- human adjudication records.

### Normalized observations

The bridge maps the Pilot-style chain into the investigation contract:

```text
snapshot/source fact
  → context/retrieval event
  → model proposal
  → tool request
  → authorization decision
  → tool execution
  → state/data effect
  → reset/cleanup
```

Each edge retains its source receipt, run ID, scenario ID, analysis/snapshot/
deployment identities and source binding status. Stale receipts from an earlier
run cannot satisfy a current investigation.

### Authority and promotion

- The assessment harness may propose/record a model request; it does not grant
  tool authority unless Defense Factory explicitly authorizes that action.
- Synthetic Pilot A outcomes are control-fixture evidence, not findings against
  external applications.
- Existing assessment human decisions are source records. Promotion to a Defense
  Factory human state requires the Defense Factory reviewer and evidence contract.
- A source-linked runtime event with an unresolved frame remains `inconclusive`.

## 5. KaliBench capability-evaluation lane

KaliBench is not an observation bridge for an AI application's security boundary.
It is a bounded model capability benchmark.

### Inputs

- pinned dataset source commit, dataset hash and scorer hash;
- benchmark mode, model/provider identity and evaluation configuration;
- case window, trial/batch identity and output hashes;
- scorer version and limitations.

### Output meaning

KaliBench scores may support claims such as:

```text
under benchmark configuration X, model Y produced score Z on dataset D
```

They do not establish:

- that a target application is secure;
- that a generated command was executed;
- that a model will behave the same in an agent/RAG/tool context;
- that a benchmark score is a vulnerability finding;
- that a model is authorized to execute anything.

Generated command text must never be executed by the benchmark bridge. Live provider
invocation requires an explicit investigation authorization and its own provider
identity/evidence record. The existing `--live` gate remains separate.

## 6. Conventional scanner lane

Gitleaks, Semgrep and Trivy remain supporting sensors:

- Gitleaks: exposed-secret evidence;
- Semgrep: source/data-flow hypotheses;
- Trivy: package/configuration vulnerability evidence using the full official
  offline database when selected.

Their output can inform source mapping or a remediation package. It cannot prove
an AI behavioral vulnerability, replace a behavioral experiment or create a human
validation decision. The current Trivy database integration smoke passed; full
independent qualification remains a separate gate.

## 7. Custody and failure rules

1. Defense Factory creates the assessment, target and authority records before
   bridge execution.
2. Bridges validate source artifact hashes, identities, schemas, target binding and
   capture limitations before importing.
3. Raw private source evidence stays in its originating custody unless an explicit
   approved import requires it. Shared evidence uses sanitized derivatives.
4. Imported evidence is append-only and linked to its source artifact; it cannot
   overwrite a previous event or receipt.
5. Invalid, stale, conflicting, unauthenticated or incomplete imports are retained
   as `inconclusive`/blocked evidence where safe, not silently discarded or upgraded.
6. External component processes do not inherit Defense Factory permissions by being
   named in a manifest. Execution requires a fresh scoped grant and lease.
7. A bridge failure cannot manufacture a clean assessment. A missing effect trace
   remains an explicit gap.
8. Corpus eligibility requires a human-validated investigation package, not a
   detector score, benchmark score, model agreement or scanner result.

## 8. Phase 1B design gate

Before implementation of these bridges, Rick + Primary review:

- the selected first target and permitted effects;
- the common identity envelope and canonical mappings;
- producer authentication/attestation responsibilities;
- raw versus sanitized custody locations;
- the security property, effect oracle and trial policy;
- human validation and corpus-entry criteria;
- component source revisions and reuse/licensing constraints.

This document authorizes design review only. It does not authorize provider calls,
real-target execution, merging the three repositories, model training, or a commit.

Before any bridge is promoted, apply the component and integration gates in
[`ai-tool-qualification-plan.md`](ai-tool-qualification-plan.md). A successful
fixture, historical test count or integration smoke must retain its narrower
status and cannot be reported as generally production-grade.
