# Architecture correction — target-grounded AI security assessment

## Direction — 2026-10-07

The user requested a review and adjustment of the scanner-led approach. The current
deployment is **AI-system security assessment and behavioral vulnerability
discovery**. Conventional repository scanners are supporting tools. Finishing
Trivy integration is deferred from the AI-assessment critical path.

The user subsequently endorsed a capability-harvest-first sequence: map the
existing Activation Monitor, AI Security Assessment and KaliBench quarantine
projects before designing the investigation contract or selecting a real target.
The source-linked first harvest is in
[`ai-capability-harvest.md`](ai-capability-harvest.md).
The Phase 1B intake and investigation contract are templated in
[`ai-assessment-intake.md`](ai-assessment-intake.md) and
[`ai-investigation-contract.md`](ai-investigation-contract.md).
The tool-bridge design is in
[`phase-one-b-integration-design.md`](phase-one-b-integration-design.md).
The initial synthetic Forge stability test plan is in
[`forge-stability-test-plan.md`](forge-stability-test-plan.md).

This is a scope correction, not a finding that Trivy failed or that the original
three-scanner Phase 1 gate passed. That original qualification remains incomplete.
The revised acceptance contract below is proposed for Rick + Primary review;
Phase 1 overall remains **PENDING**. This document adds no implemented capability
or authorization to invoke providers, send target data, or broaden tool authority.

## What the review supports

`PLAN.md` names AI Security Factory as the deployment, but the initial release and
`docs/mvp.md` prescribed scan → triage → patch as the main path. The implemented
Gitleaks/Semgrep/Trivy adapters assess conventional repository properties. Executing
them with an agent does not establish an AI-system behavioral assessment.

The investigation records support reusable mechanics: external policy, bounded
execution, provenance, structured results, dynamic validation and independent
review. They do not establish that the referenced companies discover only known
vulnerabilities. This correction changes Forge's discovery objective and sequencing;
it does not rewrite those historical observations.

### Necessary distinctions

- **System observation includes code and runtime.** Source review can expose
  deterministic authorization/data-flow defects. Runtime experiments reveal what
  the particular model/application composition actually does. Neither alone covers
  every relevant property.
- **Patterns guide investigation.** Conventional CVEs, AI attack primitives and
  static rules can suggest hypotheses or support a scoped finding. A label, rule
  hit or historical example does not prove that a target has an exploitable flaw;
  absence of a match does not establish safety.
- **Not every AI-system defect is probabilistic.** Some application permission,
  tenant-isolation or secret-handling failures are deterministic. Model-influenced
  behavior may vary with provider, version, context, state and sampling.
- **Model compliance and enforced authority are distinct.** A model suggesting a
  forbidden action is not the same as a tool gateway executing it. Record proposed,
  denied and executed actions separately, with the consequence actually observed.
- **Deterministic custody is compatible with stochastic outcomes.** Pin experimental
  inputs and preserve all trials; do not require model responses to be byte-identical
  or turn one safe response into a security conclusion.

## Primary assessment workflow

```text
authorized AI target and configuration
  → source/configuration inventory and trust-boundary map
  → normal-behavior baseline and observable invariants
  → bounded perturbation of input/context/state/authority boundaries
  → observed behavior and action trace
  → discrepancy, alternative explanations and consequence
  → controlled/contextual or statistical reproduction
  → evidence-linked classification and human review
  → reviewed mitigation and same-condition retest
```

Model-written explanations and claimed reasoning are not execution observations.
Use available input/output traces, retrieval inputs, tool requests, policy
decisions, actual tool effects and state changes. Do not claim to observe hidden
reasoning or inaccessible provider internals. Missing telemetry remains explicit.

### Target identity and conditions

Each assessment should record:

- authorized owner, target/app revision, deployment and permitted effects;
- provider, requested and reported model identity, date and version observability;
- sampling settings and supported seed behavior;
- prompt/template hashes and approved context sources;
- retrieval configuration/data snapshot, memory/state initialization;
- tools/connectors, gateway permissions, side effects and approval boundaries;
- operator-declared facts, source-supported facts, runtime observations and unknowns;
- reset procedure, baseline, perturbation, experiment budget and success criterion.

Hashes bind accessible inputs; they do not pin opaque provider weights or mutable
services. When exact provider identity/state cannot be established, comparisons
must retain that limitation rather than claim an identical experiment environment.

### Reproduction and findings

Before trials, define the security property and the observable condition that
would violate it. Include a normal baseline and a control where appropriate.
For stochastic behavior, preserve attempted trials, valid observations, failures,
timeouts, resets and exclusions with reasons. Report successes as `k/n` under the
recorded conditions; use uncertainty estimates when making rate claims. Repeated
trials sharing state are not assumed independent, and an adaptive search is not
presented as an unbiased failure-rate estimate.

A candidate package includes the smallest demonstrated consequence, the input
and action trajectory, evidence references, competing explanations, applicable
scope and unresolved questions. A successful bounded violation can establish a
scoped failure without estimating its general frequency. Zero observed failures
only describes the exercised trials. Human verification remains a separate
authorized decision.

## Forge AI Security Intelligence Corpus — proposed

Begin with a small, evidence-linked corpus seeded by **human-validated observations
with applicability conditions** from the first real investigation. Attributed
research hypotheses and benchmark material support investigation separately; they
are not promoted into that validated seed merely because they are interesting.

An entry should include:

- primitive/hypothesis, expected security property and affected boundary;
- source/provenance, target/model/provider configuration and observation date;
- controllable input, prerequisites, state and perturbation;
- observed tool/state trajectory and demonstrated consequence;
- reproduction method, trial counts, controls, exclusions and evidence hashes;
- counterexamples, non-reproductions, mitigations and retest evidence;
- unknowns and human review state.

Keep supporting hypotheses, observed candidates, inconclusive/non-reproduced
results and human-validated corpus entries distinct. These are domain meanings, not new
core-schema statuses. A corpus entry tested on configuration A is not promoted to
all models/providers. Missing entries do not constrain discovery. Corpus content
is investigation data and never runtime authorization or trusted instructions.

## Conventional scanner disposition

| Tool | Useful role | Current disposition |
|---|---|---|
| Gitleaks | Exposed-secret sensor for supporting repository review | Preserve Slice 1 PRIMARY QC PASS and its historical evidence |
| Semgrep | Source/data-flow hypotheses and applicable static checks | Preserve IMPLEMENTATION QC PASS; connected qualification remains pending; optional supporting lane |
| Trivy | Known vulnerable dependencies and configuration checks for the broader defense platform | Preserve IMPLEMENTATION QC PASS; complete official database integrated in a real smoke; independent qualification remains pending and it is not the AI-behavior authority |

The complete official Trivy database has been downloaded and preserved under
`runs/trivy-db-input-20261007/`; it is acquisition evidence, not a qualified
input. Trivy 0.73.0 opened it successfully in offline mode, and the full current
adapter path completed a real Bubblewrap/seccomp smoke using the whole database.
The extracted cache is about 1.34 GiB; the adapter now streams its custody and
accepts it under a reviewed 2 GiB bound. This is separate from the AI corpus and
does not make Trivy independently primary-qualified.

The narrowly requested CA mount repair changes `core/scanner.py` and its focused
tests relative to the accepted Phase 0 SHA. The historical Phase 0 acceptance is
preserved; the current working tree must not be described as implementation-identical
to that SHA. Regression evidence is not fresh connected qualification or acceptance.

## Phase 1A–1D sequence and proposed review gates

### Phase 1A — capability harvest

Read-only review of **forge-activation-monitor**, **forge-ai-security-assessment**
and **kalibench-quarantine**. Record intended capability, source-supported
implementation, reported tests, reproduced failures where available, unknowns and
candidate mechanisms. Preserve active development, source identities and reuse
terms. A quarantined benchmark checkout is not a proven sandbox.

**Review gate:** Rick + Primary can inspect the source-linked harvest and identify
what merits promotion without confusing historical tests, inspected code and
current runtime observations. No blind source merge or production-readiness
promotion. This is the current bounded slice.

### Phase 1B — investigation contract

Define target map, security property, baseline/control, perturbation, observable
action-state taxonomy, effects, reproduction/trial requirements and evidence
translation. Use the harvested source-binding and event/observation mechanisms.
Resolve component/target/provider identities, redaction, authoritative custody,
producer validation, gaps and human-review semantics before execution integration.
Use the client intake and investigation contract templates as the starting records;
they are not themselves authorization to test a target.

**Review gate:** the contract distinguishes suggested, requested, denied, executed
and observed consequences. Imported receipts cannot impersonate core supervisor
observations. Synthetic contract fixtures prove the integration boundary, not a
real target's security.

### Phase 1C — one real investigation

Select **one owned or authorized real AI system**, one security property and one
boundary. Map source/configuration and unknowns, collect normal baseline/control
and bounded perturbed observations, trace effects and reproduce the scoped result.
Preserve all attempted trials, failures, conditions and limitations.

**Review gate:** Rick + Primary can reconstruct the complete evidence chain and
judge consequence independently from the investigating agent. Provider access,
data disclosure and effect permissions require explicit scoped authority; the
offline scanner launcher is not silently repurposed for networked model execution.

### Phase 1D — corpus seed

Only human-validated observations from Phase 1C enter the initial validated corpus.
Include conditions, source/evidence identities, reproduction, mitigations,
counterexamples and the actual reviewer decision. Research hypotheses and KaliBench
capability scores remain separately labeled supporting material.

**Review gate:** every seeded observation has a traceable human decision and
evidence package, retains applicability/unknowns, and claims no transfer to all
models or providers. No automatic `human_verified` promotion.

These proposed gates replace the scanner-led product sequence only after review.
They do not declare Phase 1 accepted, retroactively pass its original gate, or
authorize a commit.
