# Defense Factory mechanics investigation brief

## Purpose

Investigate the workflow and control-plane ideas described in OpenAI’s Defense
Factory architecture. This is not a request to copy OpenAI’s implementation.
The goal is to identify candidate controls for the AI Security Factory and
decide what to adopt, adapt, reject, or investigate further.

The Claude mechanics investigation studies **secure agent execution**. This
investigation studies **continuous security operations**:

```text
discovery
→ investigation
→ deduplication
→ exploitability validation
→ ownership
→ tested remediation
→ independent human verification
```

## Boundary to preserve

### Secure Harness question

> How do we securely execute and govern agents?

### AI Security Factory question

> How do we continuously discover, validate, remediate, and independently
> verify AI-security issues?

The factory uses the Secure Harness for execution, provenance, isolation,
policy, approvals, and audit. It adds domain-specific workflows, fixtures,
benchmarks, evidence handling, and doctrine.

## Investigation rules

- Use the public Defense Factory page and linked public material as evidence.
- Separate observed descriptions from proposed design inference.
- Do not assume a diagram proves an enforcement mechanism.
- Do not copy private implementation details or claim access to them.
- Analyze safety implications before recommending automation.
- Treat human verification as a required workflow stage, not a model role.

## Questions to answer

### 1. Control plane and data plane

- Which decisions belong outside the execution environment?
- How are workload orchestration, policy enforcement, and credential control
  separated from agent execution?
- Which policy decisions must be made before a worker starts?
- Which decisions must be rechecked during execution?
- What state crosses the boundary, and how is it authenticated and audited?
- What should the AI Security Factory delegate to the Secure Harness?

### 2. Credential proxying

- What credentials are needed for discovery, validation, source control, and
  remediation?
- Can workers receive capabilities through a proxy instead of raw secrets?
- How should requests be scoped by target, action, identity, and expiry?
- How are outputs prevented from leaking credential material?
- Which operations must always require human approval?
- What is the minimum credential-proxy interface for the first factory release?

### 3. Environment identity

- How does each ephemeral environment receive a verifiable identity?
- Can evidence bind actions to environment, target commit, worker, and session?
- How are environments revoked, expired, and destroyed?
- What prevents one environment from claiming another’s identity?
- Which identity claims belong in provenance and evidence artifacts?

### 4. Host and execution monitoring

- What can be observed independently of model intent?
- Which process, filesystem, network, tool, and container events matter?
- What events should block execution immediately?
- How are monitoring gaps represented in a final report?
- How can monitoring remain outside the worker’s authority?
- What should be mandatory in local-only mode versus a managed deployment?

### 5. Agent harness and skills in the environment

- Which skills run inside the isolated environment and which remain in the
  control plane?
- How are skill versions, inputs, outputs, and permissions declared?
- How are untrusted application artifacts kept separate from policy and
  instructions?
- How does skill execution produce structured evidence rather than prose?
- Which AI Security Factory skills should exist first?

### 6. Discovery and investigation triggers

- What findings can trigger automatic investigation?
- What scope and severity gates are required before triggering?
- How are duplicate triggers merged?
- How are resource limits, time budgets, and escalation rules enforced?
- When must the system stop and request human direction?
- How is prompt injection in a finding or repository prevented from becoming
  workflow authority?

### 7. Deduplication and ownership

- What evidence is needed to identify duplicates safely?
- How are findings linked across scans, commits, services, and environments?
- How is ownership inferred, confirmed, and audited?
- What happens when ownership is ambiguous?
- Which decisions may be automated and which require review?

### 8. Dynamic validation

- What qualifies as a reproducible security finding?
- Which validation actions are safe in a disposable environment?
- What network and state-changing actions need approval?
- How are exploitability, impact, assumptions, and limitations recorded?
- How are disproved and inconclusive results preserved without being lost?

### 9. Remediation workflow

- How does evidence become a patch proposal?
- How are security fixes separated from unrelated changes?
- Which tests and scans must run before review?
- How are regressions, rollback, and patch failure handled?
- Which remediation actions can be automated, and which require a human?

### 10. Independent verification

Define and evaluate this as a hard control:

> Independent verification is a separate human-led reproduction path in which
> a reviewer uses the evidence package and reaches an independent conclusion.

Valid verification may be performed by:

- the operator and an AI partner working from scratch;
- a company security specialist and their AI partner;
- another qualified human reviewer with independent tooling; or
- a separate internal reviewer who was not part of the original finding path.

Agent corroboration is supporting signal. Multiple models agreeing does not
constitute independent verification.

The factory must prepare a verification package containing:

- minimal reproduction steps;
- target repository and commit;
- environment identity and setup;
- evidence references and hashes;
- expected and actual results;
- impact and affected scope;
- required inputs and assumptions;
- tool and model versions;
- uncertainty, counter-hypotheses, and known limitations;
- explicit questions requiring human judgment.

The factory may assist and observe verification, but it must not claim that an
agent-only loop independently verified its own conclusion.

### 11. Evidence flow and audit

- What is the canonical finding identity?
- How are raw scanner results, model analysis, validation artifacts, patches,
  approvals, and verification results linked?
- Which artifacts are immutable or content-addressed?
- How are evidence gaps and monitoring gaps disclosed?
- Can an independent reviewer reconstruct the full chain without trusting the
  original model narrative?

## Required output format

For every candidate control, produce:

| Field | Required content |
|---|---|
| Control | Candidate control name |
| Source evidence | Public page section or linked source |
| Observed behavior | What the source actually states |
| Inferred mechanism | Reasoned interpretation, clearly marked |
| Security benefit | Boundary or assurance provided |
| Security risk | Abuse, bypass, automation, or failure risk |
| Human role | Required human authority or judgment |
| Harness impact | Secure Harness requirement, if any |
| Factory impact | AI Security Factory workflow requirement |
| Decision | Adopt, adapt, reject, or investigate further |

Also produce:

1. Control-plane/data-plane trust-boundary diagram.
2. End-to-end finding workflow diagram.
3. Credential and capability flow diagram.
4. Environment identity and evidence-binding model.
5. Human/AI responsibility matrix.
6. Independent-verification package schema.
7. Automation trigger and approval matrix.
8. Evidence and audit gap list.
9. Prioritized AI Security Factory workflow backlog.

## Decision standard

The factory must optimize for accountable human-AI collaboration:

- AI proposes, explores, correlates, tests within scope, structures evidence,
  and prepares remediation.
- Humans authorize scope, judge consequences, reproduce important findings,
  approve consequential actions, and accept remediation.
- AI autonomy may increase as controls and evidence justify it.
- Human accountability must not disappear.

## Completion record

The candidate-control evidence table, workflow diagrams, human/AI
responsibility matrix, gaps, and Forge decisions are recorded in
[`investigation-results.md`](investigation-results.md). Public architecture
claims are distinguished from implementation evidence.
