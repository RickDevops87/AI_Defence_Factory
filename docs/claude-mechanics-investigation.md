# Claude harness mechanics investigation brief

## Purpose

Investigate the actual Claude-style harness mechanics that matter for building
the Secure Harness Core. This is not a general architecture overview. The
objective is to trace trust boundaries, authorization paths, state transitions,
and enforcement points well enough to make implementation decisions.

The conceptual boundary is already approved:

```text
Secure Harness Core
├── standalone verification / training / evaluation
└── AI Security Factory
    └── AI-specific workflows, attacks, benchmarks, evidence, doctrine

Future separate deployment:
Secure Harness Core
└── Web3 Security Factory
```

Do not merge AI and Web3 domain logic. Do not copy private runtime state,
credentials, control keys, transcripts, caches, or Forge doctrine into public
artifacts.

## Investigation rules

- Inspect implementation files and configuration, not only directory names.
- Follow each behavior from entry point to enforcement point and persistent
  state.
- Separate observed facts from inference.
- Record file paths, symbols, commands, and relevant excerpts as evidence.
- Do not execute destructive actions or alter the live Claude harness.
- Redact secrets and treat runtime data as sensitive.
- If a mechanism cannot be established from available evidence, mark it
  `unknown` rather than filling the gap with assumptions.

## Questions to answer

### 1. Agent loading and override precedence

- Where are agent definitions discovered?
- What formats and schemas are accepted?
- How are local, project, plugin, and built-in definitions layered?
- What wins when definitions conflict?
- Are loaded definitions hashed, versioned, signed, or merely read from disk?
- Can a prompt, repository file, plugin, or model alter an agent definition at
  runtime?
- How would the Secure Harness make role identity and override precedence
  explicit and attestable?

### 2. Daemon authorization and worker dispatch

- What starts the daemon and what identity does it run as?
- How does a client authenticate to it?
- How are workers registered, named, leased, and revoked?
- How are dispatch messages authenticated and correlated to sessions?
- What prevents a worker from impersonating another worker or supervisor?
- What happens after daemon restart or worker crash?
- Which parts should become Secure Harness supervisor invariants?

### 3. Job state and state transitions

- Identify the job state machine and all valid transitions.
- Locate creation, pause, resume, cancellation, timeout, failure, and cleanup
  paths.
- Determine whether transitions are atomic and durable.
- Identify race handling, locks, leases, and stale-state recovery.
- Determine whether state transitions are policy-enforced or convention-based.
- Define the minimum state machine and transition audit needed by the Secure
  Harness.

### 4. Resumability and permission restoration

- What context is restored when a job resumes?
- Which model, provider, system policy, skills, tools, approvals, memory, and
  filesystem permissions are restored?
- Are restored permissions revalidated or inherited blindly?
- Can a resumed job outlive authorization expiry or policy changes?
- What should be persisted as a signed/hash-bound resume manifest?

### 5. File history and checkpointing

- What triggers file-history snapshots?
- Are snapshots before-write, after-write, session-based, or tool-based?
- Can snapshots be tampered with or deleted by the worker?
- How are versions linked to sessions and tool calls?
- What is the rollback and recovery contract?
- Which artifact-lineage guarantees are required in the Secure Harness?

### 6. Hook execution order

- Enumerate session-start, prompt/context, pre-tool, post-tool, stop, failure,
  and session-end hooks.
- Establish exact ordering, failure behavior, timeout behavior, and retry
  behavior.
- Determine whether hooks run inside or outside the model-controlled process.
- Identify which hooks can block, mutate, redact, or only observe.
- Identify bypasses and race windows.
- Map the required Secure Harness enforcement middleware.

### 7. MCP and tool grants

- How are tools discovered and loaded?
- How are MCP servers authenticated and authorized?
- Are permissions explicit per session, inherited from the host, or ambient?
- Can plugins add tools dynamically?
- How are tool arguments, paths, network destinations, and side effects checked?
- Are tool outputs classified as trusted evidence or untrusted context?
- What must the Secure Harness reject by default?

### 8. Model/provider fallback

- Where is model selection made?
- What triggers fallback and who authorizes it?
- Does fallback preserve role, system policy, doctrine, skills, tool grants,
  context restrictions, and data-handling policy?
- Is fallback recorded as a provenance event?
- Can a provider receive data it was not approved to receive?
- What is the Secure Harness fail-closed behavior for fallback drift?

### 9. Persistent versus session-local state

Build a state inventory covering:

- configuration;
- role and skill definitions;
- model/provider metadata;
- memory and retrieved context;
- job state and timelines;
- approvals and authorization;
- tool grants;
- file history and artifacts;
- logs and telemetry;
- caches and temporary workspaces.

For each item, record owner, lifetime, mutability, integrity protection,
retention, sensitivity, and whether it enters the provenance manifest.

### 10. Provenance versus logging

- Which values are cryptographically hashed or signed?
- Which values are only written to logs?
- Are manifests canonicalized before hashing?
- Is there a trusted baseline and drift comparison?
- Are lineage and operator authority bound to actions?
- Which claims are auditable after the fact but not enforceable at runtime?
- What must be promoted from logging to enforcement in the Secure Harness?

### 11. Plugin influence on the control plane

- What code can plugins execute?
- Can plugins register hooks, tools, agents, commands, or model providers?
- Can plugins modify policy, manifests, routing, or audit records?
- What trust is required before installation or activation?
- Are plugin versions and content hashed?
- What is the Secure Harness plugin trust and quarantine model?

## Required output format

For every investigated mechanism, produce a table with these columns:

| Field | Required content |
|---|---|
| Area | One investigation question group |
| Observed implementation | Direct evidence with path/symbol/command |
| Inferred behavior | Reasoned interpretation, clearly marked |
| Security strength | What boundary or property it provides |
| Security weakness | Bypass, ambiguity, or missing enforcement |
| Unknown | Evidence that is still missing |
| Forge decision impact | Adopt, adapt, reject, or investigate further |

Also produce:

1. A trust-boundary diagram from operator to supervisor, worker, tools,
   plugins, model/provider, workspace, and persistent stores.
2. A session lifecycle sequence diagram including resume and fallback.
3. A state inventory separating persistent and session-local data.
4. A hook/tool authorization matrix.
5. A provenance gap list showing logged-only versus enforced controls.
6. A prioritized implementation backlog for Secure Harness Core.
7. A list of patterns deliberately rejected and why.

## Decision standard

Do not recommend adopting a pattern because it is convenient or present in the
Claude harness. Recommend adoption only when the evidence shows that it is
compatible with:

- standalone secure operation;
- fail-closed policy enforcement;
- explicit provenance and behavioral integrity;
- least privilege and isolation;
- reproducible evidence;
- safe resumability;
- human approval for consequential actions.

The output is an investigation artifact, not permission to implement or copy
the existing harness.

## Completion record

The evidence tables, trust-boundary analysis, weaknesses, and Forge decisions
are recorded in [`investigation-results.md`](investigation-results.md). The
Claude-specific findings are in section 1; unresolved mechanics are explicitly
marked `investigate further` rather than inferred.
