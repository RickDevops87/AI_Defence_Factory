# Investigation comparison gate

No Secure Harness Core or AI Security Factory implementation begins until the
Claude mechanics investigation and Defense Factory mechanics investigation have
been compared using the same decision framework.

## Comparison record

Every candidate mechanism must be recorded as:

```text
mechanism
→ observed evidence
→ security property
→ weakness / unknown
→ Forge decision
```

The Forge decision is exactly one of:

- `adopt` — evidence supports using the pattern substantially as observed;
- `adapt` — the security property is valuable, but implementation must change;
- `reject` — the pattern is unsafe, unnecessary, or incompatible;
- `investigate further` — evidence is insufficient for a safe decision.

## Required outputs

- Combined mechanism comparison table
- Secure Harness requirements derived from accepted controls
- AI Security Factory workflow requirements
- Security weaknesses and unknowns that block implementation
- Explicitly rejected patterns and rationale
- Prioritized implementation backlog
- Open questions with owners and exit criteria

## Hard gates

### MUST RESOLVE IN DESIGN BEFORE COMPONENT IMPLEMENTATION

The following must be resolved in design before the corresponding component is
implemented:

- supervisor/worker authorization semantics;
- atomic state transitions and resume rules;
- provenance/tamper-evidence format;
- credential proxy protocol;
- environment identity and evidence binding;
- host-monitor semantics;
- skill/plugin trust model;
- human-verification authorization record.

### DEFER

The following are deferred until the core control plane and local factory loop
have earned them:

- automatic investigation triggers;
- Claude daemon internals not needed by our own supervisor design;
- managed attestation infrastructure;
- large-scale fleet orchestration.

Implementation is blocked only when a required component lacks a design that
understands its trust boundary, permission transitions, resume behavior,
evidence lineage, or consequential approval path well enough to enforce safely.

## Human verification invariant

The factory may automate discovery, triage, reproduction assistance, evidence
packaging, remediation proposals, and retesting. It may never silently promote
its own result to `human_verified`.

Only an authorized human-led verification action can create that state. The
record must include verifier identity, authorization, evidence package,
environment/commit, reproduction outcome, timestamp, and limitations. A model,
worker, workflow, retry, or consensus of agents cannot substitute for it.

## Freeze statement

The conceptual architecture is frozen while both investigations run. New
architecture proposals are deferred unless required to resolve a documented
investigation finding or safety gap.

The comparison gate is accepted for Phase 0 design/build. The AI Security
Factory workflow backlog also incorporates the focused Ramp investigation in
[`ramp-agentic-security-patterns.md`](ramp-agentic-security-patterns.md).

The final pre-build Codex delta review is recorded in
[`codex-security-0.1.18-delta-review.md`](codex-security-0.1.18-delta-review.md).
It adds implementation constraints but does not reopen the conceptual
architecture.
