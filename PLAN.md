# Forge Defense Factory implementation plan

## 1. Mission and first release

Build a neutral, local-first, human-reviewed security harness for repositories
we own or are explicitly authorized to assess. The first release will scan one
repository, preserve evidence, help triage findings, prepare fixes on a branch,
and verify those fixes in an isolated environment.

The project has a secure reusable substrate and one current domain deployment:

- **Secure harness core:** the reusable security control plane, safe enough to
  run independently for verification, training, benchmarking, model
  evaluation, skill testing, and controlled experiments.
- **Current deployment:** AI Security Factory, adding AI-security workflows,
  tools, fixtures, benchmarks, evidence models, and doctrine.

The harness must remain secure and useful without the factory. The AI Security
Factory must use the harness rather than reimplementing session, provenance,
policy, or approval logic. Web3 is a future separate deployment and is not part
of the current implementation scope.

The first release is successful when it can process a real repository from scan
to reviewed patch without giving an agent unrestricted host, network,
credential, merge, or deployment access.

## 2. Non-goals for the first release

- Autonomous production remediation or deployment
- Scanning arbitrary external systems
- Credential harvesting, exploit development, persistence, or lateral movement
- A multi-tenant service
- Cloud orchestration
- Automatic Git push, merge, or issue creation
- Replacing human security review
- Supporting every scanner or programming language
- Web3 security workflows or shared cross-domain orchestration

## 3. Fixed principles

1. **Authorized scope only:** every run names its target repository and owner.
2. **Least privilege:** each skill receives only the tools and paths it needs.
3. **Isolation:** analysis happens in a disposable workspace/container.
4. **Evidence first:** findings need source, tool, version, command, and test
   evidence.
5. **Human approval:** state-changing, networked, credentialed, and external
   actions pause for review.
6. **Reproducibility:** runs record inputs, configuration, tool versions, and
   outputs.
7. **Fail closed:** unavailable policy, ambiguous scope, or failed isolation
   stops the run.

## 4. Target architecture

```text
CLI / local UI
      |
Supervisor and policy engine
      |
Session manager ---- audit/event store
      |
Disposable workspace manager
      |
Agent harness
  |       |        |
Skills  tools   model adapter
      |
Target checkout + test environment
```

### Components

- **CLI:** starts, pauses, approves, resumes, and reviews runs.
- **Supervisor:** validates scope, loads policy, schedules skills, and enforces
  approval gates.
- **Session manager:** creates a unique run directory and immutable run
  metadata.
- **Policy engine:** evaluates target, tool, path, network, and write requests.
- **Workspace manager:** creates disposable copies/containers and removes them
  after retention expires.
- **Tool adapters:** narrow wrappers for Semgrep, Gitleaks, Trivy, Git, and the
  test runner.
- **Skill registry:** versioned workflow definitions with declared inputs,
  outputs, tools, and permissions.
- **Model adapter:** sends only approved context to a configured model endpoint.
- **Evidence store:** SQLite initially; stores findings, events, approvals,
  artifacts, and verification results.

## 5. Agent harness contract

Every session must have:

- a unique session ID;
- target repository and commit;
- operator and authorization record;
- policy version;
- enabled skills and tools;
- filesystem and network permissions;
- model/provider metadata;
- retention and cleanup policy;
- append-only audit events.

Every tool invocation records command identity, arguments after secret
redaction, start/end time, exit code, output artifact, and approval ID when
required.

Agents return structured results rather than arbitrary prose:

```text
status: complete | blocked | inconclusive | failed
evidence: artifact references
claims: claim + confidence + supporting evidence
proposed_actions: action + required approval
```

## 6. Agent provenance and behavioral integrity

Agent identity and behavioral controls are security-critical session inputs,
not informal metadata. Every session must record a signed or tamper-evident
provenance manifest containing:

- `agent_role_id` — the declared role and version permitted to act;
- `base_model_id` — exact model family, version, and runtime identifier;
- `provider` — model provider or local runtime;
- `system_policy_hash` — hash of the system policy/instruction bundle;
- `doctrine_version` — version of the active operating doctrine, if any;
- `skill_set_hash` — hash of the resolved skills and their versions;
- `tool_manifest_hash` — hash of the tools, adapters, versions, and permissions
  exposed to the session;
- `memory_context_source_set` — identifiers and hashes for memory, retrieval,
  repository instructions, and other context sources supplied to the agent;
- `session_parent` — parent session ID, or null for a root session;
- `lineage` — the ordered chain of parent/child sessions and delegated roles;
- `operator_authorization` — operator identity, authorization scope, approval
  reference, and expiry.

The harness must be able to answer, for every action:

> What exactly am I running, under whose authority, with which behavioral
> control plane?

It must also be able to compare the active manifest with a trusted baseline and
answer:

> Did any model, provider, policy, doctrine, skill, tool, context source,
> authority, or lineage value change since the trusted baseline?

### Integrity requirements

1. Create the provenance manifest before the first model or tool invocation.
2. Hash canonical, versioned inputs; do not hash only display names.
3. Store the baseline manifest and active manifest with the session audit log.
4. Re-check hashes before each consequential skill and approval-gated action.
5. Invalidate or pause the session on unexpected drift.
6. Require explicit re-authorization for an intentional change.
7. Record model/provider failures and fallback transitions as provenance events.
8. Never allow untracked prompt, memory, tool, or policy injection into a
   session.

The provenance manifest is itself an audit artifact. It must not contain secret
values; it may contain identifiers, hashes, versions, scopes, and references to
access-controlled records.

## 7. Skills and permissions

### `inventory-repository`

Read-only checkout inspection. Identifies language, package managers, tests,
build commands, security policy files, and ownership hints.

### `scan-repository`

Runs approved static and dependency scanners. No network by default; package
metadata must come from preconfigured caches or an explicit approval.

### `triage-finding`

Reads a finding and relevant source context. It may classify, deduplicate, and
request validation. It cannot modify source or contact external systems.

### `validate-finding`

Runs a bounded reproduction in a disposable environment. Any network or
state-changing test requires approval. It must preserve reproduction evidence.

### `prepare-fix`

Creates a patch on a non-default branch, runs focused tests, and reports
regressions. It cannot push or merge.

### `verify-fix`

Re-runs relevant tests and scanners against the patched checkout. Production
verification is out of scope until a separate policy is approved.

## 8. Data model

Initial SQLite entities:

- `targets`: repository, owner, allowed ref, authorization, scope status
- `sessions`: run metadata, policy/version, lifecycle state
- `events`: append-only audit records
- `tools`: tool/version/adapter metadata
- `findings`: normalized security findings and fingerprints
- `evidence`: reports, logs, source references, and test artifacts
- `approvals`: requester, reviewer, requested action, decision, timestamp
- `patches`: branch, commit, tests, scanner results, review state
- `provenance_manifests`: canonical session manifests, trusted baseline,
  hashes, lineage, and drift status
- `provenance_events`: manifest creation, comparison, fallback, drift, and
  re-authorization events

Secrets must never be stored in findings, prompts, logs, or artifacts.

## 9. Delivery phases and gates

### Phase 0 — governance, threat model, and provenance baseline

Deliverables: authorization record format, policy format, retention rules,
threat model, example target configuration, canonical provenance manifest
schema, trusted-baseline format, hash/signature strategy, and drift policy.

**Gate:** we can explain exactly what the system may access and what it cannot,
and every session can be reconstructed as an authorized, integrity-checked
agent configuration.

### Phase 0 implementation checkpoint — current

The Phase 0 vertical slice now includes the canonical records, fail-closed state
guards, capability/lease checks, tamper-evident audit chain, complete evidence
lineage, SQLite persistence for sessions/provenance/policy/approvals/events, and
an independently verified bubblewrap containment proof. The deterministic scanner
path has a production bwrap command contract and explicit test-only launcher mode.

Namespace isolation is not treated as seccomp evidence. `require_seccomp` now
requires the trusted profile bytes, a passed profile FD, an exact `--seccomp FD`
command, and an in-sandbox `Seccomp: 2` observation before evidence acceptance.
Crash/restart recovery and durable supervisor-owned execution transactions now
record interrupted runs as `recovery_required` and roll back injected failures;
the local supervisor now binds real process identity, observes exit, and performs
fail-closed restart reconciliation before a recovery handoff. Production scanner
outputs and receipts are durably committed against that observation. See
`docs/supervisor-reconciliation.md` for the exact boundary and QC targets. No
model or broad scanner integration is authorized by this checkpoint.

### Phase 1 — deterministic scanner runner

Deliverables: local CLI, target checkout validation, Semgrep/Gitleaks/Trivy
adapters, run directories, redacted logs, and exit-state handling.

**Gate:** scans run without a model and produce reproducible reports.

### Phase 2 — findings and evidence store

Deliverables: SQLite schema, fingerprints, deduplication, report import, and
human-readable finding review.

**Gate:** repeated scans do not create uncontrolled duplicate findings, and
every finding links to raw evidence.

### Phase 3 — bounded harness

Deliverables: session lifecycle, skill registry, tool allowlists, policy checks,
approval queue, model adapter, and append-only audit events.

**Gate:** a simulated agent cannot invoke a disabled tool or cross its
workspace boundary.

### Phase 4 — triage and validation

Deliverables: triage skill, disposable validation environment, reproduction
artifact handling, and inconclusive/blocked states.

**Gate:** validation is limited to the selected target and cannot reach the
host or unauthorized network targets.

### Phase 5 — patch preparation and verification

Deliverables: isolated branch workflow, focused tests, rescanning, patch report,
and review summary.

**Gate:** no merge, push, deployment, or external ticket update is possible
without explicit operator approval.

### Phase 6 — optional integrations

Only after the local workflow is reliable: GitHub/GitLab, issue tracking,
credential proxy, remote runners, notifications, and deployed-fix checks.

Each integration gets its own threat model and approval policy.

## 10. Testing strategy

- Unit tests for policy decisions, fingerprints, redaction, and state machines
- Adapter tests using fixed scanner fixtures
- Permission tests attempting forbidden filesystem, network, and tool access
- Crash/restart tests for resumable sessions
- Golden tests for structured agent results
- End-to-end test repository containing known safe vulnerable patterns
- Manual review of every state-changing approval path
- Provenance tests for changed model, provider, policy, doctrine, skill, tool,
  context, authority, and lineage inputs
- Drift tests proving unexpected changes pause the session before consequential
  actions
- Re-authorization tests for intentional baseline changes

## 11. Operational rules

- Start with one local repository.
- Use a dedicated non-production account where an integration is unavoidable.
- Keep reports and session state outside Git.
- Pin tool versions before comparing scan results.
- Retain enough evidence to reproduce a decision, then delete temporary
  workspaces.
- Review model output as untrusted analysis, not as authorization.
- Treat provenance drift as a security event, not a warning to ignore.
- Keep trusted baselines under protected review and version control.

## 12. Decisions to make before implementation

These are the only choices needed to start Phase 0:

1. Which first repository is authorized for scanning?
2. Should the first runner use Docker or Podman for disposable environments?
3. Which local model/provider may receive source snippets?
4. What retention period should apply to reports and session logs?
5. Should the initial interface be CLI-only?

## 13. Non-toy quality bar

The AI Security Factory is intended to become a serious defensive security
system. A feature is not complete because an agent produced plausible text or
because a scanner returned findings. It must have enforceable behavior and
evidence.

Every production-bound capability must provide:

- a clear authorization and scope model;
- deterministic inputs and recorded tool/model versions;
- isolation and least-privilege enforcement;
- provenance and behavioral-integrity coverage;
- structured outputs with evidence references;
- explicit blocked, failed, and inconclusive states;
- adversarial tests for bypass and prompt injection;
- recovery behavior for crashes, timeouts, and partial runs;
- audit records sufficient for independent review;
- human approval for consequential actions;
- documented limits and known failure modes.

The minimum acceptance standard is a reproducible, reviewable run—not a
successful happy-path demonstration. We will not add broad integrations or
autonomy until the local control plane passes its security and reliability
gates.

## 14. Implementation freeze and comparison gate

The conceptual architecture is frozen while the Claude harness mechanics and
Defense Factory mechanics investigations are completed. No Secure Harness or
AI Security Factory implementation begins before the comparison gate in
[`docs/investigation-comparison-gate.md`](docs/investigation-comparison-gate.md)
is satisfied.

The comparison must map each mechanism through observed evidence, security
property, weakness/unknown, and a Forge decision: adopt, adapt, reject, or
investigate further.

The factory may automate more of the workflow over time, but it can never
silently promote its own output into `human_verified`. That state requires an
authorized human-led verification action with a recorded evidence package.

## 15. Evidence gate status

The Claude mechanics, Defense Factory mechanics, Ramp pattern, and pinned
Codex Security delta investigations are complete. Forge has accepted the
comparison decisions and the blocker/defer split. The evidence gate is passed
for Phase 0 design/build.

Phase 0 must still resolve each component’s security invariants before that
component is implemented. Deferred work remains deferred; passing this gate is
authorization to begin the design/build phase, not permission to bypass the
required design records or hard invariants.

## 12. Open-source sequencing

### Secure harness first

The first public repository should contain the secure generic control plane and
safe examples. It must not require Forge credentials, private infrastructure,
or proprietary instructions. Public documentation should explain extension
points for domain skills, policies, tool adapters, benchmarks, evidence
pipelines, and model providers.

### Forge layer second

Forge-specific material should be added as a separate factory package or
repository layer. It may depend on the secure harness, but the harness must
not depend on a factory.
Forge additions will include:

- methodology and doctrine;
- benchmark definitions and evaluation harnesses;
- organization-specific severity and routing policy;
- curated skills and prompts;
- operating procedures and review checklists;
- private integrations and deployment configuration.

### Release gate

Before the first public release, remove private names, credentials, internal
paths, unpublished prompts, proprietary datasets, and organization-specific
assumptions. Run the example workflows from a clean checkout using only public
dependencies.
