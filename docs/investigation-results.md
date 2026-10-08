# Completed investigation results

This document closes the first mechanics investigation pass for the Secure
Harness and AI Security Factory. It compares the observed Claude Security
plugin mechanics with the public Defense Factory architecture description.

The evidence supports architecture decisions, not source-code copying. Private
runtime state, credentials, control keys, transcripts, caches, and Forge
doctrine are excluded.

**Later direction update:** these observations and comparison decisions remain
historical evidence. The 2026-10-07 review revises the scanner-first product
sequencing toward target-grounded AI-system assessment; see
[`ai-assessment-direction.md`](ai-assessment-direction.md). Public descriptions
of discovery and dynamic validation do not establish that the referenced systems
find only known vulnerabilities. Borrowed harness controls and Forge's assessment
objective are separate decisions.

## 1. Claude mechanics findings

| Mechanism | Observed evidence | Security property | Weakness / unknown | Forge decision |
|---|---|---|---|---|
| Role separation | `claude-security.md` defines Security Lead, researchers, verifiers, patch generators, patch verifiers, and fresh researchers | Limits task scope and separates finding, verification, and remediation | All roles operate through the same session authority; exact runtime identity binding is not established | **Adapt** — separate roles plus cryptographic session/tool identity |
| Workflow orchestration | `scan.js` defines inventory, threat model, research, sweep, and three-lens panel; job requires the Workflow tool | Gives scans a repeatable staged pipeline | Workflow authorization and worker permissions are not fully exposed by the plugin | **Adapt** — supervisor-owned state machine and grants |
| Structured outputs | Workflow schemas require findings, coverage, votes, candidate IDs, and verifier verdicts | Makes results machine-checkable and prevents free-form tallying | Model output still enters the system through a model runtime; schema validity is not truth | **Adopt** — add evidence/provenance validation |
| Coverage accounting | Inventory requires each top-level directory to be scanned or explicitly skipped; coverage records files read/not reached | Prevents silent “clean” claims from incomplete scope | Coverage is based partly on agent-reported reading; hostile runtime containment is absent | **Adapt** — independent filesystem observation |
| Verification panel | `scan.js` dispatches a three-lens panel; `save_result.py` records panel votes and continuation chains | Challenges false positives and computes a verification status in code | It is agent corroboration, not human independent verification; models can share context or failure modes | **Adapt** — useful corroboration, never `human_verified` |
| Machine-computed status | `save_result.py` folds findings/votes/coverage; renderer derives the stamp status | Prevents the report author from inventing a verification tally | Integrity of the complete runtime/control plane is not established by the report alone | **Adopt** — bind status to signed/tamper-evident provenance |
| Prompt-injection handling | Role and workflow text treats repository/report/subagent content as data, not instructions; `scan.js` fences untrusted content | Reduces instruction injection from code and findings | Plugin README says the trusted-code model is not a defense against a hostile repository; no full isolation | **Adapt** — context taint labels plus isolated workers |
| No-network scan rule | Role/job documentation says scans make no network calls; fixed Git environment suppresses prompts | Reduces exfiltration and scope expansion | Enforcement relies on job/tool behavior; host/session network boundary is not independently proven | **Adapt** — control-plane network policy outside model |
| Git safety | Jobs use fixed Git environment; scan disables global config and hooks; patch clone sets `core.hooksPath=/dev/null` | Avoids prompts and repository hook execution in defined paths | The plugin itself runs in the user session and trust model; broader host effects are not contained | **Adopt/adapt** — preserve fixed command wrappers inside sandbox |
| Patch isolation | Patch job clones a scratch workspace, uses detached PATCH BASE, stages diff, verifies, then writes patch files; user checkout is not touched | Separates proposed changes from user tree and creates reviewable artifacts | Job documentation explicitly says this is not an isolation boundary and trusts the generator environment | **Adapt** — container/VM boundary and host monitoring |
| Patch quality gate | Verifier must assess targetedness, no new vulnerability, and behavior unchanged; fresh researcher challenges the patch | Strong remediation discipline and decline behavior | Project tests can run inside a potentially untrusted workspace; no human acceptance in the job itself | **Adopt/adapt** — human acceptance remains required |
| Stale-report handling | Patch job checks report revision, HEAD, dirty state, snippets, and current code | Prevents patching code the report did not see | Exact provenance of model/policy/skill context is not part of the report contract | **Adapt** — include full behavioral manifest |
| Redaction | Plugin writes JSONL/SARIF/report then dispatches a redactor; hard-coded credential values are withheld by design | Reduces secret leakage in reports | README calls redaction a model best effort, not a guarantee | **Adapt** — deterministic pre-output secret handling plus human review |
| Lifecycle hooks | `hooks.json` has prompt expansion, post-tool, post-tool failure, permission request hooks; `hooks.py` emits metrics and checks helper commands | Provides lifecycle observation and telemetry | Metrics hooks are asynchronous and mostly observational; exact blocking/enforcement scope is limited | **Adapt** — mandatory synchronous policy hooks for security actions |
| Plugin versioning | `plugin.json` has version `0.12.0`; scripts read manifest version for metrics | Supports version identification | Version is not enough to prove content integrity or trusted distribution | **Adapt** — content hashes/signatures and baseline comparison |
| Model/provider identity | Local Astra agent file declares route identity and warns the displayed model may differ from underlying proxy model | Shows why actual provider identity matters | Agent file is configuration text; no universal session-level attestation observed | **Adapt** — provider/model identity is mandatory provenance |
| Daemon/worker control | Local roster evidence showed protocol, supervisor PID, and worker list; no worker was active during inspection | Indicates a possible control-plane/worker registry | Dispatch authorization, leases, message authentication, and restart semantics remain unknown | **Investigate further** — do not design from filenames alone |
| Persistent job state | `jobs/*/state.json` contains state, session IDs, provider env, cwd, backend, and resume IDs | Supports resumability and operational recovery | State file is descriptive evidence; atomicity, authorization restoration, and tamper resistance are unknown | **Investigate further** |

### Claude conclusion

The strongest reusable patterns are staged workflows, role separation,
structured schemas, coverage accounting, code-computed status, stale-report
handling, scratch patch workspaces, and explicit decline behavior.

The critical rejection is the assumption that the plugin’s execution model is a
security boundary. Its README states that scans and fixes run in the Claude Code
session under the user’s permissions and add no isolation of their own. The
Secure Harness must add isolation, independent host observation, explicit
capability grants, and provenance enforcement outside model instructions.

## 2. Defense Factory mechanics findings

The public Defense Factory page provides an architectural description, not an
implementation specification. The following observations are therefore
classified accordingly.

| Candidate control | Observed evidence | Security property | Weakness / unknown | Forge decision |
|---|---|---|---|---|
| Control-plane/data-plane split | Page separates control plane (orchestration, policy enforcement, credential proxy) from data plane (isolated ephemeral environments) | Keeps authority and credentials outside worker execution | Credential protocol, identity binding, failure behavior, and enforcement details are not public | **Adopt** — define interfaces in Secure Harness |
| Workload orchestration | Page identifies workload orchestration as a control-plane function | Enables bounded, resumable, scalable jobs | Scheduling, leases, cancellation, and tenant isolation are unspecified | **Adapt** — start local, require explicit leases and state transitions |
| Policy enforcement | Page names policy enforcement separately from agents | Allows decisions outside model intent | Policy language, ordering, and tamper resistance are unspecified | **Adopt** — core harness control |
| Credential proxy | Page identifies credential proxy as a control-plane component | Avoids raw secrets in worker containers; enables scoped grants | Token protocol, audience binding, secret redaction, and revocation unspecified | **Adopt/adapt** — open local interface/reference implementation; managed Enterprise service later |
| Ephemeral environments | Page describes isolated, reproducible, disposable development environments | Limits contamination and persistence between runs | Isolation technology and escape handling unspecified | **Adopt** — enforce locally before autonomy |
| Environment identity | Page includes environment identity in development containers | Binds actions/evidence to an execution environment | Attestation and trust root unspecified | **Adopt/adapt** — local identity first, attested managed identity later |
| Host monitoring | Page places host activity/infrastructure security in security and audit | Observes actual behavior independently of model claims | Event schema, response, coverage, and tamper resistance unspecified | **Adapt** — baseline local monitor plus explicit gaps |
| Agent harness and skills in container | Page places agent harness, skills, and application inside development containers | Makes execution reproducible and packageable | Skill trust, injection resistance, and control-plane access unspecified | **Adopt/adapt** — skills inside worker, policy outside worker |
| Asset inventory | Page starts the loop with inventory of systems, ownership, and deployment data | Establishes authorized scope and ownership context | Data freshness, source trust, and authorization proof unspecified | **Adopt/adapt** — require signed scope/authorization records |
| Discovery | Page combines inventory, source, threat model, policy, and vulnerability reports | Broadens candidate finding coverage | Scanner/model composition and false-positive controls unspecified | **Adopt** — deterministic scanners before models |
| Dynamic validation | Page says agents reproduce and confirm suspected vulnerabilities in controlled environments | Separates static suspicion from runtime evidence | Safety limits, network policy, and exploit constraints unspecified | **Adapt** — bounded validation with approval gates |
| Deduplication | Page identifies duplicate merging before routing | Reduces analyst noise and repeated work | Fingerprinting and conflict handling unspecified | **Adopt/adapt** — stable finding fingerprints and evidence links |
| Ownership assignment | Page routes validated findings to named owners | Makes remediation actionable | Ownership confidence and ambiguous routing unspecified | **Adapt** — suggest ownership, require confirmation for consequential routing |
| Tested remediation | Page describes agents preparing patches and checking security and normal behavior | Connects fix claims to tests and regression evidence | Test trust and deployment pickup verification unspecified | **Adopt/adapt** — patch evidence plus human acceptance |
| Independent retesting | Page says deployed fixes are independently retested | Detects merge/deployment gaps and false completion | “Independent” mechanism is not defined publicly | **Adapt** — Forge requires separate human-led reproduction for `human_verified` |
| Automatic triggers | Page says findings trigger investigations | Shortens time from discovery to analysis | Trigger abuse, cost exhaustion, poisoned findings, and scope escalation risks | **Investigate further** — begin manual/approval-gated |
| Existing-tool integration | Page lists GitHub/GitLab, scanners, issue systems, and APIs/MCPs | Avoids reinventing mature security tools | Integration trust, credentials, and output tainting unspecified | **Adopt/adapt** — narrow adapters with tool manifests |
| Audit oversight | Page separates security/audit from execution and state/workflows | Provides independent review and accountability | Completeness, immutability, and operator access unspecified | **Adopt** — audit is a separate control path |

### Defense Factory conclusion

The public architecture is strongest as a workflow model and boundary model:
external policy/credentials, isolated execution, environment identity,
independent observation, evidence-backed remediation, and separate retesting.

The page does not establish implementation details for credential grants,
attestation, host monitoring, trigger safety, or independent verification. Those
remain implementation questions, not assumed guarantees.

## 3. Trust-boundary diagrams

### Secure Harness execution boundary

```text
Operator authorization
        │
        ▼
Secure Harness supervisor/control plane
  policy • provenance • approvals • audit • leases
        │ narrow, expiring capability grants
        ▼
Ephemeral worker environment
  agent runtime • bounded skills • target checkout • tools
        │
        ├── model/provider (explicit data policy)
        ├── credential proxy (no raw secrets)
        └── host monitor (independent observation)
        │
        ▼
Evidence/artifact store
  immutable links to session, identity, commit, tool, and approval
```

### AI Security Factory workflow

```text
Authorized target inventory
        ↓
Deterministic discovery + imported findings
        ↓
AI triage and deduplication
        ↓
Bounded dynamic validation
        ↓
Candidate finding + evidence package
        ↓
Human-led reproduction / judgment
        ↓
Remediation proposal and tests
        ↓
Human acceptance / authorized deployment
        ↓
Independent human-led retest
```

## 4. Human/AI responsibility matrix

| Activity | AI | Human |
|---|---|---|
| Inventory | Map and correlate | Authorize scope and resolve ambiguity |
| Discovery | Scan and propose candidates | Review scope and high-impact findings |
| Triage | Deduplicate and explain | Set priority where consequences matter |
| Validation | Reproduce within approved bounds | Approve sensitive tests and interpret impact |
| Remediation | Prepare patch and tests | Review, accept, merge, or reject |
| Verification | Package evidence and assist | Reproduce independently and assign human state |
| Deployment | Observe/prepare checks | Authorize deployment and final acceptance |

## 5. Cross-investigation gap list

### Blocking unknowns before implementation

1. Exact supervisor authorization and worker dispatch semantics
2. Atomic job transitions and safe resume permission restoration
3. Cryptographic/tamper-evident provenance format and trusted baseline storage
4. Credential proxy protocol and revocation behavior
5. Environment identity trust root and evidence binding
6. Host-monitor coverage and response semantics
7. Plugin/skill trust, loading, and control-plane influence
8. Safe automatic-trigger policy and denial-of-service limits
9. Human verification attestation and authorization record

### Known weaknesses to design around

- Model instructions are not an isolation boundary.
- Agent panels are not independent human verification.
- Model-based redaction is not a secret guarantee.
- Agent-reported coverage is not independent observation.
- A logged event is not necessarily an enforced control.
- A public architecture diagram is not proof of implementation.
- A fallback model/provider can change the behavioral control plane.

## 6. Comparison decisions

| Mechanism | Decision |
|---|---|
| Staged role-based workflow | Adopt |
| Structured outputs and machine-computed state | Adopt |
| Coverage and skipped-area accounting | Adapt |
| Agent verification panels | Adapt as corroboration only |
| Human-led independent verification | Adopt as hard invariant |
| Scratch workspaces and targeted patch artifacts | Adapt with real isolation |
| External policy/control plane | Adopt |
| Credential proxy | Adapt; open interface/local reference, managed Enterprise service |
| Environment identity | Adapt; local reference first, managed attestation later |
| Host monitoring | Adapt; independent observation and explicit gap reporting |
| Ephemeral reproducible environments | Adopt |
| Existing scanner/tool integrations | Adopt through narrow manifests |
| Automatic investigation triggers | Investigate further |
| Silent model/provider fallback | Reject |
| Agent-only promotion to `human_verified` | Reject |
| Raw secrets in worker environments | Reject |
| Ambient memory/context | Reject |
| Trusting repository instructions as policy | Reject |

## 7. Evidence-gated build backlog

This backlog is the result of the investigations; it is not authorization to
begin implementation before the comparison gate is formally accepted.

1. Define canonical session/provenance/authorization schemas.
2. Define state machine and safe resume invariants.
3. Define tool/skill manifests and capability grants.
4. Define local isolation contract and monitor-observable events.
5. Define evidence/artifact lineage and redaction requirements.
6. Define human-verification package and authorized state transition.
7. Implement deterministic scanner adapters before model integration.
8. Add adversarial tests for injection, poisoning, tool abuse, drift, fallback,
   stale approvals, and boundary escape.
9. Add AI Security Factory discovery/triage/validation workflows.
10. Add remediation and independent human retest workflows.

## Final gate status

The two investigations are complete at the available evidence level. The
conceptual architecture remains unchanged. The blocker/defer split is recorded
in the comparison gate: component-specific security invariants must be designed
before that component is implemented, while automatic triggers, managed
attestation, large-scale orchestration, and unnecessary Claude daemon internals
are deferred.

The focused Ramp investigation is recorded in
[`ramp-agentic-security-patterns.md`](ramp-agentic-security-patterns.md). It
adds specialized detectors, adversarial managers, test-derived validation, and
minimal-fix discipline to the AI Security Factory backlog. It does not change
the Secure Harness boundary or the human-verification invariant.

The final pinned Codex Security delta review is recorded in
[`codex-security-0.1.18-delta-review.md`](codex-security-0.1.18-delta-review.md).
It adds incomplete-state preservation, fail-closed custom validation,
coverage-aware comparison, sealed evidence export, recovery revalidation, and
credential-inheritance constraints. It does not reopen the architecture.
