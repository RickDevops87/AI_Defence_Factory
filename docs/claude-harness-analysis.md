# Claude-style harness analysis for Defense Factory

This analysis is based on the observed `.claude` layout. It extracts durable
engineering patterns and maps them to an AI-security-focused public harness.
Runtime state, credentials, control keys, transcripts, caches, and private
Forge material are not part of the public project.

## What makes the harness effective

### Explicit agent roles

The `agents/` directory gives each model or role a named, versionable
configuration. This makes delegation intentional and lets an operator choose
the right capability for a task.

**Defense Factory equivalent:** role manifests with declared mission, allowed
skills, tools, data classes, network policy, approval level, model/provider,
and provenance identity. A role is a security principal, not merely a prompt.

### Skills as composable capabilities

The `plugins/` tree separates reusable workflows from the runtime. Skills
provide focused instructions, references, scripts, and sometimes agents.

**AI-security adaptation:** skills become signed/versioned control packages.
Each skill declares inputs, outputs, tool permissions, context sources,
side-effect class, and required approvals. Skill loading changes the session
manifest and requires provenance revalidation.

### Lifecycle hooks

Hooks around session start, prompt submission, tool use, post-tool processing,
and session end provide enforcement points outside the model’s control flow.

**AI-security adaptation:** hooks establish authorization and baseline, classify
and hash context, authorize tools and side effects, redact and preserve
evidence, detect drift, seal the audit record, and clean up. Missing identity,
invalid policy, scope changes, or unapproved side effects fail closed.

### Long-lived daemon and control plane

The `daemon/` area, lock/status files, dispatch channel, roster, and bridge
indicate a persistent supervisor coordinating work beyond one model turn.

**AI-security adaptation:** a supervisor separate from agent workers owns
session state, approvals, leases, cancellation, worker identity, tool grants,
and policy decisions. Agents cannot rewrite supervisor state or grant
themselves permissions.

### Jobs, timelines, and resumability

`jobs/` contains state, timelines, temporary workspaces, and pinned data. This
allows long-running work to resume with visibility into what happened.

**AI-security adaptation:** every job has a state machine and append-only
timeline. Resuming rechecks provenance, authorization expiry, target commit,
tool versions, and workspace integrity. A resumed job never silently inherits
new tools.

### File history and recovery

`file-history/`, backups, and session artifacts provide recovery and make
changes inspectable.

**AI-security adaptation:** use content-addressed artifacts, patch lineage,
before/after hashes, rollback points, and retention rules. Record whether an
artifact was model-generated, scanner-generated, operator-authored, or imported
from an external source.

### Memory and context as a managed subsystem

Memory, project histories, and context caches enable continuity but create data
boundary and behavioral-control risks.

**AI-security adaptation:** memory is never ambient. Every context item has an
owner, source, classification, timestamp, hash, trust level, and inclusion
reason. The active context source set is recorded in provenance. Repository
text and scanner output are data, not policy.

### Model/provider registry and fallbacks

Model files and caches show a harness that can route work across multiple model
identities and providers.

**AI-security adaptation:** provider/model changes are explicit events. Record
model ID, provider, endpoint class, fallback reason, data-handling policy, and
authorization. A fallback cannot silently receive data the original provider
was not authorized to see.

### Provenance and manifests

Provenance-oriented manifests, hashes, and validation scripts are essential for
trustworthy distribution.

**AI-security adaptation:** make the session provenance manifest a first-class
artifact. Hash roles, policies, doctrine, skills, tools, context, model/provider
selection, authorization, and lineage. Compare against a trusted baseline
before consequential actions.

### Extensive boundary and regression testing

Tests for hooks, locks, path handling, subprocess behavior, session lifecycle,
redaction, telemetry, manifests, plugin loading, and races are a major source
of reliability.

**AI-security adaptation:** test prompt injection in repository files,
malicious tool arguments, path traversal, context poisoning, stale approvals,
model fallback, manifest drift, worker crashes, replayed approvals, and
unauthorized network access.

## Public Defense Factory mapping

| Claude-style pattern | Defense Factory control |
|---|---|
| Agent definitions | Versioned security role manifests |
| Plugins and skills | Signed bounded security capabilities |
| Lifecycle hooks | Enforcement and evidence middleware |
| Daemon/control channel | Protected supervisor and authorization channel |
| Jobs/timelines | Resumable audited security sessions |
| File history/backups | Artifact lineage and rollback |
| Memory/context | Classified, hashed context ledger |
| Model/provider registry | Explicit model/provider provenance |
| Provenance manifests | Trusted behavioral-integrity baseline |
| Boundary test suite | Security and regression evaluation |

## Proposed public repository layout

```text
defense_factory/
├── core/       # session, policy, provenance, state machine
├── roles/      # public generic role manifests
├── skills/     # public bounded workflows
├── tools/      # narrow scanner/tool adapters
├── hooks/      # lifecycle policy enforcement points
├── policies/   # conservative defaults
├── schemas/    # manifests, findings, events, approvals
├── fixtures/   # safe test repositories and scanner outputs
└── tests/      # unit, integration, adversarial boundary tests
```

## Implementation order

1. Session identity, state machine, and append-only timeline
2. Agent role and tool manifests
3. Provenance manifest and trusted-baseline comparison
4. Pre/post tool hooks with redaction and policy checks
5. Skill registry with declared permissions
6. Disposable workspace and job resume behavior
7. Findings/evidence artifacts and patch lineage
8. Model/provider adapter and explicit fallback events
9. Adversarial security test suite

## Deliberate differences

The Defense Factory should not copy convenience features that weaken the
security boundary:

- no ambient host shell for agents;
- no implicit access to all memory or project history;
- no untracked plugin or skill loading;
- no silent model/provider fallback;
- no shared credentials in worker environments;
- no automatic external writes;
- no treating model output as authorization;
- no public release of private runtime state or Forge doctrine.

## Conclusion

The key lesson is that a capable harness is a **control plane around models**.
The model is one replaceable worker. The reusable value is the system that
defines roles, loads bounded capabilities, enforces lifecycle policy, preserves
lineage, records evidence, resumes safely, and tests its own boundaries.

Defense Factory should mirror that structure while making the control plane
itself the security product.
