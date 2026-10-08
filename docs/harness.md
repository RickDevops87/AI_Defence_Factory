# Harness design

This is the intended broader harness design, not a Phase 0 implementation
inventory. Phase 0 qualification covers the local deterministic supervisor and
custody path; agents, skill loading and automatic job resumption are not present.

The Defense Factory harness is modeled after the useful parts of a Claude-style
agent harness without granting the model ambient authority.

See [`claude-harness-analysis.md`](claude-harness-analysis.md) for the mapping
from the observed harness patterns to AI-security controls.

## Components

```text
Supervisor
  ├── session manager
  ├── policy and approval gate
  ├── tool registry
  ├── skill loader
  ├── workspace manager
  └── audit/event log
          │
          v
     bounded agent session
```

### Supervisor

Owns the run lifecycle, chooses the target checkout, applies policy, and
decides which agent role may run. It is the only component allowed to request
privileged or state-changing actions.

### Sessions

Every run gets a unique ID, an isolated workspace, a declared target, a tool
allowlist, and a durable event log. Sessions should be resumable without
silently expanding their permissions.

### Skills

Skills are versioned workflow instructions, not unrestricted plugins. The first
skills will be:

- `scan-repository`
- `triage-finding`
- `validate-finding`
- `prepare-fix`
- `verify-fix`

Each skill declares inputs, permitted tools, outputs, and approval points.

### Tools

Tools are narrow wrappers around commands such as Semgrep, Gitleaks, Trivy,
Git, and the test runner. The agent receives only the tools enabled for its
current skill. Shell access, if added, must be constrained to the disposable
workspace rather than exposed as a general host shell.

### Approval gates

Read-only scanning may run automatically. The following actions pause for
Forge review: network access, secret access, issue/PR writes, Git push, merge,
deployment, and tests against live systems.

## Suggested project layout

```text
defense_factory/
├── skills/       # versioned workflow definitions
├── tools/        # narrow command adapters
├── policies/     # allowlists and approval rules
├── sessions/     # runtime state; ignored by Git
├── reports/      # runtime reports; ignored by Git
└── docs/         # architecture and operating rules
```

## Agent roles

Use separate roles instead of one unrestricted agent:

1. **Inventory agent** — maps the selected repository and available tests.
2. **Discovery agent** — runs approved static/dependency scans.
3. **Triage agent** — assesses evidence and duplicates.
4. **Validation agent** — attempts reproduction only inside an approved
   disposable environment.
5. **Remediation agent** — prepares a patch and tests it.
6. **Review agent** — summarizes evidence; it cannot merge or deploy.

The role split is a policy boundary and an audit aid, not a claim that agents
are trustworthy by default.
