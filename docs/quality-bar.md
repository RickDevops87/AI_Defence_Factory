# AI Security Factory quality bar

This project is not a toy agent wrapper. It is being designed as a security
system whose claims must be reviewable and whose boundaries must be testable.

## Required before a capability is considered complete

- **Scope:** the target, authorization, and permitted actions are explicit.
- **Control:** policy is enforced outside the model and fails closed.
- **Identity:** the session records role, model, provider, policy, skills,
  tools, context sources, lineage, and operator authority.
- **Isolation:** workers cannot access unmounted host paths, ambient secrets,
  unauthorized networks, or unrelated repositories.
- **Evidence:** findings and remediation claims link to raw artifacts,
  commands, versions, timestamps, and test results.
- **Reliability:** timeouts, crashes, retries, partial completion, and resume
  behavior are specified and tested.
- **Adversarial resistance:** prompt injection, context poisoning, tool misuse,
  stale approvals, and provenance drift have negative tests.
- **Human control:** consequential actions require explicit approval and leave
  an audit trail.
- **Reproducibility:** an independent operator can reconstruct the run from a
  clean checkout and its declared inputs.

## Completion language

The system must distinguish:

- `confirmed` — supported by reproducible evidence;
- `disproved` — tested and not reproduced under the declared conditions;
- `inconclusive` — insufficient evidence or an environment limitation;
- `blocked` — policy or authorization prevented the action;
- `failed` — the system could not complete the requested operation.

Agent confidence or persuasive prose cannot upgrade one state into another.
