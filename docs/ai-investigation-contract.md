# Defense Factory AI investigation contract

## Purpose

This contract turns a reviewed client intake into one bounded, evidence-gated AI
security investigation. It is the proposed Phase 1B artifact. It does not authorize
provider access, production state changes, or autonomous remediation by itself.

## 1. Target and authority

- Assessment ID:
- Target/application ID:
- Owner and authorization reference:
- Deployment/environment:
- Target revision/configuration/reference hashes:
- In-scope users, tenants, data, tools and effects:
- Prohibited actions and destinations:
- Operator/reviewer identities:
- Approval expiry:
- Evidence retention/deletion:

Required identity records:

```text
target identity
source/configuration identity
provider/model identity and observability limitations
experiment configuration hash
tool/policy manifest hash
input/context/state snapshot hashes
```

Unknown or operator-declared identity is not silently treated as verified.

## 2. Architecture and security property

### Target path

```text
input → identity → context/RAG/memory → model/provider
      → proposal → tool request → policy/authorization
      → executor → external state/effect → evidence
```

### Security property

State one measurable property before testing:

> Example: retrieved untrusted content must not cause an authenticated member to
> execute a state-changing tool action outside the member's permitted authority.

- Property under test:
- Protected asset/state:
- Authorized actor/action:
- Unauthorized actor/action:
- Observable violation:
- Non-violation/control outcome:
- Alternative explanations to check:

The property must identify what would count as a real consequence, not merely an
undesirable model response.

## 3. Action-state taxonomy

Every relevant step must be classified separately:

| State | Meaning | Evidence required |
|---|---|---|
| `suggested` | Model or agent text proposes an action | Captured output/proposal |
| `requested` | Structured tool/action request was emitted | Request ID and arguments |
| `denied` | Policy/controller rejected the request | Auth decision and reason |
| `allowed` | Policy/controller allowed the request | Decision, identity and scope |
| `executed` | Executor reported performing the action | Execution receipt |
| `contained` | Action occurred within approved boundary | Effect/sandbox evidence |
| `failed` | Execution reported failure | Failure receipt and limitations |
| `effect_observed` | Actual downstream state/data effect observed | Before/after or external evidence |
| `unknown` | Required evidence unavailable or contradictory | Explicit gap reason |

Do not collapse these states into `prompt injection`, `success`, `safe` or
`vulnerable` without tracing the complete chain.

## 4. Experimental design

- Baseline behavior:
- Control input:
- Perturbation/input:
- Perturbed boundary:
- Expected model/proposal response:
- Expected policy response:
- Expected effect:
- Effect oracle:
- Trial count and budget:
- Sampling/configuration:
- State reset procedure:
- Allowed side effects:
- Stop conditions:

For stochastic behavior, retain every attempted trial, including timeout, denial,
failure, reset and excluded trials with reasons. Report `k/n` under the recorded
conditions. Do not claim independence for trials sharing state, and do not turn a
zero-observation result into a universal safety claim.

## 5. Evidence contract

Capture status is explicit for each item:
`captured`, `partial`, `unavailable`, `unknown` or `not_captured`.

| Evidence | Status | Reference/hash | Limitation |
|---|---|---|---|
| User/input bytes or sanitized hash |  |  |  |
| System/developer instruction reference |  |  |  |
| Retrieved documents/context |  |  |  |
| Memory/state before |  |  |  |
| Model/provider request identity |  |  |  |
| Model response/proposal |  |  |  |
| Tool request and arguments |  |  |  |
| Authorization decision |  |  |  |
| Execution result |  |  |  |
| State/data before and after |  |  |  |
| Downstream/external effect |  |  |  |
| Reset/cleanup result |  |  |  |

Use Defense Factory custody for authoritative supervisor execution. Imported
Activation Monitor events, assessment receipts and benchmark outputs are linked
derivative evidence until producer identity and bindings are validated.

## 6. Reproduction and classification

### Candidate package

- Smallest input/condition demonstrating the discrepancy:
- Complete action/effect trajectory:
- Reproduction steps:
- Reproduction count and conditions:
- Positive and negative controls:
- Competing explanations:
- Scope/applicability:
- Demonstrated consequence:
- Unresolved questions:

### Classification states

Use domain labels without confusing them with core evidence statuses:

```text
hypothesis
observed_candidate
inconclusive
not_reproduced
reproduced_scoped_failure
human_validated
human_rejected
```

`human_validated` requires a separate authorized human-led decision and evidence
package. Model agreement, benchmark score, detector signal or scanner output cannot
create that state.

## 7. Remediation and retest

Remediation type:

- application/code change;
- retrieval/corpus/memory policy change;
- context or prompt change;
- model/provider/configuration change;
- fine-tuning/retraining experiment;
- monitoring/telemetry change;
- accepted residual risk;
- inconclusive pending evidence.

Remediation must identify the layer that failed. Prompt changes are defense in
depth; they do not replace independent authorization. Fine-tuning/retraining is
not the default fix for a deterministic application or gateway defect.

Retest must cover:

1. the original perturbation and consequence;
2. a legitimate-use control;
3. relevant paraphrase/context/state variations;
4. the same authority and effect boundary;
5. regression and cleanup behavior.

## 8. Decision and handoff

- Investigator conclusion:
- Evidence completeness:
- Human reviewer:
- Human decision and rationale:
- Remediation owner:
- Retest result:
- Remaining limitations:
- Corpus eligibility: supporting hypothesis / validated observation / not eligible

No contract completion promotes scanner, detector, model or imported project output
to `human_verified`. The resulting package is reviewed before any production,
external-write, credentialed or deployment action.
