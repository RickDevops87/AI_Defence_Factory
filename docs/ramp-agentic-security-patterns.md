# Ramp agentic security patterns investigation

This focused investigation extracts mechanics from Ramp’s public account of an
agentic security experiment. It supplements the Claude execution and Defense
Factory workflow investigations. It does not adopt the article’s “zero humans”
framing: Forge requires human-led acceptance and independent verification.

## Evidence table

| Pattern | Observed evidence | Security property | Weakness / limit | Forge decision |
|---|---|---|---|---|
| Specialized detectors | Focused detector agents were used by vulnerability class and reported as higher-signal than generic detectors | Narrow context improves signal and auditability | Specialization can create blind spots and requires tuning | **Adopt** — bounded detector roles plus coverage accounting |
| Adversarial managers | Managers challenged detector proposals; about 40% of sample proposals were rejected and later confirmed false positives by humans | Reduces noise before expensive validation | Manager remains an agent and can share assumptions with detector | **Adapt** — corroboration, not human verification |
| Structured finding output | Detector format includes source, result, analysis, evidence, impact, reproduction, recommendation | Makes proposals actionable and ingestible | Text output is not proof | **Adopt** — schema plus evidence artifacts |
| Test-derived validation | Validator writes an integration test; failing pre-fix test validates, passing pre-fix test indicates false positive | Converts claims into executable evidence | Tests can be incomplete, flaky, or mis-specified | **Adopt/adapt** — preserve, pin, and review the test |
| Live-agent validation | Complex live deployment preconditions were difficult; agent-only live validation was abandoned | Shows live access is not automatically reliable | Real state and setup increase safety and correctness risk | **Reject as default** — use disposable validation; human may use approved setup |
| Fixer receives failing test | Fixer uses the validated finding/test, makes the fix, and reruns the test | Keeps remediation tied to a concrete signal | Fixer could weaken or modify the test | **Adapt** — validation test immutable to fixer |
| Small patch discipline | Fixer is instructed to keep diffs small and human-reviewable; human reviews and lands PR | Limits review surface and preserves accountability | “Small” needs a measurable policy | **Adopt** — enforce budgets and explain exceptions |
| Human PR review | Human reviews and lands the patch | Preserves final human acceptance | PR review alone is not independent reproduction | **Adopt** — combine with human verification |
| Specialized skill generation | Skills combine vulnerability definitions, human steps, impact, and code examples | Captures reusable domain expertise | Examples and doctrine can be poisoned or overfit | **Adapt** — provenance and benchmark coverage |

## Forge test-evidence contract

Where feasible, a candidate finding carries a validation test with target
commit, environment identity, preconditions, expected vulnerable/secure behavior,
before/after results, immutable test hash, reviewer, limitations, and test level.

The fixer cannot edit the validation test as part of the fix. If the test must
change, it is a new reviewed artifact and the finding returns to validation.

## Factory mapping

```text
specialized detector → adversarial manager → candidate finding
→ reproducible validation test → evidence package
→ human-led reproduction / judgment → minimal remediation
→ same validation test + regression tests → human acceptance and independent retest
```

## Decision

Adopt detector/manager and test-derived validation in the AI Security Factory;
adapt them to provenance and isolation; reject agent-only live validation as the
default. These are factory mechanics, not Secure Harness domain logic.
