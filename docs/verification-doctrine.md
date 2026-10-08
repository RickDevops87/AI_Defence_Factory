# Human-AI verification doctrine

## Principle

No finding becomes final because one model produced it or because multiple
models agreed with it. Model agreement is corroboration, not independence.

## Independent verification

Independent verification requires a separate human-led reproduction path. The
reviewer must be able to inspect the evidence, reconstruct the environment,
walk through the reproduction steps, assess impact, and record a conclusion
without relying on the original agent’s judgment.

The human may work with an AI partner. The AI accelerates investigation and
helps expose assumptions, but the human owns authorization, judgment,
reproduction, consequence, and final acceptance.

## Planned factory behavior

Phase 0 supplies custody and status guards, not this complete verification
package workflow or all the human-review labels below.

The AI Security Factory prepares a verification package and presents:

- reproducible steps;
- target and commit;
- environment and tool versions;
- evidence chain;
- expected versus actual behavior;
- impact and scope;
- assumptions and limitations;
- counter-hypotheses;
- unresolved questions.

The factory records whether verification was:

- `human_verified`;
- `human_disproved`;
- `human_inconclusive`;
- `human_blocked`; or
- `not_yet_verified`.

An agent-only result cannot receive a `human_verified` state.

## Responsibility boundary

```text
AI:      discover, correlate, test within scope, explain, propose
Human:   authorize, reproduce, judge impact, approve, accept
```

This is a safety and accountability requirement, not an optional review
feature.
