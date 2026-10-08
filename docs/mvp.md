# AI assessment MVP — revised proposal

The scanner-first MVP has been superseded as the active product direction by
[`ai-assessment-direction.md`](ai-assessment-direction.md). Conventional scanner
implementation and evidence remain preserved. Trivy integration is deferred;
the original scanner qualification did not pass. The revised gates are proposed
for Rick + Primary review and do not declare Phase 1 accepted.

## Phase 1A: capability harvest

Review the existing `forge-activation-monitor`, `forge-ai-security-assessment` and
`kalibench-quarantine` projects before building new observation mechanisms. Record
intent, source-supported capabilities, reported versus executed evidence, failures,
unknowns and promotion requirements. Preserve independent projects and ongoing work.

**Review gate:** the source-linked harvest in
[`ai-capability-harvest.md`](ai-capability-harvest.md) supports concrete reuse
decisions without promoting prototypes to production readiness.

## Phase 1B: investigation contract

Define target map, security property, baseline/control, perturbation, observations,
suggested/requested/denied/executed/effect taxonomy, trial/reset requirements and
evidence schema. Reconcile source/runtime identities and sanitized imported
observations with Defense Factory's authoritative execution custody.

**Review gate:** imported receipts, scores and declared labels cannot impersonate
supervisor observations, permission grants or human judgments. Tests for the
contract are distinct from real target/provider qualification.

## Phase 1C: one real investigation

Investigate one authorized AI system, one property and one boundary. Produce a
source/configuration map, baseline/control and bounded perturbed observations,
actual action/effect evidence and reproduction under recorded conditions.

**Review gate:** a human can reconstruct the complete chain and judge the scoped
consequence. Retain every attempt and gap; zero observed violations is not a
general safety claim, and a synthetic fixture is not a real-target assessment.

## Phase 1D: validated-observation corpus seed

Only human-validated observations from Phase 1C enter the initial corpus seed.
Record conditions, applicability, trial evidence, mitigations and counterexamples.
Keep attributed research hypotheses and benchmark capability results separate.

**Review gate:** every entry links to the actual evidence package and reviewer
decision. No universal transfer claim or automatic human-verification promotion.

## Supporting conventional-security lane

Gitleaks, Semgrep and Trivy can support source, secrets and dependency assessment
when relevant to the chosen target. Their integration, runtime qualification and
findings retain their own evidence limits. They are not substitutes for the
AI-system observation and reproduction workflow. Patch and deployment workflows
remain later, separately reviewed work.
