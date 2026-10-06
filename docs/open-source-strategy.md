# Open-source strategy

## Repository boundary

The public project is the **Secure Harness Core**. It should provide a
general-purpose security control plane that is safe to run independently, with
explicit extension points rather than a Forge-specific worldview embedded in
the runtime.

```text
Secure Harness Core (public and independently secure)
  ├── supervisor and session lifecycle
  ├── policy and approval interfaces
  ├── tool adapter interfaces
  ├── evidence and findings schema
  ├── generic secure skills
  ├── local runner
  ├── provenance and drift controls
  └── public fixtures and examples

AI Security Factory (domain deployment)
  ├── AI attack fixtures and evaluation workflows
  ├── prompt-injection/context-poisoning tests
  ├── AI-specific roles, skills, and benchmarks
  ├── AI findings/evidence workflows
  └── Forge methodology and doctrine

Standalone harness deployments
  ├── model/agent verification
  ├── training and evaluation
  ├── skill regression testing
  └── controlled experiments
```

## Core design requirements

- The secure harness must enforce its security boundary without a factory.
- Factories may add specialization but may not bypass core provenance, policy,
  isolation, approval, or audit controls.
- Every Forge-specific behavior must be replaceable through configuration or a
  documented extension point.
- Generic defaults must be safe, conservative, and useful without Forge
  context.
- Benchmark runners must distinguish public test fixtures from private
  evaluation data.
- Model adapters must support multiple providers and local models.
- No public example may contain real credentials, private source, or an
  unapproved exploit against a live target.
- The current factory is AI Security Factory only; other domains remain
  separate future projects.

## What belongs in the Forge layer

Forge doctrine should describe how Forge chooses priorities, evaluates agent
claims, handles uncertainty, approves actions, and measures defensive outcomes.
It should not be disguised as a universal technical requirement of the secure
harness.

Forge benchmarks should measure reproducible outcomes such as finding quality,
evidence quality, false-positive handling, patch correctness, regression
avoidance, and permission-boundary compliance.

## Licensing and contribution policy

Choose the core license before the first public release and add a
`CONTRIBUTING.md`, `SECURITY.md`, and code-of-conduct policy before accepting
outside contributions. Keep benchmark licensing and dataset provenance
explicit; public code and private evaluation material may have different
distribution terms.

## Product boundary

The open-source Secure Harness Core and basic AI Security Factory should be
genuinely useful and secure. Paid Pro and Enterprise layers add maintained
updates, richer UX, scale, governance, integrations, managed orchestration,
credential brokering, environment identity, support, and operational depth.

See [`product-tiers.md`](product-tiers.md) for the feature boundary. The
commercial layers must not withhold basic provenance, policy enforcement,
isolation, auditability, or human-verification controls.
