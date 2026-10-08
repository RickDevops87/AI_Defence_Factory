# Product and feature boundary

The matrices below are product-design commitments, not a list of capabilities
implemented or shipped by Phase 0. The actual qualified boundary is recorded in
`phase-zero-acceptance.md`.

Forge will use a layered model rather than choosing between open source and
subscriptions. The open products must be useful and secure on their own. Paid
products add operational depth, scale, convenience, governance, and support.

## Product shape

```text
Forge Secure Harness Core        → open source
AI Security Factory Community    → open source / free

Forge AI Security Pro            → paid personal
Forge AI Security Enterprise     → paid organization
```

The AI Security Factory is the current domain product. Other domain factories
remain separate future products.

## Non-negotiable rule

Do not cripple the open-source version. Every tier must preserve the core
security envelope. Paid tiers must not be the only place where users receive
provenance, policy enforcement, isolation, auditability, or human-verification
controls.

## Feature matrix

| Capability | Open Source / Community | Pro | Enterprise |
|---|---|---|---|
| Secure Harness Core | Full source and local use | Managed updates and packaging | Supported deployment and fleet controls |
| Session/provenance model | Full and inspectable | Richer UX and history | Centralized provenance and retention |
| Policy enforcement interfaces | Full | Policy authoring assistance | Central policy administration |
| Verification states | Full | Guided verification workflows | Organization-wide verification governance |
| Audit/event schema | Full local store | Rich reports and exports | Central audit, exports, retention, SIEM |
| Isolation principles | Local isolated execution | Advanced local workflows | Managed execution environments |
| Tool/skill permissions | Full local permission model | More adapters and convenience | Fleet-wide allowlists and approvals |
| Human-verification doctrine | Full | Guided review packages | Review governance and attestations |
| Basic roles and skills | Included | Expanded maintained catalog | Organization-specific catalog management |
| Basic adversarial tests | Included | Larger curated packs | Custom organizational evaluations |
| Evidence store | Local SQLite/basic artifacts | Rich reports and comparison views | Central evidence store and retention policy |
| Model/provider adapters | Core/local adapters | More maintained adapters | Approved provider routing and data policy |
| Benchmarks | Public basic fixtures | Larger curated benchmark packs | Private org benchmark suites and history |
| User experience | CLI and local workflows | Improved UI, reports, and automation | Team console and administrative workflows |
| Updates | Community releases | Maintained channel | Controlled releases, change management, SLA |
| Credentials | Local operator-controlled setup | Convenience integrations where safe | Credential proxy and short-lived grants |
| Environment identity | Local run identity | Advanced local identity reporting | Verifiable managed environment identity |
| Orchestration | Single-user/local | Advanced local job management | Fleet execution and workload orchestration |
| Integrations | Public interfaces and basic adapters | Additional productivity integrations | SSO/RBAC, ticketing, SIEM, SCM, private deployment |
| Threat intelligence | Public material | Premium threat-intelligence and skill packs | Private intelligence feeds and org policy packs |
| Support | Community | Individual support | Enterprise support, SLA, and deployment assistance |

## Frozen capability boundary

The following matrix is the product boundary for implementation. It replaces
feature-by-feature drift with an explicit commitment that the security
fundamentals remain available in Community.

| Capability | Community / Open Source | Personal / Pro | Enterprise |
|---|---|---|---|
| Secure Harness Core | Full | Full | Full |
| Local execution | Full | Full | Full |
| Session identity/lifecycle | Full | Full | Full |
| Provenance manifests | Full | Full | Full |
| Drift detection | Full | Full | Full |
| Policy enforcement outside model | Full | Full | Full |
| Workspace isolation | Full | Full | Full |
| Tool/skill permission manifests | Full | Full | Full |
| Human approval gates | Full | Full | Full |
| Audit/event history | Local | Enhanced | Centralized |
| Human verification workflow | Full | Full | Full |
| Verification states | Full | Full | Full |
| Basic AI-security roles | Full | Full | Full |
| Basic prompt-injection tests | Full | Full | Full |
| Context-poisoning tests | Basic | Advanced | Advanced/custom |
| Tool-abuse tests | Basic | Advanced | Advanced/custom |
| Local benchmark runner | Full | Full | Full |
| Public benchmark pack | Full | Full | Full |
| Advanced benchmark packs | — | Full | Full |
| Forge-curated security skills | Limited public set | Full personal set | Enterprise/org sets |
| Model/provider adapters | Basic/local/common | Expanded | Controlled organization registry |
| Multi-model comparison | Basic | Advanced | Policy-governed |
| Managed updates | Manual | Included | Included |
| Rich reporting | Basic | Full | Custom/compliance |
| Verification package generation | Full | Enhanced | Organization templates |
| Credential proxy | Optional local/basic | Local managed | Central service |
| Environment identity | Local | Advanced | Attested/organization-managed |
| Host monitoring | Basic | Advanced | Centralized |
| Fleet/multi-worker orchestration | Limited | Small-scale | Full |
| Centralized policy management | — | — | Full |
| RBAC/SSO/team roles | — | — | Full |
| Team approval chains | — | — | Full |
| SIEM integration | — | — | Full |
| Jira/Linear/ServiceNow integration | — | Optional | Full |
| Enterprise secrets managers | — | Limited | Full |
| Private model endpoints | Manual configuration | Supported | Policy-controlled |
| Air-gapped deployment | Possible DIY | — | Supported |
| Organization benchmark packs | — | — | Full |
| Organization-specific policy packs | — | — | Full |
| Central evidence storage | — | — | Full |
| Retention/legal-hold policies | — | — | Full |
| Support | Community | Standard | SLA/enterprise support |

## Open-source commitments

The following remain open and inspectable:

- session and provenance schemas;
- policy enforcement interfaces;
- verification states and transitions;
- audit/event schema;
- isolation contracts and local runner behavior;
- tool and skill permission model;
- core adversarial tests;
- human-verification doctrine;
- reproducible verification workflow;
- extension interfaces for models, tools, skills, and evidence stores.

## Commercial boundary

Commercial value comes from maintained operations and domain depth, not from
withholding the basic safety model. Paid material may include:

- curated advanced benchmark suites;
- enterprise policy packs;
- managed orchestration;
- credential brokering;
- environment identity services;
- organization integrations;
- large-scale fleet coordination;
- premium threat-intelligence and skill packs;
- hosted reporting and retention;
- support, deployment tooling, and service guarantees.

## Forge doctrine boundary

Forge doctrine remains separate from the public core. The public project can
publish interfaces, guarantees, safety principles, and the human-verification
standard without publishing every private methodology, benchmark, internal
decision rule, or operating playbook.

Commercial and private layers must still be provenance-tracked and must not be
able to bypass the Secure Harness security boundary.

## Frozen three-layer boundary

### Public

- Secure Harness Core
- AI Security Factory Community
- Public benchmarks
- Public security skills
- Schemas and interfaces
- Human-verification doctrine

### Commercial

- Advanced benchmark packs
- Premium security skills
- Managed orchestration
- Enterprise integrations
- Rich reporting
- Team controls
- Support

### Private Forge

- Full Forge doctrine
- Internal methodology
- Internal benchmarks and private evaluation sets
- Research intelligence
- Operator procedures
- Private prompts and skills
- Client knowledge

These boundaries are frozen before implementation. Core safety is open,
advanced capability is paid, organizational governance is Enterprise, and
Forge-specific intelligence remains private.

## Open security interfaces

Credential proxying, environment identity, host monitoring, and audit are
security-boundary capabilities. If they become part of the Secure Harness
contract, their interfaces and safe local/reference implementations remain
open and inspectable.

- **Community:** open interfaces and safe local/reference implementations;
- **Pro:** improved local management, UX, lifecycle handling, and convenience;
- **Enterprise:** centralized, managed, policy-governed infrastructure and
  organizational integrations.

Commercial services may provide stronger operations and scale, but they must
not be the only path to a secure architecture.

## Community usefulness requirement

Community users must be able to complete a meaningful local AI-security review:

```text
target
  ↓
secure harness
  ↓
discovery
  ↓
bounded investigation
  ↓
evidence
  ↓
candidate finding
  ↓
human reproduction
  ↓
verified / disproved / inconclusive
```

Community is not a trial mode. It must be secure and capable enough for
researchers to perform proper local work without purchasing a subscription.

## Tier design tests

Before placing a feature in a paid tier, ask:

1. Does withholding it make the open product unsafe or misleading?
2. Is it primarily scale, convenience, governance, integration, or support?
3. Can the open interface remain functional without the paid service?
4. Does the paid implementation preserve provenance and audit evidence?
5. Can a user migrate away without losing core findings or verification data?

If a feature is required for basic safety, it belongs in the open core.
