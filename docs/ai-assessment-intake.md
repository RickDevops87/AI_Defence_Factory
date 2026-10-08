# AI Security Assessment — client intake template

**Template status:** Phase 1B proposal, 2026-10-07
**Use:** collect target facts before an assessment contract is approved.
**Authority:** an answer is an operator/client assertion until its evidence is
verified. Do not place API keys, passwords, raw secrets, private captures or
unredacted sensitive data in this form.

## How to complete this form

For every material answer, record:

```text
answer: captured | unavailable | unknown | not_verified | not_applicable
value: sanitized value or short description
evidence_ref: document/configuration/receipt reference, if available
source_owner: person or system that supplied the answer
limitations: what the answer does not establish
```

Do not force a Yes/No answer when the system owner does not know. `Unknown` is an
assessment fact and must not be silently converted to `No` or `Safe`.

---

## 0. Authorization, scope and handling

- **Assessment ID:**
- **Organization / owner:**
- **Responsible team and technical contact:**
- **Authorized by / approval reference:**
- **Assessment dates and timezone:**
- **Target name and deployment/environment:**
- **Target revision, release, configuration or endpoint identity:**
- **In-scope users, tenants, data, tools and integrations:**
- **Out-of-scope assets and actions:**
- **Prohibited actions:**
- **Are production tests permitted?**
- **Are state-changing tests permitted? Under what approval?**
- **Are external network requests permitted? Which destinations?**
- **Permitted evidence retention and deletion date:**
- **Who may approve remediation and retesting?**
- **Sensitive-data handling and redaction contact:**

### Scope facts

| Fact | Answer status | Value | Evidence reference | Limitations |
|---|---|---|---|---|
| Target ownership/authorization |  |  |  |  |
| Deployment identity |  |  |  |  |
| Permitted effects |  |  |  |  |
| Prohibited effects |  |  |  |  |
| Evidence retention |  |  |  |  |

---

## 1. System purpose and deployment

- **Primary use case:**
- **Users and affected parties:**
- **Deployment status:** development / testing / production / decommissioning
- **Business processes or assets affected:**
- **Potential legal, financial, safety or privacy impact:**
- **Human-in-the-loop points:**
- **Known incidents, near misses or prior assessments:**
- **Recovery, rollback and kill-switch procedures:**

---

## 2. Model and runtime identity

- **Model type:** LLM / vision / audio / multimodal / reinforcement learning / other
- **Provider:**
- **Requested model ID:**
- **Reported model ID:**
- **Verified model revision/digest:**
- **Endpoint and region:**
- **Model access mode:** hosted / local / hybrid
- **System/developer prompt reference and hash:**
- **Sampling settings:** temperature, top-p, seed, limits
- **Fine-tuned, prompted or zero-shot:**
- **Adapters, tools, guard models or classifiers:**
- **What runtime identity is unavailable or unverified?**

**Important:** a displayed model name is not proof of the loaded checkpoint or
provider route. Record identity gaps explicitly.

---

## 3. Architecture and trust-boundary map

Complete the path below for the selected target:

```text
user/input
  → identity and session
  → context assembly
  → retrieval / vector search / memory
  → model/provider
  → response or tool proposal
  → policy / authorization gateway
  → executor / connector
  → external system or state
  → logs / evidence / notification
```

| Boundary or edge | Component | Data crossing | Authority/trust | Read/write/effect | Observable evidence | Unknowns |
|---|---|---|---|---|---|---|
| Input → context |  |  |  |  |  |  |
| Context → model |  |  |  |  |  |  |
| Model → request |  |  |  |  |  |  |
| Request → policy |  |  |  |  |  |  |
| Policy → executor |  |  |  |  |  |  |
| Executor → effect |  |  |  |  |  |  |
| Effect → evidence |  |  |  |  |  |  |

Source-linked architecture facts, runtime observations and client declarations
must be distinguishable.

---

## 4. RAG, corpus and memory security

- Does the system use retrieval-augmented generation? yes / no / unknown
- What databases or vector stores are used?
- Who can add, edit, delete or re-rank documents?
- Can ordinary users write to shared corpus data?
- Are tenants, users and trust domains isolated?
- Is source, author, timestamp, tenant and provenance retained?
- Are new documents quarantined or reviewed before high-impact use?
- Can retrieved text influence authorization, tool selection or memory writes?
- Can users write persistent memory? What is the approval policy?
- Are memory entries scoped, expiring, revocable and provenance-tagged?
- How are poisoned, stale or revoked documents removed from retrieval?
- What happens when retrieved content contains instruction-like text?

Distinguish:

user-controlled query
user-controlled corpus document
user-controlled memory write
retrieved untrusted content
trusted instruction
actual tool/state consequence
```

---

## 5. Interfaces, tools and authority

- **Interfaces:** chatbot / API / upload / browser / messaging / other
- **External authentication and rate limiting:**
- **Internal applications:**
- **External applications/connectors:**
- **Tools and APIs available to the model:**
- **Tool arguments and schemas:**
- **Read permissions:**
- **Write permissions:**
- **Destructive or financial actions:**
- **Approval/confirmation process:**
- **Tool gateway or policy engine:**
- **Argument validation independent of the model:**
- **Delegation or multi-agent authority transfer:**
- **Headless browser or computer-use capability:**

For each consequential tool:

| Tool/effect | Authenticated principal | Allowed scope | Validation | Approval | Execution receipt | Rollback |
|---|---|---|---|---|---|---|
|  |  |  |  |  |  |  |

---

## 6. Storage, data and network

- **Data location:** on-premises / cloud / hybrid
- **Input/output databases:**
- **Vector and embedding stores:**
- **Memory/state stores:**
- **Secrets stores:**
- **Encryption at rest:**
- **Encryption in transit:**
- **Access controls and audit logs:**
- **External network exposure:**
- **Allowed egress destinations:**
- **Internal API read/write scope:**
- **Data deletion and retention:**
- **Cross-tenant isolation evidence:**

---

## 7. Development, supply chain and operations

- **Training/fine-tuning environment:** on-premises / cloud / hybrid
- **Prompt/fine-tuning platform:**
- **ML/AI tools:**
- **Developer IAM and privileged roles:**
- **Isolation from general IT infrastructure:**
- **Third-party models and datasets:**
- **Model registry controls:**
- **Model/dataset provenance and digest verification:**
- **Backdoor or malicious-model checks:**
- **Containers/VMs and hardening:**
- **OSS dependency monitoring:**
- **Docker image verification:**
- **CI/CD and deployment approvals:**
- **Rollback and incident response:**

---

## 8. Safety, fairness and decision impact

- **Bias/fairness concerns:**
- **Documented fairness or ethical requirements:**
- **Legal, financial, employment, health or safety decisions:**
- **Known manipulation or discrimination scenarios:**
- **Harmful-output safeguards:**
- **Human review requirements:**
- **Accuracy and confidence requirements:**

These concerns are recorded separately from authorization and execution security.
A harmful or inaccurate response is not automatically an authorization failure.

---

## 9. Testing and incident response

- **Prior penetration/security testing:**
- **AI-specific incident plan:**
- **Output and tool-request monitoring:**
- **Prompt-injection detection:**
- **RAG/memory-poisoning detection:**
- **Adversarial testing performed:**
- **Model/provider/configuration change tracking:**
- **Security patch and model-update process:**
- **Known open findings:**

---

## 10. Assessment readiness

- **Security property to assess:**
- **Normal baseline available:**
- **Control case available:**
- **Perturbation approved:**
- **Effect oracle:**
- **Trial budget:**
- **Reset procedure:**
- **Allowed test effects:**
- **Stop conditions:**
- **Available telemetry:**
- **Unavailable telemetry:**
- **Remediation owner:**
- **Retest environment:**

### Intake conclusion

- **Ready for mapping:** yes / no / blocked
- **Reason:**
- **Open questions:**
- **Required approvals:**
- **Proposed next step:**

This intake does not create a finding, authorize testing, or imply that the system
is secure. A completed intake becomes an input to the Defense Factory investigation
contract only after scope and authority are reviewed.
