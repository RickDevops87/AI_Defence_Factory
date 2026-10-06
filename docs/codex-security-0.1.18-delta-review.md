# Codex Security 0.1.18 delta review

## Snapshot

- Repository: `openai/codex-security`
- Pinned commit: `227fc32ac47c9ac5d78f6dd246d8899673a67858`
- Public README identifies the package as Codex Security CLI/TypeScript SDK.
- This review covers only mechanics that add concrete evidence beyond the
  Claude and Defense Factory investigations.

## Delta comparison

| Mechanic | Observed evidence at pinned snapshot | Security property | Weakness / boundary | Forge decision |
|---|---|---|---|---|
| Incomplete work preservation | README says completed findings are preserved and returned when deep scans hit time limits; post-scan prompts can run after incomplete/failed scans | Prevents interruption from becoming a false clean/completed result | Exact artifact integrity and recovery transaction semantics require source-level design review | **Adopt** — incomplete is first-class and recoverable |
| Custom validation contract | README exposes `--validation-prompt-file`; custom validation replaces final validation; deep scans do not support it | Makes validation explicit instead of silently falling back | Custom instructions still need trust, schema, timeout, and exactly-one-result enforcement | **Adapt** — fail closed on invalid, missing, deferred, or duplicate validation |
| Explicit fix states | Public material describes machine-readable fix/verification behavior; Forge maps this to `fixed`, `still_vulnerable`, and `inconclusive` | Prevents a patch attempt from implying success | Still agent/tool corroboration, never human verification | **Adopt** — add to shared remediation evidence model |
| Coverage-aware comparison | README says compare marks missing findings `unknown` when coverage is incomplete or original location was not reviewed | Prevents later scans from silently declaring unresolved findings fixed | Coverage identity and root-cause matching need deterministic evidence | **Adopt** — unknown is not resolved |
| Sealed artifacts and export | Public playbook/repository materials describe completed scan artifacts, history, exports, and containerized resumable runs; exact sealing implementation must be verified from source | Separates stored evidence from active model execution and credentials | “Sealed” must mean integrity/authenticity, not merely a directory that is no longer active | **Adapt** — content-addressed, tamper-evident exports |
| Scan history/rerun semantics | README provides scan history, saved occurrences, resume commands, and compare by root cause across scan IDs | Enables longitudinal posture and recovery without rerunning everything | Shared local state is explicitly not multi-tenant isolation | **Adopt/adapt** — immutable run IDs plus explicit scope/coverage joins |
| Local OS trust boundary | `SECURITY.md` states the tool runs under the local OS account; repository, Git, tools, configuration, and chosen executables use existing permissions | Honest threat model prevents false claims of sandboxing | Broad local reads, hooks, filters, worktrees, PATH executables, and local state can expose unrelated credentials/data | **Reject as Secure Harness boundary; adapt as threat model input** |
| Credential inheritance risk | `SECURITY.md` states workbench removes selected API keys but other variables such as GitHub/AWS credentials may remain available to subprocesses | Makes environment leakage a concrete failure mode | Relying on operators to trim environment is insufficient for Forge | **Reject raw inheritance; adopt explicit credential proxy** |
| Sandbox/profile boundaries | `SECURITY.md` describes a baseline filesystem profile, automatic approval review, and separately enforced host/network restrictions | Demonstrates layered controls rather than model-only permissions | Baseline profile allows local filesystem reads and automatic review; exact boundary is deployment-specific | **Adapt** — policy outside worker, deny-by-default local profile |
| Repository/artifact data model | `SECURITY.md` says repository contents, filenames, symlinks, model output, patches, service responses, and imported artifacts are data, not authorization | Strong anti-prompt-injection and anti-scope-expansion rule | Data taint and authority checks must be runtime-enforced | **Adopt** |
| Safety identifiers | README exposes `--safety-identifier`/SDK `safetyIdentifier` for attributing scans to end users | Supports accountability and abuse/rate policy | Identifier is attribution, not authentication or authorization | **Adopt/adapt** — bind to operator authorization and session provenance |
| Component scan coverage | README supports explicit components, auto planning, plan-only review, combined reports, and coverage details | Makes monorepo scope explicit and reviewable | Auto component plans require approval and stable scope manifests | **Adopt** |
| Provider/runtime selection | README supports multiple providers and model selection, including local sign-in/API key modes | Makes provider choice explicit | Fallback/provider data policy and credential isolation remain deployment concerns | **Adapt** — every provider change is provenance drift/event |
| Result recovery after interruption | Saved scans, resume commands, deep-scan time limits, and preserved completed findings support continuation | Prevents restart from erasing partial work | Recovery must not restore expired authority or stale tools | **Adopt/adapt** — revalidate provenance and authorization on resume |

## Codex-specific hard lessons

1. An incomplete scan must never become a clean scan.
2. A missing or invalid custom validation result must remain incomplete; there
   is no silent default validator.
3. A later scan cannot mark a finding resolved without matching coverage.
4. Stored evidence must be exportable without starting a model or loading
   credentials.
5. Local OS execution is a threat-model boundary, not a multi-tenant sandbox.
6. Environment credential inheritance is unsafe as a default.
7. Repository and imported artifacts are data, never authorization.

## Forge additions

Codex’s `fixed`, `still_vulnerable`, and `inconclusive` states fit under the
shared Forge result model:

```text
confirmed / fixed
disproved / still_vulnerable
inconclusive
blocked
failed
```

`human_verified` remains separate and can only be assigned by an authorized
human-led reproduction action. A sealed artifact, passing test, agent consensus,
or machine-computed fix state cannot assign it.

## Final delta decision

The pinned Codex snapshot adds no new architecture boundary. It strengthens the
implementation backlog with explicit incomplete-state preservation,
fail-closed custom validation, coverage-aware comparison, sealed evidence
exports, recovery semantics, and a concrete warning against inherited local
credentials.

Use the snapshot as an implementation evidence reference, not as a permission
to copy its local execution trust model into Forge.
