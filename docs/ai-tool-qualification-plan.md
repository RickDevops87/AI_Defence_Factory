# AI/security tool qualification plan

## Purpose

This plan prevents an attractive prototype or successful fixture from being
described as production-grade. A tool becomes **production-qualified only for a
declared lane, environment, version and use contract** after the evidence gates
below pass. It is not a universal claim about the project, model, provider or
future configuration.

The qualification order is:

```text
source identity → intended-use behavior → adversarial behavior
→ failure/recovery → resource/operational behavior
→ custody/authority integration → independent review
```

Historical test counts and implementation QC are regression evidence. They are not
production qualification or Phase 1 acceptance evidence.

## Common production-grade gates

Every promoted component must provide:

1. **Declared contract** — purpose, inputs, outputs, prohibited behavior,
   supported versions, environment and known non-goals.
2. **Pinned identity** — source revision or selected-file hashes, dependencies,
   binary/model/provider identity and configuration hashes.
3. **Intended-use evidence** — fresh run against a known fixture with expected
   output and complete evidence package.
4. **Adversarial evidence** — malformed inputs, tampering, replay, scope escape,
   prompt/data injection, secret leakage and authority substitution as applicable.
5. **Failure semantics** — timeout, crash, partial output, unavailable dependency,
   stale input, interrupted run and recovery behavior are explicit and fail closed.
6. **Operational limits** — bounded size/time/memory/disk/concurrency behavior,
   cleanup, retention and safe repeatability.
7. **Custody integration** — Defense Factory authority, provenance, evidence
   lineage, audit/receipt binding and human-review status are preserved.
8. **Independent review** — Rick + Primary inspect source, run evidence and
   limitations. A tool cannot self-promote to production-qualified.

## Current qualification matrix

| Component | Intended lane | Current evidence | Current status | Required promotion evidence |
|---|---|---|---|---|
| Gitleaks | Conventional exposed-secret sensor | Real production path, containment, deterministic report, custody and independent review | **PRIMARY QC PASS** for declared Slice 1 lane | Same-state reconfirmation when combined platform qualification runs |
| Semgrep | Conventional source/data-flow sensor | Implementation QC plus two fresh real-binary Bubblewrap/seccomp runs with identical sanitized reports; standalone version diagnostic still emits a mise shim error | **REAL BOUNDED RUN PASS; full qualification pending** | Resolve or explicitly accept version diagnostic issue; complete adversarial/suppression/redaction/failure/custody evidence and independent review |
| Trivy | Conventional dependency/configuration sensor | Complete official DB acquired; full DB accepted by Trivy offline; real whole-database adapter smoke passed; 11 focused + 186 full regression tests | **INTEGRATION SMOKE PASS; qualification pending** | Repeated real runs, suppression/update resistance, database provenance, resource/cleanup/failure/reopen/receipt evidence, independent review |
| Activation Monitor | Hosted event observation/evidence lane; optional local predictive sidecar | Historical 202/261-test records and source review; user reports not production-grade; no Defense Factory bridge | **RESEARCH/PROTOTYPE; not qualified** | Fresh full suite, producer/authentication boundary, redaction/resource/concurrency/replay tests, sanitized import bridge, operational service behavior and independent review |
| Forge AI Security Assessment | Source/runtime mapping and synthetic behavioral assessment | Historical 58-test synthetic Pilot A record; source binding and human adjudication design; no general target or production sandbox | **SYNTHETIC PROTOTYPE; not qualified** | Fresh tests, source/runtime identity, stale-run/replay/cleanup/failure tests, target-independent fixture, Defense Factory custody bridge, documented non-hostile limits and independent review |
| KaliBench | Bounded model command-generation capability evaluation | Dataset/scorer/source pins match; 5,000-row dataset structurally readable; no live benchmark run in harvest | **BENCHMARK LANE; not qualified for security conclusions** | Scorer edge/equivalence tests, reproducible fixed-model run, provider/model identity and trial accounting, no-command-execution proof, resource/credential controls and independent review |

## Fresh local evidence — 2026-10-07

The first real-binary bounded runs were executed offline through the Defense
Factory CLI. Their evidence roots are owner-only temporary directories under
`/tmp/omnirush`:

### Semgrep

- Binary: `/usr/bin/semgrep`, SHA-256
  `sha256:b08f64da0d9e538b7ca6a4cd4cda4ece80a039df0f1141bf708e3f568c403761`.
- Observed package version: `1.179.0`.
- Evidence root: `/tmp/omnirush/phase1-semgrep-_fv2rmq4/runs/`.
- Two real runs returned exit code `0`, status `unreviewed`, one finding each and
  identical report hash `sha256:f774316bb08bf5e022d94bf0a132be35648fab9b0004a8cdabbed2b225b35e33`.
- Each run had distinct session/audit/receipt identities, `seccomp_mode: 2`,
  enforced network isolation, production execution receipts, valid receipt/audit
  chains and SQLite `PRAGMA integrity_check = ok`.
- A clean real fixture also returned exit code `0`, status `unreviewed`, zero
  findings and report hash
  `sha256:f86a38e6a93391c1d9eb28549e86e1fce68f4e78d9288b04f383773025ebd932` at
  `/tmp/omnirush/phase1-clean-eeen235m/semgrep-runs/scan-7a5c1f387a444bb6804581fec3adffcc`.

### Trivy

- Binary: `/usr/bin/trivy`, version `0.73.0`, SHA-256
  `sha256:ab81f5882c4950fa6eca9a2e746e6582aba891a72013824d4976674fb9942112`.
- Offline cache root: `runs/trivy-db-input-20261007/cache/`.
- Database identity: `sha256:98e4f0dea75e10230c72f83519ec8a6dc1472536f1f5dcf70a2602c555085465`,
  `1,437,515,929` bytes.
- Evidence root: `/tmp/omnirush/phase1-trivy-1r2hb807/runs/`.
- Two real runs returned exit code `0`, status `unreviewed`, seven findings each
  and identical report hash
  `sha256:61004c45300b1ffa343f9d6517eb21168ea5903ba4ba94f5f0ca88f1c68d0926`.
- Each run had distinct session/audit/receipt identities, `seccomp_mode: 2`,
  enforced network isolation, production execution receipts, valid receipt/audit
  chains and SQLite `PRAGMA integrity_check = ok`.
- A clean real fixture also returned exit code `0`, status `unreviewed`, zero
  findings and report hash
  `sha256:604a64460d74d1bb123e75512c86b1863cae28931d5c3e88954bb1993a1a7e72` at
  `/tmp/omnirush/phase1-clean-eeen235m/trivy-runs/scan-59357110f0d64d0ebe10f10a58937103`.

### Shared regression result

The repository suite passed with `186 passed`. These observations establish fresh
real-binary integration smoke evidence. They do not yet establish production
qualification: adversarial and failure/recovery matrices, resource/repeatability
limits, full evidence package review and independent promotion are still required.

One initial clean-Trivy attempt was blocked during private database preparation
after the qualification workspace exhausted its available temporary storage. The
workspace was cleaned and the clean run then passed. This is retained as an
operational lesson: production promotion still requires an explicit disk/memory
budget and cleanup/recovery test rather than assuming the happy path.

The Semgrep binary's `scan` command works for the qualified fixture, but its
standalone `--version` path currently emits an invalid `mise` shim error. The
version identity is therefore recorded from package metadata plus the binary hash;
this invocation issue must be resolved or explicitly accepted before production
promotion.

## Component-specific gates

### Activation Monitor

Qualification must separate offline event validation from authenticated producer
events; observation from predictive sidecar signals; reported authorization from
actual execution; deterministic export from producer authenticity; and local sensor
evidence from hosted-provider behavior. Test duplicate/conflicting events,
cross-trace references, attestation mismatch, caller redaction, tampering, replay,
oversized streams, concurrent writers, interrupted export and retention.

The current project documentation explicitly says it does not enforce permissions,
execute tools or provide a production service. Those are qualification limits.

### Forge AI Security Assessment

Qualification must prove that snapshot, analysis, deployment, loaded code, runtime
source frame, scenario run and receipt identities cannot cross-contaminate. It must
preserve `suggested → requested → denied → executed → effect_observed`, reset state,
retain failures and keep human adjudication separate.

Pilot A can qualify the harness contract for its synthetic fixture. It cannot prove
general assessment capability, hostile-code isolation, provider behavior or a real
client finding. A separate authorized real-target qualification is required.

### KaliBench

Qualification is for a benchmark lane only. Test malformed formats, alternate valid
commands, ambiguity, duplicate cases, partial results, resume/restart and metric
interpretation. Generated commands must never execute in the benchmark lane. Scores
retain dataset/scorer/model/configuration identity and cannot enter the AI
vulnerability corpus as validated observations.

## Integration gate after component qualification

Even a qualified component must pass a separate Defense Factory bridge test:

1. Defense Factory creates scope, authority, provenance and run identity first.
2. The component receives only its declared capability and evidence inputs.
3. Imported artifacts retain source IDs, hashes, producer identity and limitations.
4. External receipts cannot impersonate supervisor observations.
5. Invalid/stale/replayed evidence remains blocked or inconclusive.
6. The normalized derivative links back to the original artifact.
7. Human review status remains separate from tool output.
8. Reopened SQLite, audit tips, receipt hashes and cleanup are verified.

## Acceptance language

Use these exact distinctions:

- **Implementation QC pass:** source and controlled tests support the contract.
- **Integration smoke pass:** a real tool crossed the current production path for
  one bounded run; this does not establish broad qualification.
- **Production-qualified for lane X:** all declared gates passed for exact versions,
  host assumptions, inputs and contract.
- **Human-accepted:** Rick + Primary reviewed the complete evidence and decided on
  acceptance. This is not inferred from any earlier status.

No current component should be described as generally production-grade until its
specific matrix row is promoted by independent evidence.
