# Phase 0 acceptance qualification

## Outcome and qualified baseline

**PASS for the bounded Phase 0 configuration below.** The complete accepted-snapshot
suite passed, and separate connected exercises passed real production execution,
SIGKILL/reopen/reconciliation, authority-reuse rejection and tracked-tree hygiene.
No concrete implementation defect or qualification blocker was observed.

- Qualified commit: **`a19dc10abfedd06e97fb27a09a5bbc2a826c9e3e`**
  (`Phase 0 supervisor reconciliation QC accepted`).
- Execution evidence date: **2026-10-06 UTC**; report finalized **2026-10-07**.
- Independent Forge QC of seccomp, durable recovery, supervisor reconciliation
  and the cross-run observation ownership repair had already been accepted,
  as confirmed by the user before this qualification.
- Phase 0 remains feature-frozen. This qualification adds factual documentation
  corrections and this report; it changes no implementation, schemas, tests or
  dependency metadata. Those documentation changes are subsequent to the SHA
  above and are not represented as part of the tested snapshot.
- This is an evidence-backed qualification record, not a new independent QC
  decision or a `human_verified` promotion of scanner evidence.

## Environment and installation

Two detached worktrees at the exact accepted SHA were used: one as the execution
source, one as the read-only target. A fresh venv outside both checkouts was
installed from the accepted `pyproject.toml` using public PyPI.

| Item | Observed value |
|---|---|
| OS/kernel/architecture | GNU/Linux, `7.2.5-3-omarchy`, `x86_64` |
| libc | glibc `2.44` |
| Qualification Python | `3.14.7`, Clang `22.1.3` |
| Venv base | `/home/forge/.local/share/mise/installs/python/3.14.7` |
| Venv system site packages | Disabled |
| Sandbox interpreter | `/usr/bin/python3`, Python `3.14.7` |
| SQLite library | `3.53.1` |
| Bubblewrap | `0.12.0` |
| Installed project | `forge-defense-factory==0.1.0`, editable accepted checkout |

Resolved environment inventory (`pip freeze --all`, excluding the editable-path
comment):

```text
attrs==26.1.0
-e /tmp/omnirush/phase0-qualification-a19dc10/source
iniconfig==2.3.0
jsonschema==4.26.0
jsonschema-specifications==2025.9.1
packaging==26.3
pip==26.2.1
pluggy==1.6.0
Pygments==2.21.0
pytest==9.1.1
referencing==0.37.0
rpds-py==2026.9.1
```

`pip check` returned **No broken requirements found**. Project metadata declares
Python `>=3.11`, `jsonschema>=4.20`, test extra `pytest>=8`, and build backend
`setuptools>=68`. These are ranges, not a lockfile. This report qualifies the
resolved environment above; other Python/kernel/dependency combinations and
standalone wheel/sdist installations were not qualified. The transient isolated
build-backend version was not retained in the venv inventory.

## Commands and evidence location

The original workspace is `/tmp/omnirush/phase0-qualification-a19dc10`, mode
`0700`, outside the repository. The evidence is also preserved in the project's
owner-only, Git-ignored `runs/phase0-qualification-a19dc10/` directory, including
both databases, reports, drivers, canary, a snapshot of this report and a checksum
manifest. Commands below describe the original fresh workspace execution. The
drivers are retained at both locations; they are not additions to the
feature-frozen implementation.

From `/home/forge/defense_factory`:

```bash
mkdir -m 700 /tmp/omnirush/phase0-qualification-a19dc10
git worktree add --detach /tmp/omnirush/phase0-qualification-a19dc10/source a19dc10abfedd06e97fb27a09a5bbc2a826c9e3e
python3 -m venv /tmp/omnirush/phase0-qualification-a19dc10/venv
git worktree add --detach /tmp/omnirush/phase0-qualification-a19dc10/target a19dc10abfedd06e97fb27a09a5bbc2a826c9e3e
```

From the detached `source/` worktree:

```bash
PYTHONDONTWRITEBYTECODE=1 /tmp/omnirush/phase0-qualification-a19dc10/venv/bin/python -m pip --isolated install --index-url https://pypi.org/simple --no-cache-dir --no-compile -e '.[test]'
/tmp/omnirush/phase0-qualification-a19dc10/venv/bin/python -m pip check
/tmp/omnirush/phase0-qualification-a19dc10/venv/bin/python -m pip freeze --all
env -u PYTHONPATH PYTHONDONTWRITEBYTECODE=1 /tmp/omnirush/phase0-qualification-a19dc10/venv/bin/python -m pytest -p no:cacheprovider -q -ra --junitxml=/tmp/omnirush/phase0-qualification-a19dc10/full-suite.xml
env -u PYTHONPATH PYTHONDONTWRITEBYTECODE=1 /tmp/omnirush/phase0-qualification-a19dc10/venv/bin/python /tmp/omnirush/phase0-qualification-a19dc10/qualify.py
env -u PYTHONPATH PYTHONDONTWRITEBYTECODE=1 /tmp/omnirush/phase0-qualification-a19dc10/venv/bin/python /tmp/omnirush/phase0-qualification-a19dc10/hygiene.py
```

`qualify.py` authors a deterministic synthetic scanner, live bounded authority
records and a host-only canary. It invokes the real adapter/supervisor/Bubblewrap
path without application patches or test doubles. Its fixed-name databases are
fresh-run inputs: preserve these evidence files and use a fresh workspace for
reconstruction. These local evidence directories are not committed release assets
or a durable external archive; reproducing the extra connected exercises requires
the retained drivers and equivalent declared OS prerequisites.

## Complete suite

**122 passed in 11.22 seconds**, exit code **0**. JUnit inspection independently
confirmed **122 test cases, 0 failures, 0 errors and 0 skips**. In particular, real
containment tests ran on this host rather than being credited through skips.

| Test module | Passed |
|---|---:|
| Audit | 6 |
| Authorization | 9 |
| Evidence | 12 |
| Generated schema instances | 1 |
| Isolation | 2 |
| Persistence | 11 |
| Receipt | 10 |
| Scanner | 20 |
| Schema contracts | 9 |
| Seccomp | 2 |
| State machine | 9 |
| Supervisor | 31 |
| **Total** | **122** |

The suite includes intended-use and adversarial checks for scoped authority,
expired/replayed grants and leases, altered custody records and audit chains,
schema/state guards, exact launcher/profile claims, transaction rollback,
restart identity/reuse, cross-run observation reassignment and real parent-death
behavior. These counts describe the existing accepted suite, not newly added
tests or a claim to cover every possible attack.

## Connected production execution

Run `production-run`, session `qualificationaaaa`, used the exact accepted target
checkout with fresh scoped approval, lease and grant records. The driver supplied
explicit session facts; the supervisor separately checked durable authority and
policy immediately before launch.

**Observed lifecycle:** `prepared → running → committing → completed`, checked
through SQLite statement tracing and subsequently through a closed/reopened
database. The real scanner exited **0**, with **no timeout**. Its report remained
**`unreviewed`**, not `confirmed`, `fixed` or `human_verified`.

The connected exercise checked:

- exact requested and launched argv hashes, environment hash, target revision,
  manifest/executable identity and Bubblewrap binary identity;
- the exact trusted profile bytes and sealed memfd, runtime `Seccomp: 2`, and
  an actual blocked `getppid` syscall returning `-1` with `EPERM` (`errno 1`);
- zero effective capabilities, a network namespace distinct from the host,
  absent network routes, a read-only target/mount and an inaccessible host canary;
- target README content matching the accepted Git object and an unchanged target
  working tree;
- durable boot/PID/PGID/OS-session/start-tick identity, observed stream hashes and
  exit code, and no live execution group after completion;
- content/record hashes, artifact event ownership, receipt verification and audit
  binding; exit observation preceded artifact creation and receipt creation;
- eight audit events, the same committed audit tip after reopening SQLite, and
  no startup reconciliation action for the completed run.

| Identity observation | Value |
|---|---|
| Worker PID / PGID / OS session | `1244192` / `1244192` / `1244192` |
| Procfs start ticks | `12579197` |
| Receipt start/end (UTC) | `2026-10-06T21:57:32.664199+00:00` / `2026-10-06T21:57:32.991469+00:00` |

Custody values are recorded exactly below. Full records, including boot identity
and other invocation hashes, are retained in `production-summary.json`.

```text
receipt_hash:
  sha256:6d287cc5766ea1d4bb8f9cd793bbb906509d151288cc9b703b64d2168229bcfe
artifact_content_hash:
  sha256:f06786c34ab7db1bc5ac4db4fef031d6728ae8d8c4dc4f1a2b3e2ce34f8526c0
artifact_record_hash:
  sha256:456ecb3e9df6d85a57b91e32ad1f3f46625a194aac2b0f4ca121b9a6c5d6a479
committed_audit_tip:
  sha256:d93d918d4ad97fe1e132d0e9bebd0e878ec4407873a259c49b2e4513c930b26b
seccomp_profile_hash:
  sha256:8a847d36e0732d96bb8c49b93510baab31b7fd1407d6ae3ca0b50eea6dd51eaf
launcher_binary_hash:
  sha256:7c44fa8e7326e62e81ab3f70ff682bfc0eb3b447b39cf9fbb779a31948364762
```

## Interrupted execution and recovery

A separate real adapter/supervisor process ran `interrupted-run`. The driver
waited for durable `running` state and a verified live identity, then sent
**SIGKILL to the supervisor**. Supervisor exit was **`-9`**. The worker's procfs
entry disappeared and no live execution-group members remained.

| Identity observation | Value |
|---|---|
| Worker PID / PGID / OS session | `1244203` / `1244203` / `1244203` |
| Procfs start ticks | `12579263` |

After closing the inspector and reopening SQLite, startup reconciliation reported
`{"interrupted-run": "process_absent_no_signal"}` and changed the run from
`running` to **`recovery_required`**. It did not infer successful execution.

- No supervised output, receipt ID, evidence IDs, artifact/receipt creation
  events or fabricated exit observation existed.
- Old grant + fresh lease and fresh grant + old lease both failed with
  `historical lease or capability grant cannot authorize a retry`.
- Reusing the interrupted run ID with fresh authority IDs failed with
  `execution run already exists`.
- A second reconciliation returned `{}`; audit event count and tip were unchanged.
- Eight audit events verified against tip
  `sha256:fb181b206fb98956c0c18a5e618ef66ef8a6db706e54fb55ba58797211127c0b`.

This separate exercise demonstrates disappearance and explicit recovery handoff,
not automatic retry/resumption. Other restart/termination branches are covered
by the accepted supervisor tests and their documented trust assumptions.

## Repository hygiene and documentation review

The accepted Git tree contained **65 tracked files**. The read-only checker found
no tracked venvs, egg-info, caches, build/run/report/QC data, bytecode, database
files or environment files. It found no hits for the declared private-key,
AWS-access-key, GitHub-token, OpenAI-style-token or credential-literal patterns.
This is a scoped heuristic scan, not proof against every form of secret.

The detached source had no tracked changes, source bytecode or pytest/bytecode
caches. Editable installation generated disposable egg-info outside the tracked
release tree. The original development checkout's existing untracked
`.env.example`, egg-info and ignored development files were not release inputs
and were preserved. Qualification databases, reports and drivers stayed outside
the tracked release tree. A subsequent byte-for-byte copy is retained in the
project's ignored `runs/` directory; the original workspace remains available.

Documentation corrections align the catalog with all 13 existing schemas,
artifact audit payloads with complete record hashes, production execution with
the supervisor/Bubblewrap contract, persistence with implemented recovery, and
execution completion with custody rather than scan success. Broader harness,
product, verification and roadmap descriptions are identified as planning;
historical verification timings remain historical. No gate or accepted component
was changed to obtain these results.

Final read-only documentation validation passed: 14 existing Markdown files plus
this new report, 19 relative links resolving, all four indexed evidence hashes
matching, 122 JUnit cases with no failures/errors/skips, a clean target checkout,
no implementation/schema/test/dependency diff, and no whitespace errors. From
the development checkout, the check was:

```bash
env -u PYTHONPATH PYTHONDONTWRITEBYTECODE=1 /tmp/omnirush/phase0-qualification-a19dc10/venv/bin/python /tmp/omnirush/phase0-qualification-a19dc10/verify-report.py
```

## Evidence index

All paths below are relative to either the original qualification workspace or
the preserved project evidence directory. The two
SQLite databases contain the actual persisted executions; the summaries are
driver-generated extracts checked against reopened records.

| Evidence | Role / SHA-256 |
|---|---|
| `production.sqlite` | Completed production custody database |
| `interrupted.sqlite` | Interrupted execution and recovery database |
| `qualify.py` | `0c6460cc93a28536053de59ce0ee98b06acf3e270159eedec96bb818769d688e` |
| `production-summary.json` | `99352a1d4bc4323a20dfad96cd4bd996c03019f6f382631a41acdb8094e4d94d` |
| `recovery-summary.json` | `8faa9f855b3e7f1d2b8350c28334a599852c5d0e783c2df9b7c988f1a237d57a` |
| `full-suite.xml` | `eb277ba7da3084b5c3b3727882869433f0d340297557fd886cd191cf6bf39e3e` |
| `hygiene.py` / `hygiene-summary.json` | Tracked-tree checks and independently counted JUnit results |
| `verify-report.py` | Final read-only documentation/evidence consistency check |

## Boundaries, unresolved items and nonclaims

The qualified boundary is a **local, single-supervisor, deterministic execution
and custody substrate on the declared Linux x86_64 host**. It requires usable
procfs, pidfds, namespaces, Bubblewrap and sealed memfds. Unavailable or ambiguous
identity/containment fails closed; zombies are exited processes, not live workers.
No claim is made that namespace-denied hosts have passed containment.

The local control plane, operator-supplied authority/context and database custody
are trusted. Hash/audit verification is not protection against a privileged actor
rewriting the entire control plane, and no external signing/anchoring service is
qualified. Pure session guards consume supplied facts rather than independently
collecting all workflow evidence. The read-only runtime mounts are declared host
directories, not a hermetic runtime image. The accepted seccomp profile is a
specific syscall denylist, not a comprehensive default-deny syscall policy or a
claim of immunity to kernel/sandbox vulnerabilities.

Known limitations remain: dependency/build inputs are not fully locked; evidence
is retained locally in the ignored project directory and the original `/tmp`
workspace, not in an external archive; policy retention
days are metadata without automated cleanup; recovery needs explicit operator
review and fresh authority; there is no distributed/multi-tenant coordination,
automatic worker resumption, comprehensive cgroup/resource scheduling or verified
standalone distribution artifact. These are documented scope limits, not failures
of the tested frozen boundary. No unresolved implementation blocker was observed
by this qualification.

Phase 0 does **not** claim working Semgrep/Gitleaks/Trivy integrations, a scanning
CLI, scanner accuracy, model/provider or agent execution, a skill loader,
prompt-injection resistance of an agent, a complete findings/patch workflow,
production-fix verification, remote/cloud orchestration, credential brokering,
commercial tier readiness or public distribution readiness. A completed custody
transaction and an empty synthetic findings list establish neither repository
security nor a human verification decision. Later phases retain their separate
authorization and evidence gates.
