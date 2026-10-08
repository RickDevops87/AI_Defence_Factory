# Deterministic scanner path

The first execution path is deliberately narrow:

```text
declared scanner manifest
        ↓
exact argv/cwd/environment validation
        ↓
worker lease + capability grant
        ↓
OS-level network isolation launcher
        ↓
bounded subprocess execution
        ↓
normalized scanner-report artifact
        ↓
content hash + evidence lineage
        ↓
artifact_created audit event
        ↓
execution-receipt.v1 + execution_receipt_created audit event
```

## Control properties

- The manifest pins tool ID, version, manifest hash, executable path/hash,
  argument template, environment allowlist, network policy, and timeout.
- The target directory is resolved and compared with the adapter's authorized
  target. The capability grant must cover the exact target scope and the hash of
  the complete structured invocation: argv, cwd, and environment values.
- A grant is consumed by the adapter before process launch and cannot be replayed
  for a second scanner invocation.
- The subprocess receives a newly constructed environment rather than inherited
  host variables. Standard output and standard error remain separate captures.
- Production execution requires the durable supervisor and trusted `linux-bwrap`
  launcher. The legacy `unshare --net` helper remains in the module but is not
  accepted by the production supervisor. The Bubblewrap command, parent-death
  bootstrap, mounts, namespaces, capabilities and sealed seccomp FD are checked
  before launch. The launcher executable hash and actual command are bound into
   the receipt. Test launchers are explicit test-mode fixtures and cannot claim
   network isolation.
- The production launcher exposes one host CA bundle read-only at
  `/etc/ssl/certs/ca-certificates.crt` for scanner runtime initialization. It
  resolves the host symlink and requires a readable, nonempty, root-owned regular
  file without group/world write permission. Missing or untrusted material blocks
  command construction. No `/etc` directory or complete certificate directory is
  mounted. Adapter and supervisor exact-command checks include this file mount;
  network namespaces, capability dropping and sealed seccomp remain required.
- Seccomp is represented separately from namespace isolation. A manifest may set
  `require_seccomp`; when it does, execution fails closed unless a verified
  profile is loaded through `--seccomp FD`, its exact bytes match the profile
  hash, the profile FD is sealed against mutation, and the in-sandbox exec
  wrapper observes `Seccomp: 2`. No receipt
  silently implies that bubblewrap provided seccomp filtering.
- Observed exit codes, signals, timeouts, malformed JSON and partial output are
  retained in the normalized report when supervision finishes. Failed or
  malformed reports remain evidence with `failed` or `inconclusive` status.
  Launch/identity/containment errors propagate instead of manufacturing a report;
  interrupted durable state is reconciled through the recovery workflow.
- Scanner results can only produce `unreviewed`, `failed`, or `inconclusive`
  evidence. They cannot create `confirmed`, `fixed`, or `human_verified` state.
- An optional result file must resolve beneath the authorized target. Its bytes
  are captured into the report before the artifact is accepted; later artifact
  swapping is detected by the evidence store's content verification.
- The adapter emits one execution receipt after the scanner report is accepted.
  The receipt binds the manifest, executable, grant, lease, target revision,
  launcher, requested argv hash, actual launched-command hash,
  argv/environment hashes, timing, exit state, and produced evidence ID, then
  records that claim on the same audit chain.

The adapter is a control-plane primitive. Unit tests explicitly use a test
launcher for scanner semantics; integration tests and release qualification
also exercise the real supervised Bubblewrap/seccomp path. Production execution
cannot use that test launcher or substitute its own subprocess implementation.
