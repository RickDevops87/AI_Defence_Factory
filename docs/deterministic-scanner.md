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
- A network isolation launcher is mandatory. The adapter never silently runs a
  no-network scanner on the host network. `linux_network_namespace_launcher`
  uses `unshare --net`; if namespace setup is unavailable, execution fails rather
  than falling back.
- Production receipts require the trusted `linux-unshare-net` launcher, an exact
  `unshare --net -- <requested argv>` command, or the trusted `linux-bwrap`
  launcher with independently checked mounts/namespaces/capabilities. The
  launcher executable hash and the actual command are bound into the receipt.
  Test launchers are explicit test-mode fixtures and cannot claim network
  isolation.
- Seccomp is represented separately from namespace isolation. A manifest may set
  `require_seccomp`; when it does, execution fails closed unless a verified
  profile is loaded through `--seccomp FD`, its exact bytes match the profile
  hash, the profile FD is sealed against mutation, and the in-sandbox exec
  wrapper observes `Seccomp: 2`. No receipt
  silently implies that bubblewrap provided seccomp filtering.
- Exit codes, signals, timeouts, process-start failures, malformed JSON, and
  partial output are retained in the normalized report. Failed or malformed
  reports remain evidence with `failed` or `inconclusive` status.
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

The current adapter is a control-plane primitive. The test suite uses an
identity launcher only to test scanner semantics without depending on host
namespace permissions. Production execution must supply the OS-enforcing
launcher, not that test stub.
