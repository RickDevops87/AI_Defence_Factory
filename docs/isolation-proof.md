# Phase 0 isolation proof

`core.isolation.BwrapIsolation` runs an authored probe through bubblewrap with:

- a read-only bind of the selected target at `/target`;
- no host home or sibling target paths mounted;
- a private network namespace;
- private `/tmp`;
- isolated `/proc` and `/dev` mounts;
- a process lifetime tied to the launcher.
- capabilities dropped from the worker process.

With the default `require_seccomp=True`, the probe only returns `verified` when
it independently observes all of:

1. the target is visible;
2. a host-only canary is absent;
3. writing to the read-only target is denied;
4. `/proc/net/route` contains no network route beyond its header;
5. effective capabilities are zero;
6. the loaded filter reports `Seccomp: 2` and the blocked `getppid` syscall
   returns `EPERM`.

The command hash, exact profile hash, runtime `Seccomp: 2` observation, and raw
stdout/stderr are retained in the returned proof.
Namespace creation failure is a failed proof, not evidence of isolation. The
current test environment permits the bubblewrap proof; environments that deny
namespace creation are skipped by the test and cannot be treated as verified.

This is a standalone containment diagnostic, separate from the scanner's
test-mode launcher. Production `linux-bwrap` execution uses the same declared
namespace/mount/capability controls plus the supervisor's parent-death bootstrap
and a pre-exec seccomp observation wrapper; its argv is not identical to this
diagnostic command. Seccomp is intentionally reported separately as
`seccomp_configured: true` only when the exact trusted BPF profile is loaded from
an immutable sealed memfd and the sandbox reports `Seccomp: 2`. The probe also
deliberately invokes the profile's blocked `getppid` syscall and requires the
expected `EPERM` result. Requiring seccomp is an explicit scanner-policy gate and
cannot be satisfied by a profile hash alone.
