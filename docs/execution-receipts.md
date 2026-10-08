# Deterministic execution receipts

An execution receipt is the control-plane answer to:

> What exactly ran, under which authority, against which target, through which
> launcher, and what evidence did it produce?

`execution-receipt.v1` binds:

- session and run identity;
- the declared manifest and executable hashes;
- capability grant and worker lease IDs;
- target identity and exact commit/revision;
- launcher ID, version, identity hash, and network-enforcement claim;
- execution mode (`production` or explicitly enabled `test`);
- seccomp profile hash, or an explicit null when no seccomp profile was loaded;
- runtime seccomp observation (`Seccomp: 2`) when a profile is loaded;
- structured requested argv hash, actual launched-command hash, and environment hash;
- start/end timestamps;
- exit state, exit code, and timeout state;
- every produced evidence ID;
- the audit event and hash that recorded the receipt.

The receipt hash covers the execution claim. The audit event carries that hash
and an explicit receipt reference. Verification then checks both the receipt's
internal consistency and its agreement with the trusted run context. A receipt
cannot be replayed through the receipt ledger. Receipt/report claims must agree
with the supervisor's observed identity, streams and exit state. Durable run
`completed` means the custody transaction finished; it does not turn a failed
or timed-out scanner into a successful scan. Those outcomes remain explicit in
the receipt and evidence status.

The receipt does not promote scanner output to a security finding. It proves
execution custody and outcome only; finding status remains a separate controlled
state transition.

In production mode the launcher must be the trusted supervised Bubblewrap
launcher. The adapter and supervisor check the exact command, target translation,
parent-death bootstrap, sealed profile FD and launcher executable hash.
Test launchers require an explicit test-only adapter
flag, produce `execution_mode: test`, and cannot claim network isolation. They are
not accepted by the production path.

Namespace isolation and seccomp filtering are separate receipt facts. A policy
that requires seccomp fails closed unless the launcher supplies a verified profile
identity, seals the profile memfd against write/grow/shrink changes, passes its
FD to bubblewrap, and the in-sandbox wrapper observes `Seccomp: 2` before
handing control to the scanner. Bubblewrap alone is not treated as seccomp
evidence.
