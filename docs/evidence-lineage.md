# Evidence and artifact lineage

The evidence store is the custody boundary for scanner and verification output.
An artifact is not trusted merely because a file exists in a run directory. It
must be bound to the exact control-plane context that produced it.

## Required custody answers

Every `evidence.v1` record answers:

- what produced it: source, kind, content hash, and `artifact_created` event;
- which session, target, and target revision it belongs to;
- which worker identity produced it;
- which exact tool, version, and tool-manifest hash produced it;
- which provenance manifest and canonical hash governed the worker;
- which approval was attached, or that no approval was required;
- which prior artifacts it depends on;
- which audit event recorded its creation and the hash of that event.

The `record_hash` covers the complete metadata record, including status, kind,
source, timestamp, limitations, target, worker, tool, provenance, approval, and
lineage references. The audit event binds that record hash, while the artifact's
content hash independently binds the stored bytes.

The session-bound `EvidenceStore` checks these references against registered
workers, tools, provenance, approvals, artifacts, and the session's audit chain.
The event payload hash is the artifact's complete `record_hash`, which includes
its `content_hash`; the event's explicit evidence reference and the artifact's
event hash bind the two records together.

## Fail-closed checks

Verification rejects:

- content whose observed bytes no longer match the recorded hash;
- changed or swapped artifact blobs;
- evidence or parent references crossing session boundaries;
- approvals that are expired, non-approved, or outside target scope;
- workers that are inactive, unknown, or bound to another session;
- cyclic or missing parent lineage;
- audit events that name nonexistent evidence;
- evidence that points to an absent, wrong-session, wrong-type, or mismatched
  audit event;
- event/content/worker/approval mismatches.

The store verifies lineage and content for the scanner adapter's evidence path
and any future finding workflow. This is custody validation, not a claim that
the artifact's security conclusion is correct.
