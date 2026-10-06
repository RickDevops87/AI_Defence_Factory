from dataclasses import replace

from core.audit import AuditChain, verify_chain
from core.state_machine import GuardError


PAYLOAD = "sha256:" + "a" * 64


def test_audit_chain_links_events_and_verifies_tip():
    chain = AuditChain("session-1")
    first = chain.append(
        event_id="event-1",
        event_type="session_created",
        actor="operator",
        payload_hash=PAYLOAD,
        occurred_at="2026-01-01T00:00:00+00:00",
    )
    second = chain.append(
        event_id="event-2",
        event_type="state_changed",
        actor="supervisor",
        payload_hash=PAYLOAD,
        occurred_at="2026-01-01T00:00:01+00:00",
    )

    assert first.previous_event_hash is None
    assert second.previous_event_hash == first.event_hash
    assert chain.verify() == second.event_hash
    assert len(chain.events) == 2


def test_tampered_event_is_rejected():
    chain = AuditChain("session-1")
    first = chain.append(
        event_id="event-1",
        event_type="session_created",
        actor="operator",
        payload_hash=PAYLOAD,
    )
    altered = replace(first, actor="untrusted-input")

    with __import__("pytest").raises(GuardError):
        verify_chain((altered,), session_id="session-1", expected_tip=first.event_hash)


def test_truncation_is_detected_by_committed_tip():
    chain = AuditChain("session-1")
    chain.append(event_id="event-1", event_type="session_created", actor="operator", payload_hash=PAYLOAD)
    last = chain.append(event_id="event-2", event_type="state_changed", actor="supervisor", payload_hash=PAYLOAD)

    with __import__("pytest").raises(GuardError):
        verify_chain(chain.events[:1], session_id="session-1", expected_tip=last.event_hash)


def test_invalid_event_cannot_be_appended():
    chain = AuditChain("session-1")
    with __import__("pytest").raises(GuardError):
        chain.append(
            event_id="event-1",
            event_type="tool_granted",
            actor="supervisor",
            payload_hash="not-a-hash",
        )


def test_event_timestamp_requires_timezone_aware_rfc3339():
    chain = AuditChain("session-1")
    with __import__("pytest").raises(GuardError):
        chain.append(
            event_id="event-1",
            event_type="session_created",
            actor="operator",
            payload_hash=PAYLOAD,
            occurred_at="2026-01-01T00:00:00",
        )


def test_chain_cannot_mix_sessions_or_skip_sequence():
    chain = AuditChain("session-1")
    event = chain.append(event_id="event-1", event_type="session_created", actor="operator", payload_hash=PAYLOAD)

    with __import__("pytest").raises(GuardError):
        verify_chain((replace(event, session_id="session-2"),), session_id="session-1")
