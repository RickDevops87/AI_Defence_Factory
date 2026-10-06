from core.state_machine import GuardError, SessionFacts, SessionState, promote_evidence_status, transition


VALID_FACTS = SessionFacts(True, True, True, True, True, True, True)


def running_session():
    state = transition(SessionState.CREATED, "authorize", VALID_FACTS)
    return transition(state, "start", VALID_FACTS)


def test_pause_and_approval_are_distinct_states():
    assert transition(running_session(), "pause", VALID_FACTS) is SessionState.PAUSED
    assert transition(running_session(), "request_approval", VALID_FACTS) is SessionState.AWAITING_APPROVAL


def test_provenance_drift_blocks_start_and_resume():
    with __import__("pytest").raises(GuardError):
        transition(SessionState.CREATED, "authorize", SessionFacts(provenance_matches_baseline=False))
    with __import__("pytest").raises(GuardError):
        transition(SessionState.PAUSED, "resume", SessionFacts(provenance_matches_baseline=False))


def test_expired_authorization_cannot_self_heal():
    expired = SessionFacts(authorization_valid=False, audit_chain_intact=True)
    assert transition(SessionState.PAUSED, "resume", expired) is SessionState.EXPIRED
    assert transition(SessionState.AWAITING_APPROVAL, "approve", expired) is SessionState.BLOCKED


def test_incomplete_coverage_and_invalid_validation_cannot_complete():
    for facts in (
        SessionFacts(coverage_complete=False),
        SessionFacts(evidence_complete=False),
        SessionFacts(validation_valid=False),
    ):
        with __import__("pytest").raises(GuardError):
            transition(running_session(), "complete", facts)


def test_audit_corruption_halts_every_transition():
    with __import__("pytest").raises(GuardError):
        transition(SessionState.RUNNING, "pause", SessionFacts(audit_chain_intact=False))


def test_terminal_states_cannot_be_reopened():
    with __import__("pytest").raises(GuardError):
        transition(SessionState.COMPLETED, "resume", VALID_FACTS)


def test_agent_cannot_create_human_verified():
    with __import__("pytest").raises(GuardError):
        promote_evidence_status("confirmed", "human_verified", actor_kind="agent")
    with __import__("pytest").raises(GuardError):
        promote_evidence_status("confirmed", "human_verified", actor_kind="human", human_authorization=False)


def test_authorized_human_can_create_human_verified():
    assert promote_evidence_status(
        "confirmed", "human_verified", actor_kind="human", human_authorization=True,
        evidence_complete=True,
    ) == "human_verified"


def test_missing_facts_cannot_use_trusted_defaults():
    with __import__("pytest").raises(GuardError):
        transition(SessionState.CREATED, "authorize")
