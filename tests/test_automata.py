import pytest

from backend.automata import (
    ACCEPTING_STATES,
    INITIAL_STATE,
    TRANSITIONS,
    AuthenticationFSM,
    Event,
    InvalidTransitionError,
    State,
    definition,
    delta,
)


def test_formal_definition():
    assert len(State) == 8
    assert INITIAL_STATE is State.IDLE
    assert ACCEPTING_STATES == {State.AUTHENTICATED}
    codes = [s.code for s in State]
    assert codes == [f"S{i}" for i in range(8)]


def test_required_transitions_present():
    required = {
        (State.IDLE, Event.GENERATE_OTP): State.OTP_GENERATED,
        (State.OTP_GENERATED, Event.ENTER_OTP): State.OTP_ENTERED,
        (State.OTP_ENTERED, Event.SUBMIT_OTP): State.VALIDATING,
        (State.VALIDATING, Event.OTP_VALID): State.AUTHENTICATED,
        (State.VALIDATING, Event.OTP_INVALID): State.INVALID_OTP,
        (State.INVALID_OTP, Event.RETRY): State.OTP_ENTERED,
        (State.INVALID_OTP, Event.MAX_ATTEMPTS): State.LOCKED,
        (State.OTP_GENERATED, Event.EXPIRE): State.OTP_EXPIRED,
        (State.OTP_ENTERED, Event.EXPIRE): State.OTP_EXPIRED,
        (State.OTP_EXPIRED, Event.GENERATE_OTP): State.OTP_GENERATED,
        (State.AUTHENTICATED, Event.LOGOUT): State.IDLE,
        (State.LOCKED, Event.NEW_CHALLENGE): State.OTP_GENERATED,
    }
    for key, target in required.items():
        assert TRANSITIONS[key] is target


def test_deterministic():
    # A dict keyed by (state, event) cannot hold two targets for one pair.
    keys = list(TRANSITIONS.keys())
    assert len(keys) == len(set(keys))
    for (s, e), t in TRANSITIONS.items():
        assert delta(s, e) is t


def test_every_state_reachable_from_q0():
    seen, frontier = {INITIAL_STATE}, [INITIAL_STATE]
    while frontier:
        s = frontier.pop()
        for (src, _), dst in TRANSITIONS.items():
            if src == s and dst not in seen:
                seen.add(dst)
                frontier.append(dst)
    assert seen == set(State)


def test_successful_run():
    fsm = AuthenticationFSM()
    for e in (Event.GENERATE_OTP, Event.ENTER_OTP, Event.SUBMIT_OTP, Event.OTP_VALID):
        fsm.fire(e)
    assert fsm.state is State.AUTHENTICATED
    assert fsm.is_accepting
    assert fsm.path() == ["IDLE", "OTP_GENERATED", "OTP_ENTERED", "VALIDATING", "AUTHENTICATED"]
    assert fsm.previous_state is State.VALIDATING


def test_invalid_otp_loop_then_lock():
    fsm = AuthenticationFSM()
    fsm.fire(Event.GENERATE_OTP)
    fsm.fire(Event.ENTER_OTP)
    for _ in range(2):
        fsm.fire(Event.SUBMIT_OTP)
        fsm.fire(Event.OTP_INVALID)
        fsm.fire(Event.RETRY)
        assert fsm.state is State.OTP_ENTERED
    fsm.fire(Event.SUBMIT_OTP)
    fsm.fire(Event.OTP_INVALID)
    fsm.fire(Event.MAX_ATTEMPTS)
    assert fsm.state is State.LOCKED
    fsm.fire(Event.NEW_CHALLENGE)
    assert fsm.state is State.OTP_GENERATED


@pytest.mark.parametrize("state_events, bad_event", [
    ([], Event.SUBMIT_OTP),                                   # IDLE cannot submit
    ([], Event.OTP_VALID),                                    # cannot skip validation
    ([Event.GENERATE_OTP], Event.GENERATE_OTP),               # OTP already active
    ([Event.GENERATE_OTP], Event.OTP_VALID),                  # must pass VALIDATING
    ([Event.GENERATE_OTP, Event.ENTER_OTP, Event.SUBMIT_OTP], Event.EXPIRE),
    ([Event.GENERATE_OTP, Event.EXPIRE], Event.SUBMIT_OTP),   # expired cannot submit
])
def test_invalid_transitions_are_rejected(state_events, bad_event):
    fsm = AuthenticationFSM()
    for e in state_events:
        fsm.fire(e)
    before_state, before_len = fsm.state, len(fsm.history)
    with pytest.raises(InvalidTransitionError):
        fsm.fire(bad_event)
    assert fsm.state is before_state          # state unchanged
    assert len(fsm.history) == before_len     # nothing recorded


def test_language_acceptance():
    ok = [Event.GENERATE_OTP, Event.ENTER_OTP, Event.SUBMIT_OTP, Event.OTP_VALID]
    retry = [Event.GENERATE_OTP, Event.ENTER_OTP, Event.SUBMIT_OTP, Event.OTP_INVALID,
             Event.RETRY, Event.SUBMIT_OTP, Event.OTP_VALID]
    assert AuthenticationFSM.accepts(ok)
    assert AuthenticationFSM.accepts(retry)
    assert not AuthenticationFSM.accepts([Event.GENERATE_OTP, Event.ENTER_OTP])  # not in F
    assert not AuthenticationFSM.accepts([Event.OTP_VALID])                      # undefined


def test_definition_serializes_table():
    d = definition()
    assert d["initial"] == "IDLE"
    assert d["accepting"] == ["AUTHENTICATED"]
    assert len(d["transitions"]) == len(TRANSITIONS)
    assert {s["name"] for s in d["states"]} == {s.value for s in State}
