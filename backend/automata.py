"""
Deterministic Finite Automaton (DFA) that governs the OTP authentication flow.

Formal definition
-----------------
    M = (Q, Σ, δ, q0, F)

    Q  = { S0 IDLE, S1 OTP_GENERATED, S2 OTP_ENTERED, S3 VALIDATING,
           S4 AUTHENTICATED, S5 INVALID_OTP, S6 OTP_EXPIRED, S7 LOCKED }
    Σ  = { GENERATE_OTP, RESEND_OTP, ENTER_OTP, SUBMIT_OTP, OTP_VALID,
           OTP_INVALID, RETRY, MAX_ATTEMPTS_REACHED, OTP_EXPIRE,
           NEW_CHALLENGE, LOGOUT }
    δ  : Q × Σ → Q        (see TRANSITIONS below)
    q0 = IDLE
    F  = { AUTHENTICATED }

δ is a *partial* function. Any (state, event) pair that is not listed in
TRANSITIONS is undefined, and firing it raises InvalidTransitionError. This is
equivalent to sending the machine into an implicit, non-accepting trap state:
the request is rejected and the real state is left untouched.

Because δ maps every defined pair to exactly one next state, the machine is
deterministic: the same state and the same input always lead to the same
result. The backend is the only place where transitions happen; the browser
only renders what this module reports.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from enum import Enum
from typing import Callable, Iterable


class State(str, Enum):
    """Q: the finite set of states."""

    IDLE = "IDLE"
    OTP_GENERATED = "OTP_GENERATED"
    OTP_ENTERED = "OTP_ENTERED"
    VALIDATING = "VALIDATING"
    AUTHENTICATED = "AUTHENTICATED"
    INVALID_OTP = "INVALID_OTP"
    OTP_EXPIRED = "OTP_EXPIRED"
    LOCKED = "LOCKED"

    @property
    def code(self) -> str:
        return STATE_INFO[self][0]

    @property
    def description(self) -> str:
        return STATE_INFO[self][1]


STATE_INFO: dict[State, tuple[str, str]] = {
    State.IDLE: ("S0", "No active OTP challenge. Waiting for an OTP to be generated."),
    State.OTP_GENERATED: ("S1", "A fresh OTP has been issued and is waiting for user input."),
    State.OTP_ENTERED: ("S2", "The user has entered an OTP. Ready to submit it for validation."),
    State.VALIDATING: ("S3", "The server is checking the submitted OTP against the stored keyed hash."),
    State.AUTHENTICATED: ("S4", "Accepting state. The OTP was correct and within its lifetime."),
    State.INVALID_OTP: ("S5", "The submitted OTP did not match. An attempt has been consumed."),
    State.OTP_EXPIRED: ("S6", "The OTP passed its 60-second lifetime and can no longer be used."),
    State.LOCKED: ("S7", "Maximum failed attempts reached. The challenge is locked."),
}


class Event(str, Enum):
    """Σ: the input alphabet (events that drive the machine)."""

    GENERATE_OTP = "GENERATE_OTP"
    RESEND_OTP = "RESEND_OTP"
    ENTER_OTP = "ENTER_OTP"
    SUBMIT_OTP = "SUBMIT_OTP"
    OTP_VALID = "OTP_VALID"
    OTP_INVALID = "OTP_INVALID"
    RETRY = "RETRY"
    MAX_ATTEMPTS = "MAX_ATTEMPTS_REACHED"
    EXPIRE = "OTP_EXPIRE"
    NEW_CHALLENGE = "NEW_CHALLENGE"
    LOGOUT = "LOGOUT"


EVENT_LABELS: dict[Event, str] = {
    Event.GENERATE_OTP: "generate",
    Event.RESEND_OTP: "resend",
    Event.ENTER_OTP: "enter",
    Event.SUBMIT_OTP: "submit",
    Event.OTP_VALID: "valid",
    Event.OTP_INVALID: "invalid",
    Event.RETRY: "attempts left",
    Event.MAX_ATTEMPTS: "max attempts",
    Event.EXPIRE: "expire",
    Event.NEW_CHALLENGE: "new challenge",
    Event.LOGOUT: "logout",
}


# δ: the transition function, written out as a table.
TRANSITIONS: dict[tuple[State, Event], State] = {
    (State.IDLE, Event.GENERATE_OTP): State.OTP_GENERATED,
    (State.OTP_GENERATED, Event.ENTER_OTP): State.OTP_ENTERED,
    (State.OTP_GENERATED, Event.RESEND_OTP): State.OTP_GENERATED,
    (State.OTP_GENERATED, Event.EXPIRE): State.OTP_EXPIRED,
    (State.OTP_ENTERED, Event.SUBMIT_OTP): State.VALIDATING,
    (State.OTP_ENTERED, Event.RESEND_OTP): State.OTP_GENERATED,
    (State.OTP_ENTERED, Event.EXPIRE): State.OTP_EXPIRED,
    (State.VALIDATING, Event.OTP_VALID): State.AUTHENTICATED,
    (State.VALIDATING, Event.OTP_INVALID): State.INVALID_OTP,
    (State.INVALID_OTP, Event.RETRY): State.OTP_ENTERED,
    (State.INVALID_OTP, Event.MAX_ATTEMPTS): State.LOCKED,
    (State.OTP_EXPIRED, Event.GENERATE_OTP): State.OTP_GENERATED,
    (State.AUTHENTICATED, Event.LOGOUT): State.IDLE,
    (State.LOCKED, Event.NEW_CHALLENGE): State.OTP_GENERATED,
}

INITIAL_STATE: State = State.IDLE
ACCEPTING_STATES: frozenset[State] = frozenset({State.AUTHENTICATED})


class InvalidTransitionError(Exception):
    """Raised when δ(state, event) is undefined."""

    def __init__(self, state: State, event: Event):
        self.state = state
        self.event = event
        super().__init__(
            f"Invalid transition: δ({state.value}, {event.value}) is undefined."
        )


def delta(state: State, event: Event) -> State:
    """The transition function δ. Raises InvalidTransitionError if undefined."""
    try:
        return TRANSITIONS[(state, event)]
    except KeyError:
        raise InvalidTransitionError(state, event) from None


@dataclass(frozen=True)
class Transition:
    """One recorded step of the machine: source --event--> target."""

    source: State
    event: Event
    target: State
    timestamp: float

    def to_dict(self) -> dict:
        return {
            "from": self.source.value,
            "event": self.event.value,
            "label": EVENT_LABELS[self.event],
            "to": self.target.value,
            "timestamp": self.timestamp,
        }


class AuthenticationFSM:
    """A running instance of the DFA. One instance exists per login session."""

    def __init__(self, clock: Callable[[], float] = time.time):
        self._clock = clock
        self.state: State = INITIAL_STATE
        self.history: list[Transition] = []

    # --- queries -----------------------------------------------------------
    def can_fire(self, event: Event) -> bool:
        return (self.state, event) in TRANSITIONS

    def allowed_events(self) -> list[Event]:
        return [e for (s, e) in TRANSITIONS if s == self.state]

    @property
    def is_accepting(self) -> bool:
        return self.state in ACCEPTING_STATES

    @property
    def last_transition(self) -> Transition | None:
        return self.history[-1] if self.history else None

    @property
    def previous_state(self) -> State | None:
        last = self.last_transition
        return last.source if last else None

    def path(self) -> list[str]:
        """Sequence of states visited since the initial state."""
        states = [INITIAL_STATE.value]
        states.extend(t.target.value for t in self.history)
        return states

    # --- the only way to change state --------------------------------------
    def fire(self, event: Event) -> Transition:
        target = delta(self.state, event)
        transition = Transition(self.state, event, target, self._clock())
        self.state = target
        self.history.append(transition)
        return transition

    # --- language acceptance -----------------------------------------------
    @staticmethod
    def accepts(events: Iterable[Event]) -> bool:
        """Run an input string from q0. True if it is valid and ends in F."""
        state = INITIAL_STATE
        try:
            for event in events:
                state = delta(state, event)
        except InvalidTransitionError:
            return False
        return state in ACCEPTING_STATES


def definition() -> dict:
    """Serializable description of M, used to draw the diagram in the browser."""
    return {
        "states": [
            {"name": s.value, "code": s.code, "description": s.description,
             "accepting": s in ACCEPTING_STATES, "initial": s == INITIAL_STATE}
            for s in State
        ],
        "events": [e.value for e in Event],
        "transitions": [
            {"from": s.value, "event": e.value, "label": EVENT_LABELS[e], "to": t.value}
            for (s, e), t in TRANSITIONS.items()
        ],
        "initial": INITIAL_STATE.value,
        "accepting": [s.value for s in ACCEPTING_STATES],
    }
