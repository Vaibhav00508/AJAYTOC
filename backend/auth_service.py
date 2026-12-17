"""
Authentication services.

* CredentialService  - first factor (username + password, hashed).
* LoginThrottle      - slows down password guessing per client address.
* AuthWorkflow       - second factor. Wires the DFA (automata.py) to the OTP
                       service (otp_service.py). Every change of state goes
                       through AuthenticationFSM.fire(), so an action that the
                       DFA does not allow is rejected here, on the server.
* SessionStore       - keeps each AuthWorkflow in server memory. The browser
                       cookie only carries a random session id, so a client
                       cannot edit or replay its own FSM state or attempt count.
"""

from __future__ import annotations

import secrets
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Callable

from werkzeug.security import check_password_hash, generate_password_hash

from .automata import (
    AuthenticationFSM,
    Event,
    InvalidTransitionError,
    State,
    Transition,
)
from .otp_service import OTPChallenge, OTPService, VerificationResult


# ---------------------------------------------------------------------------
# First factor: username + password
# ---------------------------------------------------------------------------
class CredentialService:
    """Demo user directory. Passwords are stored only as salted hashes."""

    def __init__(self, users: dict[str, str] | None = None):
        # {username: plaintext} is hashed immediately and the plaintext dropped.
        users = users if users is not None else {"student": "Secure@123"}
        self._users = {u: generate_password_hash(p) for u, p in users.items()}
        self._dummy_hash = generate_password_hash(secrets.token_hex(16))
        self._profiles = {
            "student": {"display_name": "Demo Student", "role": "Student (Academic Demo)"},
        }

    def verify(self, username: object, password: object) -> bool:
        if not isinstance(username, str) or not isinstance(password, str):
            return False
        stored = self._users.get(username.strip())
        # Always run a hash check so unknown users take the same time.
        ok = check_password_hash(stored or self._dummy_hash, password)
        return bool(stored) and ok

    def profile(self, username: str) -> dict:
        return self._profiles.get(username, {"display_name": username, "role": "User"})


class LoginThrottle:
    """After `limit` failures inside `window` seconds, block for `block` seconds."""

    def __init__(self, limit: int = 5, window: int = 300, block: int = 60,
                 clock: Callable[[], float] = time.time):
        self.limit, self.window, self.block = limit, window, block
        self._clock = clock
        self._failures: dict[str, deque[float]] = {}
        self._blocked_until: dict[str, float] = {}
        self._lock = threading.Lock()

    def retry_after(self, key: str) -> int:
        with self._lock:
            remaining = self._blocked_until.get(key, 0) - self._clock()
            return max(0, int(remaining + 0.999))

    def record_failure(self, key: str) -> None:
        with self._lock:
            now = self._clock()
            q = self._failures.setdefault(key, deque())
            q.append(now)
            while q and now - q[0] > self.window:
                q.popleft()
            if len(q) >= self.limit:
                self._blocked_until[key] = now + self.block
                q.clear()

    def reset(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)
            self._blocked_until.pop(key, None)


# ---------------------------------------------------------------------------
# Second factor: OTP challenge driven by the DFA
# ---------------------------------------------------------------------------
LOG_NAMES: dict[Event, tuple[str, str]] = {
    # event -> (log event name, status)
    Event.GENERATE_OTP: ("OTP generated", "info"),
    Event.RESEND_OTP: ("OTP regenerated", "info"),
    Event.NEW_CHALLENGE: ("New challenge issued", "info"),
    Event.ENTER_OTP: ("OTP entered", "info"),
    Event.SUBMIT_OTP: ("OTP verification started", "info"),
    Event.OTP_VALID: ("Successful verification", "success"),
    Event.OTP_INVALID: ("Invalid OTP", "error"),
    Event.RETRY: ("Retry permitted", "warning"),
    Event.MAX_ATTEMPTS: ("Authentication locked", "error"),
    Event.EXPIRE: ("OTP expired", "warning"),
    Event.LOGOUT: ("User logout", "info"),
}


@dataclass
class ActionResult:
    ok: bool
    code: str
    message: str
    status: str = "info"           # info | success | warning | error
    http_status: int = 200
    transitions: list[Transition] = field(default_factory=list)
    demo_otp: str | None = None
    retry_after: int | None = None

    def to_dict(self) -> dict:
        data = {
            "ok": self.ok,
            "code": self.code,
            "message": self.message,
            "status": self.status,
            "transitions": [t.to_dict() for t in self.transitions],
        }
        if self.demo_otp is not None:
            data["demo_otp"] = self.demo_otp
        if self.retry_after is not None:
            data["retry_after"] = self.retry_after
        return data


class AuthWorkflow:
    """The OTP challenge for one logged-in user."""

    MAX_LOG = 200

    def __init__(
        self,
        username: str,
        otp_service: OTPService,
        clock: Callable[[], float] = time.time,
        lockout_seconds: int = 30,
        resend_cooldown: int = 10,
    ):
        self.username = username
        self.otp = otp_service
        self._clock = clock
        self.lockout_seconds = lockout_seconds
        self.resend_cooldown = resend_cooldown

        self.fsm = AuthenticationFSM(clock=clock)
        self.challenge: OTPChallenge | None = None
        self._issued_fingerprints: deque[bytes] = deque(maxlen=100)
        self.log: list[dict] = []
        self.login_at = clock()
        self.last_seen = self.login_at
        self.authenticated_at: float | None = None
        self.last_issued_at: float | None = None
        self.locked_until: float | None = None
        self.lock = threading.RLock()

        self._log("User login", State.IDLE, State.IDLE, "success",
                  "Password verified. Second factor (OTP) required.")

    # --- internal helpers ---------------------------------------------------
    def _log(self, name: str, prev: State, curr: State, status: str,
             detail: str = "", event: str | None = None) -> None:
        self.log.append({
            "event": name,
            "fsm_event": event,
            "previous_state": prev.value,
            "current_state": curr.value,
            "timestamp": self._clock(),
            "status": status,
            "detail": detail,
        })
        if len(self.log) > self.MAX_LOG:
            del self.log[: len(self.log) - self.MAX_LOG]

    def _fire(self, event: Event, out: list[Transition], detail: str = "") -> Transition:
        t = self.fsm.fire(event)
        name, status = LOG_NAMES[event]
        self._log(name, t.source, t.target, status, detail, event.value)
        out.append(t)
        return t

    def _require(self, event: Event) -> None:
        if not self.fsm.can_fire(event):
            raise InvalidTransitionError(self.fsm.state, event)

    def _reject(self, err: InvalidTransitionError, out: list[Transition],
                message: str | None = None) -> ActionResult:
        state = self.fsm.state
        self._log("Transition rejected", state, state, "error", str(err), err.event.value)
        return ActionResult(False, "INVALID_TRANSITION", message or str(err), "error",
                            409, transitions=out)

    def _issue(self) -> str:
        OTPService.invalidate(self.challenge)  # a new OTP always kills the old one
        code, challenge = self.otp.generate(exclude=set(self._issued_fingerprints))
        self._issued_fingerprints.append(challenge.fingerprint)
        self.challenge = challenge
        self.last_issued_at = self._clock()
        return code

    def _sync(self, now: float, out: list[Transition]) -> None:
        """Apply time-driven transitions (OTP expiry) before anything else."""
        if (
            self.fsm.state in (State.OTP_GENERATED, State.OTP_ENTERED)
            and self.challenge is not None
            and self.challenge.is_expired(now)
        ):
            OTPService.invalidate(self.challenge)
            self._fire(Event.EXPIRE, out, "OTP lifetime of %ds elapsed." % self.otp.ttl_seconds)

    # --- public actions -----------------------------------------------------
    def sync(self) -> ActionResult:
        with self.lock:
            out: list[Transition] = []
            self._sync(self._clock(), out)
            if out:
                return ActionResult(True, "OTP_EXPIRED",
                                    "OTP expired. Generate a new OTP to continue.",
                                    "warning", transitions=out)
            return ActionResult(True, "OK", "State synchronised.", "info")

    def generate(self) -> ActionResult:
        with self.lock:
            out: list[Transition] = []
            self._sync(self._clock(), out)
            try:
                self._require(Event.GENERATE_OTP)
            except InvalidTransitionError as err:
                return self._reject(err, out, "An OTP is already active. Use Resend to replace it.")
            code = self._issue()
            self._fire(Event.GENERATE_OTP, out, "6-digit OTP issued, valid for %ds." % self.otp.ttl_seconds)
            return ActionResult(True, "OTP_GENERATED", "A new OTP has been generated.",
                                "success", transitions=out, demo_otp=code)

    def resend(self) -> ActionResult:
        with self.lock:
            now = self._clock()
            out: list[Transition] = []
            self._sync(now, out)
            try:
                self._require(Event.RESEND_OTP)
            except InvalidTransitionError as err:
                return self._reject(err, out, "Resend is not available in state %s." % self.fsm.state.value)
            wait = self._resend_wait(now)
            if wait > 0:
                return ActionResult(False, "RATE_LIMITED",
                                    "Please wait %ds before requesting another OTP." % wait,
                                    "warning", 429, transitions=out, retry_after=wait)
            code = self._issue()
            self._fire(Event.RESEND_OTP, out, "Previous OTP invalidated. Attempts reset.")
            return ActionResult(True, "OTP_REGENERATED",
                                "A new OTP has been sent. The previous OTP is no longer valid.",
                                "success", transitions=out, demo_otp=code)

    def new_challenge(self) -> ActionResult:
        with self.lock:
            now = self._clock()
            out: list[Transition] = []
            try:
                self._require(Event.NEW_CHALLENGE)
            except InvalidTransitionError as err:
                return self._reject(err, out, "A new challenge can only be requested while LOCKED.")
            wait = self._lock_wait(now)
            if wait > 0:
                return ActionResult(False, "LOCKED",
                                    "Challenge locked. A new challenge is permitted in %ds." % wait,
                                    "error", 429, transitions=out, retry_after=wait)
            code = self._issue()
            self.locked_until = None
            self._fire(Event.NEW_CHALLENGE, out, "Lockout period over. Fresh OTP issued.")
            return ActionResult(True, "OTP_GENERATED", "Lockout cleared. A new OTP has been generated.",
                                "success", transitions=out, demo_otp=code)

    def enter(self) -> ActionResult:
        """The user has typed a complete OTP in the input field."""
        with self.lock:
            out: list[Transition] = []
            self._sync(self._clock(), out)
            if self.fsm.state == State.OTP_ENTERED:
                return ActionResult(True, "OK", "OTP already entered.", "info", transitions=out)
            try:
                self._require(Event.ENTER_OTP)
            except InvalidTransitionError as err:
                return self._reject(err, out)
            self._fire(Event.ENTER_OTP, out, "User typed a 6-digit OTP.")
            return ActionResult(True, "OTP_ENTERED", "OTP entered. Press Verify to submit.",
                                "info", transitions=out)

    def verify(self, code: object) -> ActionResult:
        with self.lock:
            now = self._clock()
            out: list[Transition] = []
            self._sync(now, out)
            state = self.fsm.state

            # 1. reuse of an OTP that already authenticated
            if state == State.AUTHENTICATED or (self.challenge and self.challenge.consumed):
                self._log("OTP reuse rejected", state, state, "error",
                          "This OTP was already used successfully and cannot be used again.")
                return ActionResult(False, "OTP_REUSED",
                                    "This OTP has already been used. One-time passwords cannot be reused.",
                                    "error", 409, transitions=out)
            # 2. expired (possibly just now, via _sync)
            if state == State.OTP_EXPIRED:
                if not out:
                    self._log("Expired OTP rejected", state, state, "warning",
                              "Verification attempted after expiry.")
                return ActionResult(False, "OTP_EXPIRED",
                                    "OTP expired. Generate a new OTP to continue.",
                                    "warning", transitions=out)
            # 3. locked
            if state == State.LOCKED:
                self._log("Locked challenge rejected", state, state, "error",
                          "Verification attempted while locked.")
                return ActionResult(False, "LOCKED",
                                    "Too many failed attempts. This challenge is locked.",
                                    "error", 423, transitions=out,
                                    retry_after=self._lock_wait(now))
            if state not in (State.OTP_GENERATED, State.OTP_ENTERED):
                return self._reject(InvalidTransitionError(state, Event.SUBMIT_OTP), out,
                                    "No active OTP. Generate an OTP first.")
            # 4. format (input outside the alphabet: no transition, no attempt used)
            if not self.otp.is_well_formed(code):
                self._log("Malformed OTP rejected", state, state, "warning",
                          "Input must be exactly %d digits." % self.otp.length)
                return ActionResult(False, "MALFORMED",
                                    "Enter exactly %d digits (0-9)." % self.otp.length,
                                    "warning", 400, transitions=out)

            # 5. run the machine: (ENTER) -> SUBMIT -> VALID / INVALID -> ...
            if state == State.OTP_GENERATED:
                self._fire(Event.ENTER_OTP, out, "User typed a 6-digit OTP.")
            self._fire(Event.SUBMIT_OTP, out, "Comparing keyed hash in constant time.")
            result = self.otp.verify(self.challenge, code, now=now)  # type: ignore[arg-type]

            if result == VerificationResult.VALID:
                self.authenticated_at = now
                self._fire(Event.OTP_VALID, out, "OTP matched. OTP consumed and cannot be reused.")
                return ActionResult(True, "AUTHENTICATED", "Authentication successful.",
                                    "success", transitions=out)

            if result != VerificationResult.INVALID:  # pragma: no cover - guarded above
                raise RuntimeError("Unexpected verification result %s" % result)

            remaining = self.challenge.remaining_attempts  # type: ignore[union-attr]
            self._fire(Event.OTP_INVALID, out,
                       "Mismatch. %d attempt(s) remaining." % remaining)
            if remaining > 0:
                self._fire(Event.RETRY, out, "%d attempt(s) remaining." % remaining)
                return ActionResult(False, "INVALID_OTP",
                                    "Invalid OTP. %d attempt(s) remaining." % remaining,
                                    "error", transitions=out)
            OTPService.invalidate(self.challenge)
            self.locked_until = now + self.lockout_seconds
            self._fire(Event.MAX_ATTEMPTS, out,
                       "%d failed attempts. Locked for %ds." % (self.otp.max_attempts, self.lockout_seconds))
            return ActionResult(False, "LOCKED",
                                "Invalid OTP. Maximum attempts reached; the challenge is locked.",
                                "error", transitions=out, retry_after=self.lockout_seconds)

    def logout(self) -> list[Transition]:
        with self.lock:
            out: list[Transition] = []
            if self.fsm.can_fire(Event.LOGOUT):
                self._fire(Event.LOGOUT, out, "Session ended.")
            else:
                s = self.fsm.state
                self._log("User logout", s, s, "info", "Session ended before authentication.")
            OTPService.invalidate(self.challenge)
            return out

    # --- read model -----------------------------------------------------------
    def _resend_wait(self, now: float) -> int:
        if self.last_issued_at is None:
            return 0
        return max(0, int(self.last_issued_at + self.resend_cooldown - now + 0.999))

    def _lock_wait(self, now: float) -> int:
        if self.locked_until is None:
            return 0
        return max(0, int(self.locked_until - now + 0.999))

    @property
    def is_authenticated(self) -> bool:
        return self.fsm.state == State.AUTHENTICATED

    def snapshot(self) -> dict:
        with self.lock:
            now = self._clock()
            fsm = self.fsm
            last = fsm.last_transition
            ch = self.challenge
            active = ch is not None and ch.usable and fsm.state in (State.OTP_GENERATED, State.OTP_ENTERED)
            return {
                "username": self.username,
                "state": fsm.state.value,
                "state_code": fsm.state.code,
                "description": fsm.state.description,
                "previous_state": fsm.previous_state.value if fsm.previous_state else None,
                "last_event": last.event.value if last else None,
                "last_transition_at": last.timestamp if last else None,
                "is_accepting": fsm.is_accepting,
                "allowed_events": [e.value for e in fsm.allowed_events()],
                "otp_active": active,
                "otp_ttl": self.otp.ttl_seconds,
                "seconds_remaining": round(ch.seconds_remaining(now), 2) if active and ch else 0,
                "max_attempts": self.otp.max_attempts,
                "attempts_used": ch.failed_attempts if ch else 0,
                "attempts_remaining": ch.remaining_attempts if ch else self.otp.max_attempts,
                "resend_available_in": self._resend_wait(now),
                "lock_remaining": self._lock_wait(now) if fsm.state == State.LOCKED else 0,
                "login_at": self.login_at,
                "authenticated_at": self.authenticated_at,
                "path": fsm.path(),
                "history": [t.to_dict() for t in fsm.history],
                "log": list(reversed(self.log)),  # latest first
                "server_time": now,
            }


# ---------------------------------------------------------------------------
# Server-side session store
# ---------------------------------------------------------------------------
class SessionStore:
    def __init__(self, idle_timeout: int = 900, clock: Callable[[], float] = time.time):
        self.idle_timeout = idle_timeout
        self._clock = clock
        self._items: dict[str, AuthWorkflow] = {}
        self._lock = threading.Lock()

    def create(self, workflow: AuthWorkflow) -> str:
        sid = secrets.token_urlsafe(32)
        with self._lock:
            self._purge()
            self._items[sid] = workflow
        return sid

    def get(self, sid: str | None) -> AuthWorkflow | None:
        if not sid:
            return None
        with self._lock:
            self._purge()
            wf = self._items.get(sid)
            if wf is not None:
                wf.last_seen = self._clock()
            return wf

    def delete(self, sid: str | None) -> None:
        if sid:
            with self._lock:
                self._items.pop(sid, None)

    def _purge(self) -> None:
        now = self._clock()
        stale = [k for k, w in self._items.items() if now - w.last_seen > self.idle_timeout]
        for k in stale:
            del self._items[k]
