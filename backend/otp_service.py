"""
OTP generation and verification.

* OTPs are 6 random digits drawn from the `secrets` module (a CSPRNG).
* The plaintext OTP is never stored. The server keeps only
  HMAC-SHA256(server_key, salt || otp), with a fresh random salt per challenge.
* Comparison uses hmac.compare_digest (constant time).
* Each challenge expires after `ttl_seconds` and allows `max_attempts` failures.
* A consumed (successfully used) or invalidated challenge can never verify again.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, Container


class VerificationResult(str, Enum):
    VALID = "VALID"
    INVALID = "INVALID"
    EXPIRED = "EXPIRED"
    USED = "USED"
    LOCKED = "LOCKED"
    MALFORMED = "MALFORMED"


@dataclass
class OTPChallenge:
    challenge_id: str
    salt: bytes = field(repr=False)
    digest: bytes = field(repr=False)
    fingerprint: bytes = field(repr=False)
    created_at: float
    expires_at: float
    max_attempts: int
    failed_attempts: int = 0
    consumed: bool = False
    invalidated: bool = False

    @property
    def remaining_attempts(self) -> int:
        return max(0, self.max_attempts - self.failed_attempts)

    def is_expired(self, now: float) -> bool:
        return now >= self.expires_at

    def seconds_remaining(self, now: float) -> float:
        return max(0.0, self.expires_at - now)

    @property
    def usable(self) -> bool:
        return not (self.consumed or self.invalidated)


class OTPService:
    def __init__(
        self,
        secret_key: bytes,
        ttl_seconds: int = 60,
        max_attempts: int = 3,
        length: int = 6,
        clock: Callable[[], float] = time.time,
    ):
        if not secret_key:
            raise ValueError("secret_key is required")
        self._key = secret_key
        self.ttl_seconds = ttl_seconds
        self.max_attempts = max_attempts
        self.length = length
        self._clock = clock

    # --- hashing ------------------------------------------------------------
    def _digest(self, salt: bytes, code: str) -> bytes:
        return hmac.new(self._key, salt + code.encode("ascii"), hashlib.sha256).digest()

    def fingerprint(self, code: str) -> bytes:
        """Unsalted keyed hash, used only to avoid re-issuing a past OTP value."""
        return hmac.new(self._key, b"fp:" + code.encode("ascii"), hashlib.sha256).digest()

    # --- format -------------------------------------------------------------
    def is_well_formed(self, code: object) -> bool:
        return (
            isinstance(code, str)
            and len(code) == self.length
            and code.isascii()
            and code.isdigit()
        )

    # --- generate -----------------------------------------------------------
    def generate(self, exclude: Container[bytes] = ()) -> tuple[str, OTPChallenge]:
        """Create a new challenge. Returns (plaintext_otp, challenge).

        The plaintext is returned once so it can be "delivered"; it is not kept.
        `exclude` holds fingerprints of OTPs already issued in this session, so
        a previous value (expired or consumed) is never handed out again.
        """
        while True:
            code = f"{secrets.randbelow(10 ** self.length):0{self.length}d}"
            fp = self.fingerprint(code)
            if fp not in exclude:
                break
        now = self._clock()
        salt = secrets.token_bytes(16)
        challenge = OTPChallenge(
            challenge_id=secrets.token_hex(8),
            salt=salt,
            digest=self._digest(salt, code),
            fingerprint=fp,
            created_at=now,
            expires_at=now + self.ttl_seconds,
            max_attempts=self.max_attempts,
        )
        return code, challenge

    # --- verify -------------------------------------------------------------
    def verify(self, challenge: OTPChallenge, code: object, now: float | None = None) -> VerificationResult:
        """Check `code` against `challenge`. Order of checks matters:
        reuse -> lock -> expiry -> format -> value."""
        now = self._clock() if now is None else now
        if challenge.consumed:
            return VerificationResult.USED
        if challenge.invalidated:
            return VerificationResult.EXPIRED
        if challenge.failed_attempts >= challenge.max_attempts:
            return VerificationResult.LOCKED
        if challenge.is_expired(now):
            return VerificationResult.EXPIRED
        if not self.is_well_formed(code):
            return VerificationResult.MALFORMED

        expected = challenge.digest
        actual = self._digest(challenge.salt, code)  # type: ignore[arg-type]
        if hmac.compare_digest(expected, actual):
            challenge.consumed = True
            return VerificationResult.VALID
        challenge.failed_attempts += 1
        return VerificationResult.INVALID

    @staticmethod
    def invalidate(challenge: OTPChallenge | None) -> None:
        if challenge is not None:
            challenge.invalidated = True
