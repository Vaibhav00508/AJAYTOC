import pytest

from backend.otp_service import OTPService, VerificationResult


@pytest.fixture
def service(clock):
    return OTPService(b"k" * 32, ttl_seconds=60, max_attempts=3, clock=clock)


def test_generated_otp_format(service):
    for _ in range(200):
        code, ch = service.generate()
        assert len(code) == 6 and code.isdigit()
        assert ch.expires_at - ch.created_at == 60


def test_plaintext_not_stored(service):
    code, ch = service.generate()
    stored = repr(ch) + repr(vars(ch))
    assert code not in repr(ch)
    assert code.encode() not in ch.digest
    assert len(ch.digest) == 32  # SHA-256 HMAC
    assert "digest" in stored


def test_same_code_hashes_differently_per_challenge(service):
    _, a = service.generate()
    _, b = service.generate()
    assert a.salt != b.salt


def test_correct_otp(service):
    code, ch = service.generate()
    assert service.verify(ch, code) is VerificationResult.VALID
    assert ch.consumed


def test_wrong_otp_counts_attempts(service):
    code, ch = service.generate()
    wrong = "000000" if code != "000000" else "111111"
    assert service.verify(ch, wrong) is VerificationResult.INVALID
    assert ch.failed_attempts == 1 and ch.remaining_attempts == 2


def test_three_failures_lock(service):
    code, ch = service.generate()
    wrong = "000000" if code != "000000" else "111111"
    for _ in range(3):
        assert service.verify(ch, wrong) is VerificationResult.INVALID
    # even the right code is refused now
    assert service.verify(ch, code) is VerificationResult.LOCKED


def test_expiry(service, clock):
    code, ch = service.generate()
    clock.advance(59.9)
    assert not ch.is_expired(clock())
    clock.advance(0.1)
    assert service.verify(ch, code) is VerificationResult.EXPIRED


def test_reuse_rejected(service):
    code, ch = service.generate()
    assert service.verify(ch, code) is VerificationResult.VALID
    assert service.verify(ch, code) is VerificationResult.USED


def test_invalidated_challenge_rejected(service):
    code, ch = service.generate()
    service.invalidate(ch)
    assert service.verify(ch, code) is not VerificationResult.VALID


@pytest.mark.parametrize("bad", ["12345", "1234567", "12a456", "", None, 123456, "١٢٣٤٥٦", " 12345"])
def test_malformed(service, bad):
    _, ch = service.generate()
    assert service.verify(ch, bad) is VerificationResult.MALFORMED
    assert ch.failed_attempts == 0


def test_excluded_codes_not_reissued(service):
    code, ch = service.generate()
    for _ in range(50):
        new_code, _ = service.generate(exclude={ch.fingerprint})
        assert new_code != code
