"""End-to-end tests through the Flask routes (scenarios 1-12 of the spec)."""

from conftest import csrf, login, post


def path_of(resp):
    return [(t["from"], t["to"]) for t in resp.get_json()["transitions"]]


def generate(client):
    r = post(client, "/api/otp/generate")
    assert r.status_code == 200, r.get_json()
    return r.get_json()["demo_otp"]


def wrong_code(code):
    return "000000" if code != "000000" else "111111"


# 1. successful login ---------------------------------------------------------
def test_successful_login(client):
    r = login(client)
    assert r.status_code == 302 and r.headers["Location"].endswith("/dashboard")
    r = client.get("/dashboard")
    assert r.status_code == 200 and b"Live automaton" in r.data
    state = client.get("/api/state").get_json()["state"]
    assert state["state"] == "IDLE"
    assert state["log"][0]["event"] == "User login"


# 2. incorrect credentials -------------------------------------------------------
def test_incorrect_login(client):
    r = login(client, password="wrong")
    assert r.status_code == 401 and b"Invalid username or password" in r.data
    r = login(client, username="nobody", password="Secure@123")
    assert r.status_code == 401
    assert client.get("/dashboard").status_code == 302


def test_login_requires_csrf(client):
    client.get("/login")
    r = client.post("/login", data={"username": "student", "password": "Secure@123"})
    assert r.status_code == 403


def test_login_throttled(client):
    for _ in range(5):
        login(client, password="bad")
    r = login(client)  # even correct password is blocked for a while
    assert r.status_code == 429


# 3. OTP generation ------------------------------------------------------------------
def test_generate_otp(logged_in):
    r = post(logged_in, "/api/otp/generate")
    body = r.get_json()
    assert r.status_code == 200
    assert len(body["demo_otp"]) == 6 and body["demo_otp"].isdigit()
    assert path_of(r) == [("IDLE", "OTP_GENERATED")]
    assert body["state"]["state"] == "OTP_GENERATED"
    assert body["state"]["seconds_remaining"] == 60
    # the OTP never appears in the state snapshot or log
    assert body["demo_otp"] not in str(body["state"])


# 4. correct OTP -----------------------------------------------------------------------
def test_correct_otp(logged_in):
    code = generate(logged_in)
    post(logged_in, "/api/otp/enter")
    r = post(logged_in, "/api/otp/verify", {"otp": code})
    assert r.get_json()["code"] == "AUTHENTICATED"
    assert path_of(r) == [("OTP_ENTERED", "VALIDATING"), ("VALIDATING", "AUTHENTICATED")]
    assert logged_in.get("/success").status_code == 200


def test_verify_without_enter_event_still_walks_dfa(logged_in):
    code = generate(logged_in)
    r = post(logged_in, "/api/otp/verify", {"otp": code})
    assert path_of(r) == [("OTP_GENERATED", "OTP_ENTERED"), ("OTP_ENTERED", "VALIDATING"),
                          ("VALIDATING", "AUTHENTICATED")]


# 5. incorrect OTP ---------------------------------------------------------------------
def test_incorrect_otp(logged_in):
    code = generate(logged_in)
    post(logged_in, "/api/otp/enter")
    r = post(logged_in, "/api/otp/verify", {"otp": wrong_code(code)})
    body = r.get_json()
    assert body["code"] == "INVALID_OTP"
    assert path_of(r) == [("OTP_ENTERED", "VALIDATING"), ("VALIDATING", "INVALID_OTP"),
                          ("INVALID_OTP", "OTP_ENTERED")]
    assert body["state"]["attempts_remaining"] == 2
    assert logged_in.get("/success").status_code == 302


def test_malformed_otp_does_not_consume_attempt(logged_in):
    generate(logged_in)
    for bad in ("12ab56", "123", "", None, 123456):
        r = post(logged_in, "/api/otp/verify", {"otp": bad})
        assert r.status_code == 400
        assert r.get_json()["transitions"] == []
    st = logged_in.get("/api/state").get_json()["state"]
    assert st["attempts_remaining"] == 3 and st["state"] == "OTP_GENERATED"


# 6. expiry ---------------------------------------------------------------------------
def test_otp_expiry(logged_in, clock):
    code = generate(logged_in)
    clock.advance(61)
    r = logged_in.get("/api/state")
    assert path_of(r) == [("OTP_GENERATED", "OTP_EXPIRED")]
    r = post(logged_in, "/api/otp/verify", {"otp": code})
    assert r.get_json()["code"] == "OTP_EXPIRED"
    assert r.get_json()["state"]["state"] == "OTP_EXPIRED"


def test_expiry_detected_at_verify_time(logged_in, clock):
    code = generate(logged_in)
    post(logged_in, "/api/otp/enter")
    clock.advance(60)
    r = post(logged_in, "/api/otp/verify", {"otp": code})
    assert r.get_json()["code"] == "OTP_EXPIRED"
    assert path_of(r) == [("OTP_ENTERED", "OTP_EXPIRED")]


# 7. regeneration ---------------------------------------------------------------------
def test_regenerate_after_expiry(logged_in, clock):
    old = generate(logged_in)
    clock.advance(61)
    logged_in.get("/api/state")
    r = post(logged_in, "/api/otp/generate")
    new = r.get_json()["demo_otp"]
    assert path_of(r) == [("OTP_EXPIRED", "OTP_GENERATED")]
    assert new != old
    r = post(logged_in, "/api/otp/verify", {"otp": new})
    assert r.get_json()["code"] == "AUTHENTICATED"


def test_resend_invalidates_old_otp_and_resets_attempts(logged_in, clock):
    old = generate(logged_in)
    post(logged_in, "/api/otp/verify", {"otp": wrong_code(old)})
    r = post(logged_in, "/api/otp/resend")
    assert r.status_code == 429  # cooldown
    clock.advance(10)
    r = post(logged_in, "/api/otp/resend")
    body = r.get_json()
    assert path_of(r) == [("OTP_ENTERED", "OTP_GENERATED")]
    assert body["state"]["attempts_remaining"] == 3
    new = body["demo_otp"]
    assert new != old
    r = post(logged_in, "/api/otp/verify", {"otp": old})
    assert r.get_json()["code"] == "INVALID_OTP"   # old OTP no longer valid
    r = post(logged_in, "/api/otp/verify", {"otp": new})
    assert r.get_json()["code"] == "AUTHENTICATED"


# 8. three wrong attempts ---------------------------------------------------------------
def test_lock_after_three_failures(logged_in, clock):
    code = generate(logged_in)
    bad = wrong_code(code)
    post(logged_in, "/api/otp/verify", {"otp": bad})
    post(logged_in, "/api/otp/verify", {"otp": bad})
    r = post(logged_in, "/api/otp/verify", {"otp": bad})
    assert r.get_json()["code"] == "LOCKED"
    assert path_of(r) == [("OTP_ENTERED", "VALIDATING"), ("VALIDATING", "INVALID_OTP"),
                          ("INVALID_OTP", "LOCKED")]
    # correct code refused while locked
    r = post(logged_in, "/api/otp/verify", {"otp": code})
    assert r.status_code == 423
    # generate / resend are not valid inputs in LOCKED
    assert post(logged_in, "/api/otp/generate").status_code == 409
    assert post(logged_in, "/api/otp/resend").status_code == 409
    # new challenge only after the lockout period
    assert post(logged_in, "/api/otp/new-challenge").status_code == 429
    clock.advance(30)
    r = post(logged_in, "/api/otp/new-challenge")
    assert path_of(r) == [("LOCKED", "OTP_GENERATED")]
    assert r.get_json()["state"]["attempts_remaining"] == 3
    r = post(logged_in, "/api/otp/verify", {"otp": code})
    assert r.get_json()["code"] != "AUTHENTICATED"  # old code stays dead


# 9. reuse prevention -------------------------------------------------------------------
def test_otp_reuse_rejected(logged_in):
    code = generate(logged_in)
    post(logged_in, "/api/otp/verify", {"otp": code})
    r = post(logged_in, "/api/otp/verify", {"otp": code})
    assert r.status_code == 409 and r.get_json()["code"] == "OTP_REUSED"


def test_reuse_across_sessions_rejected(client):
    login(client)
    code = generate(client)
    post(client, "/api/otp/verify", {"otp": code})
    client.post("/logout", data={"csrf_token": csrf(client)})
    login(client)
    generate(client)
    r = post(client, "/api/otp/verify", {"otp": code})
    assert r.get_json()["code"] != "AUTHENTICATED"


# 10. invalid transitions ---------------------------------------------------------------
def test_invalid_transitions_rejected_by_server(logged_in):
    # SUBMIT from IDLE
    r = post(logged_in, "/api/otp/verify", {"otp": "123456"})
    assert r.status_code == 409
    # ENTER from IDLE
    assert post(logged_in, "/api/otp/enter").status_code == 409
    # RESEND from IDLE
    assert post(logged_in, "/api/otp/resend").status_code == 409
    # GENERATE twice
    generate(logged_in)
    r = post(logged_in, "/api/otp/generate")
    assert r.status_code == 409 and r.get_json()["code"] == "INVALID_TRANSITION"
    # NEW_CHALLENGE outside LOCKED
    assert post(logged_in, "/api/otp/new-challenge").status_code == 409
    st = logged_in.get("/api/state").get_json()["state"]
    assert st["state"] == "OTP_GENERATED"
    assert any(e["event"] == "Transition rejected" for e in st["log"])


def test_fsm_check_endpoint_is_read_only(logged_in):
    r = logged_in.get("/api/fsm/check?event=SUBMIT_OTP").get_json()
    assert r["defined"] is False and r["state"] == "IDLE"
    r = logged_in.get("/api/fsm/check?event=GENERATE_OTP").get_json()
    assert r["defined"] is True and r["target"] == "OTP_GENERATED"
    assert logged_in.get("/api/state").get_json()["state"]["state"] == "IDLE"
    assert logged_in.get("/api/fsm/check?event=HACK").status_code == 400


def test_api_requires_csrf(logged_in):
    r = logged_in.post("/api/otp/generate")
    assert r.status_code == 403


# 11. logout ------------------------------------------------------------------------------
def test_logout(logged_in, app):
    code = generate(logged_in)
    post(logged_in, "/api/otp/verify", {"otp": code})
    store = app.extensions["otp_store"]
    with logged_in.session_transaction() as s:
        sid = s["sid"]
    wf = store.get(sid)
    r = logged_in.post("/logout", data={"csrf_token": csrf(logged_in)})
    assert r.status_code == 302 and r.headers["Location"].endswith("/login")
    assert wf.fsm.history[-1].source.value == "AUTHENTICATED"
    assert wf.fsm.state.value == "IDLE"
    assert store.get(sid) is None
    assert logged_in.get("/success").status_code == 302


# 12. protected pages ---------------------------------------------------------------------
def test_protected_pages_require_login(client):
    for url in ("/dashboard", "/success"):
        r = client.get(url)
        assert r.status_code == 302 and "/login" in r.headers["Location"]
    assert client.get("/api/state").status_code == 401
    assert client.get("/api/fsm").status_code == 401


def test_success_requires_accepting_state(logged_in):
    r = logged_in.get("/success")
    assert r.status_code == 302 and r.headers["Location"].endswith("/dashboard")
    generate(logged_in)
    assert logged_in.get("/success").status_code == 302


def test_log_never_contains_otp_or_password(logged_in):
    code = generate(logged_in)
    post(logged_in, "/api/otp/verify", {"otp": wrong_code(code)})
    post(logged_in, "/api/otp/verify", {"otp": code})
    st = logged_in.get("/api/state").get_json()["state"]
    text = " ".join(f'{e["event"]} {e["detail"]} {e["fsm_event"]}' for e in st["log"])
    assert code not in text and wrong_code(code) not in text and "Secure@123" not in text


def test_security_headers(client):
    r = client.get("/login")
    assert "default-src 'self'" in r.headers["Content-Security-Policy"]
    assert r.headers["X-Frame-Options"] == "DENY"


def test_404_page(client):
    assert client.get("/nope").status_code == 404
    assert client.get("/api/nope").get_json()["ok"] is False
