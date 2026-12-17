# Automata-Based Secure OTP Authentication System

A two-factor login (password + one-time password) where the OTP check is run by a
**deterministic finite automaton (DFA)** on the server. A live SVG diagram on the
dashboard shows each state transition the server fires.

> **Academic demonstration only.** The OTP is shown on screen in place of SMS/email,
> users are kept in memory, and the server is Flask's development server. This is not
> a production authentication service.

**Demo credentials:** username `student`, password `Secure@123`

---

## 1. Run it in VS Code

Requires **Python 3.10+**.

1. Open the `automata-otp-auth` folder in VS Code (**File → Open Folder…**).
2. Open a terminal (**Terminal → New Terminal**) and create a virtual environment:

   macOS / Linux:
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   ```
   Windows (PowerShell):
   ```powershell
   python -m venv .venv
   .venv\Scripts\Activate.ps1
   ```
3. Install the dependencies:
   ```bash
   pip install -r requirements.txt
   ```
4. Start the app:
   ```bash
   python app.py
   ```
5. Open **http://127.0.0.1:5000** in a browser.

   On macOS, if port 5000 is taken by AirPlay Receiver, use another port:
   `PORT=5050 python app.py` (Windows: `$env:PORT=5050; python app.py`).

6. Run the tests:
   ```bash
   python -m pytest -v
   ```

Tip: in VS Code press `Ctrl+Shift+P` → **Python: Select Interpreter** → choose `.venv`
so the editor and the **Run** button use the right environment.

---

## 2. Demo walkthrough (for the presentation)

| Scenario | What to do | Path shown on the diagram |
|---|---|---|
| Success | Generate OTP → type it → Verify | `IDLE → OTP_GENERATED → OTP_ENTERED → VALIDATING → AUTHENTICATED` |
| Wrong OTP | Type any wrong 6 digits → Verify | `OTP_ENTERED → VALIDATING → INVALID_OTP → OTP_ENTERED` |
| Lockout | Wrong OTP 3 times | `… → INVALID_OTP → LOCKED`; after 30 s, *Request new challenge* → `OTP_GENERATED` |
| Expiry | Generate OTP and wait 60 s | `OTP_GENERATED → OTP_EXPIRED` (orange) |
| Resend | Resend OTP (after 10 s cooldown) | `OTP_ENTERED → OTP_GENERATED`; old OTP is dead, attempts reset |
| Reuse | Verify the same OTP twice (e.g. via the API) | Rejected; logged as *OTP reuse rejected* |
| Invalid input | Use the *Test δ(current, a)* box | Shows whether δ is defined, without changing state |
| Logout | Log out from the success page | `AUTHENTICATED → IDLE`, session destroyed |

The **Activity log** lists every event (latest first) with previous state, new
state, time and status. The **Formal definition** card shows δ as a table and
highlights the rows allowed from the current state.

---

## 3. The automaton

```
M = (Q, Σ, δ, q0, F)
Q  = { S0 IDLE, S1 OTP_GENERATED, S2 OTP_ENTERED, S3 VALIDATING,
       S4 AUTHENTICATED, S5 INVALID_OTP, S6 OTP_EXPIRED, S7 LOCKED }
Σ  = { GENERATE_OTP, RESEND_OTP, ENTER_OTP, SUBMIT_OTP, OTP_VALID, OTP_INVALID,
       RETRY, MAX_ATTEMPTS_REACHED, OTP_EXPIRE, NEW_CHALLENGE, LOGOUT }
q0 = IDLE
F  = { AUTHENTICATED }
```

| Current state | Input | Next state |
|---|---|---|
| IDLE | GENERATE_OTP | OTP_GENERATED |
| OTP_GENERATED | ENTER_OTP | OTP_ENTERED |
| OTP_GENERATED | RESEND_OTP | OTP_GENERATED |
| OTP_GENERATED | OTP_EXPIRE | OTP_EXPIRED |
| OTP_ENTERED | SUBMIT_OTP | VALIDATING |
| OTP_ENTERED | RESEND_OTP | OTP_GENERATED |
| OTP_ENTERED | OTP_EXPIRE | OTP_EXPIRED |
| VALIDATING | OTP_VALID | AUTHENTICATED |
| VALIDATING | OTP_INVALID | INVALID_OTP |
| INVALID_OTP | RETRY (attempts remain) | OTP_ENTERED |
| INVALID_OTP | MAX_ATTEMPTS_REACHED | LOCKED |
| OTP_EXPIRED | GENERATE_OTP | OTP_GENERATED |
| AUTHENTICATED | LOGOUT | IDLE |
| LOCKED | NEW_CHALLENGE (after 30 s lockout) | OTP_GENERATED |

δ is a partial function: any pair not in the table is **undefined** and the
server rejects it with HTTP 409, leaving the state unchanged (equivalent to an
implicit trap state). The two `RESEND_OTP` rows go beyond the original spec
table; they power the Resend button.

The diagram is **not hard-coded**. The browser loads the table from `/api/fsm`
and draws one arrow per entry. It animates only the transitions the server
returns after firing them.

---

## 4. Security measures

| Concern | How it is handled |
|---|---|
| OTP randomness | `secrets.randbelow` (CSPRNG), 6 digits |
| OTP storage | Never stored in plaintext: `HMAC-SHA256(server_key, salt ‖ otp)` with a random 16-byte salt per challenge |
| Comparison | `hmac.compare_digest` (constant time) |
| Lifetime | 60 s, checked on the server at every request |
| Attempts | 3 per challenge, then `LOCKED` for 30 s |
| Reuse | A consumed or replaced OTP can never verify; past OTP values are never re-issued in a session |
| Session state | Kept **server-side** (in memory); the cookie holds only a random session id, so attempts or state cannot be reset by editing or replaying the cookie |
| Session fixation | Session is cleared and re-created at login |
| CSRF | Per-session token on every form and API `POST` |
| Passwords | Werkzeug salted hashes; equal-time check for unknown users; 5 failures → 60 s login throttle |
| Headers | Strict Content-Security-Policy (no inline scripts), `X-Frame-Options: DENY`, `nosniff`, `no-store` on sensitive pages |
| Logging | OTP values and passwords are never logged |
| Protected pages | `/dashboard` needs a password login; `/success` needs the FSM to be in `AUTHENTICATED` |

**Not production-ready.** The OTP is shown on screen, users and sessions live in
memory (lost on restart), there is no HTTPS, and Flask's development server is
used. A real deployment would deliver OTPs out-of-band (SMS, email, authenticator
app), use a database or Redis for sessions and users, run behind HTTPS with
`SESSION_COOKIE_SECURE`, use a WSGI server, and set a fixed `SECRET_KEY` from the
environment.

---

## 5. Project structure

```
automata-otp-auth/
├── app.py                  Flask app factory, routes, CSRF, security headers
├── requirements.txt
├── backend/
│   ├── automata.py         The DFA: Q, Σ, δ, q0, F, AuthenticationFSM
│   ├── otp_service.py      OTP generation, keyed hashing, verification
│   └── auth_service.py     Credentials, login throttle, AuthWorkflow (DFA + OTP), session store
├── templates/              base, login, dashboard, success, error
├── static/
│   ├── css/style.css
│   ├── js/automata.js      SVG diagram renderer + transition animation
│   ├── js/dashboard.js     Dashboard controller (calls the API, renders server state)
│   ├── js/login.js, success.js
│   └── images/logo.svg
└── tests/
    ├── test_automata.py    DFA definition, determinism, reachability, invalid transitions
    ├── test_otp.py         Generation, hashing, expiry, attempts, reuse, malformed input
    └── test_auth.py        The 12 end-to-end scenarios through the Flask routes
```

### API

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/fsm` | The automaton definition (states, alphabet, δ) |
| GET | `/api/fsm/check?event=X` | Read-only: is δ(current, X) defined? |
| GET | `/api/state` | Snapshot; also applies expiry if due |
| POST | `/api/otp/generate` | `GENERATE_OTP` |
| POST | `/api/otp/resend` | `RESEND_OTP` (10 s cooldown) |
| POST | `/api/otp/enter` | `ENTER_OTP` (sent when 6 digits are typed) |
| POST | `/api/otp/verify` | `{"otp": "123456"}` → `SUBMIT_OTP` → `OTP_VALID` / `OTP_INVALID` → … |
| POST | `/api/otp/new-challenge` | `NEW_CHALLENGE` from `LOCKED` |

Every response includes `transitions` (what the DFA fired, in order) and `state`
(the full snapshot), which the frontend uses for the animation.

### Configuration

Set in `create_app()` in `app.py`: `OTP_TTL_SECONDS` (60), `OTP_MAX_ATTEMPTS` (3),
`LOCKOUT_SECONDS` (30), `RESEND_COOLDOWN_SECONDS` (10). Environment variables:
`SECRET_KEY` (random per start if unset), `PORT` (default 5000), `FLASK_DEBUG=1`.
