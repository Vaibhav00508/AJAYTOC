/*
 * OTP dashboard controller.
 *
 * The browser never decides whether authentication succeeds. It sends user
 * actions to the server, then renders the state snapshot and the list of
 * transitions the server's DFA actually fired.
 */
(function () {
  "use strict";

  const CSRF = document.querySelector('meta[name="csrf-token"]').content;
  const $ = (id) => document.getElementById(id);

  const ui = {
    pill: $("state-pill"),
    statusLine: $("status-line"),
    timer: $("timer"),
    timerBar: $("timer-bar"),
    timerValue: $("timer-value"),
    attempts: $("attempts"),
    attemptsText: $("attempts-text"),
    demo: $("demo-otp"),
    demoCode: $("demo-otp-code"),
    demoNote: $("demo-otp-note"),
    btnGenerate: $("btn-generate"),
    btnResend: $("btn-resend"),
    form: $("verify-form"),
    input: $("otp-input"),
    btnVerify: $("btn-verify"),
    message: $("message"),
    btnContinue: $("btn-continue"),
    infoCurrent: $("info-current"),
    infoPrevious: $("info-previous"),
    infoEvent: $("info-event"),
    infoTime: $("info-time"),
    infoDesc: $("info-desc"),
    lastPath: $("last-path"),
    logBody: $("log-body"),
    logCount: $("log-count"),
    defQ: $("def-q"),
    deltaBody: $("delta-body"),
    probeForm: $("probe-form"),
    probeEvent: $("probe-event"),
    probeResult: $("probe-result"),
    conn: $("conn-status"),
    connText: $("conn-text"),
  };

  const ACTIVE_STATES = ["OTP_GENERATED", "OTP_ENTERED"];
  const RING = 2 * Math.PI * 52;

  let view = null;
  let definition = null;
  let snap = null;          // last server snapshot
  let snapAt = 0;           // performance.now() when snap arrived
  let busy = false;
  let expirySyncSent = false;
  let enterSent = false;
  let redirectTimer = null;
  let lastFiredKey = null;

  // ------------------------------------------------------------------ network
  async function api(method, url, body) {
    let res;
    try {
      res = await fetch(url, {
        method,
        credentials: "same-origin",
        headers: {
          "Accept": "application/json",
          "Content-Type": "application/json",
          "X-CSRF-Token": CSRF,
        },
        body: body ? JSON.stringify(body) : undefined,
      });
    } catch (err) {
      setConn(false);
      throw new Error("Cannot reach the server. Is the Flask app running?");
    }
    setConn(true);
    if (res.status === 401) {
      window.location.href = "/login";
      throw new Error("Session expired.");
    }
    let data;
    try {
      data = await res.json();
    } catch (e) {
      throw new Error("Unexpected server response (HTTP " + res.status + ").");
    }
    return data;
  }

  function setConn(ok) {
    ui.conn.dataset.status = ok ? "ok" : "down";
    ui.connText.textContent = ok ? "Connected to server FSM" : "Server unreachable";
  }

  // ------------------------------------------------------------------ helpers
  function fmtTime(ts, withDate) {
    if (!ts) return "—";
    const d = new Date(ts * 1000);
    const opts = { hour: "2-digit", minute: "2-digit", second: "2-digit" };
    if (withDate) Object.assign(opts, { month: "short", day: "2-digit" });
    return d.toLocaleTimeString([], opts) + "." + String(d.getMilliseconds()).padStart(3, "0");
  }

  function stateCode(name) {
    const s = definition && definition.states.find((x) => x.name === name);
    return s ? s.code : "";
  }

  function stateDesc(name) {
    const s = definition && definition.states.find((x) => x.name === name);
    return s ? s.description : "";
  }

  function showMessage(text, status) {
    if (!text) {
      ui.message.hidden = true;
      return;
    }
    ui.message.hidden = false;
    ui.message.dataset.status = status || "info";
    ui.message.textContent = text;
  }

  function elapsed() {
    return (performance.now() - snapAt) / 1000;
  }

  function stateChip(name) {
    const span = document.createElement("span");
    span.className = "chip";
    span.dataset.state = name;
    span.textContent = name;
    return span;
  }

  // ------------------------------------------------------------------ render
  function renderInfo(t) {
    const cur = t ? t.to : snap.state;
    ui.infoCurrent.textContent = `${stateCode(cur)} · ${cur}`;
    ui.infoPrevious.textContent = t ? `${stateCode(t.from)} · ${t.from}` :
      (snap.previous_state ? `${stateCode(snap.previous_state)} · ${snap.previous_state}` : "—");
    ui.infoEvent.textContent = t ? t.event : (snap.last_event || "—");
    ui.infoTime.textContent = fmtTime(t ? t.timestamp : snap.last_transition_at, true);
    ui.infoDesc.textContent = stateDesc(cur);
    ui.pill.dataset.state = cur;
    ui.pill.textContent = `${stateCode(cur)} · ${cur}`;
    highlightDelta(cur, t ? t.from + "|" + t.event : lastFiredKey);
  }

  function renderLastPath(transitions) {
    ui.lastPath.textContent = "";
    if (!transitions || !transitions.length) return;
    const label = document.createElement("span");
    label.className = "last-path-label";
    label.textContent = "Last path";
    ui.lastPath.appendChild(label);
    ui.lastPath.appendChild(stateChip(transitions[0].from));
    transitions.forEach((t) => {
      const arrow = document.createElement("span");
      arrow.className = "chip-arrow-inline";
      arrow.textContent = "→";
      arrow.title = t.event;
      ui.lastPath.appendChild(arrow);
      ui.lastPath.appendChild(stateChip(t.to));
    });
  }

  function renderLog(entries) {
    ui.logBody.textContent = "";
    const frag = document.createDocumentFragment();
    entries.slice(0, 120).forEach((e) => {
      const tr = document.createElement("tr");
      tr.dataset.status = e.status;

      const tdTime = document.createElement("td");
      tdTime.className = "mono nowrap";
      tdTime.textContent = fmtTime(e.timestamp);

      const tdEvent = document.createElement("td");
      const name = document.createElement("div");
      name.className = "log-event";
      name.textContent = e.event;
      tdEvent.appendChild(name);
      if (e.detail) {
        const det = document.createElement("div");
        det.className = "log-detail";
        det.textContent = e.detail;
        tdEvent.appendChild(det);
      }

      const tdTrans = document.createElement("td");
      tdTrans.className = "mono small";
      tdTrans.textContent = e.previous_state === e.current_state
        ? `${e.current_state} (no change)`
        : `${e.previous_state} → ${e.current_state}`;

      const tdStatus = document.createElement("td");
      const badge = document.createElement("span");
      badge.className = "badge badge-" + e.status;
      badge.textContent = e.status;
      tdStatus.appendChild(badge);

      tr.append(tdTime, tdEvent, tdTrans, tdStatus);
      frag.appendChild(tr);
    });
    ui.logBody.appendChild(frag);
    ui.logCount.textContent = entries.length + (entries.length === 1 ? " event" : " events");
  }

  function renderDelta() {
    ui.deltaBody.textContent = "";
    definition.transitions.forEach((t) => {
      const tr = document.createElement("tr");
      tr.dataset.from = t.from;
      tr.dataset.key = t.from + "|" + t.event;
      [t.from, t.event, t.to].forEach((v, i) => {
        const td = document.createElement("td");
        td.className = "mono small";
        td.textContent = v;
        tr.appendChild(td);
      });
      ui.deltaBody.appendChild(tr);
    });
    ui.defQ.textContent = "{ " + definition.states.map((s) => s.code).join(", ") + " }";
    ui.probeEvent.textContent = "";
    definition.events.forEach((ev) => {
      const opt = document.createElement("option");
      opt.value = ev;
      opt.textContent = ev;
      ui.probeEvent.appendChild(opt);
    });
  }

  function highlightDelta(current, firedKey) {
    ui.deltaBody.querySelectorAll("tr").forEach((tr) => {
      tr.classList.toggle("is-allowed", tr.dataset.from === current);
      tr.classList.toggle("is-fired", !!firedKey && tr.dataset.key === firedKey);
    });
  }

  function renderSnapshot(s) {
    snap = s;
    snapAt = performance.now();
    expirySyncSent = false;
    const st = s.state;

    renderInfo(null);
    renderLog(s.log);
    if (view && view.current !== st) view.setState(st);

    // Status line
    const statusText = {
      IDLE: ["Generate an OTP to begin verification.", "info"],
      OTP_GENERATED: ["OTP issued. Enter it before the timer runs out.", "info"],
      OTP_ENTERED: ["OTP entered. Submit it for server-side validation.", "info"],
      VALIDATING: ["Validating OTP on the server…", "info"],
      AUTHENTICATED: ["Authenticated. Access to the secure area is granted.", "success"],
      INVALID_OTP: ["The OTP did not match.", "error"],
      OTP_EXPIRED: ["The OTP has expired. Generate a new one.", "warning"],
      LOCKED: ["Challenge locked after 3 failed attempts.", "error"],
    }[st] || ["", "info"];
    ui.statusLine.textContent = statusText[0];
    ui.statusLine.dataset.status = statusText[1];

    // Attempts
    const pips = ui.attempts.querySelectorAll(".pip");
    const remaining = st === "LOCKED" ? 0 : s.attempts_remaining;
    pips.forEach((p, i) => {
      p.classList.toggle("is-used", i >= remaining);
    });
    ui.attempts.dataset.level = remaining === 0 ? "danger" : remaining < s.max_attempts ? "warning" : "ok";
    ui.attemptsText.textContent = `${remaining} of ${s.max_attempts} left`;

    // Demo OTP panel
    const active = ACTIVE_STATES.includes(st) && s.otp_active;
    if (!active) {
      ui.demo.dataset.visible = "false";
      ui.demoCode.textContent = "— — — — — —";
      ui.demoNote.textContent = st === "AUTHENTICATED"
        ? "OTP consumed. It can never be used again."
        : "Displayed for academic demonstration only. A real system would send it to your phone or email. The server stores only a keyed hash.";
    } else if (ui.demo.dataset.visible !== "true") {
      // Page was reloaded while an OTP is active: the server never re-sends it.
      ui.demoCode.textContent = "• • • • • •";
      ui.demoNote.textContent = "The OTP was delivered once and is not stored in plaintext on the server. Use Resend to get a new one.";
    }

    // Input
    const inputOn = active;
    ui.input.disabled = !inputOn;
    if (!inputOn) ui.input.value = "";
    if (st === "OTP_GENERATED") enterSent = false;

    // Success
    if (st === "AUTHENTICATED") {
      ui.btnContinue.hidden = false;
      if (!redirectTimer) {
        redirectTimer = setTimeout(() => { window.location.href = ui.btnContinue.href; }, 2600);
      }
    } else {
      ui.btnContinue.hidden = true;
    }

    updateControls();
    tick();
  }

  function updateControls() {
    if (!snap) return;
    const st = snap.state;
    const lockLeft = Math.max(0, Math.ceil(snap.lock_remaining - elapsed()));
    const resendLeft = Math.max(0, Math.ceil(snap.resend_available_in - elapsed()));

    // Generate / new challenge button
    if (st === "LOCKED") {
      ui.btnGenerate.textContent = lockLeft > 0 ? `New challenge in ${lockLeft}s` : "Request new challenge";
      ui.btnGenerate.disabled = busy || lockLeft > 0;
    } else {
      ui.btnGenerate.textContent = st === "OTP_EXPIRED" ? "Generate new OTP" : "Generate OTP";
      ui.btnGenerate.disabled = busy || !(st === "IDLE" || st === "OTP_EXPIRED");
    }

    // Resend button
    const canResend = ACTIVE_STATES.includes(st);
    ui.btnResend.textContent = canResend && resendLeft > 0 ? `Resend in ${resendLeft}s` : "Resend OTP";
    ui.btnResend.disabled = busy || !canResend || resendLeft > 0;

    // Verify button
    const ready = /^\d{6}$/.test(ui.input.value);
    ui.btnVerify.disabled = busy || ui.input.disabled || !ready;
    ui.input.readOnly = busy;
  }

  // ------------------------------------------------------------------ timer
  function tick() {
    if (!snap) return;
    const st = snap.state;
    const ttl = snap.otp_ttl;
    let left = 0;
    let level = "idle";

    if (ACTIVE_STATES.includes(st) && snap.otp_active) {
      left = Math.max(0, snap.seconds_remaining - elapsed());
      level = left <= 10 ? "danger" : left <= 20 ? "warning" : "ok";
      ui.timerValue.textContent = Math.ceil(left);
      if (left <= 0 && !expirySyncSent && !busy) {
        // Ask the server; it decides whether the OTP has expired.
        expirySyncSent = true;
        run(() => api("GET", "/api/state"), { quiet: true });
      }
    } else if (st === "OTP_EXPIRED") {
      level = "expired";
      ui.timerValue.textContent = "0";
    } else if (st === "AUTHENTICATED") {
      level = "done";
      ui.timerValue.textContent = "✓";
    } else if (st === "LOCKED") {
      level = "expired";
      ui.timerValue.textContent = "—";
    } else {
      ui.timerValue.textContent = "--";
    }
    const frac = ttl ? left / ttl : 0;
    ui.timerBar.style.strokeDasharray = String(RING);
    ui.timerBar.style.strokeDashoffset = String(RING * (1 - frac));
    ui.timer.dataset.level = level;
    updateControls();
  }

  // ------------------------------------------------------------------ actions
  async function run(call, opts) {
    opts = opts || {};
    if (busy) return null;
    busy = true;
    updateControls();
    let data = null;
    try {
      data = await call();
      if (data.demo_otp) {
        ui.demo.dataset.visible = "true";
        ui.demoCode.textContent = data.demo_otp.split("").join(" ");
        ui.demoNote.textContent = "Displayed for academic demonstration only. A real system would send it to your phone or email. The server stores only a keyed hash.";
        ui.input.value = "";
      }
      if (data.transitions && data.transitions.length) {
        const last = data.transitions[data.transitions.length - 1];
        lastFiredKey = last.from + "|" + last.event;
        renderLastPath(data.transitions);
        await view.play(data.transitions, (t) => renderInfo(t));
      }
      if (data.state) renderSnapshot(data.state);
      if (!opts.quiet || (data.transitions && data.transitions.length)) {
        showMessage(data.message, data.status);
      }
    } catch (err) {
      showMessage(err.message, "error");
    } finally {
      busy = false;
      updateControls();
    }
    return data;
  }

  ui.btnGenerate.addEventListener("click", () => {
    const url = snap && snap.state === "LOCKED" ? "/api/otp/new-challenge" : "/api/otp/generate";
    run(() => api("POST", url)).then(() => ui.input.disabled || ui.input.focus());
  });

  ui.btnResend.addEventListener("click", () => {
    run(() => api("POST", "/api/otp/resend")).then(() => ui.input.disabled || ui.input.focus());
  });

  ui.input.addEventListener("input", () => {
    const clean = ui.input.value.replace(/\D/g, "").slice(0, 6);
    if (clean !== ui.input.value) ui.input.value = clean;
    updateControls();
    if (clean.length === 6 && snap && snap.state === "OTP_GENERATED" && !enterSent && !busy) {
      enterSent = true;
      run(() => api("POST", "/api/otp/enter"), { quiet: true }).then(() => {
        updateControls();
        ui.input.focus();
      });
    }
  });

  ui.form.addEventListener("submit", (e) => {
    e.preventDefault();
    if (ui.btnVerify.disabled) return;
    const otp = ui.input.value;
    run(() => api("POST", "/api/otp/verify", { otp })).then((data) => {
      if (data && data.code === "INVALID_OTP") {
        ui.input.value = "";
        ui.input.focus();
      }
      updateControls();
    });
  });

  ui.probeForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const ev = ui.probeEvent.value;
    try {
      const data = await api("GET", "/api/fsm/check?event=" + encodeURIComponent(ev));
      ui.probeResult.dataset.status = data.defined ? "success" : "error";
      ui.probeResult.textContent = data.defined
        ? `δ(${data.state}, ${data.event}) = ${data.target} — this transition is allowed.`
        : `δ(${data.state}, ${data.event}) is undefined — the server would reject it.`;
    } catch (err) {
      ui.probeResult.dataset.status = "error";
      ui.probeResult.textContent = err.message;
    }
  });

  // ------------------------------------------------------------------ boot
  async function boot() {
    try {
      definition = await api("GET", "/api/fsm");
      view = new window.AutomatonView($("fsm-svg"));
      view.render(definition);
      renderDelta();
      const data = await api("GET", "/api/state");
      if (data.state) {
        view.setState(data.state.state);
        renderSnapshot(data.state);
        const h = data.state.history;
        if (h && h.length) lastFiredKey = h[h.length - 1].from + "|" + h[h.length - 1].event;
        renderInfo(null);
        if (data.transitions && data.transitions.length) {
          renderLastPath(data.transitions);
          showMessage(data.message, data.status);
        }
      }
    } catch (err) {
      showMessage(err.message, "error");
    }
    setInterval(tick, 250);
  }

  boot();
})();
