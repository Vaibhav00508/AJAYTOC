// Client-side checks on the login form are only for usability.
// The server validates everything again.
(function () {
  "use strict";
  const form = document.getElementById("login-form");
  const user = document.getElementById("username");
  const pass = document.getElementById("password");
  const err = document.getElementById("login-error");
  const toggle = document.getElementById("pw-toggle");

  toggle.addEventListener("click", () => {
    const show = pass.type === "password";
    pass.type = show ? "text" : "password";
    toggle.textContent = show ? "Hide" : "Show";
    toggle.setAttribute("aria-label", show ? "Hide password" : "Show password");
  });

  form.addEventListener("submit", (e) => {
    const missing = [];
    if (!user.value.trim()) missing.push("username");
    if (!pass.value) missing.push("password");
    if (missing.length) {
      e.preventDefault();
      err.textContent = "Please enter your " + missing.join(" and ") + ".";
      err.hidden = false;
      (missing[0] === "username" ? user : pass).focus();
    } else {
      err.hidden = true;
    }
  });
})();
