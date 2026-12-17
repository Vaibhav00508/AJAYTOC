(function () {
  "use strict";
  document.querySelectorAll(".js-time").forEach((el) => {
    const ts = parseFloat(el.dataset.ts);
    if (!isNaN(ts)) {
      el.textContent = new Date(ts * 1000).toLocaleString([], {
        year: "numeric", month: "short", day: "2-digit",
        hour: "2-digit", minute: "2-digit", second: "2-digit",
      });
    }
  });
})();
