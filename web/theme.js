/* Applies the saved theme before first paint so there is no flash. "system" = follow the OS. */
(function () {
  try {
    var t = localStorage.getItem("traillens.theme");
    if (t === "light" || t === "dark") document.documentElement.setAttribute("data-theme", t);
  } catch (e) {
    /* storage blocked: fall back to system */
  }
})();
