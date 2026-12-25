// Light or dark, on every page. This file runs before the page is drawn, so nothing flashes.
// The choice stays in this browser. Until there is one, the setting of the system counts.
(() => {
  const KEY = "starlight-theme";  // the name that the theme of the documentation uses
  const root = document.documentElement;
  const system = matchMedia("(prefers-color-scheme: dark)");
  let chosen = null;

  function read() {
    try {
      const kept = localStorage.getItem(KEY);
      chosen = kept === "light" || kept === "dark" ? kept : null;
    } catch {}  // a browser can forbid it; then the choice lasts as long as the page
  }

  function show() {
    root.dataset.theme = chosen ?? (system.matches ? "dark" : "light");
    const button = document.getElementById("theme");
    button?.setAttribute("aria-checked", String(root.dataset.theme === "dark"));
  }

  document.addEventListener("click", (event) => {
    if (!event.target.closest("#theme")) return;
    chosen = root.dataset.theme === "dark" ? "light" : "dark";
    try {
      localStorage.setItem(KEY, chosen);
    } catch {}
    show();
  });
  document.addEventListener("DOMContentLoaded", show);
  system.addEventListener("change", show);
  addEventListener("storage", () => { read(); show(); });  // chosen in another tab
  addEventListener("pageshow", () => { read(); show(); });  // the way back to a kept page

  read();
  show();
})();
