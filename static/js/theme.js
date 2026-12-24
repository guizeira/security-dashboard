// Loaded in <head> so the theme is set before the first paint.
(function () {
  "use strict";
  const KEY = "security-theme";
  const root = document.documentElement;
  const saved = localStorage.getItem(KEY);
  root.dataset.theme =
    saved === "light" || saved === "dark" ? saved
    : matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";

  document.addEventListener("DOMContentLoaded", () => {
    document.getElementById("themeBtn").addEventListener("click", () => {
      root.dataset.theme = root.dataset.theme === "dark" ? "light" : "dark";
      localStorage.setItem(KEY, root.dataset.theme);
    });
  });
})();
