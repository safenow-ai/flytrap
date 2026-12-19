// Applies the saved theme (light, dark or system) before the console renders, so there is no flash.
(function () {
  try {
    var t = localStorage.getItem("flytrap.theme") || "system";
    var dark = t === "dark" || (t === "system" && window.matchMedia("(prefers-color-scheme: dark)").matches);
    document.documentElement.classList.toggle("dark", dark);
  } catch (e) {}
})();
