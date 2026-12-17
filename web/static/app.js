// Live updates: the server pushes an event whenever an incident changes; the page re-fetches its data.
(function () {
  var live = document.getElementById("live");
  var timer = null;
  var onIncident = location.pathname.indexOf("/incidents/") === 0 ? location.pathname.split("/")[2] : null;
  function refresh(e) {
    if (onIncident && e.data !== onIncident) return;
    if (location.pathname === "/decoys" && e.data !== "decoys") return;
    clearTimeout(timer);
    timer = setTimeout(function () {
      if (document.getElementById("incidents")) {
        htmx.trigger(document.body, "refresh");
      } else if (onIncident || location.pathname === "/decoys") {
        location.reload();
      }
    }, 400);
  }
  if (!window.EventSource) return;
  var es = new EventSource("/events");
  es.onopen = function () { live.classList.add("on"); };
  es.onerror = function () { live.classList.remove("on"); };
  es.onmessage = refresh;
})();
