// The Autopilot page (#/autopilot). Its API: src/deck/api_autopilot.rs. It only
// registers itself; the `ui` it gets is documented at the top of the page
// registry in app.js. Every server string goes in as text, never as HTML;
// styles live in pages/autopilot.css under .pg-autopilot.
(window.INDRA_EXT = window.INDRA_EXT || []).push(function (ui) {
  "use strict";
  var h = ui.h;

  ui.page("autopilot", function (m) {
    m.appendChild(ui.header("Autopilot", "Say what you want in plain words; an agent picks the steps, runs them and writes a report and a handover."));
    var answer = h("div", { class: "stub-answer" });
    m.appendChild(h("div", { class: "card stub" },
      h("h3", { text: "Coming up" }),
      h("p", { text: "The start form and the runs under autopilot/ of a target." }),
      answer));
    ui.busy(answer, ui.api("/api/autopilot/ping"), function (r) {
      answer.appendChild(ui.kv([
        ["Server", r.ok ? "answering" : "not answering"],
        ["Endpoint", "/api/autopilot/ping"],
        ["Signed in as", r.user + " (" + r.role + ")"],
        ["indra", "v" + r.version]
      ]));
    });
  }, { nav: "autopilot" });
});
