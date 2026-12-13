// The Detections page (#/detections). Its API: src/deck/api_detect.rs. It only
// registers itself; the `ui` it gets is documented at the top of the page
// registry in app.js. Every server string goes in as text, never as HTML;
// styles live in pages/detections.css under .pg-detections.
(window.INDRA_EXT = window.INDRA_EXT || []).push(function (ui) {
  "use strict";
  var h = ui.h;

  ui.page("detections", function (m) {
    m.appendChild(ui.header("Detections", "Detection rules: lint, fixtures, conversions, ATT&CK coverage, noise against real events, and new rules."));
    var answer = h("div", { class: "stub-answer" });
    m.appendChild(h("div", { class: "card stub" },
      h("h3", { text: "Coming up" }),
      h("p", { text: "Rules, Coverage, Noise and New rule, for a target's detections folder." }),
      answer));
    ui.busy(answer, ui.api("/api/detect/ping"), function (r) {
      answer.appendChild(ui.kv([
        ["Server", r.ok ? "answering" : "not answering"],
        ["Endpoint", "/api/detect/ping"],
        ["Signed in as", r.user + " (" + r.role + ")"],
        ["indra", "v" + r.version]
      ]));
    });
  }, { nav: "detections" });
});
