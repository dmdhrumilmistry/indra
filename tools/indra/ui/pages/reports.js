// The Reports page (#/reports). Its API: src/deck/api_reports.rs. It only
// registers itself; the `ui` it gets is documented at the top of the page
// registry in app.js. Every server string goes in as text, never as HTML;
// styles live in pages/reports.css under .pg-reports.
(window.INDRA_EXT = window.INDRA_EXT || []).push(function (ui) {
  "use strict";
  var h = ui.h;

  ui.page("reports", function (m) {
    m.appendChild(ui.header("Reports", "Every report the skills wrote under a target, with its verdict and whether it passes its skill's output check."));
    var answer = h("div", { class: "stub-answer" });
    m.appendChild(h("div", { class: "card stub" },
      h("h3", { text: "Coming up" }),
      h("p", { text: "The list of reports by kind and verdict, and each report rendered." }),
      answer));
    ui.busy(answer, ui.api("/api/reports/ping"), function (r) {
      answer.appendChild(ui.kv([
        ["Server", r.ok ? "answering" : "not answering"],
        ["Endpoint", "/api/reports/ping"],
        ["Signed in as", r.user + " (" + r.role + ")"],
        ["indra", "v" + r.version]
      ]));
    });
  }, { nav: "reports" });
});
