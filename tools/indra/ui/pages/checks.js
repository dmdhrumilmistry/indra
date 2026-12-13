// The Checks page (#/checks). Its API: src/deck/api_checks.rs. It only
// registers itself; the `ui` it gets is documented at the top of the page
// registry in app.js. Every server string goes in as text, never as HTML;
// styles live in pages/checks.css under .pg-checks.
(window.INDRA_EXT = window.INDRA_EXT || []).push(function (ui) {
  "use strict";
  var h = ui.h;

  ui.page("checks", function (m) {
    m.appendChild(ui.header("Checks", "Review run checks, scanner results import, the CVSS calculator, skills and report checks."));
    var answer = h("div", { class: "stub-answer" });
    m.appendChild(h("div", { class: "card stub" },
      h("h3", { text: "Coming up" }),
      h("p", { text: "Review run check, Import scanner results, CVSS, Skills and Check a report." }),
      answer));
    ui.busy(answer, ui.api("/api/checks/ping"), function (r) {
      answer.appendChild(ui.kv([
        ["Server", r.ok ? "answering" : "not answering"],
        ["Endpoint", "/api/checks/ping"],
        ["Signed in as", r.user + " (" + r.role + ")"],
        ["indra", "v" + r.version]
      ]));
    });
  }, { nav: "checks" });
});
