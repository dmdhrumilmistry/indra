// The Dependencies page (#/deps). Its API: src/deck/api_deps.rs. It only
// registers itself; the `ui` it gets is documented at the top of the page
// registry in app.js. Every server string goes in as text, never as HTML;
// styles live in pages/deps.css under .pg-deps.
(window.INDRA_EXT = window.INDRA_EXT || []).push(function (ui) {
  "use strict";
  var h = ui.h;

  ui.page("deps", function (m) {
    m.appendChild(ui.header("Dependencies", "The packages a target pins, and their known vulnerabilities."));
    var answer = h("div", { class: "stub-answer" });
    m.appendChild(h("div", { class: "card stub" },
      h("h3", { text: "Coming up" }),
      h("p", { text: "The inventory, a vulnerability check (online or with an advisories folder) and the results." }),
      answer));
    ui.busy(answer, ui.api("/api/deps/ping"), function (r) {
      answer.appendChild(ui.kv([
        ["Server", r.ok ? "answering" : "not answering"],
        ["Endpoint", "/api/deps/ping"],
        ["Signed in as", r.user + " (" + r.role + ")"],
        ["indra", "v" + r.version]
      ]));
    });
  }, { nav: "deps" });
});
