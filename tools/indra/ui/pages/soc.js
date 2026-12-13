// The SOC page (#/soc). Its API: src/deck/api_soc.rs. It only
// registers itself; the `ui` it gets is documented at the top of the page
// registry in app.js. Every server string goes in as text, never as HTML;
// styles live in pages/soc.css under .pg-soc.
(window.INDRA_EXT = window.INDRA_EXT || []).push(function (ui) {
  "use strict";
  var h = ui.h;

  ui.page("soc", function (m) {
    m.appendChild(ui.header("SOC", "Read-only views of your log data: summary, what changed, timeline, search, indicators and e-mail analysis."));
    var answer = h("div", { class: "stub-answer" });
    m.appendChild(h("div", { class: "card stub" },
      h("h3", { text: "Coming up" }),
      h("p", { text: "A data source picker, then Summary, What changed, Timeline, Search, Indicators and E-mail." }),
      answer));
    ui.busy(answer, ui.api("/api/soc/ping"), function (r) {
      answer.appendChild(ui.kv([
        ["Server", r.ok ? "answering" : "not answering"],
        ["Endpoint", "/api/soc/ping"],
        ["Signed in as", r.user + " (" + r.role + ")"],
        ["indra", "v" + r.version]
      ]));
    });
  }, { nav: "soc", role: "operator", title: "SOC" });
});
