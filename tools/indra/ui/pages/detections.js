// The Detections page (#/detections): `indra detect` on a target's rules
// folder. Its API: src/deck/api_detect.rs. It only registers itself; the `ui`
// it gets is documented at the top of the page registry in app.js. Every
// server string goes in as text, never as HTML (rule files and log events are
// untrusted data); styles live in pages/detections.css under .pg-detections.
//
// Tabs: Rules (#/detections/rules[/<rule path>]: the table, or one rule with
// its lint, fixtures, conversions and a backtest), Coverage, Noise, New rule.
// "Draft with an agent" starts sh-detection-rules with what the user typed.
(window.INDRA_EXT = window.INDRA_EXT || []).push(function (ui) {
  "use strict";
  var h = ui.h;

  var TACTICS = ["reconnaissance", "resource-development", "initial-access", "execution", "persistence",
    "privilege-escalation", "defense-evasion", "credential-access", "discovery", "lateral-movement",
    "collection", "command-and-control", "exfiltration", "impact"];
  var LEVEL_RANK = { informational: 1, low: 2, medium: 3, high: 4, critical: 5 };
  var DEFAULT_FOLDER = "detections";

  // The folder's rules, lint and fixture results: one request, kept while
  // the user moves between tabs and rules (Reload fetches it again).
  var cache = { key: "", data: null, pending: null };
  var ctx = { target: null, t: null, folder: DEFAULT_FOLDER };

  function folderKey(i) { return "indra.detections.folder." + ui.S.h + "." + i; }
  function key() { return ui.S.h + "|" + ctx.target + "|" + ctx.folder; }
  function qs(extra) {
    var p = { target: ctx.target, folder: ctx.folder };
    Object.keys(extra || {}).forEach(function (k) { p[k] = extra[k]; });
    return ui.hq(p);
  }
  function load(force) {
    var k = key();
    if (!force && cache.key === k && cache.data) return Promise.resolve(cache.data);
    if (!force && cache.key === k && cache.pending) return cache.pending;
    cache.key = k; cache.data = null;
    var p = cache.pending = ui.api("/api/detect/rules" + qs()).then(function (d) {
      if (cache.key === k && cache.pending === p) { cache.data = d; cache.pending = null; }
      return d;
    }, function (e) { if (cache.pending === p) cache.pending = null; throw e; });
    return p;
  }
  function forget() { cache.key = ""; cache.data = null; cache.pending = null; }
  function ruleHref(path) { return "#/detections/rules/" + encodeURIComponent(path); }

  // "Linting and testing ... 4 s": a note with the time taken so far.
  function progress(el, text) {
    var t0 = Date.now(), note = h("div", { class: "det-progress", role: "status" }, h("span", { class: "det-spin", "aria-hidden": "true" }), h("span", { text: text }), h("span", { class: "muted det-secs" }));
    el.appendChild(note);
    var secs = note.lastChild;
    var timer = setInterval(function () { secs.textContent = Math.round((Date.now() - t0) / 1000) + " s"; }, 1000);
    return function () { clearInterval(timer); note.remove(); };
  }
  function failNote(el, e) { el.appendChild(h("div", { class: "note bad", role: "alert", text: (e && e.message) || String(e) })); }

  function levelPill(l) {
    if (!l) return h("span", { class: "muted small", text: "none" });
    var cls = l === "critical" || l === "high" ? "bad" : l === "medium" ? "warn" : "";
    return h("span", { class: "pill det-level " + cls, text: l });
  }
  var TEST = { pass: ["ok", "pass"], fail: ["bad", "fail"], "no fixtures": ["warn", "no fixtures"], error: ["bad", "cannot run"] };
  function testPill(t) {
    var x = TEST[t.status] || ["", t.status || "?"];
    return h("span", { class: "pill " + x[0], title: t.error || null, text: x[1] });
  }
  function lintCell(r) {
    if (r.errors) return h("span", { class: "chips" }, h("span", { class: "pill bad", text: r.errors + (r.errors === 1 ? " error" : " errors") }),
      r.warnings ? h("span", { class: "pill warn", text: r.warnings + (r.warnings === 1 ? " warning" : " warnings") }) : null);
    if (r.warnings) return h("span", { class: "pill warn", text: r.warnings + (r.warnings === 1 ? " warning" : " warnings") });
    return h("span", { class: "pill ok", text: "clean" });
  }
  function techChips(list) {
    if (!list || !list.length) return h("span", { class: "muted small", text: "none" });
    return h("span", { class: "chips" }, list.map(function (t) { return h("span", { class: "pill mono det-tech", text: t }); }));
  }
  function tacticName(t) {
    if (t === "no tactic tag") return "No tactic tag";
    return t.split("-").map(function (w) { return w === "and" ? w : w.charAt(0).toUpperCase() + w.slice(1); }).join(" ");
  }
  // "windows/process_creation" may break after the slash, not inside a word.
  function lsCell(ls) {
    var el = h("span", { class: "det-ls-cell" });
    if (!ls) { el.textContent = "-"; return el; }
    ls.split("/").forEach(function (part, i) {
      if (i) { el.appendChild(document.createTextNode("/")); el.appendChild(h("wbr")); }
      el.appendChild(document.createTextNode(part));
    });
    return el;
  }
  function copyBtn(text, label) {
    return h("button", { type: "button", class: "ghost small", onclick: function () {
      (navigator.clipboard ? navigator.clipboard.writeText(text) : Promise.reject(new Error("no clipboard")))
        .then(function () { ui.toast("Copied"); }, function () { ui.toast("Could not copy: select the text and copy it by hand.", true); });
    } }, label || "Copy");
  }
  function mapSelect(maps, onChange) {
    var saved = ui.store("indra.detections.map") || "";
    var sel = h("select", { "aria-label": "Field map" }, h("option", { value: "", text: "No field map (Sigma names)" }),
      (maps || []).map(function (m) { return h("option", { value: m.name, title: m.about, text: m.name + " (" + m.fields + " fields)" }); }));
    sel.value = (maps || []).some(function (m) { return m.name === saved; }) ? saved : "";
    sel.addEventListener("change", function () { ui.store("indra.detections.map", sel.value); onChange(sel.value); });
    return h("label", { class: "det-inline" }, h("span", { text: "Field map" }), sel);
  }
  function curMap() { return ui.store("indra.detections.map") || ""; }

  // ---- Draft with an agent -------------------------------------------------------------

  function draftDialog() {
    var what = h("textarea", { rows: "5", required: true, placeholder: "For example: certutil or bitsadmin downloading a file from the internet on Windows servers; a new local admin account on Linux." });
    var tech = h("input", { type: "text", placeholder: "T1105, T1136.001 (optional)" });
    var sub = h("input", { type: "text", placeholder: "downloads (optional)" });
    var where = ctx.folder + "/";
    var err = h("div", { class: "note bad", role: "alert", hidden: true });
    var dlg = h("dialog", { class: "ask wide det-draft", "aria-label": "Draft detection rules with an agent" });
    function close() { dlg.close(); dlg.remove(); }
    var form = h("form", { class: "form", "data-nodirty": "", onsubmit: function (e) {
      e.preventDefault();
      var text = what.value.trim();
      if (!text) { err.textContent = "Say what the rules should detect."; err.hidden = false; return; }
      var s = sub.value.trim().replace(/\\/g, "/").replace(/^\/+|\/+$/g, "");
      if (/(^|\/)\.|:/.test(s)) { err.textContent = "The subfolder is a plain name inside " + where + "."; err.hidden = false; return; }
      var dir = ctx.folder + (s ? "/" + s : "");
      var t = tech.value.trim();
      var prompt = "Use the sh-detection-rules skill.\n\n" +
        "Write Sigma detection rules for this, as the user described it:\n" + text + "\n\n" +
        (t ? "ATT&CK techniques to cover: " + t + "\n\n" : "") +
        "Put the rules in " + dir + "/ in this folder, one YAML file per rule, each with fixtures next to it: <rule>.match.jsonl (events, one JSON object per line, that must fire it) and <rule>.nomatch.jsonl (near misses that must not). " +
        "Then run `indra detect lint " + ctx.folder + "` and `indra detect test " + ctx.folder + "` and fix the rules until both pass. Do not deploy anything or change any SIEM.";
      close();
      ui.startAgent({ prompt: prompt, target: ctx.target, title: "Draft detection rules" });
    } },
      h("h3", { text: "Draft rules with an agent" }),
      h("p", { class: "small muted" }, "Starts an agent with the sh-detection-rules skill in ", h("code", { text: ctx.t ? ctx.t.path : "the target" }),
        ". It writes rules and fixtures into ", h("code", { text: where }), ", runs lint and the fixture tests, and deploys nothing. You see the exact prompt before it starts."),
      h("label", null, "What should the rules detect?", h("small", { text: "Behaviour, the systems and logs you have, what is normal there." }), what),
      h("div", { class: "fields" }, h("label", null, "ATT&CK techniques", tech), h("label", null, "Subfolder of " + where, sub)),
      err,
      h("div", { class: "row" }, h("button", { type: "submit", class: "primary" }, "Continue"), h("button", { type: "button", onclick: close }, "Cancel")));
    dlg.appendChild(form);
    dlg.addEventListener("cancel", function () { dlg.remove(); });
    document.body.appendChild(dlg);
    dlg.showModal();
    what.focus();
  }
  function draftButton(cls) {
    return ui.agentButton("Draft with an agent", function () {
      if (ctx.target === null) { ui.toast("Pick a target first.", true); return null; }
      draftDialog(); return null;
    }, cls || "det-agent");
  }

  // ---- the empty states ----------------------------------------------------------------

  function teach(box, d, title) {
    var blockedNew = ui.blocked("operator");
    box.appendChild(h("div", { class: "card det-teach" },
      h("h2", { text: title }),
      h("p", null, "Detection rules live as Sigma YAML files in ", h("code", { text: ctx.folder + "/" }), " of the target, each with two fixture files next to it: events that must fire the rule, and near misses that must not. indra checks them without a SIEM."),
      h("pre", { class: "view small det-tree", text: ctx.folder + "/\n  whoami/\n    whoami-by-web-server.yml            the rule\n    whoami-by-web-server.match.jsonl    events that must fire it\n    whoami-by-web-server.nomatch.jsonl  near misses that must not" }),
      h("div", { class: "row" },
        blockedNew ? h("span", { class: "row ui-why" }, h("button", { type: "button", class: "primary", disabled: true, title: blockedNew }, "New rule"), h("small", { class: "muted", text: blockedNew }))
          : h("a", { class: "btn primary", href: "#/detections/new", text: "New rule" }),
        draftButton()),
      h("p", { class: "small muted" }, "From a terminal: ", h("code", { text: "indra detect new " + ctx.folder + "/downloads --title \"Certutil download\" --technique T1105" }), ". Another folder? Change \"Rules folder\" above.")));
  }

  // ---- Rules -----------------------------------------------------------------------------

  function statBox(n, label, cls) {
    return h("div", { class: "stat" + (cls ? " det-" + cls : "") }, h("b", { text: String(n) }), h("span", { text: label }));
  }

  function renderRules(box) {
    var stop = progress(box, "Linting and testing the rules in " + ctx.folder + "/");
    load().then(function (d) {
      stop();
      if (!d.exists) return teach(box, d, "No " + ctx.folder + "/ folder in this target yet");
      if (!d.rules.length) return teach(box, d, ctx.folder + "/ has no rule files yet");
      var t = d.totals || {};
      box.appendChild(h("div", { class: "stats det-stats" },
        statBox(t.rules || d.rules.length, "rules"),
        statBox(t.pass || 0, "fixtures pass", t.pass ? "ok" : ""),
        statBox(t.fail || 0, "fixtures fail", t.fail ? "bad" : ""),
        statBox(t.no_fixtures || 0, "no fixtures", t.no_fixtures ? "warn" : ""),
        statBox(t.not_run || 0, "cannot run", t.not_run ? "bad" : ""),
        statBox(t.errors || 0, "lint errors", t.errors ? "bad" : ""),
        statBox(t.warnings || 0, "lint warnings", t.warnings ? "warn" : "")));
      if (t.rules_with_errors) {
        box.appendChild(h("div", { class: "note bad det-lintnote" },
          h("b", { text: t.rules_with_errors + (t.rules_with_errors === 1 ? " rule has" : " rules have") + " lint errors. " }),
          "A rule with an error may not load in your SIEM. Open one to see the messages, or show only those: ",
          h("button", { type: "button", class: "ghost small", onclick: function () { show.value = "errors"; apply(); } }, "Show rules with errors")));
      }
      if (d.cut) box.appendChild(h("div", { class: "note warn", text: "The folder holds more files than are listed here; only the first ones were checked." }));
      (d.skipped || []).forEach(function (s) { box.appendChild(h("div", { class: "note warn", text: s.path + ": " + s.why })); });
      var show = h("select", { "aria-label": "Show" },
        h("option", { value: "", text: "All rules" }), h("option", { value: "errors", text: "With lint errors" }),
        h("option", { value: "warnings", text: "With lint warnings" }), h("option", { value: "fail", text: "Fixtures failing or not run" }),
        h("option", { value: "none", text: "Without fixtures" }));
      var saved = ui.store("indra.detections.show") || "";
      show.value = saved;
      function rows() {
        var v = show.value;
        return d.rules.filter(function (r) {
          if (v === "errors") return r.errors > 0;
          if (v === "warnings") return r.warnings > 0;
          if (v === "fail") return r.test.status === "fail" || r.test.status === "error";
          if (v === "none") return r.test.status === "no fixtures";
          return true;
        });
      }
      function apply() { ui.store("indra.detections.show", show.value); tbl.update(rows()); }
      show.addEventListener("change", apply);
      var cols = [
        { key: "title", label: "Rule", value: function (r) { return (r.title || "") + " " + r.path; }, render: function (r) {
          return h("div", { class: "det-rulecell" }, h("a", { href: ruleHref(r.path), text: r.title || "(no title)" }),
            r.kind === "correlation" ? h("span", { class: "pill det-kind", text: "correlation" }) : null,
            h("div", { class: "mono muted det-path", text: r.path }));
        } },
        { key: "level", label: "Level", value: function (r) { return LEVEL_RANK[r.level] || 0; }, render: function (r) { return levelPill(r.level); } },
        { key: "status", label: "Status", value: function (r) { return r.status || ""; }, render: function (r) { return h("span", { class: r.status === "experimental" ? "muted" : "", text: r.status || "none" }); } },
        { key: "techniques", label: "Techniques", value: function (r) { return (r.techniques || []).join(" "); }, render: function (r) { return techChips(r.techniques); } },
        { key: "logsource", label: "Log source", value: function (r) { return r.logsource || ""; }, render: function (r) { return lsCell(r.logsource); } },
        { key: "fixtures", label: "Fixtures", num: true, value: function (r) { return r.test.match_lines + r.test.nomatch_lines; }, render: function (r) {
          if (!r.fixtures.match && !r.fixtures.nomatch) return h("span", { class: "muted small", text: "none" });
          if (!r.test.match_lines && !r.test.nomatch_lines) return h("span", { class: "pill warn", title: "The fixture files hold no events yet", text: "empty" });
          return h("span", { class: "small det-nowrap", title: r.test.match_lines + " event(s) that must fire the rule, " + r.test.nomatch_lines + " near miss(es) that must not", text: r.test.match_lines + " fire, " + r.test.nomatch_lines + " miss" });
        } },
        { key: "lint", label: "Lint", value: function (r) { return r.errors * 1000 + r.warnings; }, render: lintCell },
        { key: "test", label: "Fixture result", value: function (r) { return r.test.status; }, render: function (r) {
          return h("span", { class: "chips" }, testPill(r.test), r.test.failures ? h("span", { class: "small bad-text", text: r.test.failures + " failed" }) : null);
        } }
      ];
      var tbl = ui.table(cols, rows(), { filter: "Filter by title, path, technique, log source", sort: "title", label: "Detection rules",
        empty: "No rule matches this choice.", onRow: function (r) { location.hash = ruleHref(r.path); },
        rowClass: function (r) { return r.errors ? "det-err" : ""; } });
      var bar = tbl.querySelector(".ui-table-bar");
      if (bar) bar.insertBefore(show, bar.firstChild.nextSibling);
      tbl.classList.add("det-rules");
      box.appendChild(tbl);
    }, function (e) { stop(); failNote(box, e); });
  }

  // ---- one rule ------------------------------------------------------------------------

  function card(title, kids, cls) {
    return h("section", { class: "card det-card" + (cls ? " " + cls : "") }, h("h3", { text: title }), kids);
  }

  function renderRule(box, path) {
    box.appendChild(h("div", { class: "row det-back" }, h("a", { href: "#/detections/rules", text: "< All rules" }), h("span", { class: "mono muted small", text: path })));
    var holder = h("div");
    box.appendChild(holder);
    var stop = progress(holder, "Reading the rule, its fixtures and conversions");
    Promise.all([ui.api("/api/detect/rule" + qs({ path: path, map: curMap() || null })), load().catch(function () { return null; })]).then(function (res) {
      stop();
      drawRule(holder, res[0], res[1]);
    }, function (e) { stop(); failNote(holder, e); });
  }

  function drawRule(box, r, all) {
    var s = r.summary || {};
    box.appendChild(h("div", { class: "det-rulehead" },
      h("h2", { text: s.title || "(no title)" }),
      h("div", { class: "row" }, levelPill(s.level), h("span", { class: "pill", text: s.status || "no status" }),
        s.kind === "correlation" ? h("span", { class: "pill det-kind", text: "correlation" }) : null,
        s.kind === "not a rule" ? h("span", { class: "pill bad", text: "not a rule" }) : null,
        techChips(s.techniques), s.logsource ? h("span", { class: "mono small muted", text: s.logsource }) : null),
      s.description ? h("p", { class: "det-desc", text: s.description }) : null));

    // Lint and fixtures, side by side.
    var lint = r.problems.length ? h("ul", { class: "det-problems" }, r.problems.map(function (p) {
      return h("li", null, h("span", { class: "pill " + (p.severity === "error" ? "bad" : "warn"), text: p.severity }), h("span", { text: p.message }));
    })) : h("p", { class: "det-clean" }, h("span", { class: "pill ok", text: "clean" }), " No lint errors or warnings.");
    var fx = h("div");
    if (!r.tests.length) fx.appendChild(h("p", { class: "muted", text: "No fixture result." }));
    r.tests.forEach(function (t) {
      fx.appendChild(h("div", { class: "row" }, testPill(t), r.tests.length > 1 ? h("b", { class: "small", text: t.title }) : null,
        t.status !== "error" ? h("span", { class: "small muted", text: (t.match_lines || 0) + " match line(s), " + (t.nomatch_lines || 0) + " near-miss line(s)" }) : null));
      if (t.error) fx.appendChild(h("div", { class: "note bad", text: t.error }));
      if (t.failures && t.failures.length) {
        fx.appendChild(h("ul", { class: "det-fails" }, t.failures.map(function (f) {
          return h("li", null, h("div", { class: "bad-text small", text: f.message }), f.event ? h("pre", { class: "view small det-event", text: f.event }) : null);
        })));
      }
    });
    var fxFiles = h("div", { class: "det-fxfiles" });
    ["match", "nomatch"].forEach(function (k) {
      var f = r.fixtures[k];
      if (!f) { fxFiles.appendChild(h("p", { class: "small muted", text: "No ." + k + ".jsonl next to the rule." })); return; }
      fxFiles.appendChild(h("details", null, h("summary", null, h("span", { class: "mono small", text: f.path.split("/").pop() }), h("span", { class: "muted small", text: " " + f.text.split("\n").filter(function (l) { return l.trim() && l.trim().charAt(0) !== "#"; }).length + " event(s)" + (f.cut ? ", cut" : "") })),
        h("pre", { class: "view small", text: f.text })));
    });
    fx.appendChild(fxFiles);
    box.appendChild(h("div", { class: "det-detail" },
      h("div", { class: "det-side" }, card("Rule file", ui.codeView(r.text, { lang: "yaml" }), "det-yaml")),
      h("div", { class: "det-main" }, card("Lint", lint), card("Fixtures", fx), convCard(r, all), backtestCard(r.path, s))));
  }

  function convCard(r, all) {
    var body = h("div");
    var which = ui.store("indra.detections.conv") || "lucene";
    var seg = h("div", { class: "det-seg", role: "group", "aria-label": "Query language" });
    function draw() {
      body.textContent = "";
      Array.prototype.forEach.call(seg.children, function (b) { b.setAttribute("aria-pressed", b.dataset.k === which ? "true" : "false"); });
      var c = r.conversions[which] || {};
      body.appendChild(h("p", { class: "small det-untested" }, h("span", { class: "pill warn", text: "untested" }), " A conversion, not a tested query: check it against real data before you use it."));
      if (c.error) { body.appendChild(h("div", { class: "note bad", text: "Cannot convert: " + c.error })); return; }
      if (c.correlation) {
        body.appendChild(h("p", { class: "small", text: c.note }));
        (c.base || []).forEach(function (b) {
          body.appendChild(h("div", { class: "det-query" }, h("div", { class: "row" }, h("b", { class: "small", text: "Base rule " + b.rule }), b.path ? h("span", { class: "mono muted small", text: b.path }) : null, b.query ? copyBtn(b.query) : null),
            b.query ? h("pre", { class: "view small mono", text: b.query }) : h("div", { class: "note bad", text: b.error })));
        });
        return;
      }
      body.appendChild(h("div", { class: "det-query" }, h("pre", { class: "view small mono", text: c.query }), h("div", { class: "row det-copyrow" }, copyBtn(c.query, "Copy query"))));
      if (c.notes && c.notes.length) body.appendChild(h("ul", { class: "small det-notes" }, c.notes.map(function (n) { return h("li", { text: n }); })));
    }
    [["lucene", "Lucene"], ["splunk", "Splunk SPL"]].forEach(function (x) {
      seg.appendChild(h("button", { type: "button", "data-k": x[0], onclick: function () { which = x[0]; ui.store("indra.detections.conv", which); draw(); } }, x[1]));
    });
    var maps = all ? all.maps : [];
    var top = h("div", { class: "row det-convbar" }, seg, mapSelect(maps, function () {
      body.textContent = "";
      var stop = progress(body, "Converting with the field map");
      ui.api("/api/detect/rule" + qs({ path: r.path, map: curMap() || null })).then(function (n) { stop(); r.conversions = n.conversions; draw(); }, function (e) { stop(); failNote(body, e); });
    }));
    draw();
    return card("Conversions", [top, body]);
  }

  function dayList(from, to, perDay) {
    var days = [], d = new Date(from * 1000), end = new Date(to * 1000);
    d = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate()));
    while (d <= end && days.length < 400) { days.push(d.toISOString().slice(0, 10)); d = new Date(d.getTime() + 86400000); }
    if (perDay["no time"]) days.push("no time");
    return days;
  }

  function backtestCard(path, s) {
    var why = ui.blocked("operator");
    var out = h("div", { class: "det-btout" });
    var src = null;
    var since = h("select", { "aria-label": "Window" }, [["24h", "Last 24 hours"], ["7d", "Last 7 days"], ["30d", "Last 30 days"], ["90d", "Last 90 days"]].map(function (x) { return h("option", { value: x[0], text: x[1] }); }));
    since.value = ui.store("indra.detections.since") || "7d";
    since.addEventListener("change", function () { ui.store("indra.detections.since", since.value); });
    var go = h("button", { type: "button", class: "primary", disabled: true, title: why || null, onclick: run }, "Run backtest");
    var nosrc = h("div", { hidden: true });
    var picker = ui.sourcePicker(function (name) {
      src = name;
      go.disabled = !!why || !name;
      nosrc.hidden = !!name;
      nosrc.textContent = "";
      // The picker already says that there is none and who adds one; an
      // admin also gets the way there.
      if (!name && ui.S.ov && ui.S.ov.is_admin) nosrc.appendChild(h("p", { class: "small" }, h("a", { href: "#/settings/tools", text: "Add a data source in Settings > MCP & tools" }), " (read-only: Elasticsearch, OpenSearch, Wazuh, Splunk or log files)."));
      go.title = why || (name ? "" : "Pick a data source first");
    }, { page: "detections" });
    function run() {
      out.textContent = "";
      go.disabled = true;
      var stop = progress(out, "Searching " + src + " read-only");
      ui.api("/api/detect/backtest" + qs(), { method: "POST", body: { path: path, source: src, since: since.value, map: curMap() || null } })
        .then(function (r) { stop(); go.disabled = false; drawBacktest(out, r); }, function (e) { stop(); go.disabled = false; failNote(out, e); });
    }
    return card("Backtest", [
      h("p", { class: "small muted", text: "What this rule would have matched on a data source, searched read-only: hits per day, top hosts and the newest events. The answer is log data, so it needs the operator role." + (s.kind === "correlation" ? " A correlation is evaluated on a log-files source; on a search source its base rules are counted." : "") }),
      h("div", { class: "row det-btbar" }, picker, h("label", { class: "det-inline" }, h("span", { text: "Window" }), since), go),
      why ? h("p", { class: "small muted", text: why }) : null,
      nosrc, out], "det-backtest");
  }

  function drawBacktest(out, r) {
    if (r.kind === "splunk") {
      out.appendChild(h("div", { class: "note warn", text: "Splunk is not searched by indra with these queries (it sends Splunk only quoted terms, by design). Run this SPL in Splunk yourself; it is an untested conversion." }));
      (r.splunk || []).forEach(function (x) {
        out.appendChild(h("div", { class: "det-query" }, h("div", { class: "row" }, h("span", { class: "mono small", text: x.path }), x.query ? copyBtn(x.query) : null),
          x.query ? h("pre", { class: "view small mono", text: x.query }) : h("div", { class: "note bad", text: x.error })));
      });
      return;
    }
    out.appendChild(h("p", { class: "small muted", text: r.source + " (" + r.kind + "), " + new Date(r.from * 1000).toLocaleString() + " to " + new Date(r.to * 1000).toLocaleString() + ", in " + (r.ms / 1000).toFixed(1) + " s" + (r.skipped_lines ? "; " + r.skipped_lines + " line(s) skipped: not JSON objects" : "") }));
    (r.rules || []).forEach(function (x) {
      var sec = h("div", { class: "det-bt" });
      out.appendChild(sec);
      if ((r.rules || []).length > 1) sec.appendChild(h("h4", { text: x.title || x.path }));
      if (x.error) { sec.appendChild(h("div", { class: "note bad", text: x.error })); return; }
      sec.appendChild(h("div", { class: "row" }, h("span", { class: "pill det-hitpill", text: x.hits + (x.limit_reached ? " or more" : "") + (x.hits === 1 ? " hit" : " hits") }),
        x.limit_reached ? h("span", { class: "small muted", text: "The limit was reached; the breakdown is of those." }) : null));
      if (!x.hits) { sec.appendChild(h("p", { class: "small muted", text: "Nothing matched in this window. Quiet can be right; check the fixtures fire and the field names match your data (a field map may help)." })); return; }
      var days = dayList(r.from, r.to, x.per_day || {});
      var vals = days.map(function (d) { return (x.per_day || {})[d] || 0; });
      sec.appendChild(dayChart(days, vals));
      var grid = h("div", { class: "det-two" });
      sec.appendChild(grid);
      grid.appendChild(h("div", null, h("h4", { text: "Top hosts" }), x.top_hosts && x.top_hosts.length ? ui.table([{ key: "host", label: "Host" }, { key: "hits", label: "Hits", num: true }], x.top_hosts, { sort: "hits", desc: true, label: "Top hosts" }) : h("p", { class: "small muted", text: "The events name no host." })));
      grid.appendChild(h("div", null, h("h4", { text: "Newest events" }), h("ul", { class: "det-newest" }, (x.newest || []).map(function (e) {
        return h("li", null, h("span", { class: "mono small muted", text: e.time || "(no time)" }), h("span", { class: "small", text: e.host || "-" }), h("span", { class: "mono small det-what", text: e.what }));
      }))));
    });
    (r.correlations || []).forEach(function (c) {
      var sec = h("div", { class: "det-bt" }, h("h4", { text: "Correlation: " + (c.title || c.path) }));
      out.appendChild(sec);
      if (c.error) { sec.appendChild(h("div", { class: "note bad", text: c.error })); return; }
      if (c.note) { sec.appendChild(h("p", { class: "small muted", text: c.note })); return; }
      sec.appendChild(corrLine(c));
    });
  }

  // Hits per day: a bar per day (zero days drawn flat), the first and last
  // day under it, the busiest day in words, every day in the label.
  function dayChart(days, vals) {
    var max = Math.max.apply(null, vals.concat([1]));
    var peak = vals.indexOf(Math.max.apply(null, vals));
    var bars = h("div", { class: "det-days", role: "img", "aria-label": "Hits per day (UTC): " + days.map(function (d, i) { return d + " " + vals[i]; }).join(", ") },
      days.map(function (d, i) {
        var b = h("i", { class: vals[i] ? (i === peak ? "peak" : null) : "zero", title: d + ": " + vals[i] + (vals[i] === 1 ? " hit" : " hits") });
        if (vals[i]) b.style.height = Math.max(6, Math.round(100 * vals[i] / max)) + "%";
        return b;
      }));
    return h("div", { class: "det-perday" },
      h("div", { class: "row det-perday-head" }, h("span", { class: "small muted", text: "Hits per day (UTC)" }),
        h("span", { class: "small", text: "busiest: " + days[peak] + ", " + vals[peak] + (vals[peak] === 1 ? " hit" : " hits") + "; " + vals.filter(Boolean).length + " of " + days.length + " days with hits" })),
      bars,
      h("div", { class: "det-axis small muted" }, h("span", { text: days[0] }), h("span", { text: days[days.length - 1] })));
  }

  function corrLine(c, noPill) {
    var f = c.first;
    var group = f ? Object.keys(f.group || {}).map(function (k) { return k + "=" + f.group[k]; }).join(", ") : "";
    return h("div", null,
      h("div", { class: "row" }, noPill ? null : h("span", { class: "pill " + (c.firings ? "warn" : "ok"), text: c.firings + (c.firings === 1 ? " firing" : " firings") }),
        h("span", { class: "small muted", text: (c.type || "") + ", over " + (c.events_matched || 0) + " matching event(s)" })),
      f ? h("p", { class: "small" }, "First: ", h("span", { class: "mono", text: group || "(one group)" }), ", " + f.count + " from " + f.start + " to " + f.end) : null,
      c.skipped_no_time ? h("p", { class: "small muted", text: c.skipped_no_time + " matching event(s) without a time were left out." }) : null,
      c.skipped_no_group_field ? h("p", { class: "small muted", text: c.skipped_no_group_field + " matching event(s) without a group-by field were left out." }) : null);
  }

  // ---- Coverage --------------------------------------------------------------------------

  function renderCoverage(box) {
    var want = h("input", { type: "text", placeholder: "T1059.001, T1110, T1021.002", "aria-label": "Wanted techniques" });
    want.value = ui.store("indra.detections.want") || "";
    var eng = h("select", { "aria-label": "Engagement", hidden: true });
    var engLabel = h("label", { class: "det-inline", hidden: true }, h("span", { text: "Compare with" }), eng);
    var dl = h("button", { type: "button", disabled: true }, "Download Navigator layer");
    var out = h("div");
    var layer = null, first = true;
    function run() {
      ui.store("indra.detections.want", want.value);
      out.textContent = "";
      dl.disabled = true;
      var stop = progress(out, "Reading the rules' ATT&CK tags");
      ui.api("/api/detect/coverage" + qs({ want: want.value.trim() || null, engagement: eng.value || null })).then(function (r) {
        stop();
        layer = r.layer;
        dl.disabled = !r.exists;
        if (first) {
          first = false;
          if ((r.engagements || []).length) {
            eng.appendChild(h("option", { value: "", text: "No engagement" }));
            if (r.engagements.length > 1) eng.appendChild(h("option", { value: "all", text: "All engagements" }));
            r.engagements.forEach(function (e) { eng.appendChild(h("option", { value: e.id, text: e.name })); });
            eng.hidden = false; engLabel.hidden = false;
          }
        }
        drawCoverage(out, r);
      }, function (e) { stop(); failNote(out, e); });
    }
    eng.addEventListener("change", run);
    dl.addEventListener("click", function () { if (layer) ui.jsonFile("navigator-layer-" + ctx.folder.replace(/[^A-Za-z0-9_-]+/g, "-") + ".json", layer); });
    box.appendChild(h("form", { class: "row det-covbar", "data-nodirty": "", onsubmit: function (e) { e.preventDefault(); run(); } },
      h("label", { class: "det-inline det-want" }, h("span", { text: "Wanted techniques" }), want),
      h("button", { type: "submit" }, "Check"), engLabel, dl));
    box.appendChild(out);
    run();
  }

  function drawCoverage(out, r) {
    if (!r.exists) return teach(out, r, "No " + ctx.folder + "/ folder in this target yet");
    var rep = r.report;
    if (!rep.rules) return teach(out, r, ctx.folder + "/ has no rule files yet");
    var byTactic = {};
    rep.tactics.forEach(function (t) { byTactic[t.tactic] = t.techniques; });
    var expOnly = 0, seenTech = {};
    rep.tactics.forEach(function (t) { t.techniques.forEach(function (x) { if (!seenTech[x.technique]) { seenTech[x.technique] = 1; if (x.experimental_only) expOnly++; } }); });
    var withRules = TACTICS.filter(function (t) { return byTactic[t]; }).length;
    out.appendChild(h("div", { class: "stats det-stats" },
      statBox(rep.rules, "rules"), statBox(rep.techniques, "techniques covered"),
      statBox(withRules + " of 14", "tactics with a rule"), statBox(expOnly, "experimental only", expOnly ? "warn" : ""),
      statBox((rep.rules_without_technique || []).length, "rules without a technique", (rep.rules_without_technique || []).length ? "warn" : "")));

    // Wanted techniques.
    if ((rep.wanted || []).length) {
      var W = { covered: ["ok", "covered"], "parent only": ["warn", "parent only"], missing: ["bad", "missing"] };
      var counts = { covered: 0, "parent only": 0, missing: 0 };
      rep.wanted.forEach(function (w) { counts[w.status] = (counts[w.status] || 0) + 1; });
      out.appendChild(h("section", { class: "card det-card" }, h("h3", { text: "Wanted techniques" }),
        h("p", { class: "small muted", text: counts.covered + " covered, " + counts["parent only"] + " covered by a rule for the parent technique only, " + counts.missing + " missing." }),
        h("ul", { class: "det-wanted" }, rep.wanted.map(function (w) {
          var x = W[w.status] || ["", w.status];
          return h("li", null, h("span", { class: "mono", text: w.technique }), h("span", { class: "pill " + x[0], text: x[1] }),
            w.status === "parent only" ? h("span", { class: "small muted", text: "a rule covers " + w.technique.split(".")[0] }) : null);
        }))));
    }

    // The matrix: a column per tactic, in ATT&CK order.
    var cols = TACTICS.slice();
    if (byTactic["no tactic tag"]) cols.push("no tactic tag");
    var max = 1;
    rep.tactics.forEach(function (t) { t.techniques.forEach(function (x) { if (x.rules > max) max = x.rules; }); });
    var matrix = h("div", { class: "det-matrix", role: "table", "aria-label": "ATT&CK coverage by tactic" },
      cols.map(function (t) {
        var techs = byTactic[t] || [];
        return h("div", { class: "det-col" + (techs.length ? "" : " det-gap"), role: "rowgroup" },
          h("div", { class: "det-colhead", role: "columnheader" }, h("b", { text: tacticName(t) }), h("span", { class: "small muted", text: techs.length ? techs.length + (techs.length === 1 ? " technique" : " techniques") : "no rule" })),
          techs.map(function (x) {
            var band = x.rules >= Math.max(3, max) ? 3 : x.rules >= 2 ? 2 : 1;
            return h("div", { class: "det-cell det-b" + band + (x.experimental_only ? " det-exp" : ""), role: "cell",
              title: x.technique + ": " + x.rules + " rule(s), highest level " + (x.highest_level || "none") + (x.experimental_only ? ", experimental only" : "") },
              h("b", { class: "mono", text: x.technique }),
              h("span", { class: "small", text: x.rules + (x.rules === 1 ? " rule" : " rules") + (x.highest_level ? ", " + x.highest_level : "") }),
              x.experimental_only ? h("span", { class: "det-exptag", text: "experimental only" }) : null);
          }));
      }));
    out.appendChild(h("section", { class: "card det-card" }, h("h3", { text: "Techniques by tactic" }),
      h("p", { class: "small muted", text: "Each box is a technique a rule is tagged with, with its number of rules and highest level. Darker means more rules; \"experimental only\" means no rule for it is past status experimental. A rule tagged with two tactics shows under both." }),
      h("div", { class: "det-matrixwrap" }, matrix)));

    // What an engagement's detection check saw without a rule.
    if (r.detections) {
      var d = r.detections;
      out.appendChild(h("section", { class: "card det-card" }, h("h3", { text: "Seen by the SIEM in the engagement" }),
        h("p", { class: "small", text: d.steps + " step(s), " + d.detected + " detected, " + d.missed + " missed. The alerts named " + (d.techniques_seen || []).length + " ATT&CK technique(s)." }),
        (d.techniques_seen || []).length ? h("div", null,
          h("p", { class: "small" }, h("b", { text: "Without a rule here: " }), (d.seen_without_rule || []).length ? ui.pills(d.seen_without_rule.map(function (t) { return { text: t, cls: "bad" }; })) : h("span", { class: "muted", text: "none, every one has a rule" })),
          (d.seen_parent_only || []).length ? h("p", { class: "small" }, h("b", { text: "Parent technique only: " }), ui.pills(d.seen_parent_only.map(function (t) { return { text: t, cls: "warn" }; }))) : null)
          : h("p", { class: "small muted", text: "The alerts named no ATT&CK technique ids, so there is nothing to compare with the rules." })));
    } else if (r.engagements_hidden) {
      out.appendChild(h("p", { class: "small muted", text: "Comparing with an engagement's detection check needs the operator role." }));
    }

    var side = h("div", { class: "det-two" },
      h("section", { class: "card det-card" }, h("h3", { text: "Rules by level" }), orderedBars(rep.by_level || {}, ["critical", "high", "medium", "low", "informational"])),
      h("section", { class: "card det-card" }, h("h3", { text: "Rules by status" }), orderedBars(rep.by_status || {}, ["stable", "test", "experimental", "deprecated", "unsupported"])));
    out.appendChild(side);
    if ((rep.rules_without_technique || []).length) {
      out.appendChild(h("section", { class: "card det-card" }, h("h3", { text: "Rules without a technique tag" }),
        h("p", { class: "small muted", text: "Add a tag like attack.t1059.001 so they count here and in the Navigator layer." }),
        h("ul", { class: "det-plain" }, rep.rules_without_technique.map(function (x) {
          var p = x.path.replace(/ \(.*\)$/, "");
          return h("li", null, h("a", { href: ruleHref(p), text: x.title || p }), h("span", { class: "mono muted small", text: " " + x.path }));
        }))));
    }
    (r.skipped || []).forEach(function (s) { out.appendChild(h("div", { class: "note warn", text: s.path + ": " + s.why })); });
  }

  // ui.bars in a fixed order (known keys first, the rest after).
  function orderedBars(obj, order) {
    var keys = order.filter(function (k) { return obj[k]; }).concat(Object.keys(obj).filter(function (k) { return order.indexOf(k) < 0; }).sort());
    var max = Math.max.apply(null, keys.map(function (k) { return obj[k]; }).concat([1]));
    if (!keys.length) return h("p", { class: "muted", text: "none" });
    return h("div", { class: "bars" }, keys.map(function (k) {
      var fill = h("div", { class: "fill" }); fill.style.width = (100 * obj[k] / max) + "%";
      return h("div", { class: "bar" }, h("span", { text: k }), h("div", { class: "track" }, fill), h("b", { text: String(obj[k]) }));
    }));
  }

  // ---- Noise -----------------------------------------------------------------------------

  function renderNoise(box) {
    var stopL = progress(box, "Listing the samples in " + ctx.folder + "/");
    load().then(function (d) {
      stopL();
      if (!d.exists) return teach(box, d, "No " + ctx.folder + "/ folder in this target yet");
      drawNoise(box, d);
    }, function (e) { stopL(); failNote(box, e); });
  }

  function drawNoise(box, d) {
    var whyPaste = ui.blocked("operator");
    var mode = ui.store("indra.detections.noise") || (whyPaste ? "file" : "paste");
    var ta = h("textarea", { class: "det-paste", rows: "8", spellcheck: "false", placeholder: "{\"@timestamp\":\"2026-12-01T10:00:00Z\",\"message\":\"Failed password for root from 10.0.0.1\"}\n{\"@timestamp\":\"2026-12-01T10:01:00Z\",\"message\":\"Accepted password for ada\"}", "aria-label": "Events" });
    var samples = (d.samples || []).slice().sort(function (a, b) { return (a.fixture - b.fixture) || a.path.localeCompare(b.path); });
    var pick = h("select", { "aria-label": "Sample file" }, samples.map(function (s) {
      return h("option", { value: s.path, text: s.path.slice(ctx.folder.length + 1) + (s.fixture ? " (fixture)" : "") + ", " + ui.bytes(s.size) });
    }));
    var out = h("div");
    var tabs = h("div", { class: "det-seg", role: "group", "aria-label": "Events from" });
    var pastePane = h("div", { class: "det-pane" },
      h("p", { class: "small muted", text: "Paste events from your SIEM or a log file: JSON lines or one JSON array, up to 4 MB. They are checked here and not stored." }),
      ta,
      h("div", { class: "row" }, h("button", { type: "button", class: "ghost small", onclick: function () {
        ui.pickFiles({ accept: ".jsonl,.json,.ndjson,.log,.txt" }).then(function (fs) { if (fs && fs.length) { ta.value = fs[0].text; ui.toast("Loaded " + fs[0].name + " (not uploaded until you run it)"); } });
      } }, "Load a file from this computer"), whyPaste ? h("small", { class: "muted", text: whyPaste + " Pasted events are log data." }) : null));
    var filePane = h("div", { class: "det-pane" },
      samples.length ? h("p", { class: "small muted", text: "A .jsonl file in " + ctx.folder + "/: a log sample kept with the rules, or a fixture." }) : null,
      samples.length ? pick : h("p", { class: "small muted" }, "There is no .jsonl file in ", h("code", { text: ctx.folder + "/" }), ". Save a log sample there (one JSON object per line) to run every rule over it, or paste events instead."));
    var go = h("button", { type: "button", class: "primary" }, "Run every rule");
    function setMode(m) {
      mode = m; ui.store("indra.detections.noise", m);
      Array.prototype.forEach.call(tabs.children, function (b) { b.setAttribute("aria-pressed", b.dataset.k === m ? "true" : "false"); });
      pastePane.hidden = m !== "paste"; filePane.hidden = m !== "file";
      var why = m === "paste" ? whyPaste : (samples.length ? "" : "No sample file to run.");
      go.disabled = !!why; go.title = why || "";
    }
    [["paste", "Paste events"], ["file", "A sample in the folder"]].forEach(function (x) {
      tabs.appendChild(h("button", { type: "button", "data-k": x[0], onclick: function () { setMode(x[0]); } }, x[1]));
    });
    go.addEventListener("click", function () {
      out.textContent = "";
      var p;
      if (mode === "paste") {
        if (!ta.value.trim()) { ui.toast("Paste some events first.", true); return; }
        p = ui.api("/api/detect/noise" + qs(), { method: "POST", body: { text: ta.value, map: curMap() || null } });
      } else {
        p = ui.api("/api/detect/noise" + qs({ path: pick.value, map: curMap() || null }));
      }
      go.disabled = true;
      var stop = progress(out, "Running " + d.rules.length + " rule(s) over the events");
      p.then(function (r) { stop(); go.disabled = false; drawNoiseResult(out, r); }, function (e) { stop(); go.disabled = false; failNote(out, e); });
    });
    box.appendChild(h("section", { class: "card det-card det-noise" }, h("h3", { text: "Events to run the rules over" }),
      h("div", { class: "row det-convbar" }, tabs, mapSelect(d.maps, function () {})), pastePane, filePane, h("div", { class: "row" }, go)));
    box.appendChild(out);
    setMode(mode === "file" || mode === "paste" ? mode : "paste");
  }

  function drawNoiseResult(out, r) {
    var firing = (r.rules || []).filter(function (x) { return x.hits; }).length;
    out.appendChild(h("div", { class: "stats det-stats" }, statBox(r.events, "events"), statBox(firing + " of " + (r.rules || []).length, "rules fire"),
      statBox((r.correlations || []).filter(function (c) { return c.firings; }).length + " of " + (r.correlations || []).length, "correlations fire"),
      r.skipped_lines ? statBox(r.skipped_lines, "lines skipped", "warn") : null));
    if (!r.events) out.appendChild(h("div", { class: "note warn", text: "No events were read: give one JSON object per line, or one JSON array of objects." }));
    var max = Math.max.apply(null, (r.rules || []).map(function (x) { return x.share_percent || 0; }).concat([0.0001]));
    out.appendChild(h("h2", { text: "Rules" }));
    out.appendChild(ui.table([
      { key: "title", label: "Rule", value: function (x) { return (x.title || "") + " " + x.path; }, render: function (x) {
        return h("div", { class: "det-rulecell" }, h("a", { href: ruleHref(x.path), text: x.title || x.path }), h("div", { class: "mono muted det-path", text: x.path }));
      } },
      { key: "hits", label: "Hits", num: true, value: function (x) { return x.error ? -1 : x.hits; }, render: function (x) {
        if (x.error) return h("span", { class: "pill bad", title: x.error, text: "cannot run" });
        return h("span", { class: "chips det-hits" }, h("b", { text: String(x.hits) }), x.share_percent >= 5 && x.hits >= 5 ? h("span", { class: "pill warn", text: "noisy" }) : null);
      } },
      { key: "share", label: "Share of events", num: true, value: function (x) { return x.share_percent || 0; }, render: function (x) {
        if (x.error) return h("span", { class: "muted small", text: "-" });
        var fill = h("i"); fill.style.width = Math.max(x.hits ? 2 : 0, Math.round(100 * (x.share_percent || 0) / max)) + "%";
        return h("div", { class: "det-share" }, h("span", { class: "det-track" }, fill), h("span", { class: "small", text: (x.share_percent || 0) + "%" }));
      } },
      { key: "first", label: "First match", sort: false, render: function (x) {
        if (x.error) return h("span", { class: "small bad-text", text: x.error });
        if (!x.first) return h("span", { class: "muted small", text: "-" });
        return h("details", { class: "det-first" }, h("summary", { class: "small", text: "show" }), h("pre", { class: "view small mono", text: x.first }));
      } }
    ], r.rules || [], { sort: "hits", desc: true, filter: "Filter rules", label: "Hits per rule", empty: "No rules ran." }));
    if ((r.correlations || []).length) {
      out.appendChild(h("h2", { text: "Correlations" }));
      out.appendChild(ui.table([
        { key: "title", label: "Correlation", value: function (c) { return (c.title || "") + " " + c.path; }, render: function (c) {
          return h("div", { class: "det-rulecell" }, h("a", { href: ruleHref(c.path), text: c.title || c.path }), h("div", { class: "mono muted det-path", text: c.path }));
        } },
        { key: "firings", label: "Firings", num: true, value: function (c) { return c.error ? -1 : c.firings; }, render: function (c) {
          return c.error ? h("span", { class: "pill bad", text: "cannot run" }) : h("b", { text: String(c.firings) });
        } },
        { key: "detail", label: "Detail", sort: false, render: function (c) { return c.error ? h("span", { class: "small bad-text", text: c.error }) : corrLine(c, true); } }
      ], r.correlations, { sort: "firings", desc: true, label: "Correlations" }));
    }
  }

  // ---- New rule --------------------------------------------------------------------------

  function slug(t) {
    var out = "";
    String(t).split("").forEach(function (c) {
      if (/[A-Za-z0-9]/.test(c)) out += c.toLowerCase();
      else if (out && out.charAt(out.length - 1) !== "-") out += "-";
    });
    return out.slice(0, 80).replace(/-+$/, "");
  }

  function renderNew(box) {
    var why = ui.blocked("operator");
    var f = {
      title: h("input", { type: "text", required: true, maxlength: "200", placeholder: "Certutil download" }),
      sub: h("input", { type: "text", placeholder: "downloads" }),
      level: h("select", null, ["informational", "low", "medium", "high", "critical"].map(function (l) { return h("option", { value: l, text: l }); })),
      tech: h("input", { type: "text", placeholder: "T1105, T1059.001" }),
      category: h("input", { type: "text", list: "det-cat", placeholder: "process_creation" }),
      product: h("input", { type: "text", list: "det-prod", placeholder: "windows" }),
      service: h("input", { type: "text", list: "det-svc", placeholder: "(optional)" })
    };
    f.level.value = "medium";
    f.category.value = "process_creation"; f.product.value = "windows";
    var preview = h("p", { class: "small det-preview" });
    var err = h("div", { class: "note bad", role: "alert", hidden: true });
    function where() {
      var s = f.sub.value.trim().replace(/\\/g, "/").replace(/^\/+|\/+$/g, "");
      var n = slug(f.title.value);
      return { dir: ctx.folder + (s ? "/" + s : ""), file: n ? n + ".yml" : "" };
    }
    function upd() {
      var w = where();
      preview.textContent = "";
      if (!w.file) { preview.appendChild(h("span", { class: "muted", text: "The file name is made from the title." })); return; }
      preview.appendChild(h("span", { text: "Writes " }));
      preview.appendChild(h("code", { text: w.dir + "/" + w.file }));
      preview.appendChild(h("span", { text: " and its fixtures " }));
      preview.appendChild(h("code", { text: w.file.replace(/\.yml$/, ".match.jsonl") }));
      preview.appendChild(h("span", { text: " and " }));
      preview.appendChild(h("code", { text: w.file.replace(/\.yml$/, ".nomatch.jsonl") }));
      preview.appendChild(h("span", { text: ". Nothing is overwritten." }));
    }
    f.title.addEventListener("input", upd); f.sub.addEventListener("input", upd);
    var go = h("button", { type: "submit", class: "primary", disabled: !!why, title: why || null }, "Create the rule");
    var form = h("form", { class: "form det-new", onsubmit: function (e) {
      e.preventDefault();
      if (why) return;
      err.hidden = true;
      var ls = [["category", f.category], ["product", f.product], ["service", f.service]].filter(function (x) { return x[1].value.trim(); })
        .map(function (x) { return x[0] + "=" + x[1].value.trim(); }).join(",");
      if (!ls) { err.textContent = "Give at least one of category, product or service for the log source."; err.hidden = false; return; }
      var subIn = f.sub.value.trim().replace(/\\/g, "/");
      if (/^\/|:|(^|\/)\./.test(subIn)) { err.textContent = "The subfolder is a plain folder name inside " + ctx.folder + "/ (no absolute path, no .., no hidden folder)."; err.hidden = false; return; }
      var w = where(), have = cache.key === key() && cache.data;
      if (!w.file) { err.textContent = "The title needs letters or digits to make a file name from."; err.hidden = false; return; }
      var stem = w.dir + "/" + w.file.replace(/\.yml$/, "");
      if (have && (have.rules.some(function (x) { return x.path === stem + ".yml"; }) || have.samples.some(function (x) { return x.path === stem + ".match.jsonl" || x.path === stem + ".nomatch.jsonl"; }))) {
        err.textContent = stem + ".yml or its fixtures already exist: pick another title or subfolder, or open the rule in Rules.";
        err.hidden = false; return;
      }
      go.disabled = true;
      ui.api("/api/detect/new" + qs(), { method: "POST", body: { title: f.title.value, sub: f.sub.value, level: f.level.value, logsource: ls,
        techniques: f.tech.value.split(/[\s,]+/).filter(Boolean) } }).then(function (r) {
        forget();
        ui.toast("Created " + r.rule + " and its two fixture files.");
        location.hash = ruleHref(r.rule);
      }, function (x) { go.disabled = false; err.textContent = x.message; err.hidden = false; });
    } },
      h("p", { class: "muted", text: "Starts a rule the way indra detect new does: a fresh id, status experimental, today's date, a placeholder detection to replace, and two empty fixture files." }),
      why ? h("div", { class: "note warn", text: why }) : null,
      h("div", { class: "fields" },
        h("label", { class: "wide" }, h("span", null, "Title ", h("span", { class: "req", text: "*" })), f.title),
        h("label", null, "Subfolder of " + ctx.folder + "/ (optional)", f.sub),
        h("label", null, "Level", f.level),
        h("label", { class: "wide" }, "ATT&CK techniques (comma separated)", f.tech)),
      h("fieldset", { class: "det-ls" }, h("legend", { text: "Log source" }),
        h("div", { class: "fields" }, h("label", null, "Category", f.category), h("label", null, "Product", f.product), h("label", null, "Service", f.service))),
      h("datalist", { id: "det-cat" }, ["process_creation", "network_connection", "file_event", "registry_set", "dns_query", "image_load", "ps_script", "webserver", "proxy", "firewall", "authentication"].map(function (x) { return h("option", { value: x }); })),
      h("datalist", { id: "det-prod" }, ["windows", "linux", "macos", "aws", "azure", "gcp", "m365", "okta", "github", "zeek"].map(function (x) { return h("option", { value: x }); })),
      h("datalist", { id: "det-svc" }, ["sshd", "sysmon", "security", "system", "auditd", "cloudtrail", "powershell", "sudo"].map(function (x) { return h("option", { value: x }); })),
      preview, err,
      h("div", { class: "row" }, go, h("span", { class: "small muted", text: "Then fill in the detection, add events to the fixtures, and come back to Rules to see lint and fixture results." })));
    upd();
    box.appendChild(h("section", { class: "card det-card det-newcard" }, form));
    box.appendChild(h("p", { class: "small muted det-or" }, "Rather describe it and let an agent write the rule and its fixtures? ", draftButton("small")));
  }

  // ---- the page --------------------------------------------------------------------------

  ui.page("detections", function (m, arg) {
    m.appendChild(ui.header("Detections", "Sigma rules as code: lint, fixtures, conversions, a backtest on your data, ATT&CK coverage, noise on real events, and new rules.", [draftButton("primary")]));
    var folder = h("input", { type: "text", "aria-label": "Rules folder", spellcheck: "false", value: ctx.folder });
    var bar = h("div", { class: "row det-bar" });
    var body = h("div", { class: "det-body" });
    m.appendChild(bar);
    m.appendChild(body);
    function draw() {
      body.textContent = "";
      if (ctx.target === null) { body.appendChild(ui.empty("Pick a target above: its rules folder is listed here.")); return; }
      body.appendChild(ui.tabs([
        { id: "rules", label: "Rules", render: function (b, rest) { if (rest) renderRule(b, rest); else renderRules(b); } },
        { id: "coverage", label: "Coverage", render: renderCoverage },
        { id: "noise", label: "Noise", render: renderNoise },
        { id: "new", label: "New rule", render: renderNew }
      ], { page: "detections", current: arg, label: "Detections" }));
    }
    function openFolder() {
      var v = folder.value.trim().replace(/\\/g, "/").replace(/\/+$/, "") || DEFAULT_FOLDER;
      if (/^\/|:|(^|\/)\./.test(v)) {
        ui.toast("The rules folder is a folder inside the target, like detections or security/sigma (no .., no hidden folder, no absolute path).", true);
        folder.value = ctx.folder;
        return;
      }
      folder.value = v;
      if (v === ctx.folder) return;
      ctx.folder = v;
      if (ctx.target !== null) ui.store(folderKey(ctx.target), v);
      draw();
    }
    folder.addEventListener("keydown", function (e) { if (e.key === "Enter") { e.preventDefault(); openFolder(); } });
    folder.addEventListener("change", openFolder);
    bar.appendChild(ui.targetPicker(function (i, t) {
      ctx.target = i; ctx.t = t;
      ctx.folder = (i !== null && ui.store(folderKey(i))) || DEFAULT_FOLDER;
      folder.value = ctx.folder;
      draw();
    }, { page: "detections" }));
    bar.appendChild(h("label", { class: "det-inline det-folder" }, h("span", { text: "Rules folder" }), folder));
    bar.appendChild(h("button", { type: "button", class: "ghost", title: "Lint and test the folder again", onclick: function () { forget(); draw(); } }, "Reload"));
  }, { nav: "detections" });
});
