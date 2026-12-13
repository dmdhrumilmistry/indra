// The Reports page (#/reports). Its API: src/deck/api_reports.rs. It only
// registers itself; the `ui` it gets is documented at the top of the page
// registry in app.js. Every server string goes in as text, never as HTML;
// styles live in pages/reports.css under .pg-reports.
//
// Routes
//   #/reports                                  every report of the chosen target
//   #/reports/open/<target index>/<path>       one report; <path> is relative to the
//                                              target, through encodeURIComponent (the
//                                              Autopilot page links here)
(window.INDRA_EXT = window.INDRA_EXT || []).push(function (ui) {
  "use strict";
  var h = ui.h;
  var FKEY = "indra.reports.filters";
  var TONES = [
    { id: "bad", label: "Needs action" },
    { id: "warn", label: "Look closer" },
    { id: "ok", label: "Fine" },
    { id: "neutral", label: "No verdict" }
  ];

  function plural(n, one, many) { return n + " " + (n === 1 ? one : (many || one + "s")); }
  function openHref(target, path) { return "#/reports/open/" + target + "/" + encodeURIComponent(path); }
  function tone(r) { return r.verdict ? r.verdict.tone : "neutral"; }
  function fails(r) { return r.check && r.check.state === "failed"; }
  function fileName(p) { return String(p).split("/").pop(); }

  function verdictPill(v, result) {
    if (!v) return h("span", { class: "muted small", text: "-" });
    var cls = v.tone === "neutral" ? "" : v.tone;
    return h("span", { class: "pill rp-verdict " + cls, title: (result || []).join("\n") || null, text: v.word });
  }

  // The check result as a pill: passed, N failed, no rules, too large, not available.
  function checkPill(c, long) {
    c = c || {};
    switch (c.state) {
      case "passed": return h("span", { class: "pill ok", title: "Passes all " + plural(c.rules, "rule") + " of its skill's output check", text: long ? "Passes all " + plural(c.rules, "rule") : "passes" });
      case "failed": return h("span", { class: "pill bad", title: c.failed + " of " + plural(c.rules, "rule") + " failed", text: long ? c.failed + " of " + plural(c.rules, "rule") + " failed" : plural(c.failed, "rule") + " failed" });
      case "no-rules": return h("span", { class: "pill rp-dim", title: "Its skill declares no output-check rules for this file", text: "no rules" });
      case "too-large": return h("span", { class: "pill warn", title: "Larger than the list reads (" + ui.bytes(c.cap || 0) + "); open it to check it in full", text: "open to check" });
      default: return h("span", { class: "pill rp-dim", title: c.note || "", text: "not checked" });
    }
  }

  function loadFilters() {
    try { var f = JSON.parse(ui.store(FKEY) || "{}"); return { kind: f.kind || "", tone: f.tone || "", fails: !!f.fails }; } catch (e) { return { kind: "", tone: "", fails: false }; }
  }
  function saveFilters(f) { ui.store(FKEY, JSON.stringify(f)); }

  // ---- the list ---------------------------------------------------------------------------

  function pageList(m) {
    m.appendChild(ui.header("Reports", "Every report the skills wrote under a target: its verdict, whether it passes its skill's output check, and the report itself."));
    var bar = h("div", { class: "row rp-bar" });
    var body = h("div", { class: "rp-body" });
    m.appendChild(bar);
    m.appendChild(h("p", { class: "muted small rp-runs" }, "Security review runs keep their own reports (",
      h("code", { text: ".security-harness/run-*/reports/" }), "): open them on the ", h("a", { href: "#/runs", text: "Runs page" }), "."));
    m.appendChild(body);
    bar.appendChild(ui.targetPicker(function (i) {
      body.textContent = "";
      if (i === null) return;
      ui.busy(body, ui.api("/api/reports" + ui.hq({ target: i })), function (r) { drawList(body, r, i); });
    }, { page: "reports" }));
  }

  function drawList(box, r, target) {
    var list = r.reports || [];
    if (!list.length) { box.appendChild(emptyState(r)); return; }
    var f = loadFilters();
    var kinds = (r.kinds || []).filter(function (k) { return k.count > 0; });
    if (f.kind && !kinds.some(function (k) { return k.id === f.kind; })) f.kind = "";

    // The strip of counts per kind: click to filter.
    var strip = h("div", { class: "rp-strip", role: "group", "aria-label": "Reports by kind" });
    function chip(id, name, count) {
      return h("button", { type: "button", class: "rp-kind", "data-kind": id, "aria-pressed": "false", onclick: function () {
        f.kind = f.kind === id ? "" : id; sel.value = f.kind; apply();
      } }, h("b", { text: String(count) }), h("span", { text: name }));
    }
    strip.appendChild(chip("", "All", r.total || list.length));
    kinds.forEach(function (k) { strip.appendChild(chip(k.id, k.name, k.count)); });

    var sel = h("select", { "aria-label": "Kind" }, h("option", { value: "", text: "Every kind" }),
      kinds.map(function (k) { return h("option", { value: k.id, text: k.name + " (" + k.count + ")" }); }));
    sel.value = f.kind;
    var nTone = {};
    list.forEach(function (x) { nTone[tone(x)] = (nTone[tone(x)] || 0) + 1; });
    var tsel = h("select", { "aria-label": "Verdict" }, h("option", { value: "", text: "Any verdict" }),
      TONES.map(function (t) { return h("option", { value: t.id, text: t.label + " (" + (nTone[t.id] || 0) + ")" }); }));
    tsel.value = f.tone;
    var nFail = list.filter(fails).length;
    var fbox = h("input", { type: "checkbox", checked: f.fails });
    var reset = h("button", { type: "button", class: "ghost small", onclick: function () { f = { kind: "", tone: "", fails: false }; sel.value = ""; tsel.value = ""; fbox.checked = false; apply(); } }, "Clear filters");
    var shown = h("span", { class: "muted small rp-shown", role: "status" });
    sel.addEventListener("change", function () { f.kind = sel.value; apply(); });
    tsel.addEventListener("change", function () { f.tone = tsel.value; apply(); });
    fbox.addEventListener("change", function () { f.fails = fbox.checked; apply(); });

    box.appendChild(strip);
    box.appendChild(h("div", { class: "row rp-filters" },
      h("label", { class: "rp-f" }, h("span", { text: "Kind" }), sel),
      h("label", { class: "rp-f" }, h("span", { text: "Verdict" }), tsel),
      h("label", { class: "check row rp-fails" }, fbox, h("span", { text: "Fails its check (" + nFail + ")" })),
      reset, h("span", { class: "grow" }), shown));
    if (r.cut) box.appendChild(h("div", { class: "note warn small", text: "Only the newest " + list.length + " of " + r.total + " reports are listed. The counts per kind cover all of them." }));
    (r.skipped || []).forEach(function (s) { box.appendChild(h("div", { class: "note warn small", text: "Skipped " + s.folder + "/: " + s.why })); });
    if (!r.skills_dir) box.appendChild(h("div", { class: "note small", text: "The console does not see the plugin's skills folder, so reports are not checked against their skills' rules. Start indra serve inside a clone of the indra repository to check them." }));

    var tbl = ui.table([
      { key: "date", label: "Date", render: function (x) { return h("span", { class: "rp-date", title: x.date_from === "name" ? "From the file name" : "From the file's modification time", text: x.date }); } },
      { key: "kind_name", label: "Kind", class: "rp-kindcell" },
      { key: "title", label: "Report", value: function (x) { return (x.title || "") + " " + x.path; }, render: function (x) {
        return h("div", { class: "rp-titlecell" },
          h("a", { href: openHref(target, x.path), class: "rp-title", text: x.title || fileName(x.path) }),
          h("small", { class: "muted rp-meta", text: x.date + " - " + x.kind_name + " - " + ui.bytes(x.size) }),
          h("small", { class: "muted mono rp-path", text: x.path }),
          x.side.length ? h("span", { class: "rp-sides" }, x.side.map(function (s) { return h("span", { class: "rp-side", text: "+ " + fileName(s) }); })) : null);
      } },
      { key: "verdict", label: "Verdict", value: function (x) { return x.verdict ? x.verdict.word : ""; }, render: function (x) {
        return h("div", { class: "rp-vcell" }, verdictPill(x.verdict, x.result), x.result.length ? h("small", { class: "muted rp-result", text: x.result.join(" | ") }) : null,
          h("span", { class: "rp-checksmall" }, checkPill(x.check)));
      } },
      { key: "check", label: "Check", value: function (x) { var c = x.check || {}; return c.state === "failed" ? "failed " + c.failed : c.state; }, render: function (x) { return checkPill(x.check); } },
      { key: "size", label: "Size", num: true, class: "rp-size", render: function (x) { return ui.bytes(x.size); } }
    ], [], { filter: "Filter by title, path or verdict", label: "Reports", empty: "No report matches these filters.", onRow: function (x) { location.hash = openHref(target, x.path); }, rowClass: function (x) { return "rp-row " + tone(x); } });
    box.appendChild(h("div", { class: "card rp-tablecard" }, tbl));

    function apply() {
      saveFilters(f);
      Array.prototype.forEach.call(strip.children, function (b) { var on = b.getAttribute("data-kind") === f.kind; b.classList.toggle("on", on); b.setAttribute("aria-pressed", on ? "true" : "false"); });
      var rows = list.filter(function (x) {
        return (!f.kind || x.kind === f.kind) && (!f.tone || tone(x) === f.tone) && (!f.fails || fails(x));
      });
      reset.hidden = !f.kind && !f.tone && !f.fails;
      shown.textContent = rows.length === list.length ? plural(list.length, "report") : rows.length + " of " + plural(list.length, "report");
      tbl.update(rows);
    }
    apply();
  }

  // What to do when there is nothing yet: which skills write reports, and how to start one.
  function emptyState(r) {
    var by = {};
    (r.kinds || []).forEach(function (k) { (by[k.skill] = by[k.skill] || []).push(k); });
    var why = ui.blocked("operator");
    return h("div", { class: "card rp-empty" },
      h("h3", { text: "No reports in this target yet" }),
      h("p", { text: "The security skills write their reports into folders of the target, and each one shows up here as soon as it is written, with its verdict and whether it passes its skill's output check." }),
      h("ul", { class: "rp-writers" }, Object.keys(by).map(function (s) {
        return h("li", null, h("code", { class: "rp-skill", text: s }), h("span", { class: "rp-writes" }, by[s].map(function (k, i) {
          return [i ? ", " : "", h("span", { text: k.name + " " }), h("code", { class: "muted", text: k.pattern })];
        })));
      })),
      h("p", null, "Start one from the ", h("a", { href: "#/autopilot", text: "Autopilot page" }),
        " (say what you want in plain words; it picks the skills), or ask your agent in this folder to use one of the skills above, for example ",
        h("code", { text: "use sh-log-triage on the last 24 hours of logs" }), "."),
      h("div", { class: "row" }, h("a", { class: "btn primary", href: "#/autopilot", text: "Open Autopilot" }),
        why ? h("small", { class: "muted", text: why }) : null));
  }

  // ---- one report -------------------------------------------------------------------------

  function pageOpen(m, rest) {
    var parts = String(rest || "").split("/");
    var target = parts[0], path = parts.slice(1).join("/");
    var back = h("a", { href: "#/reports", class: "rp-back", text: "All reports" });
    if (!/^\d+$/.test(target) || !path) {
      m.appendChild(h("p", null, back));
      m.appendChild(ui.empty("That report link is not complete: it needs a target number and a path, as in #/reports/open/0/triage%2F2026-12-13-alerts.md."));
      return;
    }
    var box = h("div", { class: "rp-open" });
    m.appendChild(h("p", { class: "rp-crumb" }, back));
    m.appendChild(box);
    ui.busy(box, ui.api("/api/reports/file" + ui.hq({ target: target, path: path })), function (r) { drawOpen(box, r, Number(target)); })
      .then(function (r) {
        if (r) return;
        box.appendChild(h("p", { class: "muted small", text: "The report may have been moved or deleted, or the link names a file that is not a report (working files are not shown here)." }));
      });
  }

  function drawOpen(box, r, target) {
    var c = r.check || {};
    var name = fileName(r.path);
    var actions = [
      h("button", { type: "button", onclick: function () { ui.saveFile(name, r.text, "text/markdown"); } }, "Download"),
      checkLink(r, target)
    ];
    box.appendChild(ui.header(r.title || name, null, actions));
    box.appendChild(h("p", { class: "muted mono small rp-openpath", text: r.path }));

    // The verdict and the check, first.
    var sum = h("div", { class: "card rp-summary" },
      h("div", { class: "rp-sumrow" },
        h("div", { class: "rp-big " + (r.verdict ? r.verdict.tone : "neutral") },
          h("span", { class: "rp-lbl", text: "Verdict" }),
          h("span", { class: "rp-word", text: r.verdict ? r.verdict.word : (r.result.length ? "see result" : "none") })),
        h("div", { class: "rp-big " + ({ passed: "ok", failed: "bad", "too-large": "warn" }[c.state] || "neutral") },
          h("span", { class: "rp-lbl", text: "Output check" }),
          h("span", { class: "rp-word", text: checkWord(c) })),
        h("div", { class: "rp-kv" }, ui.kv([
          ["Kind", r.kind_name],
          ["Written by", r.skill + (r.block ? ":" + r.block : "")],
          ["Date", r.date + (r.date_from === "name" ? "" : " (modified)")],
          ["Size", ui.bytes(r.size)]
        ]))),
      r.result.length ? h("div", { class: "rp-resultlines" }, r.result.map(function (l) { return h("code", { text: l }); })) : null);
    box.appendChild(sum);
    if (c.state === "failed") box.appendChild(failList(r, c));
    if (c.state === "unavailable" && c.note) box.appendChild(h("div", { class: "note small", text: "Not checked: " + c.note }));

    // The report and its side files, as tabs.
    var tabs = [{ path: r.path, label: "Report" }].concat((r.side || []).map(function (s) { return { path: s, label: fileName(s) }; }));
    var strip = h("div", { class: "rp-tabs", role: "tablist", "aria-label": "The report and its side files" });
    var pane = h("div", { class: "card rp-pane", role: "tabpanel" });
    var cache = {};
    function show(i) {
      Array.prototype.forEach.call(strip.children, function (b, j) { b.classList.toggle("on", i === j); b.setAttribute("aria-selected", i === j ? "true" : "false"); b.tabIndex = i === j ? 0 : -1; });
      pane.textContent = "";
      if (i === 0) { pane.appendChild(reportView(r.text)); return; }
      var t = tabs[i];
      if (cache[t.path]) { pane.appendChild(sideView(cache[t.path])); return; }
      ui.busy(pane, ui.api("/api/reports/side" + ui.hq({ target: target, path: t.path })), function (s) { cache[t.path] = s; pane.appendChild(sideView(s)); });
    }
    tabs.forEach(function (t, i) {
      strip.appendChild(h("button", { type: "button", role: "tab", class: "rp-tab", title: t.path, onclick: function () { show(i); },
        onkeydown: function (e) {
          var d = e.key === "ArrowRight" ? 1 : e.key === "ArrowLeft" ? -1 : 0;
          if (!d) return;
          var n = (i + d + tabs.length) % tabs.length; show(n); strip.children[n].focus();
        } }, t.label));
    });
    if (tabs.length > 1) box.appendChild(strip);
    box.appendChild(pane);
    show(0);
  }

  function checkWord(c) {
    switch (c.state) {
      case "passed": return "passes all " + plural(c.rules, "rule");
      case "failed": return c.failed + " of " + plural(c.rules, "rule") + " failed";
      case "no-rules": return "no rules for this file";
      default: return "not checked";
    }
  }

  function failList(r, c) {
    var spec = r.skill + (r.block ? ":" + r.block : "");
    var list = c.fails || [];
    return h("details", { class: "card rp-failcard", open: list.length <= 4 ? true : null },
      h("summary", null, h("b", { text: "What its skill's output check misses" }), h("span", { class: "muted small", text: " (" + plural(list.length, "rule") + ")" })),
      h("p", { class: "muted small", text: "The rules of " + spec + " (its SKILL.md output-check block) that this report does not meet. The same as indra skills check " + spec + " " + r.path + "." }),
      h("ul", { class: "rp-faillist" }, list.map(function (f) {
        return h("li", null,
          h("code", { class: "rp-rule", text: f.raw }),
          h("span", { class: "rp-msg", text: f.message }),
          f.line ? h("small", { class: "muted", text: "SKILL.md line " + f.line }) : null);
      })));
  }

  // "Check against another skill": the Checks page's "Check a report" tab
  // with this target and report chosen (it remembers both in local storage).
  function checkLink(r, target) {
    return h("a", { class: "btn", href: "#/checks/report", title: "Apply another skill's output-check rules to this report", onclick: function () {
      ui.store("indra.target.checks." + ui.S.h, String(target));
      ui.store("indra.checks.report." + target, r.path);
    } }, "Check against another skill");
  }

  // Report text is model-written and may quote hostile input. ui.mdOrSource
  // builds DOM nodes and text only (no HTML, no images) and makes only
  // http(s) links clickable (target _blank, rel noopener noreferrer). Here
  // even those stay plain text: a phishing or incident report quotes the
  // attacker's links, and one click must not open them.
  function reportView(text) {
    var v = ui.mdOrSource(text);
    Array.prototype.forEach.call(v.querySelectorAll("a[href]"), function (a) {
      var href = a.getAttribute("href"), label = a.textContent;
      var span = h("span", { class: "rp-link", title: "Links in reports are not opened from here: " + href, text: label });
      a.replaceWith(span);
      if (label !== href) span.after(h("code", { class: "rp-href", text: " <" + href + ">" }));
    });
    v.classList.add("rp-md");
    return v;
  }

  function sideView(s) {
    var text = s.text;
    if (s.lang === "json") { try { text = JSON.stringify(JSON.parse(s.text), null, 2); } catch (e) { /* shown as it is */ } }
    var name = fileName(s.path);
    return h("div", { class: "rp-sideview" },
      h("div", { class: "row rp-sidebar" },
        h("small", { class: "muted mono", text: s.path }), h("span", { class: "grow" }),
        h("button", { type: "button", class: "ghost small", onclick: function () {
          ui.saveFile(name, s.text, s.lang === "json" ? "application/json" : s.lang === "markdown" ? "text/markdown" : "text/plain");
        } }, "Download " + name)),
      ui.codeView(text, { lang: s.lang }));
  }

  ui.page("reports", function (m, arg) {
    var a = String(arg || "");
    if (a.indexOf("open/") === 0) pageOpen(m, a.slice(5));
    else pageList(m);
  }, { nav: "reports" });
});
