// The Checks page (#/checks) and the "Checks" panel of the run page. Its API:
// src/deck/api_checks.rs, which calls the same functions as the command line
// (`indra review check`, `review import`, `review cvss`, `ioc extract`,
// `skills lint`, `skills check`). It only registers itself; the `ui` it gets
// is documented at the top of the page registry in app.js. Every server
// string goes in as text, never as HTML (findings, scanner files and reports
// are untrusted); styles live in pages/checks.css under .pg-checks (the page)
// and .ck-panel (the run page panel).
(window.INDRA_EXT = window.INDRA_EXT || []).push(function (ui) {
  "use strict";
  var h = ui.h;

  var STAGE_LABEL = { setup: "Setup", recon: "Recon", threat: "Threat model", hunt: "Hunt", chain: "Chain", verify: "Verify", report: "Report" };
  var STATUS_CLS = { ok: "ok", warnings: "warn", errors: "bad", "not-run": "idle" };
  var IMPORT_CAP = 20 * 1048576, IMPORT_FILES = 20, PER_STAGE = 8;
  var REPORT_TOPS = "triage/, hunts/, incidents/, playbooks/, hardening/, fixes/, purple/, detections/, dependencies/, advisories/, phishing/, disclosures/, authz/, redteam/, autopilot/ and a run's reports/";

  function plural(n, one, many) { return n + " " + (n === 1 ? one : (many || one + "s")); }
  function runHref(key) { return "#/run/" + encodeURIComponent(key); }
  function checkHref(key) { return "#/checks/run/" + encodeURIComponent(key); }
  function copyText(text, input) {
    var p = navigator.clipboard ? navigator.clipboard.writeText(text) : Promise.reject(new Error("no clipboard"));
    return p.then(function () { ui.toast("Copied"); }, function () {
      if (input) { input.focus(); input.select(); try { document.execCommand("copy"); ui.toast("Copied"); return; } catch (e) { /* below */ } }
      ui.toast("Select the text and copy it with Ctrl+C.", true);
    });
  }
  function cmd(text) {
    return h("div", { class: "ck-cmd" }, h("code", { text: text }),
      h("button", { type: "button", class: "ghost small", "aria-label": "Copy the command", onclick: function () { copyText(text); } }, "Copy"));
  }

  // ---- shared pieces of the run check -----------------------------------------------

  // One chip per stage: ok, warnings, errors or not run.
  function stageChips(stages) {
    return h("span", { class: "ck-chips", role: "list", "aria-label": "Stages" }, stages.map(function (s) {
      var what = s.status === "not-run" ? "not run" : s.status === "ok" ? "ok"
        : [s.errors ? plural(s.errors, "error") : "", s.warnings ? plural(s.warnings, "warning") : ""].filter(Boolean).join(", ");
      return h("span", { class: "ck-chip " + (STATUS_CLS[s.status] || ""), role: "listitem", title: (STAGE_LABEL[s.name] || s.name) + ": " + what },
        h("i", { "aria-hidden": "true" }), h("b", { text: STAGE_LABEL[s.name] || s.name }), h("span", { text: what }));
    }));
  }

  // The problems, grouped by stage. idLink(id) -> Element for a finding id.
  function problemList(r, idLink) {
    var box = h("div", { class: "ck-problems" });
    var order = r.stages.map(function (s) { return s.name; });
    order.forEach(function (st) {
      var list = r.problems.filter(function (p) { return p.stage === st; });
      if (!list.length) return;
      var s = r.stages.filter(function (x) { return x.name === st; })[0];
      // Errors first; a long list shows its first PER_STAGE until asked.
      list = list.filter(function (p) { return p.severity === "error"; }).concat(list.filter(function (p) { return p.severity !== "error"; }));
      var ul = h("ul");
      var more = h("button", { type: "button", class: "ghost small ck-more" });
      function draw(all) {
        ul.textContent = "";
        (all ? list : list.slice(0, PER_STAGE)).forEach(function (p) {
          ul.appendChild(h("li", { class: "ck-prob " + (p.severity === "error" ? "bad" : "warn") },
            h("span", { class: "pill " + (p.severity === "error" ? "bad" : "warn"), text: p.severity }),
            h("span", { class: "ck-where" }, p.id ? idLink(p.id) : null, p.file ? h("code", { text: p.file }) : null),
            h("span", { class: "ck-msg", text: p.message })));
        });
        more.hidden = all || list.length <= PER_STAGE;
        more.textContent = "Show all " + list.length;
      }
      more.addEventListener("click", function () { draw(true); });
      draw(false);
      box.appendChild(h("section", { class: "ck-stage" },
        h("h4", null, h("span", { text: STAGE_LABEL[st] || st }), " ",
          ui.pills([s.errors ? { text: plural(s.errors, "error"), cls: "bad" } : null, s.warnings ? { text: plural(s.warnings, "warning"), cls: "warn" } : null])),
        ul, more));
    });
    if (r.problems_cut) box.appendChild(h("p", { class: "muted small", text: "Only the first " + r.problems.length + " problems are shown; run the check on the command line for all of them." }));
    return box;
  }

  var CVSS_STATE = {
    ok: { cls: "ok", text: "agrees" },
    mismatch: { cls: "bad", text: "score differs" },
    band: { cls: "warn", text: "severity differs" },
    invalid: { cls: "bad", text: "invalid vector" },
    none: { cls: "", text: "no CVSS" }
  };
  function cvssTable(c, idLink, onlyOff) {
    var rows = (c.findings || []).filter(function (f) { return f.state !== "none" || f.status === "verified" || f.status === "needs-runtime"; });
    if (onlyOff) rows = rows.filter(function (f) { return f.state !== "ok"; });
    return ui.table([
      { key: "id", label: "Finding", render: function (f) {
        return h("span", { class: "ck-fid" }, f.id ? idLink(f.id) : h("span", { class: "muted", text: "(no id)" }), f.title ? h("span", { class: "muted small", text: f.title }) : null);
      } },
      { key: "severity", label: "Severity", render: function (f) { return h("span", { class: "sev sev-" + (f.severity || "info"), text: f.severity || "?" }); } },
      { key: "given", label: "Given", num: true, value: function (f) { return f.given === null || f.given === undefined ? "" : f.given; } },
      { key: "score", label: "Computed", num: true, render: function (f) {
        if (f.state === "invalid") return h("span", { class: "ck-err", text: f.error || "invalid" });
        if (f.score === undefined) return "";
        return h("span", null, h("b", { text: Number(f.score).toFixed(1) }), " ", h("span", { class: "muted small", text: f.band }));
      }, value: function (f) { return f.score === undefined ? -1 : f.score; } },
      { key: "vector", label: "Vector", render: function (f) { return f.vector ? h("code", { class: "ck-vec", text: f.vector }) : h("span", { class: "muted", text: "-" }); } },
      { key: "state", label: "Check", render: function (f) { var s = CVSS_STATE[f.state] || { text: f.state }; return h("span", { class: "pill " + s.cls, text: s.text }); },
        value: function (f) { return ["mismatch", "invalid", "band", "ok", "none"].indexOf(f.state); } }
    ], rows, { sort: "state", empty: c.file ? "No finding in " + c.file + " needs a CVSS score yet (only verified and needs-runtime findings carry one)." : "This run has no findings file yet.", label: "CVSS per finding" });
  }
  function cvssSummary(c) {
    var with_ = (c.findings || []).filter(function (f) { return f.state !== "none"; });
    var off = with_.filter(function (f) { return f.state !== "ok"; }).length;
    if (!with_.length) return "";
    return off ? off + " of " + plural(with_.length, "CVSS score") + " disagree with the vector" : "all " + plural(with_.length, "CVSS score") + " agree with their vector";
  }

  // ---- the run page panel -----------------------------------------------------------

  // Scroll to a finding in the run page's findings table, when it is there.
  function jumpToFinding(id) {
    function find() {
      var rows = document.querySelectorAll("main .card.findings tbody tr");
      for (var i = 0; i < rows.length; i++) {
        var b = rows[i].querySelector("b");
        if (b && b.textContent.indexOf(id + ": ") === 0) return rows[i];
      }
      return null;
    }
    var tr = find();
    var show = document.querySelector('main .card.findings select[aria-label="Show"]');
    if (!tr && show && show.value !== "all") { show.value = "all"; show.dispatchEvent(new Event("change")); tr = find(); }
    if (!tr) return false;
    tr.scrollIntoView({ block: "center", behavior: "smooth" });
    tr.classList.remove("ck-flash"); void tr.offsetWidth; tr.classList.add("ck-flash");
    setTimeout(function () { tr.classList.remove("ck-flash"); }, 2400);
    var focusable = tr.querySelector("select, button, input");
    if (focusable) focusable.focus({ preventScroll: true });
    return true;
  }

  ui.runPanel(function (key) {
    var card = h("section", { class: "card ck-panel", "aria-label": "Checks" });
    var head = h("div", { class: "ck-panel-head" });
    var body = h("div", { class: "ck-panel-body", hidden: true, id: "ck-panel-body" });
    card.appendChild(head); card.appendChild(body);
    var open = ui.store("indra.checks.panel") === "open";
    function idLink(id) {
      return h("a", { href: checkHref(key), class: "ck-id", title: "Show " + id + " in the findings table", onclick: function (e) {
        if (jumpToFinding(id)) e.preventDefault();
      } }, id);
    }
    function load() {
      head.textContent = ""; body.textContent = "";
      head.appendChild(h("h3", { text: "Checks" }));
      ui.busy(head, ui.api("/api/checks/run" + ui.hq({ key: key })), function (r) {
        var bad = r.errors + r.warnings;
        var toggle = h("button", { type: "button", class: "ghost small ck-toggle", "aria-expanded": String(open), "aria-controls": "ck-panel-body", onclick: function () {
          open = !open; body.hidden = !open; toggle.setAttribute("aria-expanded", String(open)); toggle.textContent = open ? "Hide" : (bad ? "Show problems" : "Details");
          ui.store("indra.checks.panel", open ? "open" : "closed");
        } }, open ? "Hide" : (bad ? "Show problems" : "Details"));
        var sum = r.errors ? plural(r.errors, "error") + (r.warnings ? ", " + plural(r.warnings, "warning") : "") : r.warnings ? plural(r.warnings, "warning") : "clean";
        head.appendChild(h("span", { class: "ck-sum " + (r.errors ? "bad" : r.warnings ? "warn" : "ok"), text: sum }));
        head.appendChild(stageChips(r.stages));
        head.appendChild(h("span", { class: "grow" }));
        head.appendChild(toggle);
        body.hidden = !open;
        if (!bad) body.appendChild(h("div", { class: "note ok", text: allClean(r) }));
        else body.appendChild(problemList(r, idLink));
        var cs = cvssSummary(r.cvss);
        var off = (r.cvss.findings || []).filter(function (f) { return f.state !== "none" && f.state !== "ok"; }).length;
        var all = (r.cvss.findings || []).filter(function (f) { return f.state !== "none"; }).length;
        var cvBox = h("div");
        var showAll = !off;
        var more = h("button", { type: "button", class: "ghost small", onclick: function () { showAll = !showAll; drawCvss(); } });
        function drawCvss() {
          cvBox.textContent = "";
          cvBox.appendChild(cvssTable(r.cvss, idLink, !showAll));
          more.textContent = showAll ? "Only the ones that disagree" : "Show all " + all;
          more.hidden = !off || off === all;
        }
        body.appendChild(h("div", { class: "row ck-sub" }, h("b", { text: "CVSS recomputed per finding" }), cs ? h("span", { class: "muted small", text: cs }) : null, h("span", { class: "grow" }), more));
        body.appendChild(cvBox);
        drawCvss();
        body.appendChild(h("div", { class: "row ck-foot" },
          h("a", { href: checkHref(key), text: "Open in Checks" }),
          h("button", { type: "button", class: "ghost small", onclick: load }, "Check again"),
          h("span", { class: "muted small grow ck-cli", text: "Same as: indra review check " + r.run_dir })));
      });
    }
    load();
    return card;
  });

  function allClean(r) {
    var ran = r.stages.filter(function (s) { return s.status !== "not-run"; }).map(function (s) { return STAGE_LABEL[s.name] || s.name; });
    var not = r.stages.filter(function (s) { return s.status === "not-run"; }).map(function (s) { return STAGE_LABEL[s.name] || s.name; });
    if (!ran.length) return "No stage of this run has written its files yet, so there is nothing to check. Stages show up here as the review writes them.";
    return "Every stage that has files passes its checks (" + ran.join(", ") + ")." + (not.length ? " Not run yet: " + not.join(", ") + "." : "");
  }

  // ---- tab: review run check ----------------------------------------------------------

  function tabRun(box, rest) {
    var key = rest || "";
    var pick = h("div", { class: "row ck-bar" });
    var out = h("div", { class: "ck-out" });
    box.appendChild(h("p", { class: "muted ck-lead", text: "Checks every file of a review run against its contract: what is missing, what is malformed, and whether quoted evidence really is in the code. Each problem names the fix." }));
    box.appendChild(pick); box.appendChild(out);
    ui.busy(pick, ui.api("/api/runs" + ui.hq()), function (runs) {
      runs = (runs || []).filter(function (r) { return r.key; });
      if (!runs.length) {
        out.appendChild(h("div", { class: "empty ck-empty" },
          h("p", { text: "No review runs yet." }),
          h("p", { class: "small", text: "A run appears here once the sh-security-review skill (Run an agent) has started one under a target's .security-harness folder, or after you import scanner results." }),
          h("a", { class: "btn primary", href: "#/checks/import", text: "Import scanner results" })));
        return;
      }
      if (!runs.some(function (r) { return r.key === key; })) key = runs[0].key;
      var sel = h("select", { "aria-label": "Run", class: "ck-runsel" }, runs.map(function (r) {
        return h("option", { value: r.key, text: r.name + "  (" + (r.target || "").split(/[\\/]/).pop() + ", " + ui.ago(r.modified) + ")" });
      }));
      sel.value = key;
      sel.addEventListener("change", function () { location.hash = checkHref(sel.value); });
      pick.appendChild(h("label", { class: "ui-picker row" }, h("span", { class: "muted small", text: "Run" }), sel));
      pick.appendChild(h("a", { href: runHref(key), text: "Open the run" }));
      showRun(out, key);
    });
  }

  function showRun(out, key) {
    out.textContent = "";
    function idLink(id) { return h("a", { href: runHref(key), class: "ck-id", title: "Open the run page", text: id }); }
    ui.busy(out, ui.api("/api/checks/run" + ui.hq({ key: key })), function (r) {
      var card = h("div", { class: "card ck-result" });
      card.appendChild(h("div", { class: "row ck-result-head" },
        h("span", { class: "ck-big " + (r.errors ? "bad" : r.warnings ? "warn" : "ok"), text: r.errors ? plural(r.errors, "error") : r.warnings ? plural(r.warnings, "warning") : "Clean" }),
        r.errors && r.warnings ? h("span", { class: "muted", text: "and " + plural(r.warnings, "warning") }) : null,
        h("span", { class: "grow" }),
        h("button", { type: "button", class: "ghost small", onclick: function () { showRun(out, key); } }, "Check again")));
      card.appendChild(stageChips(r.stages));
      var verifyRan = r.stages.some(function (s) { return s.name === "verify" && s.status !== "not-run"; });
      if (r.mode === "import" && !verifyRan) {
        card.appendChild(h("div", { class: "note" },
          h("p", { text: "These are imported scanner results, not verdicts yet. An agent can check each one against the code." }),
          ui.agentButton("Triage with an agent", function () { return { prompt: triagePrompt(r.run_dir), target: targetOf(key), title: "Triage the imported results" }; })));
      }
      if (r.errors + r.warnings) card.appendChild(problemList(r, idLink));
      else card.appendChild(h("div", { class: "note ok", text: allClean(r) }));
      card.appendChild(cmd("indra review check " + r.run_dir));
      out.appendChild(card);
      var cs = cvssSummary(r.cvss);
      out.appendChild(h("div", { class: "card ck-cvss" },
        h("h3", null, "CVSS per finding", cs ? h("span", { class: "ck-h3note", text: " - " + cs }) : null),
        h("p", { class: "muted small", text: "Each finding's score recomputed from its vector" + (r.cvss.file ? " (" + r.cvss.file + ")" : "") + ". The final severity follows the score's band." }),
        cvssTable(r.cvss, idLink)));
    });
  }

  // The run key starts with the index of the harness target it is under.
  function targetOf(key) { var n = parseInt(String(key).split(":")[0], 10); return isNaN(n) ? 0 : n; }
  function triagePrompt(runDir) { return "Use the sh-scanner-triage skill with: run:" + runDir; }

  // ---- tab: import scanner results ----------------------------------------------------

  function tabImport(box) {
    var target = null, files = [];
    var why = ui.blocked("operator");
    box.appendChild(h("p", { class: "muted ck-lead", text: "Turn a scanner's SARIF output (Semgrep, CodeQL, Trivy, Gitleaks, Bandit, Snyk, ...) into a review run: one candidate per result, with the evidence read from your code. Nothing is sent anywhere." }));
    var picker = ui.targetPicker(function (i) { target = i; draw(); }, { page: "checks" });
    var list = h("ul", { class: "ck-files" });
    var total = h("span", { class: "muted small" });
    var inp = h("input", { type: "file", accept: ".sarif,.json,application/json", hidden: true, multiple: true });
    var drop = h("div", { class: "ck-drop", tabindex: "0", role: "button", "aria-label": "Add SARIF files" },
      h("b", { text: "Drop SARIF files here" }), h("span", { class: "muted small", text: " or click to choose (" + IMPORT_FILES + " files, " + (IMPORT_CAP / 1048576) + " MB in all at most)" }));
    var go = h("button", { type: "button", class: "primary", disabled: true }, "Import");
    var out = h("div", { class: "ck-out" });
    function add(fl) {
      Array.prototype.forEach.call(fl || [], function (f) {
        if (files.some(function (x) { return x.name === f.name && x.size === f.size; })) return;
        files.push(f);
      });
      draw();
    }
    function draw() {
      list.textContent = "";
      var sum = 0;
      files.forEach(function (f, i) {
        sum += f.size;
        list.appendChild(h("li", null, h("code", { text: f.name }), h("span", { class: "muted small", text: ui.bytes(f.size) }),
          h("button", { type: "button", class: "ghost small", "aria-label": "Remove " + f.name, onclick: function () { files.splice(i, 1); draw(); } }, "Remove")));
      });
      var over = sum > IMPORT_CAP || files.length > IMPORT_FILES;
      total.textContent = files.length ? plural(files.length, "file") + ", " + ui.bytes(sum) + (over ? ": over the limit of " + IMPORT_FILES + " files and " + (IMPORT_CAP / 1048576) + " MB; import them in parts" : "") : "";
      total.className = over ? "ck-over small" : "muted small";
      go.disabled = !!why || !files.length || over || target === null;
    }
    inp.addEventListener("change", function () { add(inp.files); inp.value = ""; });
    drop.addEventListener("click", function () { inp.click(); });
    drop.addEventListener("keydown", function (e) { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); inp.click(); } });
    drop.addEventListener("dragover", function (e) { e.preventDefault(); drop.classList.add("on"); });
    drop.addEventListener("dragleave", function () { drop.classList.remove("on"); });
    drop.addEventListener("drop", function (e) { e.preventDefault(); drop.classList.remove("on"); add(e.dataTransfer && e.dataTransfer.files); });
    go.addEventListener("click", function () {
      go.disabled = true; out.textContent = "";
      var p = Promise.all(files.map(function (f) { return f.text().then(function (t) { return { name: f.name, text: t }; }); }))
        .then(function (fs) { return ui.api("/api/checks/import", { method: "POST", body: { h: ui.S.h, target: target, files: fs } }); });
      ui.busy(out, p, function (r) { files = []; draw(); showImport(out, r, target); }).then(function () { draw(); });
    });
    var form = h("div", { class: "card ck-import" }, picker, drop, inp, list,
      h("div", { class: "row" }, go, total, why ? h("small", { class: "muted", text: why }) : null));
    box.appendChild(form);
    box.appendChild(out);
    box.appendChild(h("details", { class: "native ck-how" }, h("summary", { text: "How to get SARIF from your scanner" }),
      h("div", null, [
        "semgrep scan --sarif --output out.sarif",
        "trivy fs --format sarif --output out.sarif .",
        "gitleaks detect --report-format sarif --report-path out.sarif",
        "bandit -r . -f sarif -o out.sarif",
        "codeql database analyze <db> --format=sarif-latest --output=out.sarif"
      ].map(cmd))));
    draw();
  }

  function showImport(out, r, target) {
    var s = r.summary;
    var card = h("div", { class: "card ck-result" });
    card.appendChild(h("div", { class: "row ck-result-head" },
      h("span", { class: "ck-big " + (s.imported ? "ok" : "warn"), text: "Imported " + s.imported + " of " + plural(s.results, "result") }),
      s.skipped ? h("span", { class: "muted", text: plural(s.skipped, "result") + " skipped" }) : null));
    card.appendChild(ui.kv([
      ["New run", h("code", { text: r.rel || r.run_dir })],
      ["Run page", r.key ? h("a", { href: runHref(r.key), class: "ck-newrun", text: "Open " + s.run_id }) : h("span", { class: "muted", text: "this harness does not list runs of that folder; open it from Results" })]
    ]));
    card.appendChild(h("div", { class: "row ck-actions" },
      ui.agentButton("Triage with an agent", function () { return { prompt: triagePrompt(r.run_dir), target: target, title: "Triage the imported results" }; }),
      r.key ? h("a", { class: "btn", href: checkHref(r.key), text: "Check the run" }) : null));
    card.appendChild(h("p", { class: "muted small", text: "Every result is a candidate, not a verdict. The triage agent checks each one against the code and marks it verified, false-positive or needs-runtime." }));
    out.appendChild(card);
    out.appendChild(h("div", { class: "grid ck-grid" },
      h("div", { class: "card" }, h("h3", { text: "By class" }), ui.bars(s.by_class || {})),
      h("div", { class: "card" }, h("h3", { text: "By severity" }), ui.bars(s.by_severity || {}), h("h3", { text: "By tool" }), ui.bars(s.by_tool || {}))));
    out.appendChild(h("h3", { text: "Per file" }));
    out.appendChild(ui.table([
      { key: "file", label: "File", render: function (i) { return h("code", { text: i.file }); } },
      { key: "tool", label: "Tool", render: function (i) { return h("span", null, i.tool, i.version ? h("span", { class: "muted small", text: " " + i.version }) : null); } },
      { key: "results", label: "Results", num: true },
      { key: "imported", label: "Imported", num: true },
      { key: "skipped", label: "Skipped", sort: false, render: function (i) {
        var k = Object.keys(i.skipped || {});
        return k.length ? h("span", { class: "small", text: k.map(function (x) { return i.skipped[x] + " " + x; }).join(", ") }) : h("span", { class: "muted", text: "none" });
      } }
    ], s.inputs || [], { label: "Imported files" }));
    var reasons = Object.keys(s.skipped_by_reason || {});
    if (reasons.length) {
      var sk = h("div", { class: "card ck-skipped" }, h("h3", { text: "Skipped, and why" }), ui.bars(s.skipped_by_reason),
        h("p", { class: "muted small", text: "A result is skipped when its file is not in the target (or outside it), its line is past the end of the file, it has no line, or it repeats the same rule at the same place." }));
      out.appendChild(sk);
      if ((s.skipped_examples || []).length) {
        sk.appendChild(ui.table([
          { key: "reason", label: "Why" },
          { key: "rule", label: "Rule", render: function (x) { return h("code", { text: x.rule }); } },
          { key: "location", label: "Where", render: function (x) { return h("code", { class: "ck-wrap", text: x.location }); } },
          { key: "tool", label: "Tool" }
        ], s.skipped_examples, { filter: "Filter the skipped results", label: "Skipped results" }));
      }
    }
  }

  // ---- tab: CVSS calculator -----------------------------------------------------------

  // The values and their meaning, from references/severity-rubric.md section 2.1.
  var METRICS = [
    { id: "AV", name: "Attack vector", values: [
      ["N", "Network", "Reached over the network (HTTP, queue, webhook). The default for web apps."],
      ["A", "Adjacent", "Needs the same local network segment, Wi-Fi or Bluetooth range."],
      ["L", "Local", "Needs a shell or a local file on the machine (CLI tool, local config)."],
      ["P", "Physical", "Needs hands on the device."]] },
    { id: "AC", name: "Attack complexity", values: [
      ["L", "Low", "Works every time with one or a few requests. The default."],
      ["H", "High", "Needs a race, a guessed secret, a man-in-the-middle position or an unusual configuration."]] },
    { id: "PR", name: "Privileges required", values: [
      ["N", "None", "No sign-in at all: the entry point is unauthenticated."],
      ["L", "Low", "Any signed-in user can do it (a self-registered account too)."],
      ["H", "High", "Only an admin or operator can do it."]] },
    { id: "UI", name: "User interaction", values: [
      ["N", "None", "No other person has to do anything."],
      ["R", "Required", "A victim must click a link, open a page or upload a file."]] },
    { id: "S", name: "Scope", values: [
      ["U", "Unchanged", "The damage stays inside the application and its own data. The default."],
      ["C", "Changed", "Reaches something else: another user's browser (XSS), an internal service or cloud metadata (SSRF), the host under the app."]] },
    { id: "C", name: "Confidentiality", values: [
      ["H", "High", "Reads everything of a kind: all rows, any file, credentials."],
      ["L", "Low", "Reads a limited part."],
      ["N", "None", "Reads nothing."]] },
    { id: "I", name: "Integrity", values: [
      ["H", "High", "Changes anything of a kind: any row, any file, or runs code."],
      ["L", "Low", "Changes a limited part."],
      ["N", "None", "Changes nothing."]] },
    { id: "A", name: "Availability", values: [
      ["H", "High", "Can stop the service or destroy data."],
      ["L", "Low", "Can slow it down or partly disrupt it."],
      ["N", "None", "No effect. Use None unless the proof of concept shows one."]] }
  ];
  var DEFAULT_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N";

  function tabCvss(box, rest) {
    var cur = { version: "3.1", m: {} };
    var seq = 0;
    box.appendChild(h("p", { class: "muted ck-lead", text: "The CVSS 3.1 base score, computed by indra (the same code as indra review cvss and the review check). Pick a value for each metric, or paste a vector." }));
    var grid = h("div", { class: "ck-metrics" });
    var radios = {};
    METRICS.forEach(function (mt) {
      radios[mt.id] = {};
      var fs = h("fieldset", { class: "ck-metric" }, h("legend", null, h("b", { text: mt.name }), h("span", { class: "muted small", text: " " + mt.id })));
      mt.values.forEach(function (v) {
        var r = h("input", { type: "radio", name: "ck-" + mt.id, value: v[0], onchange: function () { cur.m[mt.id] = v[0]; compute(); } });
        radios[mt.id][v[0]] = r;
        fs.appendChild(h("label", { class: "ck-opt" }, r, h("span", { class: "ck-optt" }, h("b", { text: v[1] }), h("span", { class: "ck-code", text: v[0] }), h("span", { class: "ck-mean", text: v[2] }))));
      });
      grid.appendChild(fs);
    });
    var ver = h("select", { "aria-label": "CVSS version", onchange: function () { cur.version = ver.value; compute(); } },
      h("option", { value: "3.1", text: "CVSS 3.1" }), h("option", { value: "3.0", text: "CVSS 3.0" }));
    var score = h("div", { class: "ck-score", "aria-live": "polite" });
    var vec = h("code", { class: "ck-vecout", tabindex: "0", "aria-label": "The vector" });
    vec.addEventListener("focus", function () { var r = document.createRange(); r.selectNodeContents(vec); var sel = window.getSelection(); sel.removeAllRanges(); sel.addRange(r); });
    var copy = h("button", { type: "button", class: "ck-copy", onclick: function () { copyText(vec.textContent); } }, "Copy");
    var paste = h("input", { type: "text", class: "ck-paste", placeholder: "Paste a vector: CVSS:3.1/AV:N/AC:L/...", "aria-label": "Paste a vector", spellcheck: "false" });
    var perr = h("div", { class: "ck-perr", role: "alert" });
    var read = h("button", { type: "button", onclick: function () { readVector(paste.value); } }, "Read");
    paste.addEventListener("keydown", function (e) { if (e.key === "Enter") { e.preventDefault(); readVector(paste.value); } });
    paste.addEventListener("paste", function () { setTimeout(function () { readVector(paste.value); }, 0); });
    var side = h("div", { class: "card ck-side" },
      score,
      h("div", { class: "row ck-verrow" }, h("span", { class: "ck-lbl grow", text: "Vector" }), ver),
      h("div", { class: "ck-vecbox" }, vec, copy),
      h("label", { class: "ck-lbl", text: "Read a vector" }),
      h("div", { class: "row ck-vecrow" }, paste, read), perr,
      h("p", { class: "muted small", text: "Temporal and environmental metrics are not used: indra scores the base vector only, which is what a finding records." }));
    box.appendChild(h("div", { class: "ck-calc" }, grid, side));

    function setPickers(m, version) {
      cur.m = {}; Object.keys(m || {}).forEach(function (k) { cur.m[k] = m[k]; });
      cur.version = version || cur.version; ver.value = cur.version;
      METRICS.forEach(function (mt) { Object.keys(radios[mt.id]).forEach(function (v) { radios[mt.id][v].checked = cur.m[mt.id] === v; }); });
    }
    function show(r) {
      score.textContent = "";
      score.className = "ck-score " + r.severity;
      score.appendChild(h("span", { class: "ck-num", text: Number(r.score).toFixed(1) }));
      score.appendChild(h("span", { class: "ck-band sev sev-" + r.severity, text: r.band }));
      vec.textContent = r.vector;
      ui.store("indra.checks.cvss", r.vector);
      try { history.replaceState(null, "", "#/checks/cvss/" + r.vector); } catch (e) { /* not needed */ }
    }
    function compute() {
      var n = ++seq;
      function fail(msg) { score.textContent = ""; score.className = "ck-score"; score.appendChild(h("span", { class: "ck-err", text: msg })); }
      ui.api("/api/checks/cvss", { method: "POST", body: { metrics: cur.m, version: cur.version } }).then(function (r) {
        if (n !== seq) return;
        if (r.ok) { show(r); perr.textContent = ""; } else fail(r.error);
      }, function (e) { if (n === seq) fail(e.message); });
    }
    function readVector(text, quiet) {
      text = String(text || "").trim();
      perr.textContent = "";
      if (!text) return;
      var n = ++seq;
      function fail(msg) {
        perr.textContent = "";
        perr.appendChild(h("span", { text: "Not a base vector: " + msg }));
        if (quiet && text !== DEFAULT_VECTOR) readVector(DEFAULT_VECTOR, true);
      }
      ui.api("/api/checks/cvss", { method: "POST", body: { vector: text } }).then(function (r) {
        if (n !== seq) return;
        if (!r.ok) { fail(r.error); return; }
        setPickers(r.metrics, r.version); show(r);
        if (!quiet) { paste.value = ""; ui.toast("Read " + r.vector); }
      }, function (e) { if (n === seq) fail(e.message); });
    }
    readVector(rest && /^CVSS:/.test(rest) ? rest : (ui.store("indra.checks.cvss") || DEFAULT_VECTOR), true);
  }

  // ---- tab: skills ------------------------------------------------------------------------

  var RULE_MEANING = {
    heading: "a line equals this text",
    nonempty: "this heading has at least one non-blank line under it",
    table: "this section holds a Markdown table with a data row",
    line: "at least one line matches this pattern",
    forbid: "no line matches this pattern",
    "min-words": "the file has at least this many words"
  };

  function tabSkills(box) {
    box.appendChild(h("p", { class: "muted ck-lead", text: "The plugin's skills as indra skills lint sees them: the frontmatter, the name, plain ASCII, and the output-check rules each skill applies to the report it writes." }));
    var out = h("div");
    box.appendChild(out);
    ui.busy(out, ui.api("/api/checks/skills" + ui.hq()), function (r) {
      if (!r.dir) {
        out.appendChild(h("div", { class: "empty ck-empty" },
          h("p", { text: "No skills folder found." }),
          h("p", { class: "small", text: "indra looks for plugins/indra/skills in the repository it was started in (or above a harness's folder). Start indra serve inside a clone of the indra repository to lint the skills here, or run indra skills lint <folder> on the command line." })));
        return;
      }
      var list = r.skills || [];
      var withRules = list.filter(function (s) { return s.blocks.length; });
      var nRules = withRules.reduce(function (a, s) { return a + s.blocks.reduce(function (b, x) { return b + x.rules.length; }, 0); }, 0);
      out.appendChild(h("div", { class: "note " + (r.problems ? "bad" : "ok") },
        h("b", { text: r.problems ? plural(r.problems, "problem") + " in " + plural(list.filter(function (s) { return s.problems.length; }).length, "skill") : "All " + plural(list.length, "skill") + " lint clean." }),
        h("span", { text: " " + plural(withRules.length, "skill") + " declare " + plural(nRules, "output rule") + ". Folder: " }), h("code", { text: r.dir })));
      if (!list.length) { out.appendChild(ui.empty("The skills folder has no SKILL.md files.")); return; }
      var only = h("input", { type: "checkbox" });
      var filt = h("input", { type: "search", placeholder: "Filter skills", "aria-label": "Filter skills" });
      var holder = h("div", { class: "ck-skills" });
      out.appendChild(h("div", { class: "row ck-bar" }, filt, h("label", { class: "check row" }, only, h("span", { text: "only skills with output rules" }))));
      out.appendChild(holder);
      function draw() {
        holder.textContent = "";
        var f = filt.value.trim().toLowerCase();
        var shown = list.filter(function (s) { return (!only.checked || s.blocks.length) && (!f || s.name.toLowerCase().indexOf(f) >= 0); })
          .sort(function (a, b) { return (b.problems.length - a.problems.length) || (b.blocks.length - a.blocks.length) || a.name.localeCompare(b.name); });
        if (!shown.length) { holder.appendChild(ui.empty("No skill matches.")); return; }
        shown.forEach(function (s) { holder.appendChild(skillCard(s)); });
      }
      filt.addEventListener("input", draw); only.addEventListener("change", draw);
      draw();
    });
  }

  function skillCard(s) {
    var nr = s.blocks.reduce(function (a, b) { return a + b.rules.length; }, 0);
    var d = h("details", { class: "card ck-skill" + (s.problems.length ? " bad" : ""), keep: "ck-skill-" + s.name },
      h("summary", null, h("b", { text: s.name }), " ",
        ui.pills([
          s.problems.length ? { text: plural(s.problems.length, "problem"), cls: "bad" } : { text: "lint ok", cls: "ok" },
          s.blocks.length ? plural(s.blocks.length, "output block") + ", " + plural(nr, "rule") : { text: "no output rules", cls: "" }
        ])));
    var body = h("div", { class: "ck-skillbody" });
    if (s.problems.length) {
      body.appendChild(h("ul", { class: "ck-lint" }, s.problems.map(function (p) {
        return h("li", null, h("code", { text: s.rel + (p.line ? ":" + p.line : "") }), h("span", { text: " " + p.message }));
      })));
    }
    if (s.writes.length) body.appendChild(h("p", { class: "small" }, h("span", { class: "muted", text: "Writes " }), s.writes.map(function (w, i) { return [i ? ", " : "", h("code", { text: w })]; })));
    s.blocks.forEach(function (b) {
      body.appendChild(h("h4", { class: "ck-sub" }, "output-check ", h("code", { text: b.name || "(unnamed)" }), h("span", { class: "muted small", text: "  line " + b.line + " of SKILL.md" })));
      b.errors.forEach(function (e) { body.appendChild(h("div", { class: "note bad small", text: "line " + e.line + ": " + e.message })); });
      body.appendChild(ui.table([
        { key: "line", label: "Line", num: true },
        { key: "rule", label: "Rule", render: function (r) { return h("code", { text: r.rule }); } },
        { key: "arg", label: "Argument", render: function (r) { return h("code", { class: "ck-wrap", text: r.arg }); } },
        { key: "means", label: "Passes when", sort: false, value: function (r) { return RULE_MEANING[r.rule] || "unknown rule"; } }
      ], b.rules, { empty: "This block has no rules.", label: "Rules of " + s.name }));
    });
    if (!s.blocks.length) body.appendChild(h("p", { class: "muted small", text: "This skill declares no output-check block: it writes no report that indra can check, or its checks live elsewhere." }));
    d.appendChild(body);
    return d;
  }

  // ---- tab: check a report ----------------------------------------------------------------

  function tabReport(box) {
    box.appendChild(h("p", { class: "muted ck-lead", text: "Apply a skill's output-check rules to a report it wrote, as indra skills check does: each rule passes, or says what is missing." }));
    var bar = h("div", { class: "row ck-bar" });
    var form = h("div", { class: "card ck-form" });
    var out = h("div", { class: "ck-out" });
    box.appendChild(bar); box.appendChild(form); box.appendChild(out);
    var target = null;
    bar.appendChild(ui.targetPicker(function (i) { target = i; load(); }, { page: "checks" }));
    function load() {
      form.textContent = ""; out.textContent = "";
      if (target === null) return;
      ui.busy(form, ui.api("/api/checks/reports" + ui.hq({ target: target })), function (r) {
        if (!r.skills_dir) {
          form.appendChild(h("div", { class: "empty ck-empty" }, h("p", { text: "No skills folder found." }),
            h("p", { class: "small", text: "The rules live in the skills' SKILL.md files. Start indra serve inside a clone of the indra repository so it finds plugins/indra/skills." })));
          return;
        }
        if (!r.files.length) {
          form.appendChild(h("div", { class: "empty ck-empty" }, h("p", { text: "No reports under this target yet." }),
            h("p", { class: "small", text: "The skills write their reports to " + REPORT_TOPS + ". Run one (for example sh-log-triage or sh-threat-hunt) and its report appears here." })));
          return;
        }
        var file = h("select", { "aria-label": "Report", class: "ck-filesel" });
        var groups = {};
        r.files.forEach(function (f, i) {
          var top = f.rel.split("/")[0];
          if (!groups[top]) { groups[top] = h("optgroup", { label: top + "/" }); file.appendChild(groups[top]); }
          groups[top].appendChild(h("option", { value: String(i), text: f.rel.slice(top.length + 1) + "  (" + ui.ago(f.modified) + ")", title: f.rel }));
        });
        var skill = h("select", { "aria-label": "Skill" }, r.skills.map(function (s) { return h("option", { value: s.name, text: s.name }); }));
        var block = h("select", { "aria-label": "Output block" });
        function blocks(sel) {
          block.textContent = "";
          var s = r.skills.filter(function (x) { return x.name === skill.value; })[0];
          (s ? s.blocks : []).forEach(function (b) { block.appendChild(h("option", { value: b, text: b || "(unnamed)" })); });
          if (sel !== undefined && sel !== null) block.value = sel;
          block.disabled = block.options.length < 2;
        }
        var hint = h("small", { class: "muted ck-hint" });
        function suggest() {
          var f = r.files[Number(file.value)];
          hint.textContent = "";
          if (f && f.skill && r.skills.some(function (s) { return s.name === f.skill; })) {
            skill.value = f.skill; blocks(f.block);
            hint.textContent = "Suggested from where the file is: " + f.skill + (f.block ? ":" + f.block : "");
          } else { blocks(); hint.textContent = f ? "No skill writes to this folder by its contract; pick one." : ""; }
          out.textContent = "";
        }
        var saved = ui.store("indra.checks.report." + target);
        var idx = r.files.map(function (f) { return f.rel; }).indexOf(saved);
        file.value = String(idx >= 0 ? idx : 0);
        file.addEventListener("change", suggest);
        skill.addEventListener("change", function () { blocks(); out.textContent = ""; });
        block.addEventListener("change", function () { out.textContent = ""; });
        var go = h("button", { type: "button", class: "primary", onclick: run }, "Check");
        form.appendChild(h("div", { class: "ck-fields" },
          h("label", null, h("span", { text: "Report" }), file),
          h("label", null, h("span", { text: "Skill" }), skill),
          h("label", null, h("span", { text: "Block" }), block),
          h("div", { class: "ck-go" }, go)));
        form.appendChild(hint);
        if (r.cut) form.appendChild(h("p", { class: "muted small", text: "Only the newest " + r.files.length + " reports are listed." }));
        suggest();
        function run() {
          var f = r.files[Number(file.value)];
          if (!f) return;
          ui.store("indra.checks.report." + target, f.rel);
          out.textContent = "";
          ui.busy(out, ui.api("/api/checks/report" + ui.hq({ target: target, rel: f.rel, skill: skill.value, block: block.value })), function (c) { showReport(out, c); });
        }
        run();
      });
    }
  }

  function showReport(out, c) {
    var ok = !c.failed;
    var spec = c.skill + (c.block ? ":" + c.block : "");
    out.appendChild(h("div", { class: "card ck-result" },
      h("div", { class: "row ck-result-head" },
        h("span", { class: "ck-big " + (ok ? "ok" : "bad"), text: ok ? "Passes all " + plural(c.passed, "rule") : plural(c.failed, "rule") + " failed" }),
        h("span", { class: "muted", text: ok ? "" : c.passed + " of " + (c.passed + c.failed) + " pass" }),
        h("span", { class: "grow" }), h("span", { class: "muted small", text: plural(c.words, "word") })),
      h("ul", { class: "ck-rules" }, c.rules.slice().sort(function (a, b) { return a.passed - b.passed; }).map(function (r) {
        return h("li", { class: r.passed ? "ok" : "bad" },
          h("span", { class: "pill " + (r.passed ? "ok" : "bad"), text: r.passed ? "passed" : "failed" }),
          h("span", { class: "ck-rulebody" }, h("code", { class: "ck-wrap", text: r.raw }),
            h("span", { class: "muted small", text: (RULE_MEANING[r.rule] ? " " + RULE_MEANING[r.rule] : "") + (r.line ? " (SKILL.md line " + r.line + ")" : "") }),
            r.message ? h("span", { class: "ck-msg", text: r.message }) : null));
      })),
      cmd("indra skills check " + spec + " " + c.rel)));
  }

  // ---- tab: indicators ----------------------------------------------------------------------

  function tabIoc(box) {
    box.appendChild(h("p", { class: "muted ck-lead", text: "Paste any text (a log excerpt, an alert, a report) to list the IP addresses, URLs, domains, hashes, e-mail addresses and CVE ids in it. The text stays on this machine; nothing is looked up." }));
    var ta = h("textarea", { class: "ck-ioc", placeholder: "Paste text here", "aria-label": "Text to extract indicators from", spellcheck: "false" });
    var def = h("input", { type: "checkbox", checked: true });
    var out = h("div", { class: "ck-out" });
    var go = h("button", { type: "button", class: "primary", onclick: function () {
      out.textContent = "";
      if (!ta.value.trim()) { out.appendChild(ui.empty("Paste some text first.")); return; }
      ui.busy(out, ui.api("/api/checks/ioc", { method: "POST", body: { text: ta.value, defang: def.checked } }), function (r) {
        var list = r.indicators || [];
        if (!list.length) { out.appendChild(ui.empty("No indicators in that text.")); return; }
        out.appendChild(h("div", { class: "row ck-bar" },
          ui.pills(Object.keys(r.by_type).map(function (k) { return k + " " + r.by_type[k]; })), h("span", { class: "grow" }),
          h("button", { type: "button", class: "ghost small", onclick: function () { ui.saveFile("indicators.csv", r.csv, "text/csv"); } }, "Download CSV"),
          h("button", { type: "button", class: "ghost small", onclick: function () { ui.jsonFile("indicators.json", list); } }, "Download JSON"),
          h("button", { type: "button", class: "ghost small", onclick: function () { copyText(list.map(function (i) { return i.value; }).join("\n")); } }, "Copy values")));
        out.appendChild(ui.table([
          { key: "type", label: "Type" },
          { key: "value", label: "Value", render: function (i) { return h("code", { class: "ck-wrap", text: i.value }); } },
          { key: "count", label: "Seen", num: true },
          { key: "note", label: "Note" }
        ], list, { filter: true, sort: "type", label: "Indicators" }));
      });
    } }, "Extract");
    box.appendChild(h("div", { class: "card ck-form" }, ta, h("div", { class: "row" }, go, h("label", { class: "check row" }, def, h("span", { text: "defang (hxxp, [.]) so the values are safe to paste" })))));
    box.appendChild(out);
  }

  // ---- the page -----------------------------------------------------------------------------

  ui.page("checks", function (m, arg) {
    m.appendChild(ui.header("Checks", "Mechanical checks of review runs, scanner results, CVSS scores, skills and the reports they write. The same checks as the indra command line."));
    m.appendChild(ui.tabs([
      { id: "run", label: "Review run check", render: tabRun },
      { id: "import", label: "Import scanner results", render: tabImport },
      { id: "cvss", label: "CVSS calculator", render: tabCvss },
      { id: "skills", label: "Skills", render: tabSkills },
      { id: "report", label: "Check a report", render: tabReport },
      { id: "ioc", label: "Indicators", render: tabIoc }
    ], { page: "checks", current: arg, label: "Checks" }));
  }, { nav: "checks" });
});
