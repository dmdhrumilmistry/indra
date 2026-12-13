// The Dependencies page (#/deps): what a target depends on, which of it has
// known vulnerabilities, and the smallest set of upgrades that clears them.
// Its API: src/deck/api_deps.rs (GET /api/deps/list, GET and POST
// /api/deps/audit, POST /api/deps/save). It only registers itself; the `ui`
// it gets is documented at the top of the page registry in app.js.
//
// Package names, versions, summaries, details and links come from manifests
// and advisories: untrusted. Every one goes in as text (h(..., {text}) or a
// text child), never as HTML; links pass ui.safeUrl and open with
// rel="noopener noreferrer". Styles live in pages/deps.css under .pg-deps.
(window.INDRA_EXT = window.INDRA_EXT || []).push(function (ui) {
  "use strict";
  var h = ui.h;
  var SEV = ["critical", "high", "medium", "low", "unknown"];
  var RANK = { critical: 4, high: 3, medium: 2, low: 1, unknown: 0 };
  var SEV_CLS = { critical: "bad", high: "bad", medium: "warn", low: "", unknown: "" };
  var STEP_CLS = { patch: "ok", minor: "warn", major: "bad" };
  var MATCH = {
    api: "api.osv.dev said this exact version is affected.",
    version: "The advisory lists this exact version as affected.",
    range: "This version falls inside one of the advisory's affected version ranges.",
    uncertain: "Uncertain: the installed version could not be compared with the advisory's version ranges (an unusual version format, or ranges given only as git commits), so indra cannot tell whether this version is affected. It is listed so it is not missed: read the advisory's affected versions, or pin an ordinary release version and check again."
  };

  // Kept while the console is open, per harness and target: the inventory
  // (a scan can take a moment on a large tree; "Scan again" refreshes it),
  // the last audit answer, an audit this tab started, and its last error.
  var INV = {}, AUD = {}, MINE = {}, ERR = {};
  // Filters, kept across tab switches.
  var F = { eco: "", direct: "", dev: "", unpinned: false, sev: "", directOnly: false, hideDev: false };
  var OPEN = {};
  var view = null; // what the page shows now: {key, draw}

  function key(i) { return ui.S.h + "|" + i; }
  function tri(v) { return v === true ? "yes" : v === false ? "no" : "-"; }
  function triTitle(v) { return v === null || v === undefined ? "the file does not say" : null; }
  function plural(n, one, many) { return n + " " + (n === 1 ? one : (many || one + "s")); }
  function roleOk() { var r = (ui.S.ov && ui.S.ov.role) || "admin"; return r === "operator" || r === "admin"; }
  function cve(v) { return (v.aliases || []).filter(function (a) { return /^CVE-/.test(a); })[0] || ""; }
  function host(u) { try { return new URL(u).host; } catch (e) { return ""; } }
  function fileSafe(s) { return String(s || "target").replace(/[^A-Za-z0-9._-]+/g, "-").replace(/^-+|-+$/g, "") || "target"; }
  function today() { return new Date().toISOString().slice(0, 10); }
  function since(secs) {
    secs = Math.max(0, Math.floor(secs));
    if (secs < 60) return "less than a minute";
    if (secs < 3600) return plural(Math.floor(secs / 60), "minute");
    if (secs < 86400) return plural(Math.floor(secs / 3600), "hour");
    return plural(Math.floor(secs / 86400), "day");
  }
  // Seconds since the audit ran, by the server's clock (the browser's may differ).
  function ageOf(a) { return (a.now - a.ran_at) + (Date.now() / 1000 - a.seen); }
  function sevPill(s, score) {
    return h("span", { class: "pill deps-sev deps-sev-" + s + (SEV_CLS[s] ? " " + SEV_CLS[s] : ""), text: s + (score !== undefined && score !== null ? " " + Number(score).toFixed(1) : "") });
  }

  // ---- downloads ------------------------------------------------------------
  function mdCell(v) { return String(v === null || v === undefined ? "" : v).replace(/[\r\n]+/g, " ").replace(/\|/g, "\\|"); }
  function mdRow(cells) { return "| " + cells.map(mdCell).join(" | ") + " |"; }
  function csvCell(v) {
    v = String(v === null || v === undefined ? "" : v);
    if (/^[=+\-@\t\r]/.test(v)) v = "'" + v;
    return '"' + v.replace(/"/g, '""') + '"';
  }
  function countsLine(r) {
    var c = r.counts || {};
    return plural(r.vulnerabilities.length, "vulnerability", "vulnerabilities") + " in " + plural(r.vulnerable_packages, "package") + ": " +
      SEV.map(function (s) { return (c[s] || 0) + " " + s; }).join(", ");
  }
  function sourceText(a) { return a.mode === "osv" ? "api.osv.dev" : "the advisories in " + (a.advisories || "?"); }
  function auditCsv(r) {
    var cols = ["severity", "score", "id", "aliases", "package", "ecosystem", "version", "fixed", "direct", "dev", "manifest", "match", "summary", "symbols", "url"];
    return cols.join(",") + "\n" + r.vulnerabilities.map(function (v) {
      var row = { severity: v.severity, score: v.cvss ? v.cvss.score : "", id: v.id, aliases: (v.aliases || []).join(" "), package: v.package, ecosystem: v.ecosystem,
        version: v.version, fixed: (v.fixed || []).join(" "), direct: tri(v.direct), dev: tri(v.dev), manifest: v.manifest, match: v.match, summary: v.summary,
        symbols: (v.symbols || []).join(" "), url: v.url };
      return cols.map(function (c) { return csvCell(row[c]); }).join(",");
    }).join("\n") + "\n";
  }
  function auditMd(a, name) {
    var r = a.result, L = [];
    L.push("# Dependency audit: " + mdCell(name), "");
    L.push("Checked " + new Date(a.ran_at * 1000).toISOString() + " against " + sourceText(a) + ".", "");
    L.push(countsLine(r) + ". " + plural(r.checked, "package version") + " checked; " + plural(r.unpinned, "package") + " unpinned and not checked.", "");
    if (r.vulnerabilities.length) {
      L.push(mdRow(["Severity", "ID", "Aliases", "Package", "Ecosystem", "Version", "Fixed in", "Direct", "Dev", "Manifest", "Match", "Summary"]));
      L.push(mdRow(["---", "---", "---", "---", "---", "---", "---", "---", "---", "---", "---", "---"]));
      r.vulnerabilities.forEach(function (v) {
        L.push(mdRow([v.severity + (v.cvss ? " " + v.cvss.score.toFixed(1) : ""), v.id, (v.aliases || []).join(", "), v.package, v.ecosystem, v.version,
          (v.fixed || []).join(", ") || "none", tri(v.direct), tri(v.dev), v.manifest, v.match, v.summary]));
      });
      L.push("");
    }
    (r.notes || []).forEach(function (n) { L.push("- Note: " + mdCell(n)); });
    return L.join("\n").replace(/\n*$/, "\n");
  }
  function planTo(p) {
    if (p.to) return p.to;
    if (p.version_uncertain || (p.uncertain.length && !p.no_fix.length)) return "uncertain";
    return "no fix available";
  }
  function planMd(a, name) {
    var L = ["# Upgrade plan: " + mdCell(name), "",
      "From the audit of " + new Date(a.ran_at * 1000).toISOString() + " (" + sourceText(a) + "). For each vulnerable package: the smallest version that clears every advisory listed for it. Direct dependencies first, then by highest severity.", ""];
    if (!a.plan.length) { L.push("Nothing to upgrade: the audit found no vulnerability."); return L.join("\n") + "\n"; }
    L.push(mdRow(["Package", "Ecosystem", "Manifest", "Direct", "From", "To", "Step", "Clears", "Highest severity cleared", "No fix available", "Uncertain"]));
    L.push(mdRow(["---", "---", "---", "---", "---", "---", "---", "---", "---", "---", "---"]));
    a.plan.forEach(function (p) {
      L.push(mdRow([p.package, p.ecosystem, p.manifest, tri(p.direct), p.version, planTo(p), p.step || "-", p.clears.join(", ") || "-",
        p.clears_severity || "-", p.no_fix.join(", ") || "-", p.uncertain.join(", ") || "-"]));
    });
    return L.join("\n") + "\n";
  }

  // ---- talking to the server ------------------------------------------------
  function loadInventory(i, force) {
    var k = key(i);
    if (INV[k] && !force) return Promise.resolve(INV[k]);
    return ui.api("/api/deps/list" + ui.hq({ target: i })).then(function (v) { INV[k] = v; return v; });
  }
  function keepAudit(k, a) {
    a.seen = Date.now() / 1000;
    if (!a.now) a.now = a.seen;
    AUD[k] = a;
    return a;
  }
  function loadAudit(i) {
    var k = key(i);
    return ui.api("/api/deps/audit" + ui.hq({ target: i })).then(function (a) { return keepAudit(k, a); });
  }
  function redrawIf(k) { if (view && view.key === k && document.body.contains(view.root)) view.draw(); }

  function runAudit(i, t, mode, rel) {
    var k = key(i);
    MINE[k] = { started: Date.now() / 1000, mode: mode };
    delete ERR[k];
    redrawIf(k);
    var body = { h: ui.S.h, target: i, mode: mode };
    if (mode === "advisories") body.advisories = rel;
    return ui.api("/api/deps/audit", { method: "POST", body: body }).then(function (a) {
      delete MINE[k];
      keepAudit(k, a);
      var r = a.result;
      ui.toast("Checked " + (t ? t.name : "the target") + ": " + plural(r.vulnerabilities.length, "vulnerability", "vulnerabilities") + " in " + plural(r.vulnerable_packages, "package") + ".");
      redrawIf(k);
    }).catch(function (e) {
      delete MINE[k];
      var msg = e.message;
      if (mode === "advisories" && e.status === 404) msg = "Nothing at " + rel + " in the target (" + e.message + "). Name a file or folder of OSV JSON that is inside the target.";
      if (mode === "advisories" && e.status === 403) msg = "That path is not allowed: it must stay inside the target (" + e.message + ").";
      ERR[k] = { mode: mode, message: msg, status: e.status };
      redrawIf(k);
    });
  }

  // ---- the check card -------------------------------------------------------
  function checkCard(i, t, inv, a) {
    var k = key(i);
    var mode = ui.store("indra.deps.mode") === "advisories" ? "advisories" : "osv";
    var rel = ui.store("indra.deps.adv." + k) || "advisories-db";
    var canRun = roleOk();
    var why = ui.blocked("operator");
    var running = MINE[k] || (a && a.running ? { started: a.running.started, mode: a.running.mode, by: a.running.by } : null);

    var path = h("input", { type: "text", value: rel, class: "mono", "aria-label": "Advisories file or folder, relative to the target", placeholder: "advisories-db", spellcheck: "false",
      oninput: function () { ui.store("indra.deps.adv." + k, path.value.trim()); } });
    var hint = h("p", { class: "muted small deps-hint" });
    function radio(val, label) {
      return h("label", { class: "deps-radio" }, h("input", { type: "radio", name: "deps-mode", value: val, checked: mode === val ? "" : null, onchange: function () { mode = val; ui.store("indra.deps.mode", val); sync(); } }), h("span", { text: label }));
    }
    function sync() {
      path.disabled = mode !== "advisories";
      pathRow.hidden = mode !== "advisories";
      hint.textContent = mode === "osv"
        ? "Sends the " + plural(inv.queryable, "pinned package name and version", "pinned package names and versions") + " to api.osv.dev. Nothing else leaves this machine."
        : "Reads OSV-format JSON (one advisory per file, a JSON array, or one per line) from a file or folder inside the target. No network call.";
    }
    var pathRow = h("label", { class: "deps-path" }, h("span", { class: "muted small", text: "Advisories (file or folder in the target)" }), path);
    var btn = h("button", { type: "button", class: "primary", disabled: !canRun || !!running || !inv.manifests.length,
      title: !canRun ? why : !inv.manifests.length ? "No dependency file in this target" : null, onclick: function () {
        if (mode === "advisories") {
          var p = path.value.trim();
          if (!p) { ui.toast("Name the file or folder of OSV advisories, relative to the target.", true); path.focus(); return; }
          runAudit(i, t, "advisories", p);
          return;
        }
        var n = inv.queryable;
        ui.confirm("Check online at api.osv.dev?",
          n ? plural(n, "package name and version", "package names and versions") + " will be sent to api.osv.dev; nothing else leaves this machine."
            : "Nothing in this target is pinned to an exact version, so nothing will be sent.",
          "Send and check").then(function (ok) { if (ok) runAudit(i, t, "osv"); });
      } }, "Check for known vulnerabilities");

    var status = h("div", { class: "deps-status", role: "status", "aria-live": "polite" });
    if (running) {
      status.appendChild(h("div", { class: "row" },
        h("span", { class: "pill run live", text: "Checking " + (running.mode === "osv" ? "online" : "offline") }),
        h("span", { class: "muted small deps-age", "data-start": String(running.started), text: "for " + since(Date.now() / 1000 - running.started) }),
        running.by ? h("span", { class: "muted small", text: "started by " + running.by }) : null));
      status.appendChild(h("p", { class: "muted small", text: "The page stays usable while it runs; the result appears here when it is done." }));
    } else if (ERR[k]) {
      var e = ERR[k];
      status.appendChild(h("div", { class: "note bad", role: "alert" },
        h("b", { text: "The check failed. " }), h("span", { class: "deps-wrap", text: e.message }),
        e.mode === "osv" ? h("p", { class: "small" }, "If this machine cannot reach api.osv.dev, check offline: put OSV advisories (JSON) in a folder inside the target and choose ",
          h("b", { text: "Offline" }), " above.") : null));
    }
    if (a && a.ran) {
      var r = a.result;
      status.appendChild(h("p", { class: "deps-last" },
        h("span", { text: "Last checked " }), h("b", { class: "deps-ago", text: since(ageOf(a)) + " ago" }),
        h("span", { text: " against " + sourceText(a) + (a.mode === "osv" ? " (" + plural(a.sent, "package version") + " sent)" : "") + ", by " + a.by + ", in " + (a.took_ms / 1000).toFixed(1) + " s: " }),
        h("b", { text: plural(r.vulnerabilities.length, "vulnerability", "vulnerabilities") + " in " + plural(r.vulnerable_packages, "package") + "." })));
      status.appendChild(sevPills(r));
      status.appendChild(downloads(i, t, a));
    } else if (!running && !ERR[k]) {
      status.appendChild(h("p", { class: "muted", text: canRun ? "Not checked yet." : "Not checked yet. An operator or admin can run a check; you will see the result here." }));
    }

    var card = h("section", { class: "card deps-check", "aria-label": "Check for known vulnerabilities" },
      h("h3", { text: "Known vulnerabilities" }),
      h("div", { class: "row deps-modes", role: "radiogroup", "aria-label": "Where the advisories come from" }, radio("osv", "Online: api.osv.dev"), radio("advisories", "Offline: advisories in the target")),
      pathRow, hint,
      h("div", { class: "row" }, btn, !canRun ? h("small", { class: "muted", text: why }) : null),
      canRun && ui.S.ov && ui.S.ov.read_only ? h("p", { class: "muted small", text: "indra is running read-only: a check still runs (it writes no file); saving into the target is off." }) : null,
      status);
    sync();
    return card;
  }

  function sevPills(r) {
    var c = r.counts || {};
    return h("div", { class: "chips deps-sevs", "aria-label": "Vulnerabilities by severity" }, SEV.map(function (s) {
      return h("span", { class: "pill deps-sev deps-sev-" + s + (c[s] && SEV_CLS[s] ? " " + SEV_CLS[s] : "") + (c[s] ? "" : " deps-zero"), text: (c[s] || 0) + " " + s });
    }));
  }

  function downloads(i, t, a) {
    var name = t ? t.name : "target", base = "deps-" + fileSafe(name) + "-" + today();
    var why = ui.blocked("operator");
    var save = h("button", { type: "button", disabled: !!why, title: why || "Writes dependencies/.audit-<date>.json in the target, where the sh-dependency-audit skill keeps its raw audit", onclick: function () {
      save.disabled = true;
      ui.api("/api/deps/save", { method: "POST", body: { h: ui.S.h, target: i } }).then(function (s) {
        ui.toast("Saved " + s.path + " in the target" + (s.replaced ? " (replaced the one from earlier today)." : "."));
      }).catch(function (e) { ui.toast(e.message, true); }).then(function () { save.disabled = false; });
    } }, "Save into the target");
    return h("div", { class: "deps-downloads" },
      h("div", { class: "row" },
        h("span", { class: "muted small", text: "Download:" }),
        h("button", { type: "button", class: "ghost", title: "The same JSON as indra deps audit --json", onclick: function () { ui.jsonFile(base + "-audit.json", a.result); } }, "Audit (JSON)"),
        h("button", { type: "button", class: "ghost", onclick: function () { ui.saveFile(base + "-audit.csv", auditCsv(a.result), "text/csv"); } }, "CSV"),
        h("button", { type: "button", class: "ghost", onclick: function () { ui.saveFile(base + "-audit.md", auditMd(a, name), "text/markdown"); } }, "Markdown"),
        h("button", { type: "button", class: "ghost", onclick: function () { ui.saveFile(base + "-upgrade-plan.md", planMd(a, name), "text/markdown"); } }, "Upgrade plan (Markdown)"),
        save),
      why ? h("small", { class: "muted", text: "Saving: " + why }) : null);
  }

  // ---- the agent card -------------------------------------------------------
  function agentCard(i, inv) {
    var k = key(i);
    var offline = h("input", { type: "checkbox", checked: ui.store("indra.deps.mode") === "advisories" ? "" : null });
    var fix = h("select", { "aria-label": "Upgrade plan" }, h("option", { value: "plan", text: "Decisions and an upgrade plan" }), h("option", { value: "none", text: "Decisions only (no upgrade plan)" }));
    fix.value = ui.store("indra.deps.fix") === "none" ? "none" : "plan";
    fix.addEventListener("change", function () { ui.store("indra.deps.fix", fix.value); });
    var btn = ui.agentButton("Audit with an agent", function () {
      var args = "audit .";
      if (offline.checked) {
        var p = (ui.store("indra.deps.adv." + k) || "advisories-db").replace(/\\/g, "/").replace(/^\.\//, "").replace(/\/+$/, "");
        // Only a plain relative path goes into the prompt.
        if (!/^[A-Za-z0-9._-]+(\/[A-Za-z0-9._-]+)*$/.test(p) || /(^|\/)\.\.(\/|$)/.test(p)) {
          ui.toast("The advisories path can hold letters, digits, '.', '_', '-' and '/' only, relative to the target, without '..'.", true);
          return null;
        }
        args += " advisories:./" + p;
      }
      args += " fix:" + fix.value;
      return { prompt: "Use the sh-dependency-audit skill.\n\n" + args, target: i, title: "Audit the dependencies with an agent" };
    });
    return h("section", { class: "card deps-agent", "aria-label": "Audit with an agent" },
      h("h3", { text: "Audit with an agent" }),
      h("p", { class: "muted small", text: "Starts the sh-dependency-audit skill in this target: it decides for each vulnerability, with evidence from the code, whether it matters (fix now, schedule, not affected, unknown) and writes dependencies/<date>-audit.md and .json. It changes no manifest or lockfile." }),
      h("label", { class: "deps-check-label" }, offline, h("span", { text: "Offline: use the advisories path set under Known vulnerabilities" })),
      h("label", { class: "deps-path" }, h("span", { class: "muted small", text: "Write" }), fix),
      h("div", { class: "row" }, btn),
      inv.manifests.length ? null : h("p", { class: "muted small", text: "This target has no dependency file, so the agent will find nothing to audit." }));
  }

  // ---- the inventory tab ----------------------------------------------------
  function select(label, opts, val, on) {
    var s = h("select", { "aria-label": label }, opts.map(function (o) { return h("option", { value: o[0], text: o[1] }); }));
    s.value = val;
    s.addEventListener("change", function () { on(s.value); });
    return s;
  }
  function stat(n, label, title) { return h("div", { class: "stat", title: title || null }, h("b", { text: String(n) }), h("span", { text: label })); }

  function inventoryTab(box, inv) {
    if (!inv.manifests.length) {
      box.appendChild(h("div", { class: "empty deps-empty" },
        h("p", { text: "No dependency file was found in this target (" + inv.dir + ")." }),
        h("p", { text: "indra reads these " + inv.kinds.length + " kinds of file, anywhere below the target except in .git, node_modules, vendor, target, dist, build, .venv, venv, __pycache__ and .security-harness:" }),
        h("div", { class: "chips deps-kinds" }, inv.kinds.map(function (x) { return h("code", { class: "pill", text: x }); })),
        h("p", { text: "Add or commit a lockfile there, or pick another target above." })));
      notes(box, inv.notes);
      return;
    }
    var ecos = Object.keys(inv.counts).sort();
    box.appendChild(h("div", { class: "stats deps-stats" },
      stat(inv.total, plural(inv.total, "package").replace(/^\d+ /, "")),
      ecos.map(function (e) { return stat(inv.counts[e], e); }),
      stat(inv.direct, "direct"), stat(inv.transitive, "transitive"), stat(inv.dev, "dev"),
      stat(inv.unpinned, "unpinned", "No exact version: these cannot be checked for vulnerabilities"),
      stat(inv.manifests.length, plural(inv.manifests.length, "file").replace(/^\d+ /, ""))));
    box.appendChild(h("details", { class: "deps-files", keep: "deps-files" },
      h("summary", { text: "Files read (" + inv.manifests.length + ")" }),
      h("ul", { class: "deps-filelist" }, inv.manifests.map(function (m) {
        return h("li", null, h("code", { class: "deps-wrap", text: m.path }),
          h("span", { class: "muted small", text: " " + m.kind + ", " + plural(m.packages, "package") + (m.unpinned ? ", " + m.unpinned + " unpinned" : "") }));
      }))));
    notes(box, inv.notes);

    var unpinned = h("input", { type: "checkbox", checked: F.unpinned ? "" : null, onchange: function () { F.unpinned = unpinned.checked; apply(); } });
    box.appendChild(h("div", { class: "row deps-filters", role: "group", "aria-label": "Filter the packages" },
      select("Ecosystem", [["", "All ecosystems"]].concat(ecos.map(function (e) { return [e, e + " (" + inv.counts[e] + ")"]; })), ecos.indexOf(F.eco) >= 0 ? F.eco : "", function (v) { F.eco = v; apply(); }),
      select("Direct or transitive", [["", "Direct and transitive"], ["direct", "Direct only"], ["transitive", "Transitive only"], ["unknown", "Not stated in the file"]], F.direct, function (v) { F.direct = v; apply(); }),
      select("Dev or not", [["", "Dev and runtime"], ["runtime", "Not dev"], ["dev", "Dev only"]], F.dev, function (v) { F.dev = v; apply(); }),
      h("label", { class: "deps-check-label" }, unpinned, h("span", { text: "Unpinned only (" + inv.unpinned + ")" }))));

    var cols = [
      { key: "name", label: "Package", render: function (p) { return h("span", { class: "deps-wrap deps-name", text: p.name }); } },
      { key: "version", label: "Version", render: function (p) { return p.version ? h("code", { class: "deps-wrap", text: p.version }) : h("span", { class: "pill warn", title: "No exact version: not checked for vulnerabilities", text: "unpinned" }); } },
      { key: "ecosystem", label: "Ecosystem" },
      { key: "direct", label: "Direct", value: function (p) { return tri(p.direct); }, render: function (p) { return h("span", { title: triTitle(p.direct), text: tri(p.direct) }); } },
      { key: "dev", label: "Dev", value: function (p) { return tri(p.dev); }, render: function (p) { return h("span", { title: triTitle(p.dev), text: tri(p.dev) }); } },
      { key: "manifest", label: "Manifest", render: function (p) { return h("span", { class: "deps-wrap muted small", text: p.manifest }); } }
    ];
    var tbl = ui.table(cols, [], { filter: "Filter by name, version or file", label: "Packages", sort: "name", empty: "No package matches these choices. Set the pickers above back to all." });
    var shown = h("p", { class: "muted small deps-shown" });
    box.appendChild(shown);
    box.appendChild(tbl);
    function apply() {
      var rows = inv.packages.filter(function (p) {
        if (F.eco && p.ecosystem !== F.eco) return false;
        if (F.direct === "direct" && p.direct !== true) return false;
        if (F.direct === "transitive" && p.direct !== false) return false;
        if (F.direct === "unknown" && p.direct !== null) return false;
        if (F.dev === "dev" && p.dev !== true) return false;
        if (F.dev === "runtime" && p.dev === true) return false;
        if (F.unpinned && p.version) return false;
        return true;
      });
      shown.textContent = rows.length === inv.packages.length ? "All " + plural(rows.length, "package") + "." : plural(rows.length, "package") + " of " + inv.packages.length + " match the pickers.";
      tbl.update(rows);
    }
    apply();
  }

  function notes(box, list) {
    if (!list || !list.length) return;
    box.appendChild(h("div", { class: "note warn deps-notes" }, h("b", { text: "Notes" }),
      h("ul", null, list.map(function (n) { return h("li", { class: "deps-wrap", text: n }); }))));
  }

  // ---- the vulnerabilities tab ----------------------------------------------
  function notChecked(box, a) {
    box.appendChild(ui.empty(a && a.running ? "A check is running; the vulnerabilities appear here when it is done."
      : roleOk() ? "Not checked yet. Use \"Check for known vulnerabilities\" above (online, or offline with an advisories folder in the target)."
        : "Not checked yet. An operator or admin can run a check; its result shows here for everyone."));
  }

  function vulnDetail(v, span) {
    var safe = ui.safeUrl(v.url);
    var link = safe ? h("a", { href: safe, target: "_blank", rel: "noopener noreferrer", title: safe, text: host(safe) || safe }) : h("span", { class: "muted", text: v.url ? "(not a web link: " + v.url + ")" : "none" });
    var td = h("td", { colspan: String(span), class: "deps-detail-cell" },
      h("div", { class: "deps-detail" },
        v.summary ? h("p", { class: "deps-summary deps-wrap", text: v.summary }) : h("p", { class: "muted", text: "The advisory has no summary." }),
        v.details && v.details !== v.summary ? h("div", { class: "deps-details deps-wrap", text: v.details }) : null,
        v.symbols && v.symbols.length ? h("div", { class: "deps-symbols" }, h("span", { class: "muted small", text: "Affected symbols: " }), ui.pills(v.symbols.map(function (s) { return { text: s, cls: "deps-symbol" }; }))) : null,
        ui.kv([
          ["Aliases", (v.aliases || []).length ? v.aliases.join(", ") : "none"],
          ["CVSS", v.cvss ? h("span", null, h("code", { class: "deps-wrap", text: v.cvss.vector }), h("span", { text: " score " + v.cvss.score.toFixed(1) })) : "no CVSS v3 vector in the advisory"],
          ["Fixed in", (v.fixed || []).length ? v.fixed.join(", ") : "no fixed version listed"],
          ["Match", MATCH[v.match] || v.match],
          ["Advisory", link]
        ])));
    return h("tr", { class: "deps-detail-row" }, td);
  }

  function vulnsTab(box, a) {
    if (!a || !a.ran) { notChecked(box, a); return; }
    var r = a.result, all = r.vulnerabilities;
    box.appendChild(h("div", { class: "row deps-vhead" }, sevPills(r),
      h("span", { class: "muted small", text: plural(r.checked, "package version") + " checked; " + plural(r.unpinned, "package") + " unpinned and not checked." })));
    if (a.capped) box.appendChild(h("div", { class: "note warn", text: "More advisories were found than indra fetches in full (400): the rest are listed without details, with severity unknown. See the notes below." }));
    notes(box, r.notes);
    if (!all.length) {
      box.appendChild(h("div", { class: "note ok", text: "No known vulnerability in the " + plural(r.checked, "package version") + " checked, against " + sourceText(a) + "." }));
      return;
    }
    var directOnly = h("input", { type: "checkbox", checked: F.directOnly ? "" : null, onchange: function () { F.directOnly = directOnly.checked; apply(); } });
    var hideDev = h("input", { type: "checkbox", checked: F.hideDev ? "" : null, onchange: function () { F.hideDev = hideDev.checked; apply(); } });
    box.appendChild(h("div", { class: "row deps-filters", role: "group", "aria-label": "Filter the vulnerabilities" },
      select("Severity at or above", [["", "Any severity"], ["low", "Low and above"], ["medium", "Medium and above"], ["high", "High and above"], ["critical", "Critical only"]], F.sev, function (v) { F.sev = v; apply(); }),
      h("label", { class: "deps-check-label" }, directOnly, h("span", { text: "Direct only" })),
      h("label", { class: "deps-check-label" }, hideDev, h("span", { text: "Hide dev" }))));
    var unc = all.filter(function (v) { return v.match === "uncertain"; }).length;
    if (unc) box.appendChild(h("p", { class: "muted small", text: plural(unc, "match is", "matches are") + " uncertain: the version could not be compared with the advisory's ranges. Open the row to read why." }));

    var idx = new Map();
    all.forEach(function (v, n) { idx.set(v, n); });
    function okey(v) { return [v.id, v.ecosystem, v.package, v.version, v.manifest].join("|"); }
    var cols = [
      { key: "toggle", label: " ", sort: false, class: "deps-toggle", render: function (v) {
        var on = !!OPEN[okey(v)];
        return h("button", { type: "button", class: "ghost deps-chev", "aria-expanded": on ? "true" : "false", "aria-label": (on ? "Hide" : "Show") + " the details of " + v.id, text: on ? "v" : ">", onclick: function (e) { toggle(v, e.target.closest("tr")); } });
      } },
      { key: "severity", label: "Severity", value: function (v) { return String(RANK[v.severity]) + ("00" + Math.round((v.cvss ? v.cvss.score : 0) * 10)).slice(-3) + " " + v.severity; }, render: function (v) { return sevPill(v.severity, v.cvss ? v.cvss.score : null); } },
      { key: "id", label: "ID", value: function (v) { return v.id + " " + (v.aliases || []).join(" "); }, render: function (v) {
        var c = cve(v);
        return h("div", { class: "deps-id" }, h("code", { class: "deps-wrap", text: v.id }), c && c !== v.id ? h("div", { class: "muted small deps-wrap", text: c }) : null);
      } },
      { key: "package", label: "Package", value: function (v) { return v.package + " " + v.ecosystem; }, render: function (v) { return h("div", null, h("span", { class: "deps-wrap deps-name", text: v.package }), h("div", { class: "muted small", text: v.ecosystem })); } },
      { key: "version", label: "Version", render: function (v) { return h("code", { class: "deps-wrap", text: v.version }); } },
      { key: "fixed", label: "Fixed in", value: function (v) { return (v.fixed || []).join(", "); }, render: function (v) { return v.fixed && v.fixed.length ? h("span", { class: "deps-wrap", text: v.fixed.join(", ") }) : h("span", { class: "muted", text: "no fix" }); } },
      { key: "direct", label: "Direct", value: function (v) { return tri(v.direct); }, render: function (v) { return h("span", { title: triTitle(v.direct), text: tri(v.direct) }); } },
      { key: "dev", label: "Dev", value: function (v) { return tri(v.dev); }, render: function (v) { return h("span", { title: triTitle(v.dev), text: tri(v.dev) }); } },
      { key: "manifest", label: "Manifest", render: function (v) { return h("span", { class: "deps-wrap muted small", text: v.manifest }); } },
      { key: "match", label: "Match", render: function (v) { return h("span", { class: "pill" + (v.match === "uncertain" ? " warn" : ""), title: MATCH[v.match] || null, text: v.match }); } }
    ];
    var tbl = ui.table(cols, [], { filter: "Filter by id, package, version or file", label: "Vulnerabilities", sort: "severity", desc: true,
      empty: "No vulnerability matches these choices.", onRow: function (v, tr) { toggle(v, tr); },
      rowClass: function (v) { return "deps-v deps-v-" + idx.get(v) + (OPEN[okey(v)] ? " deps-open" : ""); } });
    var shown = h("p", { class: "muted small deps-shown" });
    tbl.classList.add("deps-vtable");
    box.appendChild(shown);
    box.appendChild(tbl);

    function toggle(v, tr) {
      var k = okey(v);
      if (OPEN[k]) delete OPEN[k]; else OPEN[k] = true;
      if (tr) place(tr, v);
    }
    // Puts the detail row under an open row (and takes it away when closed).
    function place(tr, v) {
      var on = !!OPEN[okey(v)], next = tr.nextElementSibling;
      var has = next && next.classList.contains("deps-detail-row");
      tr.classList.toggle("deps-open", on);
      var b = tr.querySelector(".deps-chev");
      // Only real changes: the observer below sees every change of the rows.
      if (b && b.getAttribute("aria-expanded") !== (on ? "true" : "false")) {
        b.setAttribute("aria-expanded", on ? "true" : "false");
        b.textContent = on ? "v" : ">";
        b.setAttribute("aria-label", (on ? "Hide" : "Show") + " the details of " + v.id);
      }
      if (on && !has) tr.after(vulnDetail(v, cols.length));
      if (!on && has) next.remove();
    }
    // ui.table draws its rows again on a sort or a filter: open rows stay open.
    new MutationObserver(function () {
      Array.prototype.forEach.call(tbl.querySelectorAll("tr.deps-v.deps-open"), function (tr) {
        var m = /deps-v-(\d+)/.exec(tr.className);
        if (m) place(tr, all[Number(m[1])]);
      });
    }).observe(tbl, { childList: true, subtree: true });

    function apply() {
      var min = F.sev ? RANK[F.sev] : -1;
      var rows = all.filter(function (v) {
        if (min > 0 && RANK[v.severity] < min) return false;
        if (F.directOnly && v.direct !== true) return false;
        if (F.hideDev && v.dev === true) return false;
        return true;
      });
      shown.textContent = rows.length === all.length ? plural(all.length, "vulnerability", "vulnerabilities") + ". Open a row for the summary, details, aliases, CVSS and the advisory link."
        : rows.length + " of " + plural(all.length, "vulnerability", "vulnerabilities") + " match the pickers.";
      tbl.update(rows);
    }
    apply();
  }

  // ---- the upgrade plan tab -------------------------------------------------
  function planTab(box, a, i, t) {
    if (!a || !a.ran) { notChecked(box, a); return; }
    var plan = a.plan;
    if (!plan.length) {
      box.appendChild(h("div", { class: "note ok", text: "Nothing to upgrade: the last check found no known vulnerability." }));
      return;
    }
    var fixable = plan.filter(function (p) { return p.to; }).length;
    box.appendChild(h("div", { class: "row deps-vhead" },
      h("p", { class: "muted small deps-plan-intro", text: "For each vulnerable package: the smallest version that clears every advisory listed for it (the highest of each advisory's smallest fixed version above the installed one). Direct dependencies first, then by highest severity. " +
        (fixable === plan.length ? "Every one has an upgrade." : plural(fixable, "package has", "packages have") + " an upgrade; " + (plan.length - fixable) + (plan.length - fixable === 1 ? " has" : " have") + " none.") }),
      h("button", { type: "button", class: "ghost", onclick: function () { ui.saveFile("deps-" + fileSafe(t ? t.name : "target") + "-" + today() + "-upgrade-plan.md", planMd(a, t ? t.name : "target"), "text/markdown"); } }, "Download (Markdown)")));
    var cols = [
      { key: "package", label: "Package", value: function (p) { return p.package + " " + p.ecosystem; }, render: function (p) { return h("div", null, h("span", { class: "deps-wrap deps-name", text: p.package }), h("div", { class: "muted small", text: p.ecosystem })); } },
      { key: "version", label: "Installed", render: function (p) { return h("code", { class: "deps-wrap", text: p.version }); } },
      { key: "to", label: "Upgrade to", value: planTo, render: function (p) {
        if (p.to) return h("code", { class: "deps-wrap deps-to", text: p.to });
        if (planTo(p) === "uncertain") return h("span", { class: "pill warn", title: p.version_uncertain ? "The installed version has a shape that cannot be compared: not guessed" : "The fixed versions cannot be compared: not guessed", text: "uncertain" });
        return h("span", { class: "pill bad", title: "No advisory for it lists a fixed version above the installed one", text: "no fix available" });
      } },
      { key: "step", label: "Step", render: function (p) { return p.step ? h("span", { class: "pill " + (STEP_CLS[p.step] || ""), text: p.step }) : h("span", { class: "muted", text: "-" }); } },
      { key: "clears", label: "Clears", value: function (p) { return p.clears.length; }, num: true, render: function (p) {
        return h("div", { class: "deps-clears" }, h("span", { text: p.clears.length + " of " + p.advisories.length }), p.clears_severity ? sevPill(p.clears_severity) : null);
      } },
      { key: "severity", label: "Highest", value: function (p) { return RANK[p.severity]; }, render: function (p) { return sevPill(p.severity); } },
      { key: "direct", label: "Direct", value: function (p) { return tri(p.direct); }, render: function (p) { return h("span", { title: triTitle(p.direct), text: tri(p.direct) }); } },
      { key: "manifest", label: "Manifest", render: function (p) { return h("span", { class: "deps-wrap muted small", text: p.manifest }); } },
      { key: "left", label: "Not cleared", sort: false, render: function (p) {
        if (!p.no_fix.length && !p.uncertain.length) return h("span", { class: "muted", text: "-" });
        return h("div", { class: "deps-left" },
          p.no_fix.map(function (id) { return h("div", { class: "small deps-wrap" }, h("code", { text: id }), h("span", { class: "muted", text: ": no fix available" })); }),
          p.uncertain.map(function (id) { return h("div", { class: "small deps-wrap" }, h("code", { text: id }), h("span", { class: "muted", text: ": uncertain, versions not comparable" })); }));
      } }
    ];
    var pt = ui.table(cols, plan, { filter: "Filter by package or file", label: "Upgrade plan" });
    pt.classList.add("deps-ptable");
    box.appendChild(pt);
  }

  // ---- the page -------------------------------------------------------------
  ui.page("deps", function (m, arg) {
    m.appendChild(ui.header("Dependencies", "What a target depends on, which of it has known vulnerabilities, and the smallest set of upgrades that clears them."));
    var root = h("div", { class: "deps-root" });
    var picker = h("div", { class: "row deps-bar" });
    m.appendChild(picker);
    m.appendChild(root);
    var cur = null;

    function draw() {
      if (!cur) return;
      var k = key(cur.i), inv = INV[k], a = AUD[k];
      if (!inv) return;
      root.textContent = "";
      root.appendChild(h("div", { class: "deps-cards" }, checkCard(cur.i, cur.t, inv, a), agentCard(cur.i, inv)));
      var vulnN = a && a.ran ? a.result.vulnerabilities.length : null;
      root.appendChild(ui.tabs([
        { id: "inventory", label: "Inventory", badge: inv.total || null, render: function (box) { inventoryTab(box, inv); } },
        { id: "vulnerabilities", label: "Vulnerabilities", badge: vulnN || null, render: function (box) { vulnsTab(box, a); } },
        { id: "plan", label: "Upgrade plan", badge: a && a.ran && a.plan.length ? a.plan.length : null, render: function (box) { planTab(box, a, cur.i, cur.t); } }
      ], { page: "deps", current: arg, label: "Dependencies" }));
    }

    function show(i, t, force) {
      root.textContent = "";
      cur = null;
      if (i === null || i === undefined) { root.appendChild(ui.empty("Pick a target folder above to see what it depends on.")); return; }
      if (t && t.exists === false) { root.appendChild(ui.empty("This target folder is missing on this machine (" + t.path + "). Pick another one, or fix the path in Settings > Harnesses.")); return; }
      var k = key(i);
      view = { key: k, root: root, draw: draw };
      var rescan = h("button", { type: "button", class: "ghost", title: "Read the dependency files again", onclick: function () { show(i, t, true); } }, "Scan again");
      picker.querySelectorAll(".deps-rescan").forEach(function (x) { x.remove(); });
      picker.appendChild(h("span", { class: "deps-rescan" }, rescan));
      ui.busy(root, Promise.all([loadInventory(i, force), loadAudit(i)]), function () {
        cur = { i: i, t: t };
        draw();
      });
    }

    picker.appendChild(ui.targetPicker(function (i, t) { show(i, t); }, { page: "deps" }));

    // While a check runs (here or started by someone else): follow it; keep the age current.
    ui.every(2000, function () {
      if (!cur || !document.body.contains(root)) return;
      var k = key(cur.i), a = AUD[k];
      Array.prototype.forEach.call(root.querySelectorAll(".deps-age[data-start]"), function (el) {
        el.textContent = "for " + since(Date.now() / 1000 - Number(el.getAttribute("data-start")));
      });
      if (a && a.ran) Array.prototype.forEach.call(root.querySelectorAll(".deps-ago"), function (el) { el.textContent = since(ageOf(a)) + " ago"; });
      if (a && a.running && !MINE[k]) {
        loadAudit(cur.i).then(function (n) { if (!n.running) redrawIf(k); }).catch(function () {});
      }
    });
  }, { nav: "deps" });
});
