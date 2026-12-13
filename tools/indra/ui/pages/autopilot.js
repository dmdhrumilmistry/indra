// The Autopilot page (#/autopilot). Its API: src/deck/api_autopilot.rs. It only
// registers itself; the `ui` it gets is documented at the top of the page
// registry in app.js. Every server string goes in as text, never as HTML;
// styles live in pages/autopilot.css under .pg-autopilot.
//
// Routes: #/autopilot (the start form and the runs of a target) and
// #/autopilot/run/<target index>/<run id>[/<tab>] (one run).
//
// The run folders are written by an agent, so everything read from them is
// untrusted: it is shown as text or through ui.mdOrSource, and never goes into
// a prompt. The only free text in a prompt is what the user types on this page.
(window.INDRA_EXT = window.INDRA_EXT || []).push(function (ui) {
  "use strict";
  var h = ui.h;

  // The status words sh-autopilot writes into state.json, in plain words.
  var STATUS = {
    running: { cls: "run", text: "running", tip: "The run has not finished yet, or it was cut off. Resume continues it." },
    stopped: { cls: "warn", text: "stopped", tip: "The run stopped early (a failed step, a cap). It still wrote a report; resume continues it." },
    complete: { cls: "ok", text: "complete", tip: "Every step ran or was skipped by its test; none ended failed." },
    "complete-with-failures": { cls: "warn", text: "complete with failures", tip: "The run reached its end, and at least one step ended failed." },
    "dry-run": { cls: "", text: "dry run", tip: "Only the plan was printed (PLAN.md); nothing ran." },
    unknown: { cls: "bad", text: "unreadable", tip: "state.json is missing or broken: the folder is half-written." }
  };
  function statusPill(st, live) {
    var s = STATUS[st] || { cls: "", text: st || "?", tip: "" };
    return h("span", { class: "pill " + s.cls + (live ? " live" : ""), title: s.tip || null, text: s.text });
  }
  var RESULT = { done: "ok", failed: "bad", skipped: "" };

  // The run-only-if tests of the prelude's `cond`, in words (raw name as a tooltip).
  var COND = {
    ALWAYS: "always", INDRA: "indra is installed", SOURCE: "a data source works", GIT: "the folder is a git repository",
    HAS_SOURCE: "the folder has source code", RECENT: "a review is under 24 hours old", NEED_REVIEW: "no review is reused",
    NEED_REVIEW_FIX: "no verified review yet", VERIFIED: "there are verified findings", FIXABLE: "there are fixable findings",
    FIX_OK: "you allowed the fixes (G1)", FIXED: "something was fixed", GAPS: "there are coverage gaps",
    MEMORY: "the review is not in memory yet", ENGAGEMENT: "an engagement is active", HAS_STIX: "indra can write STIX",
    HAS_COMPARE: "indra can compare windows", HAS_SILENT: "indra can find silent hosts", RULES_LEFT: "rule budget left",
    PURPLE_RUN: "you approved the plan (G2)", GO_INCIDENT: "you started the incident flow (G3)",
    MALICIOUS: "the verdict is malicious", CONFIRMED: "the hunt confirmed activity", GAP_RESULT: "the hunt found a telemetry gap",
    PR_OK: "a PR number or a git repository", NOITEMS: "there are items"
  };
  var COND_PREFIX = { "DONE:": "done: ", "FAILED:": "failed: ", "EVENTS:": "events in ", "HAS_ALERTS:": "alerts in ",
    "HAS_TUNING:": "noisy rules in ", "HAS_IOCS:": "indicators in ", "HAS_RULE:": "a rule file in detections/" };
  function condText(c) {
    if (COND[c]) return COND[c];
    var p = Object.keys(COND_PREFIX).filter(function (k) { return c.indexOf(k) === 0; })[0];
    return p ? COND_PREFIX[p] + c.slice(p.length) : c;
  }
  var GATE = { G0: "asks before the first step", G1: "asks before fixing code on a new branch", G2: "asks before running the purple-team plan",
    G3: "asks before starting the incident flow", G4: "asks whether to reuse a recent review", G5: "asks which flow you mean" };
  function stepWhat(s) {
    if (s.kind === "skill") return s.what;
    if (s.kind === "gate") return "question " + s.what + (GATE[s.what] ? ": " + GATE[s.what] : "");
    if (s.kind === "report") return "the final report";
    return "command " + String(s.what).split(" ")[0];
  }
  var NEED = { "source code": "source code in the folder", indra: "the indra binary", jq: "jq", "data source": "a data source",
    gh: "gh, signed in", engagement: "an active engagement (INDRA_ENGAGEMENT)", git: "a git repository" };
  var ASK = { never: "Never: take every default, ask nothing", gates: "At the gates: before fixing code, reusing a review or starting an incident",
    always: "Always: the gates, and once more before the first step" };
  // Example requests from docs/guides/autopilot.md.
  var EXAMPLES = ["secure this repo", "start my shift", "handle this alert: webshell detected on web-01", "what are we not detecting", "fix the verified findings"];
  var RESERVED = /^(resume|dry-run|flow:.*|source:.*|ask:.*|config:.*)$/;

  function firstSentence(t) { var m = /^.*?[.!?](\s|$)/.exec(String(t || "")); return (m ? m[0] : String(t || "")).trim(); }
  function utc(s) { return s ? String(s).replace("T", " ").replace(/:\d\dZ$/, "").replace(/Z$/, "") : ""; }
  function secs(s) { var t = Date.parse(s || ""); return isNaN(t) ? 0 : Math.floor(t / 1000); }
  function when(s) { var t = secs(s); return t ? h("span", { title: s + " (UTC)", text: utc(s) }) : h("span", { class: "muted", text: "-" }); }
  function reportHref(t, rel) { return "#/reports/open/" + t + "/" + encodeURIComponent(rel); }
  function runHref(t, id, tab) { return "#/autopilot/run/" + t + "/" + encodeURIComponent(id) + (tab ? "/" + tab : ""); }

  // One link object from the server: a report opens in Reports, a review run
  // on its run page, anything else is plain text.
  function link(t, l) {
    if (!l || !l.text) return null;
    if (l.kind === "report") return h("a", { href: reportHref(t, l.rel), title: "Open " + l.rel + " in Reports", class: "ap-link", text: l.rel });
    if (l.kind === "run") return h("a", { href: "#/run/" + encodeURIComponent(l.key), title: "Open the review run " + l.rel, class: "ap-link", text: l.rel });
    return h("span", { class: "ap-plain", title: l.kind === "file" ? "A file inside the target (" + l.rel + ")" : null, text: l.kind === "file" ? l.rel : l.text });
  }
  function links(t, list) {
    var out = h("span", { class: "ap-ev" });
    (list || []).forEach(function (l) { var el = link(t, l); if (el) out.appendChild(el); });
    return out;
  }

  // Progress: a bar of done, skipped and failed against the rows of the flow.
  function progress(r) {
    var total = Math.max(r.total || 0, r.recorded || 0);
    var bar = h("div", { class: "ap-bar", role: "img", "aria-label": r.done + " done, " + r.skipped + " skipped, " + r.failed + " failed of " + total });
    [["done", r.done], ["skipped", r.skipped], ["failed", r.failed]].forEach(function (x) {
      if (!x[1] || !total) return;
      var i = h("i", { class: "ap-" + x[0], title: x[1] + " " + x[0] });
      i.style.width = (100 * x[1] / total) + "%";
      bar.appendChild(i);
    });
    return bar;
  }
  function progressText(r) {
    if (r.status === "dry-run") return "plan only";
    var total = Math.max(r.total || 0, r.recorded || 0);
    return (r.recorded || 0) + (total ? " of " + total : "") + " steps: " + r.done + " done, " + r.skipped + " skipped, " + r.failed + " failed";
  }

  // The flow sh-autopilot's pick_flow would choose for these words: the
  // flows in pick_data order, the first whose words occur as whole words.
  function guessFlow(flows, req) {
    var text = String(req || "").trim();
    if (!text) return { id: "everything", why: "no words: the everything flow runs" };
    if (/github\.com\/[^/\s]+\/[^/\s]+\/pull\/\d+/i.test(text) || /\b(pr|pull|pull request)\s*#?\d+/i.test(text)) return { id: "pr", why: "a pull request is named" };
    var ordered = flows.filter(function (f) { return f.pick_rank !== null && f.pick_rank !== undefined; })
      .sort(function (a, b) { return a.pick_rank - b.pick_rank; });
    for (var i = 0; i < ordered.length; i++) {
      var f = ordered[i];
      var alt = f.words.map(function (w) { return w.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"); }).join("|");
      if (!alt) continue;
      var m = new RegExp("(^|[^a-z0-9])(" + alt + ")([^a-z0-9]|$)", "i").exec(text);
      if (m) return { id: f.id, why: "the word \"" + m[2] + "\"" };
    }
    return { id: "", why: "" };
  }

  ui.page("autopilot", function (m, arg) {
    var parts = String(arg || "").split("/");
    if (parts[0] === "run" && parts.length >= 3) { runView(m, Number(parts[1]) || 0, parts[2], parts[3] || ""); return; }
    mainView(m);
  }, { nav: "autopilot" });

  // ---- the start form and the runs ---------------------------------------------------
  function mainView(m) {
    m.appendChild(ui.header("Autopilot", "Say what you want in plain words. An agent picks the right indra skills, runs them in order, checks every step, keeps a ledger and writes a report. It never pushes, deploys a rule or takes a response action."));
    var st = { t: null, target: null, src: null, flows: null, info: null };
    // data-nodirty: typing a request is not an unsaved edit; leaving needs no question.
    var formBox = h("div", { class: "card ap-form", "data-nodirty": "true" });
    var runsBox = h("div", { class: "ap-runs" });
    var picker = ui.targetPicker(function (i, t) { st.t = i; st.target = t; drawForm(); loadRuns(); }, { page: "autopilot" });
    m.appendChild(h("div", { class: "ap-top" }, picker));
    m.appendChild(formBox);
    m.appendChild(runsBox);

    // The form keeps its values while the target changes.
    var reqIn = h("textarea", { rows: "2", class: "ap-req", placeholder: "for example: start my shift", "aria-label": "What do you want, in plain words", oninput: update });
    var flowSel = h("select", { "aria-label": "Flow", onchange: update });
    var dry = h("input", { type: "checkbox", onchange: update });
    var askSel = h("select", { "aria-label": "How much to ask", onchange: update });
    var flowInfo = h("div", { class: "ap-flowinfo" });
    var preview = h("div", { class: "ap-preview" });
    var srcNote = h("small", { class: "muted" });
    var srcPicker = null, srcSel = null;
    var why = ui.blocked("operator");
    var startBtn = ui.agentButton("Start autopilot", function () {
      var c = compose();
      if (c.problem) { ui.toast(c.problem, true); return null; }
      return { prompt: c.prompt, target: st.t, title: "Start autopilot" };
    });

    ui.api("/api/autopilot/flows").then(function (v) { st.info = v; st.flows = v.flows || []; fillFlows(); drawForm(); })
      .catch(function (e) { st.info = { found: false, error: e.message, flows: [], ask: ["never", "gates", "always"], ask_default: "gates" }; st.flows = []; fillFlows(); drawForm(); });

    function fillFlows() {
      var keep = flowSel.value;
      flowSel.textContent = "";
      flowSel.appendChild(h("option", { value: "", text: "Pick for me, from my words" }));
      st.flows.forEach(function (f) { flowSel.appendChild(h("option", { value: f.id, text: f.id + ": " + firstSentence(f.meaning) })); });
      flowSel.value = keep;
      askSel.textContent = "";
      (st.info.ask || []).forEach(function (a) { askSel.appendChild(h("option", { value: a, text: ASK[a] || a })); });
      askSel.value = st.info.ask_default || "gates";
    }

    function drawForm() {
      formBox.textContent = "";
      formBox.appendChild(h("h3", { text: "Start a run" }));
      if (!st.target) {
        formBox.appendChild(h("p", { class: "muted", text: "Autopilot works on a target folder: pick one above. If there is none, add a folder for this machine in Machines, or a target in Settings > Harnesses." }));
        return;
      }
      if (!st.info) { formBox.appendChild(h("p", { class: "muted", text: "Loading the flows..." })); return; }
      if (why) formBox.appendChild(h("div", { class: "note warn", text: why + " You can still read every run below." }));
      if (!st.info.found) {
        formBox.appendChild(h("div", { class: "note warn" }, h("b", { text: "Skills folder not found. " }),
          h("span", { text: st.info.error || "The flows could not be read." }),
          h("div", { class: "small muted", text: "You can still start a run with \"Pick for me\": the agent uses the sh-autopilot skill it has installed." })));
      }
      if (!srcPicker) {
        srcPicker = ui.sourcePicker(function (name) {
          if (!srcSel) {
            srcSel = srcPicker.querySelector("select");
            if (srcSel) {
              srcSel.insertBefore(h("option", { value: "", text: "Default: the first source that works" }), srcSel.firstChild);
              var saved = ui.store("indra.autopilot.source") || "";
              srcSel.value = Array.prototype.some.call(srcSel.options, function (o) { return o.value === saved; }) ? saved : "";
              srcSel.addEventListener("change", function () { ui.store("indra.autopilot.source", srcSel.value); });
              name = srcSel.value || null;
            }
          }
          st.src = name || null;
          update();
        }, { page: "autopilot", label: "Data source" });
      }
      var examples = h("div", { class: "chips ap-examples" }, h("span", { class: "muted small", text: "Try:" }), EXAMPLES.slice(0, 3).map(function (x) {
        return h("button", { type: "button", class: "ghost small", onclick: function () { reqIn.value = x; update(); reqIn.focus(); } }, x);
      }));
      formBox.appendChild(h("div", { class: "form ap-fields" },
        h("label", null, h("span", { text: "What do you want?" }), reqIn,
          h("small", { text: "Your own words: they choose the flow and go to the agent as they are. Leave empty to run everything." })),
        examples,
        h("div", { class: "fields" },
          h("label", null, h("span", { text: "Flow" }), flowSel),
          h("div", { class: "ap-src" }, srcPicker, srcNote),
          h("label", null, h("span", { text: "How much to ask" }), askSel)),
        h("label", { class: "check" }, dry, h("span", null, "Dry run ", h("small", { text: "only print the plan (PLAN.md): no skill runs, nothing else is written" })))));
      formBox.appendChild(flowInfo);
      formBox.appendChild(preview);
      formBox.appendChild(h("div", { class: "row ap-go" }, startBtn));
      update();
    }

    // The arguments, in the order sh-autopilot itself prints a new run
    // (new_invocation: target, flow, source, config, request), then dry-run and ask.
    function compose() {
      var words = reqIn.value.split(/\s+/).filter(Boolean);
      var bad = words.filter(function (w) { return RESERVED.test(w); });
      var args = [], problem = "";
      var path = st.target ? st.target.path : "";
      if (/\s/.test(path)) problem = "The target path has a space in it, and sh-autopilot stops on such a path. Use a target folder without spaces.";
      if (bad.length) problem = "These words are options to sh-autopilot, not part of a request: " + bad.join(", ") + ". Use the fields below instead.";
      args.push(path);
      if (flowSel.value) args.push("flow:" + flowSel.value);
      if (st.src) args.push("source:" + st.src);
      var cfg = st.info && st.info.config;
      if (cfg && !/\s/.test(cfg)) args.push("config:" + cfg);
      words.forEach(function (w) { args.push(w); });
      if (dry.checked) args.push("dry-run");
      var def = (st.info && st.info.ask_default) || "gates";
      if (askSel.value && askSel.value !== def) args.push("ask:" + askSel.value);
      var line = args.join(" ");
      return { args: line, command: "/sh-autopilot " + line, prompt: "Use the sh-autopilot skill with exactly these arguments:\n\n" + line, problem: problem };
    }

    function update() {
      if (!st.flows || !st.target) return;
      var chosen = st.flows.filter(function (f) { return f.id === flowSel.value; })[0] || null;
      var guess = chosen ? null : guessFlow(st.flows, reqIn.value);
      var f = chosen || (guess && st.flows.filter(function (x) { return x.id === guess.id; })[0]) || null;
      flowInfo.textContent = "";
      if (!chosen && guess) {
        flowInfo.appendChild(h("p", { class: "small ap-guess" }, guess.id
          ? ["Your words point to the ", h("b", { text: guess.id }), " flow (" + guess.why + "). Choose a flow above to be sure."]
          : st.flows.length ? "No flow matches these words: the agent will ask which flow you mean (or run everything when it may not ask)." : ""));
      }
      if (f) flowInfo.appendChild(flowCard(f));
      // The data source: required, optional or not used by this flow.
      srcNote.textContent = !f ? "" : f.source === "required" ? "This flow needs one." : f.source === "optional" ? "Optional for this flow: steps that need one are skipped without it." : "This flow does not use a data source.";
      srcNote.className = "small " + (f && f.source === "required" ? "ap-req-note" : "muted");
      var c = compose();
      preview.textContent = "";
      preview.appendChild(h("div", { class: "ap-cmdhead small muted", text: "The command the agent gets (in " + st.target.path + "):" }));
      preview.appendChild(h("pre", { class: "view ap-cmd", text: c.command }));
      if (c.problem) preview.appendChild(h("div", { class: "note bad", role: "alert", text: c.problem }));
    }

    function flowCard(f) {
      var needs = (f.needs || []).map(function (n) {
        return { text: (n.level === "required" ? "needs " : "better with ") + (NEED[n.need] || n.need), cls: n.level === "required" ? "warn" : "", title: (n.notes || []).join("\n") };
      });
      var rows = f.steps.map(function (s, i) { return { n: i + 1, s: s }; });
      var table = ui.table([
        { key: "n", label: "#", num: true, value: function (r) { return r.n; } },
        { key: "id", label: "Step", value: function (r) { return r.s.id; }, render: function (r) { return h("code", { text: r.s.id }); } },
        { key: "what", label: "What runs", value: function (r) { return stepWhat(r.s); }, render: function (r) {
          return h("span", null, h("span", { text: stepWhat(r.s) }), r.s.from ? h("small", { class: "muted", text: " (from " + r.s.from + ")" }) : null,
            r.s.each ? h("small", { class: "muted", text: " (one per " + ({ fixed: "fixed finding", gaps: "gap", retest: "finding", sources: "data source" }[r.s.each] || r.s.each) + ")" }) : null);
        } },
        { key: "when", label: "Runs when", sort: false, value: function (r) { return r.s.only_if.map(condText).join(", "); }, render: function (r) {
          return h("span", { title: r.s.only_if.join(", "), text: r.s.only_if.map(condText).join("; ") });
        } },
        { key: "fail", label: "If it fails", value: function (r) { return r.s.on_failure; }, render: function (r) {
          return h("span", { class: "muted", text: { retry: "tries once more", skip: "goes on", stop: "stops the run" }[r.s.on_failure] || r.s.on_failure });
        } }
      ], rows, { label: "Steps of the " + f.id + " flow" });
      return h("details", { class: "ap-flow", keep: "ap-flow" },
        h("summary", null, h("b", { text: f.id }), h("span", { text: ": " + f.meaning }), h("span", { class: "muted small", text: " (" + f.steps.length + " steps)" })),
        h("div", { class: "row ap-needs" }, needs.length ? ui.pills(needs) : h("span", { class: "muted small", text: "Needs nothing special." }),
          f.words.length ? h("small", { class: "muted", text: "Picked by words like: " + f.words.slice(0, 6).join(", ") }) : null),
        table);
    }

    // The runs of the chosen target.
    var lastRuns = null, table = null, live = false, loadedFor = null;
    function loadRuns(quiet) {
      if (st.t === null) { runsBox.textContent = ""; return; }
      var t = st.t;
      if (!quiet || loadedFor !== t) { runsBox.textContent = ""; table = null; }
      var p = ui.api("/api/autopilot/runs" + ui.hq({ target: t }));
      var after = function (v) {
        if (!v || st.t !== t) return;
        loadedFor = t; lastRuns = v.runs;
        live = v.runs.some(function (r) { return r.status === "running" && r.live; });
        if (table) { table.update(v.runs); stamp.textContent = refreshText(); return; }
        drawRuns(v);
      };
      if (quiet) p.then(after).catch(function () { /* the next tick tries again */ });
      else ui.busy(runsBox, p, after);
    }
    var stamp = h("small", { class: "muted" });
    function refreshText() { return live ? "A run is going on: this list refreshes every 5 seconds." : ""; }
    function drawRuns(v) {
      runsBox.textContent = "";
      var t = st.t;
      runsBox.appendChild(h("div", { class: "row ap-runs-head" }, h("h2", { text: "Runs in " + (st.target ? st.target.name : "this target") }),
        h("small", { class: "muted mono", text: "autopilot/" }), stamp,
        h("button", { type: "button", class: "ghost small", onclick: function () { loadRuns(false); } }, "Refresh")));
      stamp.textContent = refreshText();
      if (!v.runs.length) {
        runsBox.appendChild(h("div", { class: "empty ap-empty" },
          h("p", { text: "No autopilot runs in this target yet. Type what you want above and start one; each run gets a folder autopilot/<run id>/ with its ledger and report." }),
          h("p", { class: "small", text: "Requests you could type:" }),
          h("div", { class: "chips ap-examples" }, EXAMPLES.slice(0, 3).map(function (x) {
            return h("button", { type: "button", class: "ghost small", onclick: function () { reqIn.value = x; update(); reqIn.focus(); window.scrollTo(0, 0); } }, x);
          }))));
        return;
      }
      if (v.cut) runsBox.appendChild(h("div", { class: "note warn", text: "Only the newest " + v.cap + " runs are listed." }));
      table = ui.table([
        { key: "started", label: "Started (UTC)", value: function (r) { return r.started || r.id; }, render: function (r) { return r.started ? h("span", { class: "ap-nw" }, when(r.started)) : h("span", { class: "muted mono", text: r.id }); } },
        { key: "request", label: "Request", value: function (r) { return r.request; }, render: function (r) {
          return h("span", { class: "ap-reqcell" }, h("a", { href: runHref(t, r.id), text: r.request || "(no words)" }), h("small", { class: "muted mono", text: r.id }));
        } },
        { key: "flow", label: "Flow", value: function (r) { return r.flow; }, render: function (r) { return r.flow ? h("code", { text: r.flow }) : h("span", { class: "muted", text: "-" }); } },
        { key: "status", label: "Status", value: function (r) { return r.status; }, render: function (r) {
          return h("span", { class: "chips" }, statusPill(r.status, r.live), r.problems && r.problems.length ? h("span", { class: "pill bad", title: r.problems.join("\n"), text: "!" }) : null);
        } },
        { key: "progress", label: "Steps", value: function (r) { return r.done; }, sort: false, render: function (r) {
          if (r.status === "dry-run") return h("span", { class: "muted", text: "plan only" });
          return h("span", { class: "ap-prog", title: progressText(r) }, progress(r),
            h("small", null, h("b", { class: "ap-n-done", text: String(r.done) }), " done, ", String(r.skipped), " skipped, ",
              h("b", { class: r.failed ? "ap-n-failed" : "", text: String(r.failed) }), " failed"));
        } },
        { key: "verdict", label: "Result", value: function (r) { return (r.verdict || "") + " " + (r.result || ""); }, render: function (r) {
          return h("span", { class: "ap-result" }, r.verdict ? h("span", { class: "pill " + ({ malicious: "bad", confirmed: "bad", suspicious: "warn", benign: "ok" }[r.verdict] || ""), text: r.verdict }) : null,
            r.result ? h("small", { class: "muted", text: String(r.result).replace(/^Result:\s*/, "") }) : null);
        } },
        { key: "files", label: "Files", sort: false, value: function (r) { return [r.has_report ? "report" : "", r.has_handover ? "handover" : "", r.has_plan ? "plan" : ""].join(" "); }, render: function (r) {
          return h("span", { class: "chips" }, r.has_report ? h("a", { class: "pill", href: runHref(t, r.id, "report"), text: "report" }) : null,
            r.has_handover ? h("a", { class: "pill", href: runHref(t, r.id, "handover"), text: "handover" }) : null,
            r.has_plan ? h("a", { class: "pill", href: runHref(t, r.id, "plan"), text: "plan" }) : null);
        } },
        { key: "ended", label: "Ended", value: function (r) { return r.ended; }, render: function (r) { return r.ended ? h("span", { class: "ap-nw" }, when(r.ended)) : h("span", { class: "muted", text: r.status === "running" ? "not yet" : "-" }); } }
      ], v.runs, { filter: "Filter by words, flow, status or result", label: "Autopilot runs", onRow: function (r) { location.hash = runHref(t, r.id); } });
      runsBox.appendChild(table);
    }
    ui.every(5000, function () { if (live) loadRuns(true); });
  }

  // ---- one run -----------------------------------------------------------------------
  function runView(m, t, id, tab) {
    var top = h("div"), body = h("div");
    m.appendChild(h("p", { class: "ap-back" }, h("a", { href: "#/autopilot", text: "All autopilot runs" })));
    m.appendChild(top); m.appendChild(body);
    // The same rule the server applies; a bad link answers here, without a request.
    if (!/^[A-Za-z0-9_.-]+$/.test(id) || id.charAt(0) === ".") {
      body.appendChild(ui.empty("\"" + id + "\" is not a run id. Pick a run from the list of all autopilot runs."));
      return;
    }
    var lastMod = null, lastStatus = null;
    function load(first) {
      var p = ui.api("/api/autopilot/run" + ui.hq({ target: t, id: id }));
      var draw = function (r) {
        if (!r) return;
        if (!first && r.modified === lastMod && r.status === lastStatus) return;
        lastMod = r.modified; lastStatus = r.status;
        top.textContent = ""; body.textContent = "";
        drawRun(r);
      };
      if (first) ui.busy(body, p, draw);
      else p.then(draw).catch(function () { /* try again on the next tick */ });
    }
    load(true);
    ui.every(4000, function () { if (lastStatus === "running") load(false); });

    function drawRun(r) {
      var title = r.request || "(no words: the everything flow)";
      top.appendChild(ui.header(title, null, [statusPill(r.status, r.live)]));
      var facts = h("div", { class: "row ap-facts" },
        h("code", { text: r.id }),
        r.flow ? h("span", null, "flow ", h("b", { text: r.flow }), r.flow_source ? h("span", { class: "muted", text: " (" + r.flow_source + ")" }) : null) : null,
        r.started ? h("span", { class: "muted" }, "started ", when(r.started), r.ended ? [", ended ", when(r.ended)] : null) : null);
      top.appendChild(facts);
      var prog = h("div", { class: "card ap-progress" });
      if (r.status === "dry-run") {
        var pc = r.plan_counts || {};
        prog.appendChild(h("p", null, h("b", { text: "A dry run: " }), "the plan of the " + (r.flow || "chosen") + " flow, nothing ran. ",
          r.plan_counts ? h("span", { text: pc.run + " step(s) would run, " + pc.skip + " would be skipped, " + pc.depends + " depend on what earlier steps find." }) : null));
      } else {
        prog.appendChild(h("div", { class: "row" }, h("b", { text: progressText(r) }),
          r.verdict ? h("span", null, "verdict ", h("span", { class: "pill " + ({ malicious: "bad", confirmed: "bad", suspicious: "warn", benign: "ok" }[r.verdict] || ""), text: r.verdict })) : null));
        prog.appendChild(progress(r));
        if (r.result) prog.appendChild(h("p", { class: "small", text: r.result }));
      }
      if (r.open_step) prog.appendChild(h("p", { class: "small" }, h("b", { text: "Open now: " }), "step " + r.open_step.n + " (" + r.open_step.step + ", " + r.open_step.what + ")."));
      if (r.status === "running" && !r.live && r.modified) prog.appendChild(h("p", { class: "small muted", text: "Nothing in this run folder changed for " + ui.ago(r.modified).replace(/ ago$/, "") + ": its agent probably stopped. Resume continues it." }));
      (r.problems || []).forEach(function (p) { prog.appendChild(h("div", { class: "note bad", text: p })); });
      prog.appendChild(resumeBox(r));
      top.appendChild(prog);

      var defs = [{ id: "ledger", label: "Ledger", badge: r.ledger.length || null, render: function (box) { ledgerTab(box, r); } }];
      if (r.plan || r.status === "dry-run") defs.push({ id: "plan", label: "Plan", render: function (box) { textTab(box, r.plan, r.id + "-PLAN.md", "This dry run wrote no PLAN.md: it was cut off before its plan."); } });
      defs.push({ id: "report", label: "Report", render: function (box) {
        textTab(box, r.report, r.id + "-REPORT.md", r.status === "dry-run" ? "A dry run has no report: its result is the plan." : r.status === "running" ? "No report yet: it is written as the last step." : "This run has no REPORT.md.", "autopilot/" + r.id + "/REPORT.md");
      } });
      if (r.handover || r.flow === "shift") defs.push({ id: "handover", label: "Handover", render: function (box) {
        textTab(box, r.handover, r.id + "-HANDOVER.md", "No handover note yet: the shift flow writes it near the end.", "autopilot/" + r.id + "/HANDOVER.md");
      } });
      defs.push({ id: "state", label: "State", render: function (box) { stateTab(box, r); } });
      body.appendChild(ui.tabs(defs, { page: "autopilot/run/" + t + "/" + encodeURIComponent(r.id), current: tab, label: "Run sections" }));
    }

    function resumeBox(r) {
      var box = h("div", { class: "ap-resume" });
      if (!r.resume || !r.resume.allowed) {
        box.appendChild(h("p", { class: "small muted" }, h("b", { text: "Resume is not offered. " }), (r.resume && r.resume.why) || ""));
        return box;
      }
      var tg = null;
      ui.api("/api/targets" + ui.hq()).then(function (l) { tg = (l || [])[t] || null; }).catch(function () { /* the dialog shows the index */ });
      box.appendChild(h("div", { class: "row" }, ui.agentButton("Resume this run", function () {
        if (!tg) { ui.toast("The target folder is not known yet; try again in a moment.", true); return null; }
        var line = tg.path + " resume";
        return { prompt: "Use the sh-autopilot skill with exactly these arguments:\n\n" + line, target: t, title: "Resume autopilot run " + r.id };
      }, "primary"), h("small", { class: "muted", text: "Starts sh-autopilot with resume in this target: it closes a step left open, then continues at the first unfinished step." })));
      if (r.live) box.appendChild(h("div", { class: "note warn", text: "This run changed " + ui.ago(r.modified) + ". If its agent is still working, do not resume it: two agents would write the same ledger." }));
      return box;
    }

    function ledgerTab(box, r) {
      if (!r.ledger.length) {
        box.appendChild(ui.empty(r.status === "dry-run" ? "A dry run records no steps: see the Plan tab." : "No step is recorded yet. The ledger (steps.md) gets one row as each step ends."));
      } else {
        box.appendChild(ui.table([
          { key: "n", label: "#", num: true },
          { key: "step", label: "Step", render: function (x) { return h("code", { class: "ap-nw", text: x.step }); } },
          { key: "what", label: "What ran" },
          { key: "result", label: "Result", render: function (x) { return h("span", { class: "pill " + (RESULT[x.result] || ""), text: x.result }); } },
          { key: "started", label: "Started", render: function (x) { return h("span", { class: "mono ap-nw", title: x.started, text: utc(x.started) }); } },
          { key: "ended", label: "Ended", render: function (x) { return h("span", { class: "mono ap-nw", title: x.ended, text: utc(x.ended).slice(11) || "-" }); } },
          { key: "evidence", label: "Evidence", sort: false, value: function (x) { return x.evidence_text; }, render: function (x) { return links(t, x.evidence); } },
          { key: "note", label: "Note", class: "ap-note" }
        ], r.ledger, { filter: "Filter the steps", label: "Ledger", rowClass: function (x) { return x.result === "failed" ? "ap-failed" : x.result === "skipped" ? "ap-skipped" : ""; } }));
      }
      var left = (r.expected || []).filter(function (x) { return !x.recorded; });
      if (left.length && r.status !== "dry-run") {
        box.appendChild(h("div", { class: "ap-left" }, h("h4", { text: r.status === "running" || r.status === "stopped" ? "Steps not recorded yet" : "Steps that never ran" }),
          ui.pills(left.map(function (x) { return { text: x.id + " " + x.what, title: x.id }; })),
          r.status === "stopped" ? h("p", { class: "small muted", text: "A stopped run skips to its report; resume runs these if the run is resumed." }) : null));
      }
      if ((r.verdicts || []).length) {
        box.appendChild(h("h4", { text: "Verdicts (verdicts.txt)" }));
        box.appendChild(h("ul", { class: "ap-verdicts" }, r.verdicts.map(function (v) {
          return h("li", null, h("span", { class: "pill " + ({ malicious: "bad", confirmed: "bad", suspicious: "warn", benign: "ok" }[v.verdict] || ""), text: v.verdict || "?" }),
            " ", h("span", { class: "muted", text: v.kind + ": " }), link(t, v.file));
        })));
      }
    }

    function textTab(box, f, name, none, rel) {
      if (!f || (!f.text && !f.error)) { box.appendChild(ui.empty(none)); return; }
      if (f.error) { box.appendChild(h("div", { class: "note bad", text: f.error })); return; }
      box.appendChild(h("div", { class: "row ap-texthead" },
        h("button", { type: "button", onclick: function () { ui.saveFile(name, f.text, "text/markdown"); } }, "Download"),
        rel ? h("a", { href: reportHref(t, rel), class: "small", text: "Open in Reports" }) : null,
        f.cut ? h("span", { class: "pill warn", text: "only the first 1 MB is shown" }) : null,
        f.modified ? h("small", { class: "muted", text: "written " + ui.ago(f.modified) }) : null));
      box.appendChild(h("div", { class: "view md-view ap-md" + (/-PLAN\.md$/.test(name) ? " ap-plan" : "") }, ui.mdOrSource(f.text)));
    }

    function stateTab(box, r) {
      var s = r.state;
      if (!s) {
        box.appendChild(ui.empty("No readable state.json in this run folder." + ((r.problems || []).length ? " " + r.problems.join(" ") : "")));
      } else {
        var c = s.counts || {}, l = s.lists || {}, g = s.git || {};
        var str = function (x) { return x === null || x === undefined ? "" : typeof x === "object" ? JSON.stringify(x) : String(x); };
        box.appendChild(h("div", { class: "grid ap-state" },
          h("div", { class: "card" }, h("h4", { text: "The run" }), ui.kv([
            ["Status", statusPill(s.status, r.live)], ["Request", str(s.request) || "(none)"], ["Flow", str(s.flow) + (s.flow_source ? " (" + s.flow_source + ")" : "")],
            ["Ask", str(s.ask)], ["Dry run", s.dry_run ? "yes" : "no"], ["Started", s.started_utc ? when(s.started_utc) : "-"], ["Ended", s.ended_utc ? when(s.ended_utc) : "-"],
            ["Consecutive failures", str(s.consecutive_failures)]])),
          h("div", { class: "card" }, h("h4", { text: "What it found" }), ui.kv([
            ["Verdict", str(s.verdict)], ["Verified findings", str(c.verified)], ["Fixable", str(c.fixable)], ["Fixed", str(c.fixed)],
            ["Coverage gaps", str(c.gaps)], ["Rules drafted", str(c.rules_drafted)], ["Incidents", str(c.incidents)], ["Indicators swept", str(c.indicators_swept)],
            ["Fixable ids", str(l.fixable_ids)], ["Fixed ids", str(l.fixed_ids)], ["Wanted techniques", str(l.wanted)], ["Gaps", str(l.gaps)], ["New rules", str(l.new_rules)],
            ["Fix branch", str(s.fix_branch)]])),
          h("div", { class: "card" }, h("h4", { text: "This machine, when it ran" }), ui.kv([
            ["Data source", str(s.source) + (s.source_kind ? " (" + s.source_kind + ")" : "")], ["Sources", (s.siem || []).map(function (x) { return x && x.name; }).filter(Boolean).join(", ")],
            ["indra", s.indra ? str(s.indra_version) || "yes" : "no"], ["jq", s.jq ? "yes" : "no"], ["gh", s.gh ? "yes" : "no"],
            ["Source code", s.has_source ? "yes" : "no"], ["Engagement", s.engagement ? "active" : "no"],
            ["Git", g.is_repo ? str(g.branch) + (g.dirty ? " (uncommitted changes)" : "") : "not a repository"]]))));
      }
      var where = (r.paths || []).map(function (p) { return [p.label, link(t, p.link)]; });
      if (s && s.work_dir) where.unshift(["Work folder", h("code", { text: str(s.work_dir) })]);
      if (where.length) {
        box.appendChild(h("h4", { text: "Where its results are" }));
        box.appendChild(h("div", { class: "ap-where" }, ui.kv(where)));
      }
      box.appendChild(h("h4", { text: "Files in " + r.dir + "/" }));
      box.appendChild(h("ul", { class: "ap-files" }, (r.files || []).map(function (f) {
        return h("li", null, link(t, f.link) || h("span", { text: f.rel }), h("small", { class: "muted", text: " " + ui.bytes(f.size) }));
      })));
      if (r.files_cut) box.appendChild(h("p", { class: "small muted", text: "Only the first 500 files are listed." }));
      if (s) box.appendChild(h("details", { class: "ap-raw" }, h("summary", { text: "state.json as written" }), ui.codeView(JSON.stringify(s, null, 2), { lang: "json" })));
    }
  }
});
