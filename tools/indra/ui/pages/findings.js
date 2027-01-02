// The Findings page (#/findings): every problem the reviews found, once, and
// what happens to each until it is closed. Its API: src/deck/api_findings.rs.
// It only registers itself; the `ui` it gets is documented at the top of the
// page registry in app.js. Every server string goes in as text, never as
// HTML; styles live in pages/findings.css under .pg-findings.
//
// Routes
//   #/findings            the list
//   #/findings/<stage>    only one stage: new, confirmed, fixing, verify, closed
//   #/findings/<id>       one finding opened (a fingerprint alone works too)
(window.INDRA_EXT = window.INDRA_EXT || []).push(function (ui) {
  "use strict";
  var h = ui.h, plural = ui.plural;
  var PAGE = 50;
  // id, name, what it means
  var STAGES = [
    ["new", "New", "Nobody looked at it yet"],
    ["confirmed", "Confirmed", "It is real and has to be fixed"],
    ["fixing", "In progress", "Somebody is fixing it"],
    ["verify", "To verify", "The fix is in: check that it works"],
    ["closed", "Closed", "Fixed, a false alarm, or accepted"]
  ];
  var WHY = { fixed: "Fixed", "false-positive": "False alarm", "accepted-risk": "Risk accepted", duplicate: "Duplicate" };
  var SEV = ["critical", "high", "medium", "low", "info"];
  var KINDS = { jira: "Jira", github: "GitHub", clickup: "ClickUp", linear: "Linear", custom: "webhook", mcp: "MCP" };
  // What was chosen stays while the console is open.
  var st = { stage: null, sev: "", owner: "", q: "", sort: "sev", page: 0, id: null };

  function rank(s) { var i = SEV.indexOf(s); return i < 0 ? 9 : i; }
  function label(stage) { return (STAGES.filter(function (s) { return s[0] === stage; })[0] || [stage, stage])[1]; }
  function sev(s) { return h("span", { class: "sev sev-" + (s || "info"), text: s || "?" }); }
  function where(f) { return (f.file || "") + (f.line !== null && f.line !== undefined && f.line !== "" ? ":" + f.line : ""); }
  function day(ts) { return ts ? new Date(ts * 1000).toISOString().slice(0, 10) : ""; }
  function dest(c) { return (c.team || c.name) + " (" + (KINDS[c.kind] || c.kind) + (c.server ? " " + c.server : "") + (c.project ? " " + c.project : "") + ")"; }
  // Only sent there: indra cannot ask such a tracker about a ticket later.
  function oneWay(t) { return t.kind === "custom" || t.kind === "mcp"; }
  function text(v) { return v === null || v === undefined ? "" : typeof v === "object" ? JSON.stringify(v, null, 2) : String(v); }

  ui.page("findings", function (m, arg) {
    var all = [], conns = [], picked = {}, item = null, noEdit = ui.blocked("operator");
    if (arg && STAGES.some(function (s) { return s[0] === arg; })) { st.stage = arg; st.id = null; st.page = 0; }
    else if (arg) st.id = arg;
    else st.id = null;

    var acts = h("span", { class: "row" });
    m.appendChild(ui.header("Findings", "Every problem the reviews found, and what happens to each until it is closed.", acts));
    var strip = h("div", { class: "fi-strip", role: "group", "aria-label": "Stages" });
    var body = h("div", { class: "fi-body" }), listBox = h("section", { class: "fi-list", "aria-label": "List" }), detail = h("aside", { class: "fi-detail", "aria-label": "Finding" });
    m.appendChild(strip); m.appendChild(body); body.appendChild(listBox); body.appendChild(detail);

    // ---- the list
    var q = h("input", { type: "search", placeholder: "Search title, file, owner or ticket", "aria-label": "Search findings", oninput: function () { st.q = q.value; st.page = 0; drawRows(); } });
    q.value = st.q;
    function sel(name, label2) { return h("select", { "aria-label": label2, onchange: function (e) { st[name] = e.target.value; st.page = 0; drawRows(); } }); }
    var sevSel = sel("sev", "Severity"), ownSel = sel("owner", "Owner"), sortSel = sel("sort", "Sort");
    [["", "All severities"]].concat(SEV.map(function (s) { return [s, s.charAt(0).toUpperCase() + s.slice(1)]; })).forEach(function (o) { sevSel.appendChild(h("option", { value: o[0], text: o[1] })); });
    [["sev", "Worst first"], ["new", "Newest first"], ["due", "Due first"]].forEach(function (o) { sortSel.appendChild(h("option", { value: o[0], text: o[1] })); });
    sevSel.value = st.sev; sortSel.value = st.sort;
    var bulk = h("div", { class: "fi-bulk", hidden: true }), rowsBox = h("div", { class: "fi-rows" }), foot = h("div", { class: "fi-foot" });
    listBox.appendChild(h("div", { class: "fi-filters" }, q, sevSel, ownSel, sortSel));
    listBox.appendChild(bulk); listBox.appendChild(rowsBox); listBox.appendChild(foot);

    function load(keep) {
      return ui.api("/api/findings" + ui.hq()).then(function (r) {
        all = r.findings; conns = r.connectors;
        drawActs(r); drawStrip(r.counts); drawOwners(); drawRows();
        if (st.id && !keep) {
          var hit = all.filter(function (f) { return f.id === st.id || f.fingerprint === st.id; })[0];
          if (hit) open(hit.id, true); else { st.id = null; drawDetail(null); ui.toast("That finding is not here any more: its run may have been deleted.", true); }
        } else if (!st.id) drawDetail(null);
        body.hidden = strip.hidden = !all.length;
        if (!all.length) { if (!none.parentNode) m.appendChild(none); } else none.remove();
      }).catch(function (e) { rowsBox.textContent = ""; rowsBox.appendChild(h("div", { class: "note bad", role: "alert", text: e.message })); });
    }
    var none = ui.empty("Start a review, or bring in what your scanners found. Each problem shows up here, and you follow it until it is fixed.", { title: "No findings yet", actions: [
      h("a", { class: "btn primary", href: "#/welcome/review", text: "Check my code" }), h("a", { class: "btn", href: "#/checks/import", text: "Import scanner results" })] });

    function drawActs(r) {
      acts.textContent = "";
      if (!r.total) return;
      if (all.some(function (f) { return f.ticket && !oneWay(f.ticket) && f.state !== "closed"; }))
        acts.appendChild(h("button", { type: "button", disabled: !!noEdit, title: noEdit || "Ask the trackers how the tickets are doing. A ticket that is done moves its finding to To verify.", onclick: function (e) {
          var b = e.target; b.disabled = true;
          ui.api("/api/findings/sync", { method: "POST", body: { h: ui.S.h } }).then(function (x) {
            ui.toast(x.errors.length ? x.errors[0] : plural(x.checked, "ticket") + " checked, " + plural(x.to_verify, "finding") + " to verify", x.errors.length > 0);
            return changed();
          }).catch(function (x) { ui.toast(x.message, true); }).then(function () { b.disabled = false; });
        } }, "Sync tickets"));
      acts.appendChild(h("button", { type: "button", title: "The findings listed now, as a spreadsheet file", onclick: saveCsv }, "Download"));
      acts.appendChild(h("a", { class: "btn", href: "#/checks/import", text: "Import results" }));
    }
    function drawStrip(counts) {
      strip.textContent = "";
      var open = counts["new"] + counts.confirmed + counts.fixing + counts.verify;
      [[null, "All open", "Everything that is not closed", open]].concat(STAGES.map(function (s) { return [s[0], s[1], s[2], counts[s[0]]]; })).forEach(function (s) {
        strip.appendChild(h("button", { type: "button", class: "fi-stage" + (s[0] ? " c-" + s[0] : ""), "aria-pressed": String(st.stage === s[0]), title: s[2], onclick: function () {
          st.stage = s[0]; st.page = 0; drawStrip(counts); drawRows();
          address(st.id || s[0]);
        } }, h("b", { text: String(s[3]) }), h("span", { text: s[1] })));
      });
    }
    function drawOwners() {
      var names = {}; all.forEach(function (f) { if (f.owner) names[f.owner] = 1; });
      ownSel.textContent = "";
      [["", "All owners"], ["-", "No owner"]].concat(Object.keys(names).sort().map(function (n) { return [n, n]; })).forEach(function (o) { ownSel.appendChild(h("option", { value: o[0], text: o[1] })); });
      if (st.owner && st.owner !== "-" && !names[st.owner]) st.owner = "";
      ownSel.value = st.owner;
    }
    function shown() {
      var words = st.q.trim().toLowerCase().split(/\s+/).filter(Boolean);
      return all.filter(function (f) {
        if (st.stage ? f.state !== st.stage : f.state === "closed") return false;
        if (st.sev && f.severity !== st.sev) return false;
        if (st.owner === "-" ? f.owner : st.owner && f.owner !== st.owner) return false;
        var t = [f.finding, f.title, f.file, f["class"], f.owner, f.ticket ? f.ticket.key : "", f.target.name].join(" ").toLowerCase();
        return words.every(function (w) { return t.indexOf(w) >= 0; });
      }).sort(function (a, b) {
        var s = rank(a.severity) - rank(b.severity), n = b.last_seen - a.last_seen;
        if (st.sort === "new") return n || s;
        if (st.sort === "due") return (a.due || "9999").localeCompare(b.due || "9999") || s || n;
        return s || n;
      });
    }
    function drawRows() {
      var list = shown(), pages = Math.max(1, Math.ceil(list.length / PAGE));
      st.page = Math.min(st.page, pages - 1);
      var part = list.slice(st.page * PAGE, (st.page + 1) * PAGE);
      rowsBox.textContent = ""; foot.textContent = "";
      // Only what is listed can be picked: nothing changes out of sight.
      var ids = {}; list.forEach(function (f) { ids[f.id] = 1; });
      Object.keys(picked).forEach(function (k) { if (!ids[k]) delete picked[k]; });
      drawBulk();
      if (!list.length) {
        rowsBox.appendChild(h("p", { class: "fi-none muted", text: st.q || st.sev || st.owner ? "Nothing matches these filters." : st.stage ? "Nothing here. " + STAGES.filter(function (s) { return s[0] === st.stage; })[0][2] + "." : "Nothing is open. Well done." }));
        return;
      }
      var many = all.some(function (f) { return f.target.path !== all[0].target.path; });
      var allBox = h("input", { type: "checkbox", "aria-label": "Select all on this page", onchange: function () { part.forEach(function (f) { if (allBox.checked) picked[f.id] = 1; else delete picked[f.id]; }); drawRows(); } });
      allBox.checked = part.every(function (f) { return picked[f.id]; });
      var tb = h("tbody", null, part.map(function (f) {
        var box = h("input", { type: "checkbox", "aria-label": "Select " + f.title, onchange: function () { if (box.checked) picked[f.id] = 1; else delete picked[f.id]; drawBulk(); } });
        box.checked = !!picked[f.id];
        var tr = h("tr", { class: "click" + (f.id === st.id ? " on" : ""), "data-id": f.id },
          noEdit ? null : h("td", { class: "fi-pick" }, box),
          h("td", null, sev(f.severity)),
          h("td", { class: "fi-what" }, h("button", { type: "button", class: "fi-open", onclick: function () { open(f.id); } }, f.title || f.file),
            h("div", { class: "fi-where", text: (many ? f.target.name + "  " : "") + where(f) }),
            flags(f)),
          h("td", { class: "fi-own" + (f.owner ? "" : " muted"), text: f.owner || "No owner" }),
          h("td", { class: "fi-tick" }, f.ticket ? f.ticket.key : noEdit || cannot(f) ? h("span", { class: "muted", text: "-" }) :
            h("button", { type: "button", class: "small", "aria-label": "Create a ticket for " + (f.title || f.file), title: toWhom(f), onclick: function (e) { quickTicket(f, e.target); } }, "Create")),
          st.stage === null || st.stage === "closed" ? h("td", { class: "fi-state" }, stagePill(f)) : null);
        tr.addEventListener("click", function (e) { if (!e.target.closest("a, button, input, .fi-pick")) open(f.id); });
        return tr;
      }));
      rowsBox.appendChild(h("table", null, h("thead", null, h("tr", null, noEdit ? null : h("th", { class: "fi-pick" }, allBox),
        ["Severity", "Finding", "Owner", "Ticket"].concat(st.stage === null ? ["Stage"] : st.stage === "closed" ? ["Closed as"] : []).map(function (t) { return h("th", { scope: "col", text: t }); }))), tb));
      tb.addEventListener("keydown", function (e) {
        if ((e.key !== "ArrowDown" && e.key !== "ArrowUp") || !e.target.classList.contains("fi-open")) return;
        var btns = Array.prototype.slice.call(tb.querySelectorAll(".fi-open")), to = btns[btns.indexOf(e.target) + (e.key === "ArrowDown" ? 1 : -1)];
        if (to) { e.preventDefault(); to.focus(); }
      });
      var from = st.page * PAGE;
      foot.appendChild(h("span", { class: "muted", text: (from + 1) + " to " + (from + part.length) + " of " + list.length }));
      if (pages > 1) foot.appendChild(h("span", { class: "row" },
        h("button", { type: "button", disabled: st.page === 0, onclick: function () { st.page--; drawRows(); rowsBox.scrollTop = 0; } }, "Previous"),
        h("button", { type: "button", disabled: st.page >= pages - 1, onclick: function () { st.page++; drawRows(); rowsBox.scrollTop = 0; } }, "Next")));
    }
    function stagePill(f) { return h("span", { class: "fi-pill c-" + f.state, text: f.state === "closed" ? WHY[f.resolution] || "Closed" : label(f.state) }); }
    function flags(f) {
      var out = [];
      if (f.overdue) out.push(["bad", "overdue"]);
      if (f.reopened && f.state !== "closed") out.push(["bad", "open again"]);
      if (f.state === "verify" && f.retest && f.retest.verdict === "fixed") out.push(["ok", "retest says fixed"]);
      if (f.missing && f.state !== "verify") out.push(["ok", "not in the newest review"]);
      if (!f.verified && f.state === "new") out.push(["warn", "not double-checked"]);
      return out.length ? h("div", { class: "fi-flags" }, out.map(function (x) { return h("span", { class: "pill " + x[0], text: x[1] }); })) : null;
    }
    function drawBulk() {
      var ids = Object.keys(picked), n = ids.length;
      bulk.textContent = ""; bulk.hidden = !n;
      if (!n) return;
      var list = all.filter(function (f) { return picked[f.id]; });
      bulk.appendChild(h("b", { text: n + " selected" }));
      bulk.appendChild(h("button", { type: "button", onclick: function () { ticketDlg(list); } }, "Create tickets"));
      bulk.appendChild(h("button", { type: "button", onclick: function () { assignDlg(list); } }, "Assign"));
      var mv = h("select", { "aria-label": "Move to", onchange: function () {
        var to = mv.value; mv.value = "";
        if (to === "closed") closeDlg(list); else if (to) update(ids, { state: to, tell_ticket: true }, plural(n, "finding") + ": " + label(to));
      } }, h("option", { value: "", text: "Move to..." }), STAGES.map(function (s) { return h("option", { value: s[0], text: s[0] === "closed" ? "Close..." : s[1] }); }));
      bulk.appendChild(mv);
      bulk.appendChild(h("button", { type: "button", class: "ghost", onclick: function () { picked = {}; drawRows(); } }, "Clear"));
    }

    // ---- one finding
    // The address follows without drawing the page again.
    function address(to) { var a = "#/findings" + (to ? "/" + encodeURIComponent(to) : ""); history.replaceState(null, "", a); ui.S.hash = a; }
    function open(id, quiet) {
      st.id = id; address(id);
      Array.prototype.forEach.call(rowsBox.querySelectorAll("tr[data-id]"), function (r) { r.classList.toggle("on", r.dataset.id === id); });
      body.classList.add("one");
      return ui.api("/api/findings/item" + ui.hq({ id: id })).then(function (f) {
        if (st.id !== id) return;
        item = f; drawDetail(f);
        if (!quiet) { detail.scrollTop = 0; var t = detail.querySelector("h2"); if (t) t.focus({ preventScroll: true }); }
      }).catch(function (e) { ui.toast(e.message, true); });
    }
    function shut() { st.id = null; item = null; address(st.stage); drawDetail(null); drawRows(); }
    function changed() { ui.findingsBadge(true); return load(true).then(function () { if (st.id) return open(st.id, true); }); }
    function update(ids, what, said) {
      var b = { h: ui.S.h, ids: ids }; Object.keys(what).forEach(function (k) { b[k] = what[k]; });
      return ui.api("/api/findings/update", { method: "POST", body: b }).then(function (r) {
        if (r.errors.length) ui.toast((r.updated ? plural(r.updated, "finding") + " changed. " : "") + plural(r.errors.length, "finding") + " could not be changed: " + r.errors[0].error, true);
        else if (r.warnings.length) ui.toast("Saved here, but the ticket was not updated: " + r.warnings[0], true);
        else if (said) ui.toast(said);
        if (ids.length > 1) picked = {};
        return changed();
      });
    }
    function move(f, to, said) { return update([f.id], { state: to, tell_ticket: !!f.ticket }, said).catch(function (e) { ui.toast(e.message, true); }); }

    function drawDetail(f) {
      detail.textContent = "";
      body.classList.toggle("one", !!f);
      if (!f) { detail.appendChild(h("div", { class: "fi-hint muted" }, h("b", { text: "Choose a finding" }), h("p", { text: "You see what is wrong, how to fix it, and what to do next." }))); return; }
      var d = f.detail, at = STAGES.map(function (s) { return s[0]; }).indexOf(f.state);
      function btn(text2, fn, cls) { return h("button", { type: "button", class: cls || null, disabled: !!noEdit, title: noEdit || null, onclick: fn }, text2); }
      detail.appendChild(h("div", { class: "fi-top" }, sev(f.severity), h("span", { class: "muted", text: f.finding }), f["class"] ? h("span", { class: "pill", text: f["class"] }) : null,
        h("button", { type: "button", class: "ghost fi-x", "aria-label": "Close this finding's details", onclick: shut }, "x")));
      detail.appendChild(h("h2", { tabindex: "-1", text: f.title || f.file }));
      // The stages, as buttons: a click moves the finding there.
      detail.appendChild(h("ol", { class: "fi-steps" }, STAGES.map(function (s, i) {
        var here = i === at;
        return h("li", { class: (i <= at ? "past c-" + f.state : "") + (here ? " here" : "") }, h("button", { type: "button", disabled: !!noEdit || here, "aria-current": here ? "step" : null, title: here ? s[2] : "Move to " + s[1] + ": " + s[2].toLowerCase(),
          onclick: function () { if (s[0] === "closed") closeDlg([f]); else move(f, s[0], "Moved to " + s[1]); } }, s[0] === "closed" && here ? WHY[f.resolution] || s[1] : s[1]));
      })));

      // What happened that the person should know, with the way on.
      function note(cls, t, more) { detail.appendChild(h("div", { class: "note " + cls }, t, more ? h("div", { class: "row" }, more) : null)); }
      var gone = f.run.gone, canFix = f.target.index !== null && f.verified && !gone;
      var retest = canFix ? btn("Retest with an agent", function (e) {
        e.target.disabled = true;
        ui.api("/api/run/retest", { method: "POST", body: { h: ui.S.h, key: f.run.key, fingerprint: f.fingerprint } }).then(function (p) { location.hash = "#/sessions/" + p.id; }).catch(function (x) { ui.toast(x.message, true); e.target.disabled = false; });
      }) : null;
      if (f.reopened && f.state !== "closed") note("bad", "Open again: " + f.reopened + ".");
      if (f.state !== "closed" && f.retest && f.retest.verdict === "fixed") note("ok", "A retest on " + String(f.retest.at).slice(0, 10) + " says it is fixed. " + text(f.retest.why));
      else if (f.state !== "closed" && f.retest) note("warn", "Retest on " + String(f.retest.at).slice(0, 10) + ": " + (f.retest.verdict === "reproducible" ? "still there. " : "could not tell. ") + text(f.retest.why));
      else if (f.missing) note("", "The newest full review did not report it any more. It may be fixed: a retest tells.");
      if (!f.verified) note("warn", "No agent double-checked this one yet.", gone ? null : h("a", { class: "btn", href: "#/run/" + encodeURIComponent(f.run.key), text: "Check it in its run" }));
      if (gone) note("", "The folder of its review run was deleted. The finding is kept here, but an agent cannot fix or retest it from that run: a new review finds it again.");
      if (f.state === "closed") note(f.resolution === "fixed" ? "ok" : "", "Closed: " + (WHY[f.resolution] || "").toLowerCase() + "." + (f.reason ? " " + f.reason : "") + (f.expires ? " Until " + f.expires + "." : ""));

      // One clear next step for each stage.
      var fix = canFix ? btn("Start the fix", function () {
        ui.startAgent({ prompt: "/sh-fix run:" + f.run.dir + (f.finding ? " finding:" + f.finding : ""), target: f.target.index, title: "Fix it with an agent" }).then(function (p) {
          if (p) ui.api("/api/findings/update", { method: "POST", body: { h: ui.S.h, ids: [f.id], state: "fixing", note: "An agent works on the fix (session " + p.id + ")", tell_ticket: !!f.ticket } }).catch(function () { /* the session runs; the stage can be set by hand */ });
        });
      }, "primary") : null;
      var ticket = null;
      if (!f.ticket) {
        var why = cannot(f), to = btn("Create ticket", function (e) { quickTicket(f, e.target); }), more = btn("...", function () { ticketDlg([f]); });
        to.title = noEdit || why || toWhom(f); to.disabled = more.disabled = !!(noEdit || why);
        more.title = "Look at it first: another tracker, title, or a note"; more.setAttribute("aria-label", "Look at the ticket first");
        ticket = h("span", { class: "fi-split" }, to, conns.length ? more : null);
      }
      var close = btn("Close...", function () { closeDlg([f]); });
      var next = {
        "new": [btn("Confirm", function () { move(f, "confirmed", "Confirmed"); }, "primary"), btn("False alarm", function () { closeDlg([f], "false-positive"); }), ticket, close],
        confirmed: [fix || btn("Mark in progress", function () { move(f, "fixing", "In progress"); }, "primary"), ticket, close],
        fixing: [btn("The fix is in", function () { move(f, "verify", "To verify"); }, "primary"), ticket, close],
        verify: [retest, btn("It is fixed: close", function () { update([f.id], { state: "closed", resolution: "fixed", tell_ticket: !!f.ticket }, "Closed as fixed").catch(function (e) { ui.toast(e.message, true); }); }, "primary"), btn("Still broken", function () { move(f, "confirmed", "Back to Confirmed"); })],
        closed: [btn("Open it again", function () { move(f, "confirmed", "Open again"); })]
      }[f.state];
      detail.appendChild(h("div", { class: "row fi-next" }, next));
      if (noEdit) detail.appendChild(h("p", { class: "muted small", text: noEdit }));

      function edit(fn, t) { return noEdit ? null : h("button", { type: "button", class: "ghost small fi-edit", onclick: fn }, t || "Change"); }
      var tk = f.ticket, url = tk && ui.safeUrl(tk.url);
      detail.appendChild(ui.kv([
        ["Owner", h("span", null, f.owner || h("span", { class: "muted", text: "No owner" }), edit(function () { assignDlg([f]); }))],
        ["Due", h("span", { class: f.overdue ? "fi-late" : null }, f.due || h("span", { class: "muted", text: "No date" }), f.overdue ? " (overdue)" : "", edit(function () { assignDlg([f]); }))],
        ["Ticket", tk ? h("span", null, url ? h("a", { href: url, target: "_blank", rel: "noopener noreferrer", text: tk.key }) : tk.key, tk.state ? ", " + tk.state : "", edit(function () {
          ui.confirm("Unlink " + tk.key + "?", "The ticket itself stays as it is in the tracker.", "Unlink").then(function (ok) {
            if (ok) ui.api("/api/findings/link", { method: "POST", body: { h: ui.S.h, id: f.id } }).then(changed).catch(function (e) { ui.toast(e.message, true); });
          });
        }, "Unlink")) : h("span", null, h("span", { class: "muted", text: "None" }), conns.some(function (c) { return !oneWay(c); }) ? edit(function () { linkDlg(f); }, "Link one") : null)],
        ["Where", h("code", { class: "fi-where", text: where(f) })],
        ["Project", h("span", { title: f.target.path, text: f.target.name })],
        ["Seen", h("span", null, (f.times > 1 ? plural(f.times, "time") + ", first " + day(f.first_seen) + ", last in " : "in "), gone ? f.run.name : h("a", { href: "#/run/" + encodeURIComponent(f.run.key), text: f.run.name }))]
      ]));
      function sec(title, v) { if (v) detail.appendChild(h("section", null, h("h3", { text: title }), typeof v === "object" ? v : h("p", { text: v }))); }
      sec("What can go wrong", text(d.why_it_matters));
      sec("How to fix it", d.mitigation ? ui.mdOrSource(text(d.mitigation)) : "");
      var proof = [["Entry point", d.entry_point], ["Comes in at", d.source], ["Ends up at", d.sink], ["Evidence", d.evidence], ["Payload", d.payload], ["Steps to reproduce", d.poc], ["How it was checked", d.verification]].filter(function (x) { return x[1]; });
      var flow = Array.isArray(d.data_flow) ? d.data_flow : [];
      var refs = [["CVSS", d.cvss], ["CWE", d.cwe], ["OWASP", d.owasp], ["Reachability", f.reachability], ["Confidence", d.confidence], ["Found by", d.scanner && d.scanner.tool]].filter(function (x) { return x[1]; })
        .map(function (x) { return [x[0], Array.isArray(x[1]) ? x[1].join(", ") : typeof x[1] === "object" ? Object.keys(x[1]).map(function (k) { return x[1][k]; }).join(" ") : String(x[1])]; });
      if (proof.length || flow.length || refs.length) detail.appendChild(h("details", { keep: "fi-proof" }, h("summary", { text: "Evidence and references" }),
        h("p", { class: "muted small", text: "This stays on this computer: it is never put into a ticket." }),
        refs.length ? ui.kv(refs) : null,
        flow.length ? [h("h4", { text: "The path through the code" }), h("ol", { class: "small" }, flow.map(function (x) { return h("li", { text: typeof x === "object" && x ? where(x) + (x.note ? "  " + x.note : "") : text(x) }); }))] : null,
        proof.map(function (x) { return [h("h4", { text: x[0] }), h("pre", { class: "view small", text: text(x[1]) })]; })));
      if ((f.related || []).length) detail.appendChild(h("section", null, h("h3", { text: "Related findings" }),
        h("ul", { class: "fi-rel" }, f.related.map(function (x) {
          return h("li", null, sev(x.severity), h("a", { href: "#/findings/" + encodeURIComponent(x.id), text: x.title }), h("span", { class: "muted small", text: x.why + ", " + label(x.state).toLowerCase() + (x.project !== f.target.name ? ", in " + x.project : "") }));
        }))));
      var say = h("input", { type: "text", class: "grow", placeholder: "Write a note", "aria-label": "Note", maxlength: "2000" });
      detail.appendChild(h("section", null, h("h3", { text: "Activity" }),
        noEdit ? null : h("form", { class: "row", "data-nodirty": "", onsubmit: function (e) { e.preventDefault(); if (say.value.trim()) update([f.id], { note: say.value.trim() }).catch(function (x) { ui.toast(x.message, true); }); } }, say, h("button", { type: "submit" }, "Add")),
        h("ul", { class: "fi-log" }, f.events.map(function (e) {
          return h("li", null, h("span", { text: e.text }), h("span", { class: "muted small", text: (e.by && e.by !== "token" && e.by !== "review" && e.by !== "retest" ? e.by + ", " : "") + String(e.at).slice(0, 16).replace("T", " ") }));
        }))));
    }

    // ---- dialogs
    function sheet(title, sub, kids, label2, submit) {
      var err = h("div", { class: "note bad", role: "alert", hidden: true }), go = label2 ? h("button", { type: "submit", class: "primary" }, label2) : null;
      var dlg = h("dialog", { class: "ask fi-dlg", "aria-label": title });
      function end() { dlg.close(); dlg.remove(); }
      dlg.appendChild(h("form", { class: "form", onsubmit: function (e) {
        e.preventDefault(); if (!go) return;
        go.disabled = true; err.hidden = true;
        Promise.resolve().then(submit).then(function (keep) { if (!keep) end(); }).catch(function (x) { err.textContent = x.message; err.hidden = false; go.disabled = false; });
      } }, h("div", null, h("h2", { text: title }), sub ? h("p", { class: "muted", text: sub }) : null), kids, err, h("div", { class: "row" }, go, h("button", { type: "button", onclick: end }, go ? "Cancel" : "Close"))));
      dlg.addEventListener("cancel", function () { dlg.remove(); });
      document.body.appendChild(dlg); dlg.showModal();
      return { dlg: dlg, go: go, end: end };
    }
    function about(list) { return list.length === 1 ? list[0].title || list[0].file : plural(list.length, "finding"); }
    function idsOf(list) { return list.map(function (f) { return f.id; }); }

    function closeDlg(list, first) {
      var R = [["fixed", "Fixed", "The problem is gone."], ["false-positive", "False alarm", "It was never a problem. The reason teaches the next review."], ["accepted-risk", "Risk accepted", "It is real, and somebody decided to live with it."], ["duplicate", "Duplicate", "Another finding covers it."]];
      var cur = first || "fixed", why = h("textarea", { rows: "3", "aria-label": "Why" }), until = h("input", { type: "date" }), need = h("small");
      var untilBox = h("label", null, "Open it again after (optional)", until), linked = list.filter(function (f) { return f.ticket && !oneWay(f.ticket); }).length;
      var tell = h("input", { type: "checkbox" }); tell.checked = true;
      function set() { need.textContent = cur === "fixed" ? "Optional." : { "false-positive": "Say what makes it safe.", "accepted-risk": "Say why, and who decided.", duplicate: "Name the other finding." }[cur]; why.required = cur !== "fixed"; untilBox.hidden = cur !== "accepted-risk"; }
      set();
      sheet(list.length === 1 ? "Close this finding" : "Close " + plural(list.length, "finding"), list.length === 1 ? about(list) : "", [
        h("fieldset", { class: "fi-radios" }, h("legend", { text: "How did it end?" }), R.map(function (r) {
          var i = h("input", { type: "radio", name: "fi-why", value: r[0], onchange: function () { cur = r[0]; set(); } }); i.checked = r[0] === cur;
          return h("label", { class: "check" }, i, h("span", null, h("b", { text: r[1] }), h("small", { text: r[2] })));
        })),
        h("label", null, "Why", need, why), untilBox,
        linked ? h("label", { class: "check" }, tell, h("span", { text: linked === 1 ? "Write it on the ticket too" : "Write it on the " + linked + " tickets too" })) : null
      ], "Close", function () {
        return update(idsOf(list), { state: "closed", resolution: cur, reason: why.value, expires: cur === "accepted-risk" ? until.value : "", tell_ticket: !!linked && tell.checked }, plural(list.length, "finding") + " closed: " + WHY[cur].toLowerCase());
      });
    }
    function assignDlg(list) {
      var one = list.length === 1 ? list[0] : null, names = {};
      all.forEach(function (f) { if (f.owner) names[f.owner] = 1; }); conns.forEach(function (c) { if (c.team) names[c.team] = 1; });
      var who = h("input", { type: "text", list: "fi-owners", maxlength: "80", placeholder: "A person or a team" }), due = h("input", { type: "date" });
      if (one) { who.value = one.owner; due.value = one.due; }
      sheet("Who fixes it, and by when?", about(list), [
        h("label", null, "Owner", who), h("datalist", { id: "fi-owners" }, Object.keys(names).sort().map(function (n) { return h("option", { value: n }); })), h("label", null, "Due", one ? null : h("small", { text: "Empty: the dates stay as they are." }), due)
      ], "Save", function () {
        var w = {};
        if (one || who.value.trim()) w.owner = who.value;
        if (one || due.value) w.due = due.value;
        return update(idsOf(list), w, "Saved");
      });
    }
    function linkDlg(f) {
      var to = h("select", { "aria-label": "Tracker" }, conns.filter(function (c) { return !oneWay(c); }).map(function (c) { return h("option", { value: c.name, text: dest(c) }); }));
      var key = h("input", { type: "text", required: true, placeholder: "SEC-118, or its address" });
      sheet("Link a ticket", about([f]), [h("label", null, "Tracker", to), h("label", null, "Ticket", key)], "Link", function () {
        return ui.api("/api/findings/link", { method: "POST", body: { h: ui.S.h, id: f.id, connector: to.value, key: key.value } }).then(function (r) { ui.toast("Linked to " + r.ticket.key); return changed(); });
      });
    }
    // ---- tickets
    var KEY = "indra.findings.connector";
    // Why a finding gets no ticket, if so.
    function cannot(f) {
      return f.ticket ? "It has a ticket already" : f.state === "closed" ? "It is closed" :
        f.state === "new" && f.status !== "verified" && f.status !== "needs-runtime" ? "Nobody checked it yet: confirm it first" : "";
    }
    // Where its ticket goes without asking: the only tracker, its owner's, or the last one used.
    function goesTo(f) {
      var last = ui.store(KEY);
      function by(test) { return conns.filter(test)[0]; }
      return conns.length === 1 ? conns[0] : (f.owner && by(function (c) { return c.team === f.owner; })) || by(function (c) { return c.name === last; }) || null;
    }
    function toWhom(f) { var c = goesTo(f); return c ? "Goes to " + dest(c) : conns.length ? "You choose where it goes, once" : "Connect a tracker first"; }
    function made(r, url, old) {
      var said = (old ? "Linked to the ticket that exists: " : "Created ") + r.key;
      if (url) ui.toastAction(said, "Open", function () { window.open(url, "_blank", "noopener,noreferrer"); }); else ui.toast(said);
    }
    // One click. Without a place to send it to, the window asks for one.
    function quickTicket(f, b) {
      var c = goesTo(f);
      if (!c) { ticketDlg([f]); return; }
      b.disabled = true; b.textContent = "Creating...";
      ui.api("/api/findings/ticket", { method: "POST", body: { h: ui.S.h, ids: [f.id], connector: c.name } }).then(function (r) {
        var x = r.results[0];
        return changed().then(function () { if (!x.ok) throw new Error(x.error); made(x.ticket, ui.safeUrl(x.ticket.url), x.existed); });
      }).catch(function (e) { ui.toast("No ticket: " + e.message, true); drawRows(); if (item && item.id === f.id) drawDetail(item); });
    }
    function ticketDlg(list) {
      var todo = list.filter(function (f) { return !f.ticket && f.state !== "closed"; }), one = todo.length === 1;
      if (!conns.length) {
        sheet("Connect a tracker first", "", [h("p", { text: "Tickets go to Jira, GitHub, ClickUp, Linear, any MCP server, or any tool with a web address. Set one up once, and each team can have its own." }),
          ui.S.ov.is_admin ? h("a", { class: "btn primary", href: "#/settings/connectors", onclick: function (e) { e.target.closest("dialog").close(); }, text: "Add a connector" }) : h("p", { class: "muted", text: "Ask an admin of this console to add it in Settings > Connectors." })]);
        return;
      }
      if (!todo.length) { ui.toast("These findings have a ticket already, or are closed.", true); return; }
      if (todo.length > 25) { ui.toast("At most 25 tickets at a time: select fewer findings.", true); return; }
      var start = one && goesTo(todo[0]), last = start ? start.name : ui.store(KEY);
      var to = h("select", { onchange: show }, conns.map(function (c) { return h("option", { value: c.name, text: dest(c) }); }));
      if (conns.some(function (c) { return c.name === last; })) to.value = last;
      var title = h("input", { type: "text", maxlength: "250" }), note = h("textarea", { rows: "2" }), view = h("div", { class: "fi-view" });
      function body2(dry) { return { h: ui.S.h, ids: idsOf(todo), connector: to.value, note: note.value, title: one ? title.value : null, dry_run: dry }; }
      var s = sheet(one ? "Create a ticket" : "Create " + todo.length + " tickets", one ? about(todo) : list.length > todo.length ? (list.length - todo.length) + " of the selected have a ticket already or are closed." : "", [
        h("label", null, "Send to", to), one ? h("label", null, "Title", title) : null, h("label", null, "Note for the team (optional)", note),
        h("section", { class: "fi-prev" }, h("h3", { text: "What the team will see" }), view),
        h("p", { class: "muted small", text: "Evidence, payloads and steps to exploit stay on this computer. If a ticket for a finding exists already, indra links it instead of making another." })
      ], one ? "Create ticket" : "Create tickets", function () {
        ui.store(KEY, to.value);
        return ui.api("/api/findings/ticket", { method: "POST", body: body2(false) }).then(function (r) {
          var ok = r.results.filter(function (x) { return x.ok; }), bad = r.results.filter(function (x) { return !x.ok; }), old = ok.filter(function (x) { return x.existed; }).length;
          return changed().then(function () {
            if (!ok.length) throw new Error(bad[0].error);
            picked = {}; drawRows();
            if (one) made(ok[0].ticket, ui.safeUrl(ok[0].ticket.url), old);
            else ui.toast(plural(ok.length, "ticket") + (old ? " (" + old + " existed already)" : "") + (bad.length ? ". " + bad.length + " failed: " + bad[0].error : ""), bad.length > 0);
          });
        });
      });
      function show() {
        view.textContent = "";
        ui.busy(view, ui.api("/api/findings/ticket", { method: "POST", body: Object.assign(body2(true), { title: null, note: "" }) }), function (r) {
          view.textContent = "";
          var bad = r.results.filter(function (x) { return !x.ok; }), ok = r.results.filter(function (x) { return x.ok; });
          if (bad.length) view.appendChild(h("div", { class: "note warn", text: one ? "No ticket for this one: " + bad[0].error + "." : plural(bad.length, "finding") + " will get no ticket: " + bad[0].error + "." }));
          s.go.disabled = !ok.length;
          if (one && ok.length) { if (!title.value) title.value = ok[0].title; view.appendChild(ui.mdOrSource(ok[0].body)); }
          else if (ok.length) view.appendChild(h("ul", null, ok.map(function (x) { return h("li", { text: x.title }); })));
        });
      }
      show();
    }
    function saveCsv() {
      var cols = ["id", "title", "severity", "class", "file", "line", "stage", "resolution", "owner", "due", "ticket", "ticket_url", "project", "run", "first_seen", "last_seen"];
      // A cell that starts like a formula must not run in a spreadsheet.
      function cell(v) { v = text(v); if (/^[=+\-@\t\r]/.test(v)) v = "'" + v; return '"' + v.replace(/"/g, '""') + '"'; }
      var out = [cols.join(",")].concat(shown().map(function (f) {
        return [f.finding, f.title, f.severity, f["class"], f.file, f.line, label(f.state), f.resolution, f.owner, f.due, f.ticket && f.ticket.key, f.ticket && f.ticket.url, f.target.path, f.run.name, day(f.first_seen), day(f.last_seen)].map(cell).join(",");
      }));
      ui.saveFile("findings.csv", out.join("\r\n") + "\r\n", "text/csv");
    }

    rowsBox.appendChild(h("p", { class: "fi-none muted", text: "Reading the runs..." }));
    drawDetail(null);
    load();
    // A review that is still running adds findings; not while something is open.
    ui.every(20000, function () { if (!document.querySelector("dialog[open]") && !Object.keys(picked).length && !document.hidden && !detail.contains(document.activeElement)) load(true); });
  }, { nav: "findings" });
});
