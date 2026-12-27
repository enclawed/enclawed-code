// The control panel's page (panel.mjs): one HTML file, its script and its
// style, all served by the panel itself (no outside resources, no inline
// script, so the page's CSP allows nothing else).

const HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Enclawed Code</title>
<link rel="stylesheet" href="/panel.css">
<script src="/panel.js" defer></script>
</head>
<body>
<header>
  <h1>Enclawed Code</h1>
  <p class="sub">Every action Claude Code takes is checked before it runs.</p>
  <button id="close" class="quiet" type="button">Close panel</button>
</header>
<main>
  <p id="error" class="banner bad" hidden></p>
  <section class="cards" aria-label="Status">
    <article class="card" id="card-claude"><h2>Claude Code</h2><p class="state">Checking…</p><p class="detail"></p></article>
    <article class="card" id="card-auth"><h2>Two-factor</h2><p class="state">Checking…</p><p class="detail"></p><button type="button" id="enroll" hidden>Set up your passkey</button></article>
    <article class="card" id="card-vscode"><h2>VS Code</h2><p class="state">Checking…</p><p class="detail"></p><button type="button" id="vscode-connect" hidden>Connect VS Code</button><button type="button" id="vscode-disconnect" class="quiet" hidden>Disconnect</button></article>
    <article class="card" id="card-desktop"><h2>Claude desktop app</h2><p class="state">Checking…</p><p class="detail"></p></article>
  </section>
  <p id="result" class="banner" hidden></p>
  <section aria-labelledby="h-history">
    <div class="row"><h2 id="h-history">File history</h2><button type="button" id="refresh" class="quiet">Refresh</button></div>
    <p class="hint">Every file change Claude Code made keeps the version before it. Restoring asks for your passkey or security key.</p>
    <div class="table-wrap"><table id="history"><thead><tr><th>When</th><th>File</th><th>Change</th><th></th></tr></thead><tbody><tr><td colspan="4" class="muted">Loading…</td></tr></tbody></table></div>
  </section>
  <section aria-labelledby="h-audit">
    <div class="row"><h2 id="h-audit">Audit log</h2><button type="button" id="audit">Check the audit log</button></div>
    <p class="hint">Every decision is recorded in a log that shows any change made to it afterwards.</p>
    <p id="audit-result" class="muted"></p>
  </section>
</main>
<dialog id="question"><form method="dialog"><p id="question-text"></p><input id="question-value" autocomplete="one-time-code" inputmode="numeric"><menu><button value="ok" type="submit">Send</button></menu></form></dialog>
<p class="busy" id="busy" hidden>Working… if a page opened in your browser, confirm there.</p>
</body>
</html>
`;

const CSS = `:root {
  --bg: #f7f8fa; --surface: #fff; --text: #14181f; --muted: #5b6472; --border: #dde1e7;
  --brand: #0284c7; --good: #157f3d; --warn: #a15c00; --bad: #b42318;
  color-scheme: light dark;
}
@media (prefers-color-scheme: dark) {
  :root { --bg: #0f1216; --surface: #171b21; --text: #e8ebef; --muted: #9aa3ae; --border: #2a3038; --brand: #38bdf8; --good: #4ade80; --warn: #fbbf24; --bad: #f87171; }
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--text); font: 15px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif; }
header { display: flex; flex-wrap: wrap; align-items: baseline; gap: 4px 16px; padding: 20px 16px 8px; max-width: 1040px; margin: 0 auto; }
header h1 { margin: 0; font-size: 1.4rem; }
header .sub { margin: 0; color: var(--muted); flex: 1; }
@media (max-width: 600px) { header { align-items: center; } header .sub { order: 3; flex-basis: 100%; } header h1 { flex: 1; } }
main { max-width: 1040px; margin: 0 auto; padding: 8px 16px 48px; }
h2 { font-size: 1.05rem; margin: 0; }
section { margin-top: 28px; }
.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; margin-top: 8px; }
.card { background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 14px; display: flex; flex-direction: column; gap: 6px; }
.card .state { margin: 0; font-weight: 600; }
.card .detail { margin: 0; color: var(--muted); font-size: 0.88rem; overflow-wrap: anywhere; }
.state.muted { color: var(--muted); } .state.good { color: var(--good); } .state.warn { color: var(--warn); } .state.bad { color: var(--bad); }
button { font: inherit; border-radius: 8px; border: 1px solid var(--brand); background: var(--brand); color: #fff; padding: 7px 12px; cursor: pointer; align-self: flex-start; }
button.quiet { background: transparent; color: var(--brand); }
button:disabled { opacity: 0.5; cursor: default; }
.row { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
.hint, .muted { color: var(--muted); font-size: 0.9rem; }
.banner { padding: 10px 12px; border-radius: 8px; border: 1px solid var(--border); background: var(--surface); white-space: pre-wrap; overflow-wrap: anywhere; }
.banner.bad { border-color: var(--bad); }
.banner.good { border-color: var(--good); }
.table-wrap { overflow-x: auto; background: var(--surface); border: 1px solid var(--border); border-radius: 10px; }
table { width: 100%; border-collapse: collapse; font-size: 0.9rem; }
th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
th { color: var(--muted); font-weight: 600; }
tr:last-child td { border-bottom: 0; }
td.path { overflow-wrap: anywhere; min-width: 14ch; }
td button { padding: 3px 10px; font-size: 0.85rem; }
dialog { border: 1px solid var(--border); border-radius: 10px; background: var(--surface); color: var(--text); max-width: min(420px, calc(100vw - 32px)); }
dialog input { font: inherit; width: 100%; padding: 6px 8px; margin: 6px 0; border: 1px solid var(--border); border-radius: 6px; background: var(--bg); color: var(--text); }
dialog menu { display: flex; justify-content: flex-end; padding: 0; margin: 8px 0 0; }
.busy { position: fixed; bottom: 16px; left: 50%; transform: translateX(-50%); margin: 0; background: var(--text); color: var(--bg); padding: 8px 14px; border-radius: 8px; max-width: calc(100vw - 32px); }
`;

const JS = `(function () {
  "use strict";
  var token = new URLSearchParams(location.search).get("t") || sessionStorage.getItem("ecw-panel-token") || "";
  try { sessionStorage.setItem("ecw-panel-token", token); } catch (e) {}
  history.replaceState(null, "", "/");
  var $ = function (id) { return document.getElementById(id); };
  var busyCount = 0;
  function busy(on) { busyCount += on ? 1 : -1; $("busy").hidden = busyCount <= 0; document.querySelectorAll("button").forEach(function (b) { if (b.id !== "close") b.disabled = busyCount > 0; }); }
  function api(method, path, body) {
    return fetch(path, { method: method, headers: Object.assign({ "X-Panel-Token": token }, body ? { "Content-Type": "application/json" } : {}), body: body ? JSON.stringify(body) : undefined, cache: "no-store" })
      .then(function (r) { return r.json().then(function (j) { if (r.status === 403 || r.status === 421) throw new Error(j.error || "refused"); return j; }); });
  }
  function act(path, body) {
    busy(true);
    var poll = setInterval(askIfNeeded, 700);
    return api("POST", path, body || {}).then(function (r) { show(r.text || (r.ok ? "Done." : "That did not work."), r.ok); return r; })
      .catch(function (e) { show(e.message, false); })
      .finally(function () { clearInterval(poll); busy(false); load(); });
  }
  function show(text, ok) { var el = $("result"); el.textContent = text; el.className = "banner " + (ok ? "good" : "bad"); el.hidden = false; }
  var asking = null;
  function askIfNeeded() {
    api("GET", "/api/question").then(function (q) {
      if (!q || asking === q.id) return;
      asking = q.id;
      $("question-text").textContent = q.text;
      $("question-value").value = "";
      var d = $("question");
      d.onclose = function () { api("POST", "/api/answer", { id: q.id, value: $("question-value").value }); };
      d.showModal();
    }).catch(function () {});
  }
  function state(card, cls, text, detail) {
    var c = $(card); var s = c.querySelector(".state"); s.className = "state " + cls; s.textContent = text; c.querySelector(".detail").textContent = detail || "";
  }
  function load() {
    api("GET", "/api/status").then(function (s) {
      $("error").hidden = true;
      if (!s.claude.found) state("card-claude", "bad", "Not found", "Install Claude Code from Anthropic, then reopen this panel.");
      else if (s.claude.reviewed) state("card-claude", "good", "Ready · " + s.claude.version, s.claude.path);
      else if (s.claude.startsInstead) state("card-claude", "warn", "Uses " + s.claude.startsInstead, s.claude.version + " did not pass Enclawed Code's compatibility check; the reviewed " + s.claude.startsInstead + " installed beside it starts instead.");
      else state("card-claude", "bad", s.claude.version + " cannot be used", "It is older than the versions Enclawed Code supports, or it did not pass the compatibility check. Install the latest Claude Code, or update Enclawed Code.");
      if (s.twoFactor.enrolled) state("card-auth", "good", "Set up", s.twoFactor.passkeys + " passkey(s), " + s.twoFactor.securityKeys + " security key(s). Keep a backup enrolled.");
      else state("card-auth", "bad", "Not set up", "Required before Claude Code starts through Enclawed Code.");
      $("enroll").hidden = s.twoFactor.enrolled;
      var v = s.vscode, connected = v.filter(function (f) { return f.connected; });
      if (!v.length) state("card-vscode", "muted", "Not installed", "");
      else if (connected.length === v.length) state("card-vscode", "good", "Connected", "New Claude Code panels start through Enclawed Code.");
      else if (connected.length) state("card-vscode", "warn", "Partly connected", v.filter(function (f) { return !f.connected; }).map(function (f) { return f.file; }).join("\\n"));
      else state("card-vscode", "warn", "Not connected", v.some(function (f) { return f.other; }) ? "Another wrapper is set: " + v.map(function (f) { return f.other; }).filter(Boolean).join(", ") : "Claude Code panels in VS Code run without Enclawed Code's checks.");
      $("vscode-connect").hidden = !v.length || connected.length === v.length;
      $("vscode-disconnect").hidden = !connected.length;
      if (s.desktop.launcher) state("card-desktop", "good", "Connected", "Code tab sessions start through Enclawed Code.");
      else if (s.desktop.managedHooks) state("card-desktop", "good", "Checked", "Enclawed's hooks run for every Code tab session (organization settings).");
      else state("card-desktop", "warn", "Not connected", "An administrator connects it (organization settings). The Enclawed Code installer does this when run as administrator.");
    }).catch(function (e) { var el = $("error"); el.textContent = e.message; el.hidden = false; });
    api("GET", "/api/history").then(function (h) {
      var tb = $("history").querySelector("tbody"); tb.textContent = "";
      if (!h.ok || !h.entries.length) { var tr = tb.insertRow(); var td = tr.insertCell(); td.colSpan = 4; td.className = "muted"; td.textContent = h.ok ? "No kept versions yet." : h.text; return; }
      h.entries.forEach(function (e) {
        var tr = tb.insertRow();
        tr.insertCell().textContent = new Date(e.ts).toLocaleString();
        var p = tr.insertCell(); p.className = "path"; p.textContent = e.path || "";
        tr.insertCell().textContent = e.isNew ? "created" : e.op;
        var last = tr.insertCell();
        if (e.isNew) { last.className = "muted"; last.textContent = "new file"; return; }
        var b = document.createElement("button"); b.type = "button"; b.className = "quiet";
        b.textContent = "Restore"; b.title = "Put back the version before this change";
        b.onclick = function () { if (confirm("Restore the earlier version of " + e.path + "? (asks for your passkey or security key)")) act("/api/restore", { id: e.id }); };
        last.appendChild(b);
      });
    }).catch(function () {});
  }
  $("enroll").onclick = function () { act("/api/enroll"); };
  $("vscode-connect").onclick = function () { act("/api/vscode", { connect: true }); };
  $("vscode-disconnect").onclick = function () { if (confirm("Claude Code panels in VS Code would run without Enclawed Code's checks. Disconnect? (asks for your passkey or security key)")) act("/api/vscode", { connect: false }); };
  $("refresh").onclick = load;
  $("audit").onclick = function () {
    busy(true);
    api("POST", "/api/audit").then(function (r) {
      var res = r.result; var el = $("audit-result");
      el.textContent = r.ok ? "The audit log checks out" + (res && res.records ? " (" + res.records + " records)." : ".") : "The audit log does not check out: " + (r.text || (res && (res.reason || res.error)) || "see ecwctl audit verify");
      el.className = r.ok ? "" : "state bad";
    }).catch(function (e) { show(e.message, false); }).finally(function () { busy(false); });
  };
  if ($("close").tagName === "BUTTON") $("close").onclick = function () { api("POST", "/api/close").finally(function () { document.body.textContent = "The panel is closed. Open Enclawed Code again to come back."; }); };
  load();
})();
`;

/** The page; `embedded`: inside the web interface (web.mjs), with a way back to its sessions instead of closing. */
export function panelPage({ embedded = false } = {}) {
  const html = embedded ? HTML.replace('<button id="close" class="quiet" type="button">Close panel</button>', '<a id="close" class="quiet" href="/">Back to sessions</a>') : HTML;
  return { html, css: CSS, js: JS };
}
