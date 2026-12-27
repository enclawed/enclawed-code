// The web interface's page (web.mjs): one HTML file, its script and its style, all
// served by Enclawed Code itself (no outside resources, no inline script or style, so
// the page's CSP allows nothing else). Text from Claude Code and from the project is
// always put in the page as text, never as markup.

const HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="color-scheme" content="light dark">
<title>Enclawed Code</title>
<link rel="stylesheet" href="/web.css">
<script src="/web.js" defer></script>
</head>
<body>
<header class="top">
  <button type="button" id="menu" class="icon" aria-label="Sessions" title="Sessions">&#9776;</button>
  <h1>Enclawed Code</h1>
  <nav>
    <a href="/panel" id="nav-panel">Control panel</a>
    <button type="button" id="nav-phone" class="quiet" hidden>Phone access</button>
    <button type="button" id="quit" class="quiet" hidden>Quit</button>
  </nav>
</header>
<div class="layout">
  <aside id="side">
    <button type="button" id="new" class="wide">New session</button>
    <ul id="sessions" class="sessions" aria-label="Sessions"></ul>
    <p class="hint side-hint">Every action Claude Code takes is checked by Enclawed before it runs. When Enclawed asks, you answer here.</p>
  </aside>
  <main id="main">
    <p id="error" class="banner bad" hidden></p>
    <div id="setup" class="setup" hidden></div>
    <p id="platform-note" class="banner" hidden></p>
    <section id="view-new" class="view" hidden>
      <h2>New session</h2>
      <p class="hint">Choose the project folder Claude Code works in.</p>
      <div id="recent-wrap" hidden><h3>Recent</h3><ul id="recent" class="folders"></ul></div>
      <div id="places-wrap" hidden><h3>Places</h3><ul id="places" class="folders"></ul></div>
      <h3>Browse</h3>
      <div class="browse">
        <div class="row"><button type="button" id="up" class="quiet small">Up</button><code id="here" class="here"></code></div>
        <ul id="folders" class="folders"></ul>
      </div>
      <div class="row start">
        <label>Model <select id="model"><option value="">Claude Code's default</option><option value="opus">Opus</option><option value="sonnet">Sonnet</option><option value="haiku">Haiku</option></select></label>
        <button type="button" id="start">Start in this folder</button>
      </div>
    </section>
    <section id="view-phone" class="view" hidden>
      <h2>Phone access</h2>
      <p class="hint">Use Enclawed Code from your phone on the same network, with the Enclawed Code app for Android. Only devices you pair here can connect; every action is still checked by Enclawed on this computer.</p>
      <div class="row"><span id="lan-state" class="muted">Off</span><button type="button" id="lan-toggle">Turn on</button></div>
      <div id="lan-on" hidden>
        <p class="hint">Addresses: <span id="lan-urls"></span><br>Certificate check: <strong id="lan-check"></strong> (the app shows the same while pairing)</p>
        <div class="row"><button type="button" id="pair">Pair a phone</button></div>
        <div id="qr-wrap" class="qr" hidden><img id="qr" alt="Pairing QR code"><p class="hint">Scan this in the Enclawed Code app (or with the phone's camera). It works once, for 10 minutes.</p><details><summary>Pairing link</summary><code id="qr-link" class="here"></code></details></div>
        <div id="codes" hidden><h3>Pairing requests</h3><ul id="code-list" class="codes"></ul></div>
        <h3>Paired devices</h3>
        <ul id="devices" class="folders"></ul>
      </div>
    </section>
    <section id="view-session" class="view" hidden>
      <div class="row session-head"><div><h2 id="s-title"></h2><p class="hint" id="s-cwd"></p></div><div class="row"><span id="s-state" class="pill"></span><button type="button" id="s-stop" class="quiet small">End session</button><button type="button" id="s-resume" class="small" hidden>Resume</button><button type="button" id="s-close" class="quiet small" hidden>Remove</button></div></div>
      <div id="log" class="log" aria-live="polite"></div>
      <form id="composer" class="composer">
        <textarea id="text" rows="2" placeholder="Ask Claude Code… (Enter sends, Shift+Enter for a new line)"></textarea>
        <div class="row"><button type="button" id="interrupt" class="quiet small" hidden>Stop</button><button type="submit" id="send">Send</button></div>
      </form>
    </section>
    <section id="view-empty" class="view">
      <h2>Welcome</h2>
      <p>Start a session to work with Claude Code in one of your project folders. Enclawed checks every file change, command and web request before it happens, and asks you here when it needs your answer.</p>
      <button type="button" id="new2">New session</button>
    </section>
  </main>
</div>
<dialog id="question"><form method="dialog"><p id="question-text"></p><input id="question-value" autocomplete="one-time-code" inputmode="numeric"><menu><button value="ok" type="submit">Send</button></menu></form></dialog>
</body>
</html>
`;

const CSS = `:root {
  --bg: #f7f8fa; --surface: #fff; --text: #14181f; --muted: #5b6472; --border: #dde1e7;
  --brand: #0284c7; --good: #157f3d; --warn: #a15c00; --bad: #b42318; --mine: #e8f3fb; --code: #f0f2f5;
  color-scheme: light dark;
}
@media (prefers-color-scheme: dark) {
  :root { --bg: #0f1216; --surface: #171b21; --text: #e8ebef; --muted: #9aa3ae; --border: #2a3038; --brand: #38bdf8; --good: #4ade80; --warn: #fbbf24; --bad: #f87171; --mine: #13293a; --code: #0b0e12; }
}
* { box-sizing: border-box; }
html, body { height: 100%; }
body { margin: 0; background: var(--bg); color: var(--text); font: 15px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif; display: flex; flex-direction: column; }
a { color: var(--brand); }
.top { display: flex; align-items: center; gap: 12px; padding: 10px 16px; border-bottom: 1px solid var(--border); background: var(--surface); padding-top: max(10px, env(safe-area-inset-top)); }
.top h1 { margin: 0; font-size: 1.15rem; flex: 1; }
.top nav { display: flex; gap: 8px; align-items: center; }
.layout { flex: 1; display: flex; min-height: 0; }
aside { width: 270px; flex-shrink: 0; border-right: 1px solid var(--border); padding: 12px; overflow-y: auto; background: var(--surface); }
main { flex: 1; min-width: 0; display: flex; flex-direction: column; padding: 16px; overflow-y: auto; }
.view { display: flex; flex-direction: column; gap: 10px; max-width: 920px; width: 100%; margin: 0 auto; }
#view-session { flex: 1; min-height: 0; }
h2 { font-size: 1.1rem; margin: 0; } h3 { font-size: 0.95rem; margin: 10px 0 4px; color: var(--muted); }
button { font: inherit; border-radius: 8px; border: 1px solid var(--brand); background: var(--brand); color: #fff; padding: 7px 12px; cursor: pointer; }
button.quiet { background: transparent; color: var(--brand); }
button.small { padding: 3px 10px; font-size: 0.88rem; }
button.wide { width: 100%; }
button.icon { display: none; background: transparent; color: var(--text); border-color: var(--border); padding: 3px 9px; }
button.deny { background: transparent; color: var(--bad); border-color: var(--bad); }
button:disabled { opacity: 0.5; cursor: default; }
.row { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; }
.hint, .muted { color: var(--muted); font-size: 0.9rem; margin: 0; }
.side-hint { margin-top: 16px; }
.banner { padding: 10px 12px; border-radius: 8px; border: 1px solid var(--border); background: var(--surface); white-space: pre-wrap; overflow-wrap: anywhere; margin: 0 0 10px; }
.banner.bad { border-color: var(--bad); }
.banner.warn { border-color: var(--warn); }
.setup { display: flex; flex-direction: column; gap: 10px; margin-bottom: 12px; }
.step { border: 1px solid var(--warn); border-radius: 10px; padding: 12px; background: var(--surface); display: flex; flex-direction: column; gap: 8px; }
.step h3 { margin: 0; color: var(--text); font-size: 1rem; }
.step p { margin: 0; }
.step input[type=text] { font: inherit; padding: 6px 8px; border: 1px solid var(--border); border-radius: 6px; background: var(--bg); color: var(--text); width: 100%; }
.step .row { justify-content: flex-start; }
.step a.go { font-weight: 600; overflow-wrap: anywhere; }
.banner p { margin: 0 0 6px; }
ul.sessions, ul.folders, ul.codes { list-style: none; padding: 0; margin: 8px 0 0; }
.sessions li { padding: 8px 10px; border-radius: 8px; cursor: pointer; display: flex; flex-direction: column; gap: 2px; border: 1px solid transparent; }
.sessions li:hover { background: var(--bg); }
.sessions li.on { border-color: var(--brand); background: var(--mine); }
.sessions .t { font-weight: 600; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.sessions .d { color: var(--muted); font-size: 0.8rem; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.sessions .ask { color: var(--warn); font-weight: 600; font-size: 0.8rem; }
.folders li { padding: 6px 10px; border: 1px solid var(--border); border-radius: 8px; margin-bottom: 4px; background: var(--surface); cursor: pointer; overflow-wrap: anywhere; display: flex; justify-content: space-between; gap: 8px; align-items: center; }
.folders li.sel { border-color: var(--brand); background: var(--mine); }
.folders li.plain { cursor: default; }
.browse { max-height: 46vh; overflow-y: auto; }
.here { font-size: 0.85rem; overflow-wrap: anywhere; }
.start { justify-content: flex-end; margin-top: 8px; }
select { font: inherit; padding: 5px 8px; border-radius: 6px; border: 1px solid var(--border); background: var(--surface); color: var(--text); }
.session-head h2 { overflow-wrap: anywhere; }
.pill { font-size: 0.8rem; padding: 2px 8px; border-radius: 99px; border: 1px solid var(--border); color: var(--muted); }
.pill.working { color: var(--brand); border-color: var(--brand); } .pill.waiting { color: var(--warn); border-color: var(--warn); } .pill.ended { color: var(--muted); }
.log { flex: 1; overflow-y: auto; display: flex; flex-direction: column; gap: 10px; padding: 4px 2px 12px; min-height: 200px; }
.msg { padding: 10px 12px; border-radius: 10px; background: var(--surface); border: 1px solid var(--border); overflow-wrap: anywhere; }
.msg.mine { background: var(--mine); align-self: flex-end; max-width: 85%; white-space: pre-wrap; }
.msg p { margin: 0 0 8px; } .msg p:last-child { margin-bottom: 0; }
pre { background: var(--code); padding: 8px 10px; border-radius: 6px; overflow-x: auto; margin: 6px 0; font-size: 0.86rem; white-space: pre; }
code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.9em; }
p code, li code { background: var(--code); padding: 1px 4px; border-radius: 4px; }
.tool { border: 1px solid var(--border); border-radius: 8px; background: var(--surface); font-size: 0.9rem; }
.tool summary { padding: 6px 10px; cursor: pointer; list-style-position: inside; overflow-wrap: anywhere; }
.tool summary .n { font-weight: 600; }
.tool summary .s { color: var(--muted); }
.tool .body { padding: 0 10px 8px; }
.tool.err { border-color: var(--bad); }
.tool .res { max-height: 320px; overflow: auto; }
.note { color: var(--muted); font-size: 0.85rem; text-align: center; }
.note.bad { color: var(--bad); }
.stderr { font-family: ui-monospace, monospace; font-size: 0.82rem; color: var(--muted); white-space: pre-wrap; overflow-wrap: anywhere; border-left: 3px solid var(--warn); padding-left: 8px; }
.ask-card { border: 2px solid var(--warn); border-radius: 10px; padding: 12px; background: var(--surface); display: flex; flex-direction: column; gap: 8px; }
.ask-card h4 { margin: 0; font-size: 1rem; }
.ask-card .why { white-space: pre-wrap; margin: 0; }
.ask-card .what { margin: 0; }
.ask-card input { font: inherit; padding: 6px 8px; border: 1px solid var(--border); border-radius: 6px; background: var(--bg); color: var(--text); width: 100%; }
.ask-card.done { border-color: var(--border); opacity: 0.75; }
.ask-card .ans { font-weight: 600; }
.composer { display: flex; flex-direction: column; gap: 6px; border-top: 1px solid var(--border); padding-top: 10px; padding-bottom: env(safe-area-inset-bottom); }
.composer textarea { font: inherit; width: 100%; resize: vertical; min-height: 54px; max-height: 40vh; padding: 8px 10px; border: 1px solid var(--border); border-radius: 8px; background: var(--surface); color: var(--text); }
.composer .row { justify-content: flex-end; }
.qr { background: #fff; padding: 12px; border-radius: 10px; align-self: flex-start; color: #14181f; max-width: 100%; }
.qr img { display: block; width: 260px; height: 260px; image-rendering: pixelated; }
.qr .hint { color: #5b6472; max-width: 260px; }
.codes li { border: 2px solid var(--warn); border-radius: 8px; padding: 8px 12px; margin-bottom: 6px; }
.codes .code { font-size: 1.6rem; letter-spacing: 0.15em; font-weight: 700; font-family: ui-monospace, monospace; }
dialog { border: 1px solid var(--border); border-radius: 10px; background: var(--surface); color: var(--text); max-width: min(420px, calc(100vw - 32px)); }
dialog input { font: inherit; width: 100%; padding: 6px 8px; margin: 6px 0; border: 1px solid var(--border); border-radius: 6px; background: var(--bg); color: var(--text); }
dialog menu { display: flex; justify-content: flex-end; padding: 0; margin: 8px 0 0; }
@media (max-width: 760px) {
  button.icon { display: inline-block; }
  aside { position: fixed; z-index: 5; top: 52px; bottom: 0; left: 0; transform: translateX(-100%); transition: transform 0.15s; box-shadow: 0 0 24px rgba(0,0,0,0.25); }
  body.side-open aside { transform: none; }
  main { padding: 10px; }
  .top nav a, .top nav button { font-size: 0.88rem; padding: 3px 6px; }
}
`;

const JS = `(function () {
  "use strict";
  var $ = function (id) { return document.getElementById(id); };
  var el = function (tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
  var state = { sessions: [], remote: true };
  var current = null;      // the session shown
  var after = 0;           // its last event shown
  var feed = 0;            // which events loop is current
  var tools = {};          // tool_use_id -> its card
  var asks = {};           // prompt rid -> its card
  var browsing = null;     // the folder being browsed
  var chosen = null;       // the folder chosen
  var lastV = -1;

  function api(method, path, body) {
    return fetch(path, { method: method, headers: body ? { "Content-Type": "application/json" } : {}, body: body ? JSON.stringify(body) : undefined, cache: "no-store", credentials: "same-origin" })
      .then(function (r) { return r.json().catch(function () { return {}; }).then(function (j) { if (!r.ok) throw new Error(j.error || j.text || ("HTTP " + r.status)); return j; }); });
  }
  function showError(e) { var b = $("error"); if (!e) { b.hidden = true; return; } b.textContent = String(e.message || e); b.hidden = false; }
  function view(name) {
    ["new", "phone", "session", "empty"].forEach(function (v) { $("view-" + v).hidden = v !== name; });
    var n = $("platform-note"); if (n) n.hidden = name === "session" || !(state.platform && state.platform.note);
    document.body.classList.remove("side-open");
  }

  // ---------- sessions list ----------
  function stateLabel(s) { return s.pending ? "asks you" : ({ starting: "starting", ready: "ready", working: "working", waiting: "asks you", ended: "ended" })[s.state] || s.state; }
  function base(p) { var parts = String(p).split(/[\\\\/]/).filter(Boolean); return parts[parts.length - 1] || p; }
  function renderSessions() {
    var ul = $("sessions"); ul.textContent = "";
    state.sessions.slice().reverse().forEach(function (s) {
      var li = el("li", current === s.id ? "on" : "");
      li.appendChild(el("span", "t", s.title || base(s.cwd)));
      li.appendChild(el("span", "d", base(s.cwd) + " · " + (s.pending ? "" : stateLabel(s))));
      if (s.pending) li.appendChild(el("span", "ask", "Enclawed asks you"));
      li.onclick = function () { open(s.id); };
      ul.appendChild(li);
    });
  }
  function refresh() {
    return api("GET", "/api/state").then(function (s) {
      state = s; showError(null);
      $("nav-phone").hidden = s.remote; $("quit").hidden = s.remote;
      renderSessions();
      renderRecent();
      renderPlaces();
      if (!s.remote) renderPhone();
      if (current) { var me = s.sessions.filter(function (x) { return x.id === current; })[0]; if (me) head(me); }
      question(s.question);
      if (!$("setup").hidden || $("view-session").hidden) claudeCheck();
    }).catch(showError);
  }
  function watch() {
    api("GET", "/api/wait?v=" + lastV).then(function (r) { lastV = r.v; return refresh(); }, function () { return new Promise(function (r) { setTimeout(r, 3000); }); }).then(watch);
  }

  // ---------- a question for the person (an Enclaweder's code) ----------
  var asked = null;
  function question(q) {
    var d = $("question");
    if (!q) { if (d.open) d.close(); asked = null; return; }
    if (asked === q.id) return;
    asked = q.id;
    $("question-text").textContent = q.text; $("question-value").value = "";
    d.onclose = function () { api("POST", "/api/answer", { id: q.id, value: $("question-value").value }); };
    if (!d.open) d.showModal();
  }

  // ---------- new session ----------
  function startNew() {
    view("new"); chosen = null; claudeCheck();
    browse(state.home || "~");
  }
  function renderPlaces() {
    var pl = (state.platform && state.platform.shortcuts) || [];
    var ul = $("places"); ul.textContent = "";
    $("places-wrap").hidden = !pl.length;
    [{ label: "Your home folder", path: state.home }].concat(pl).forEach(function (p) {
      var li = el("li", null, p.label);
      li.onclick = function () { browse(p.path); };
      ul.appendChild(li);
    });
    var n = $("platform-note"), note = state.platform && state.platform.note;
    n.hidden = !note || !$("view-session").hidden; if (note) n.textContent = note;
  }
  function renderRecent() {
    var ul = $("recent"); ul.textContent = "";
    $("recent-wrap").hidden = !(state.recent && state.recent.length);
    (state.recent || []).forEach(function (f) {
      var li = el("li", chosen === f ? "sel" : "", f);
      li.onclick = function () { chosen = f; renderRecent(); browse(f); };
      ul.appendChild(li);
    });
  }
  function browse(p) {
    api("GET", "/api/folders?path=" + encodeURIComponent(p)).then(function (r) {
      browsing = r; chosen = r.path;
      $("here").textContent = r.path + (r.git ? "  (git repository)" : "");
      $("up").disabled = !r.parent;
      var ul = $("folders"); ul.textContent = "";
      if (!r.dirs.length) ul.appendChild(el("li", "plain", "No folders inside."));
      r.dirs.forEach(function (d) {
        var li = el("li", "", d);
        li.onclick = function () { browse(r.path.replace(/[\\\\/]$/, "") + "/" + d); };
        ul.appendChild(li);
      });
      renderRecent();
    }).catch(showError);
  }
  $("up").onclick = function () { if (browsing && browsing.parent) browse(browsing.parent); };
  $("new").onclick = startNew; $("new2").onclick = startNew;
  $("start").onclick = function () {
    if (!chosen) return;
    $("start").disabled = true;
    $("start").textContent = "Starting… (confirm with your passkey)";
    api("POST", "/api/sessions", { cwd: chosen, model: $("model").value }).then(function (s) { return refresh().then(function () { open(s.id); }); }).catch(showError).finally(function () { $("start").disabled = false; $("start").textContent = "Start in this folder"; });
  };

  // ---------- one session ----------
  function head(s) {
    $("s-title").textContent = s.title || base(s.cwd);
    $("s-cwd").textContent = s.cwd;
    var p = $("s-state"); p.textContent = stateLabel(s); p.className = "pill " + (s.pending ? "waiting" : s.state);
    var ended = s.state === "ended";
    $("s-stop").hidden = ended; $("s-close").hidden = !ended; $("s-resume").hidden = !(ended && s.claudeSession);
    $("s-resume").onclick = function () {
      $("s-resume").disabled = true;
      api("POST", "/api/sessions", { cwd: s.cwd, resume: s.claudeSession }).then(function (n) { return refresh().then(function () { open(n.id); }); }).catch(showError).finally(function () { $("s-resume").disabled = false; });
    };
    $("interrupt").hidden = ended || (s.state !== "working" && s.state !== "waiting");
    $("text").disabled = ended; $("send").disabled = ended;
  }
  function open(id) {
    current = id; after = 0; tools = {}; asks = {};
    $("log").textContent = "";
    view("session"); renderSessions();
    var me = state.sessions.filter(function (x) { return x.id === id; })[0]; if (me) head(me);
    var mine = ++feed;
    (function loop() {
      if (mine !== feed) return;
      api("GET", "/api/sessions/" + id + "/events?after=" + after).then(function (r) {
        if (mine !== feed) return;
        var log = $("log"); var atEnd = log.scrollHeight - log.scrollTop - log.clientHeight < 80;
        r.events.forEach(show); if (r.events.length) after = r.events[r.events.length - 1].seq;
        head(r.summary);
        if (atEnd || r.events.some(function (e) { return e.kind === "prompt" || (e.kind === "message" && e.own); })) log.scrollTop = log.scrollHeight;
        if (r.summary.state !== "ended") loop();
      }, function (e) { if (mine === feed) { showError(e); setTimeout(loop, 3000); } });
    })();
    setTimeout(function () { $("text").focus(); }, 50);
  }
  function add(node) { $("log").appendChild(node); return node; }
  function note(text, cls) { return add(el("p", "note" + (cls ? " " + cls : ""), text)); }

  // Markdown, a little: code blocks, inline code, bold, paragraphs and lists. Text stays text.
  function md(text) {
    var box = el("div");
    var parts = String(text).split(/^\\x60\\x60\\x60[^\\n]*\\n?/m);
    parts.forEach(function (part, i) {
      if (i % 2 === 1) { var pre = el("pre"); pre.appendChild(el("code", null, part.replace(/\\n$/, ""))); box.appendChild(pre); return; }
      part.split(/\\n{2,}/).forEach(function (para) {
        if (!para.trim()) return;
        var lines = para.split("\\n");
        var list = lines.every(function (l) { return /^\\s*([-*]|\\d+\\.)\\s+/.test(l); });
        var host;
        if (list) { host = el(/^\\s*\\d/.test(lines[0]) ? "ol" : "ul"); lines.forEach(function (l) { var li = el("li"); inline(li, l.replace(/^\\s*([-*]|\\d+\\.)\\s+/, "")); host.appendChild(li); }); }
        else { host = el("p"); lines.forEach(function (l, j) { if (j) host.appendChild(el("br")); inline(host, l.replace(/^#+\\s+/, "")); }); }
        box.appendChild(host);
      });
    });
    return box;
  }
  function inline(host, line) {
    line.split(/(\\x60[^\\x60]+\\x60|\\*\\*[^*]+\\*\\*)/).forEach(function (seg) {
      if (/^\\x60[^\\x60]+\\x60$/.test(seg)) host.appendChild(el("code", null, seg.slice(1, -1)));
      else if (/^\\*\\*[^*]+\\*\\*$/.test(seg)) host.appendChild(el("strong", null, seg.slice(2, -2)));
      else if (seg) host.appendChild(document.createTextNode(seg));
    });
  }
  function summaryOf(name, input) {
    input = input || {};
    var v = input.command || input.file_path || input.path || input.pattern || input.url || input.query || input.description || input.prompt || "";
    if (name === "TodoWrite" && input.todos) v = input.todos.length + " items";
    return String(v).split("\\n")[0].slice(0, 160);
  }
  function resultText(c) {
    if (typeof c === "string") return c;
    if (Array.isArray(c)) return c.map(function (b) { return b.type === "text" ? b.text : b.type === "image" ? "[image]" : JSON.stringify(b); }).join("\\n");
    return JSON.stringify(c, null, 2);
  }
  function toolCard(b) {
    var d = el("details", "tool");
    var s = el("summary"); s.appendChild(el("span", "n", b.name + " ")); s.appendChild(el("span", "s", summaryOf(b.name, b.input)));
    d.appendChild(s);
    var body = el("div", "body");
    var pre = el("pre"); pre.appendChild(el("code", null, b.input && b.input.command ? b.input.command : JSON.stringify(b.input || {}, null, 2))); body.appendChild(pre);
    d.appendChild(body);
    tools[b.id] = d;
    return add(d);
  }
  function show(e) {
    if (e.kind === "log") { if (e.stream === "stderr") add(el("div", "stderr", e.text)); return; }
    if (e.kind === "exit") { note(e.error ? ("The session could not start: " + e.error) : ("The session ended" + (e.code ? " (exit status " + e.code + "). Enclawed Code's reason, if any, is in the lines above." : ".")), e.code || e.error ? "bad" : ""); return; }
    if (e.kind === "prompt") { askCard(e); return; }
    if (e.kind === "prompt-closed") { var c = asks[e.rid]; if (c) closeAsk(c, e.answer); return; }
    if (e.kind !== "message") return;
    var m = e.message;
    if (m.type === "system" && m.subtype === "init") { note("Claude Code started in " + (m.cwd || "") + (m.model ? " · " + m.model : "") + (m.permissionMode ? " · " + m.permissionMode + " mode" : "")); return; }
    if (m.type === "user" && e.own) { add(el("div", "msg mine", m.message.content.map(function (b) { return b.text || ""; }).join("\\n"))); return; }
    if (m.type === "user" && m.message && Array.isArray(m.message.content)) {
      m.message.content.forEach(function (b) {
        if (b.type !== "tool_result") return;
        var card = tools[b.tool_use_id] || toolCard({ id: b.tool_use_id, name: "Result", input: {} });
        if (b.is_error) card.classList.add("err");
        var pre = el("pre", "res"); pre.appendChild(el("code", null, resultText(b.content).slice(0, 20000)));
        card.querySelector(".body").appendChild(pre);
      });
      return;
    }
    if (m.type === "assistant" && m.message && Array.isArray(m.message.content)) {
      m.message.content.forEach(function (b) {
        if (b.type === "text" && b.text.trim()) { var box = el("div", "msg"); box.appendChild(md(b.text)); add(box); }
        else if (b.type === "tool_use") toolCard(b);
      });
      return;
    }
    if (m.type === "result") {
      var bits = [m.is_error ? "Stopped" : "Done"];
      if (m.num_turns) bits.push(m.num_turns + (m.num_turns === 1 ? " turn" : " turns"));
      if (typeof m.total_cost_usd === "number") bits.push("$" + m.total_cost_usd.toFixed(2));
      note(bits.join(" · "), m.is_error ? "bad" : "");
      if (m.is_error && m.result) note(String(m.result), "bad");
    }
  }
  function askCard(e) {
    var p = e.prompt;
    var c = el("div", "ask-card");
    c.appendChild(el("h4", null, "Claude Code wants to use " + p.title));
    if (p.description) c.appendChild(el("p", "what", p.description));
    var what = summaryOf(p.tool, p.input);
    var pre = el("pre"); pre.appendChild(el("code", null, p.input && p.input.command ? p.input.command : (what && what.length < 160 && Object.keys(p.input || {}).length <= 1 ? what : JSON.stringify(p.input || {}, null, 2)))); c.appendChild(pre);
    if (p.reason) { var w = el("p", "why"); w.appendChild(el("strong", null, "Why Enclawed asks: ")); w.appendChild(document.createTextNode(p.reason)); c.appendChild(w); }
    if (p.blockedPath) c.appendChild(el("p", "hint", "Outside the project: " + p.blockedPath));
    var input = el("input"); input.placeholder = "Optional: tell Claude Code why, if you deny"; c.appendChild(input);
    var row = el("div", "row");
    var deny = el("button", "deny", "Deny"); deny.type = "button";
    var allow = el("button", null, "Allow"); allow.type = "button";
    var answer = function (yes) { deny.disabled = allow.disabled = true; api("POST", "/api/sessions/" + current + "/answer", { rid: e.rid, allow: yes, note: input.value }).catch(function (err) { showError(err); deny.disabled = allow.disabled = false; }); };
    deny.onclick = function () { answer(false); }; allow.onclick = function () { answer(true); };
    row.appendChild(el("span")); var btns = el("div", "row"); btns.appendChild(deny); btns.appendChild(allow); row.appendChild(btns);
    c.appendChild(row);
    c._buttons = row;
    asks[e.rid] = c;
    add(c);
    if (window.navigator.vibrate) try { navigator.vibrate(80); } catch (x) {}
  }
  function closeAsk(c, answer) {
    c.classList.add("done");
    if (c._buttons) { c._buttons.remove(); c._buttons = null; }
    var inp = c.querySelector("input"); if (inp) inp.remove();
    c.appendChild(el("p", "ans", ({ allowed: "You allowed this.", denied: "You denied this.", cancelled: "Claude Code withdrew this question.", ended: "The session ended before an answer." })[answer] || answer));
  }
  $("composer").onsubmit = function (ev) {
    ev.preventDefault();
    var t = $("text").value; if (!t.trim() || !current) return;
    $("send").disabled = true;
    api("POST", "/api/sessions/" + current + "/send", { text: t }).then(function (r) { if (r.ok) $("text").value = ""; else showError("The session is not running any more."); }).catch(showError).finally(function () { $("send").disabled = false; });
  };
  $("text").onkeydown = function (ev) { if (ev.key === "Enter" && !ev.shiftKey && !ev.isComposing && window.matchMedia("(pointer: fine)").matches) { ev.preventDefault(); $("composer").requestSubmit(); } };
  $("interrupt").onclick = function () { if (current) api("POST", "/api/sessions/" + current + "/interrupt", {}).catch(showError); };
  $("s-stop").onclick = function () { if (current && confirm("End this session? Claude Code stops; the conversation is kept in Claude Code's history.")) api("POST", "/api/sessions/" + current + "/stop", {}).catch(showError); };
  $("s-close").onclick = function () { if (!current) return; api("POST", "/api/sessions/" + current + "/close", {}).then(function () { current = null; feed++; view("empty"); return refresh(); }).catch(showError); };

  // ---------- phone access (this computer only) ----------
  function renderPhone() {
    var lan = state.lan || { on: false };
    $("lan-state").textContent = lan.on ? "On" : "Off";
    $("lan-toggle").textContent = lan.on ? "Turn off" : "Turn on";
    $("lan-on").hidden = !lan.on;
    if (lan.on) {
      $("lan-urls").textContent = (lan.urls || []).join(", ") || "none (this computer is on no network)";
      $("lan-check").textContent = lan.check || "";
      var ul = $("devices"); ul.textContent = "";
      if (!lan.devices || !lan.devices.length) ul.appendChild(el("li", "plain", "None yet."));
      (lan.devices || []).forEach(function (d) {
        var li = el("li", "plain"); li.appendChild(el("span", null, d.name + (d.lastSeen ? " · last seen " + new Date(d.lastSeen).toLocaleString() : "")));
        var b = el("button", "quiet small", "Forget"); b.type = "button";
        b.onclick = function () { if (confirm("Forget " + d.name + "? It must be paired again to connect.")) api("POST", "/api/lan/forget", { id: d.id }).then(refresh).catch(showError); };
        li.appendChild(b); ul.appendChild(li);
      });
    } else { $("qr-wrap").hidden = true; }
    var codes = state.pairing || [];
    $("codes").hidden = !codes.length;
    var cl = $("code-list"); cl.textContent = "";
    codes.forEach(function (c) {
      var li = el("li"); li.appendChild(el("div", null, c.device + " asks to pair. Type this code on it:"));
      li.appendChild(el("div", "code", c.code)); li.appendChild(el("div", "hint", "It must show the check " + c.check + "."));
      cl.appendChild(li);
    });
    if (codes.length && $("view-phone").hidden && !state.remote) { view("phone"); }
  }
  $("nav-phone").onclick = function () { view("phone"); refresh(); };
  $("lan-toggle").onclick = function () {
    $("lan-toggle").disabled = true;
    api("POST", "/api/lan", { on: !(state.lan && state.lan.on) }).then(refresh).catch(showError).finally(function () { $("lan-toggle").disabled = false; });
  };
  $("pair").onclick = function () {
    api("POST", "/api/lan/pair", { name: "a phone" }).then(function (r) {
      $("qr").src = "data:image/svg+xml;charset=utf-8," + encodeURIComponent(r.svg);
      $("qr-link").textContent = r.link; $("qr-wrap").hidden = false;
      return refresh();
    }).catch(showError);
  };
  $("quit").onclick = function () {
    if (!confirm("Quit Enclawed Code? Its sessions end.")) return;
    api("POST", "/api/quit", {}).finally(function () { document.body.textContent = "Enclawed Code is closed. Open it again from your applications menu."; });
  };
  // ---------- getting ready, with no terminal: Claude Code installed, signed in; two-factor set up ----------
  var setupBusy = false;
  function step(title, text) { var d = el("div", "step"); d.appendChild(el("h3", null, title)); if (text) d.appendChild(el("p", null, text)); $("setup").appendChild(d); return d; }
  function button(host, label, fn, quiet) { var b = el("button", quiet ? "quiet" : null, label); b.type = "button"; b.onclick = function () { b.disabled = true; Promise.resolve(fn(b)).finally(function () { b.disabled = false; }); }; var r = el("div", "row"); r.appendChild(b); host.appendChild(r); return b; }
  function claudeCheck() {
    if (setupBusy) return Promise.resolve();
    return Promise.all([api("GET", "/api/status").catch(function () { return {}; }), api("GET", "/api/claude/auth").catch(function () { return { found: true, loggedIn: true }; }), api("GET", "/api/claude/login").catch(function () { return { state: "none" }; })]).then(function (r) {
      var st = r[0], auth = r[1], login = r[2], c = st.claude || {};
      var box = $("setup"); box.textContent = "";
      var here = !state.remote;
      // 1. Claude Code: a reviewed version, or a newer one that passed the compatibility check.
      var installText = null;
      if (!c.found) installText = "Enclawed Code runs your own Claude Code, which is not installed on this computer yet.";
      else if (!c.reviewed && !c.startsInstead) installText = "Your Claude Code (" + c.version + ") cannot be used with this Enclawed Code: it is older than the versions it supports, or it did not pass Enclawed Code's compatibility check. Install the latest Claude Code; if it still does not work, update Enclawed Code.";
      if (installText) {
        var s1 = step("Install Claude Code", installText + (here ? "" : " Do this on the computer."));
        if (here) {
          var out = el("pre"); out.hidden = true;
          button(s1, "Install Claude Code", function (b) {
            b.textContent = "Installing… (a minute or two)"; setupBusy = true;
            return api("POST", "/api/claude/install", {}).then(function (x) {
              out.textContent = x.output || ""; out.hidden = !x.output;
              if (!x.ok) { s1.appendChild(el("p", null, "Installing Claude Code " + x.version + " did not work:")); s1.appendChild(out); }
            }).catch(showError).finally(function () { setupBusy = false; b.textContent = "Install Claude Code"; claudeCheck(); });
          });
        }
      } else if (c.found && !c.reviewed && c.startsInstead) {
        box.appendChild(el("p", "hint", "Sessions use Claude Code " + c.startsInstead + ": your " + c.version + " did not pass Enclawed Code's compatibility check. Updating Enclawed Code usually fixes this."));
      }
      // 2. Signed in to Claude (Claude Code's own sign-in).
      if (c.found && !auth.loggedIn) {
        var s2 = step("Sign in to Claude", "Claude Code needs your Claude account once. Enclawed Code never sees your sign-in.");
        if (login.state === "waiting" || login.state === "checking") {
          var p = el("p"); p.appendChild(document.createTextNode("1. ")); var a = el("a", "go", "Open Claude's sign-in page"); a.href = login.url; a.target = "_blank"; a.rel = "noopener noreferrer"; p.appendChild(a); p.appendChild(document.createTextNode(" and sign in.")); s2.appendChild(p);
          s2.appendChild(el("p", null, "2. If the page shows a code, copy it here:"));
          var code = el("input"); code.type = "text"; code.placeholder = "Paste the code"; code.autocomplete = "off"; s2.appendChild(code);
          var b2 = button(s2, login.state === "checking" ? "Checking…" : "Done", function () { return api("POST", "/api/claude/login/code", { code: code.value }).then(function () { setTimeout(claudeCheck, 1500); }).catch(showError); });
          if (login.state === "checking") { b2.disabled = true; code.disabled = true; }
          button(s2, "Cancel", function () { return api("POST", "/api/claude/login/cancel", {}).then(claudeCheck); }, true);
        } else {
          if (login.state === "failed" && login.message) s2.appendChild(el("p", null, login.message));
          var useConsole = el("label"); var cb = el("input"); cb.type = "checkbox"; useConsole.appendChild(cb); useConsole.appendChild(document.createTextNode(" Anthropic Console account (API billing) instead of a Claude subscription")); s2.appendChild(useConsole);
          button(s2, "Sign in to Claude", function () { return api("POST", "/api/claude/login", { console: cb.checked }).then(claudeCheck).catch(showError); });
        }
      }
      // 3. Two-factor (mandatory): this computer's passkey or a security key.
      if (st.twoFactor && !st.twoFactor.enrolled) {
        var s3 = step("Set up two-factor", "Enclawed Code asks for your passkey (Windows Hello, Touch ID, your phone's screen lock) or a security key before each session starts." + (here ? " Setting it up opens a page in your browser." : " Do this on the computer."));
        if (here) button(s3, "Set up two-factor", function () { return api("POST", "/api/enroll", {}).then(function (x) { if (x && x.ok === false) showError(x.text || "Two-factor was not set up."); }).catch(showError).finally(claudeCheck); });
      }
      box.hidden = !box.childNodes.length;
    });
  }

  $("menu").onclick = function () { document.body.classList.toggle("side-open"); };

  refresh().then(function () {
    var live = state.sessions.filter(function (s) { return s.state !== "ended"; });
    if (live.length) open(live[live.length - 1].id); else view("empty");
    claudeCheck();
    watch();
  });
})();
`;

export function webPage() {
  return { html: HTML, css: CSS, js: JS };
}
