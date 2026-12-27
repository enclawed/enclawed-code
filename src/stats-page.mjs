// `ecwctl stats --page [--days N]`: one page, in plain words, of what Enclawed did for you: what
// it stopped, what it kept undoable, how rarely it needed you. For anyone, not only engineers:
// no reason codes, positive statements, numbers counted from Enclawed's own tamper-evident record
// on this computer. The page is one file (no script, no network, nothing loaded from anywhere),
// written next to Enclawed Code's state, readable by you alone.

import fs from "node:fs";
import path from "node:path";
import { auditLogPath, appStateDir } from "./paths.mjs";
import { plainReason, records } from "./stats.mjs";

const DAY_MS = 86_400_000;
export const PAGE_MAX_DAYS = 90;

const SECRET = /^(?:credential-path|secret-path|secret-in-arguments|credential-handle|environment-dump|credential-destination)$|secret|credential/;
const NETWORK = /^(?:host-not-allowlisted|egress-host-not-allowlisted|git-fetch-configured-remote)$|network|egress|push|publish/;
const DOWNLOADED = /^download-and-execute$|network-origin/;

const has = (codes, re) => Array.isArray(codes) && codes.some((c) => typeof c === "string" && re.test(c));

/** What Enclawed did in the window, counted from its audit log. */
export function collectGood(env = process.env, { days = 30, now = Date.now() } = {}) {
  const since = now - days * DAY_MS;
  const g = {
    days,
    since,
    now,
    actions: 0,
    ranFreely: 0,
    asked: 0,
    yes: 0,
    no: 0,
    stopped: 0,
    secretsKeptOut: 0,
    dataKeptHome: 0,
    downloadsNotRun: 0,
    otherStopped: 0,
    copiesKept: 0,
    conversationsSaved: 0,
    undos: 0,
    outsideChanges: 0,
    sandboxRuns: 0,
    sealed: 0,
    sessions: new Set(),
    whyAsked: new Map(),
  };
  for (const r of records(auditLogPath(env), since)) {
    const p = r.payload && typeof r.payload === "object" ? r.payload : {};
    if (p.sessionId === "probe") {
      continue;
    }
    switch (r.type) {
      case "claude-code.tool.pre": {
        g.actions++;
        if (typeof p.sessionId === "string") {
          g.sessions.add(p.sessionId);
        }
        for (const t of Array.isArray(p.targets) ? p.targets : []) {
          if (t?.basis === "snapshot") {
            g.copiesKept++;
          }
        }
        const refused = p.decision === "deny" || (p.decision === "ask" && p.answered === "deny");
        if (p.decision === "allow") {
          g.ranFreely++;
        } else if (p.decision === "ask") {
          g.asked++;
          if (p.answered === "allow") {
            g.yes++;
          } else if (p.answered === "deny") {
            g.no++;
          }
          // A reason with no plain wording yet is never shown as a code on this page.
          const plain = plainReason(p.codes);
          const why = /^[\w.:-]+$/.test(plain) ? "another safety check" : plain;
          g.whyAsked.set(why, (g.whyAsked.get(why) ?? 0) + 1);
        }
        if (refused) {
          g.stopped++;
          if (has(p.codes, SECRET)) {
            g.secretsKeptOut++;
          } else if (has(p.codes, DOWNLOADED)) {
            g.downloadsNotRun++;
          } else if (has(p.codes, NETWORK)) {
            g.dataKeptHome++;
          } else {
            g.otherStopped++;
          }
        }
        break;
      }
      case "claude-code.context.kept":
        if (p.kept === true) {
          g.conversationsSaved++;
        }
        break;
      case "claude-code.session.end":
        if (p.context?.kept === true) {
          g.conversationsSaved++;
        }
        break;
      case "claude-code.history.restore":
      case "claude-code.history.agent-undo":
        g.undos++;
        break;
      case "claude-code.file-integrity.detected":
        g.outsideChanges += Array.isArray(p.paths) ? p.paths.length : 1;
        break;
      case "claude-code.file-integrity.contained":
        g.sandboxRuns++;
        break;
      case "claude-code.context.sealed":
        if (p.sealed === true || typeof p.sealed === "number") {
          g.sealed++;
        }
        break;
      default:
        break;
    }
  }
  return g;
}

const esc = (s) =>
  String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
const num = (n) => Number(n).toLocaleString("en-US");
const plural = (n, one, many) => `${num(n)} ${n === 1 ? one : many}`;

function card(n, label, note = "") {
  return `<div class="card${n ? "" : " zero"}"><div class="n">${num(n)}</div><div class="l">${esc(label)}</div>${note ? `<div class="note">${esc(note)}</div>` : ""}</div>`;
}

/** The page, from collectGood's counts. */
export function renderGoodPage(g) {
  const freePct = g.actions ? Math.round((100 * g.ranFreely) / g.actions) : 0;
  // What Enclawed did itself (outside changes it only noticed, often build output, are not counted here).
  const headline = g.stopped + g.copiesKept + g.conversationsSaved + g.sandboxRuns + g.undos;
  const period = g.days === 1 ? "today" : `in the last ${g.days} days`;
  const reasons = [...g.whyAsked].toSorted((a, b) => b[1] - a[1]).slice(0, 6);
  const top = reasons[0]?.[1] ?? 1;
  const from = new Date(g.since).toLocaleDateString("en-US", { month: "long", day: "numeric" });
  const to = new Date(g.now).toLocaleDateString("en-US", { month: "long", day: "numeric", year: "numeric" });
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>What Enclawed did for you</title>
<style>
:root { --bg: #f6f8fb; --surface: #ffffff; --text: #0f172a; --muted: #5b6676; --border: #e3e8ef; --brand: #0284c7; --soft: #e0f2fe; --good: #157f3d; }
@media (prefers-color-scheme: dark) {
  :root { --bg: #0d1117; --surface: #151b23; --text: #e8edf3; --muted: #95a1b2; --border: #262f3b; --brand: #38bdf8; --soft: #0c2a3d; --good: #4ade80; }
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--text); font: 16px/1.5 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
main { max-width: 960px; margin: 0 auto; padding: 40px 20px 60px; }
header { margin-bottom: 28px; }
.kicker { color: var(--brand); font-weight: 600; letter-spacing: .02em; }
h1 { font-size: clamp(28px, 5vw, 42px); line-height: 1.15; margin: 6px 0 10px; }
.big { color: var(--brand); }
.sub { color: var(--muted); margin: 0; }
section { background: var(--surface); border: 1px solid var(--border); border-radius: 16px; padding: 22px; margin-top: 18px; }
h2 { font-size: 20px; margin: 0 0 4px; }
.lead { color: var(--muted); margin: 0 0 16px; }
.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 12px; }
.card { background: var(--soft); border-radius: 12px; padding: 16px; }
.card.zero { background: transparent; border: 1px dashed var(--border); }
.card .n { font-size: 34px; font-weight: 700; color: var(--brand); line-height: 1.1; }
.card.zero .n { color: var(--muted); }
.card .l { font-weight: 600; margin-top: 4px; }
.card .note { color: var(--muted); font-size: 14px; margin-top: 2px; }
.meter { height: 14px; background: var(--border); border-radius: 999px; overflow: hidden; margin: 10px 0 6px; }
.meter > div { height: 100%; background: var(--good); border-radius: 999px; }
.row { display: grid; grid-template-columns: 1fr 52px; gap: 10px; align-items: center; margin: 8px 0; }
.bar { height: 10px; background: var(--brand); border-radius: 999px; opacity: .85; }
.why { color: var(--text); font-size: 15px; }
.count { color: var(--muted); text-align: right; font-variant-numeric: tabular-nums; }
footer { color: var(--muted); font-size: 14px; margin-top: 26px; }
</style>
</head>
<body>
<main>
<header>
  <div class="kicker">Enclawed &middot; ${esc(from)} to ${esc(to)}</div>
  <h1>Enclawed looked after your work <span class="big">${esc(plural(headline, "time", "times"))}</span> ${esc(period)}.</h1>
  <p class="sub">${esc(plural(g.actions, "action", "actions"))} by your AI assistant across ${esc(plural(g.sessions.size, "session", "sessions"))}. Here is what Enclawed did with them.</p>
</header>

<section>
  <h2>Stopped before it could happen</h2>
  <p class="lead">Things your assistant tried that Enclawed did not let through.</p>
  <div class="cards">
    ${card(g.secretsKeptOut, "secrets kept private", "passwords, keys and tokens stayed out of the AI's conversation")}
    ${card(g.dataKeptHome, "times your data stayed home", "sends to places you had not allowed")}
    ${card(g.downloadsNotRun, "downloads not run", "code from the internet never ran unchecked")}
    ${card(g.otherStopped, "other risky actions stopped", "")}
  </div>
</section>

<section>
  <h2>Everything undoable</h2>
  <p class="lead">Before your assistant changed something, Enclawed kept a copy, so any change can be taken back.</p>
  <div class="cards">
    ${card(g.copiesKept, "changes saved first", "a copy kept before each file changed")}
    ${card(g.conversationsSaved, "conversations saved in full", "kept whole before they were shortened")}
    ${card(g.undos, "changes undone", "put back from the saved copies")}
  </div>
</section>

<section>
  <h2>Out of your way</h2>
  <p class="lead">Enclawed asks only when your say matters. Everything else just runs.</p>
  <div class="meter" role="img" aria-label="${freePct}% of actions ran without a question"><div style="width:${freePct}%"></div></div>
  <p><strong>${freePct}%</strong> of actions ran without a question. You were asked ${esc(plural(g.asked, "time", "times"))}: you said yes ${num(g.yes)} and no ${num(g.no)}.</p>
  ${
    reasons.length
      ? `<h2 style="font-size:16px;margin-top:18px">When Enclawed asked, it was because</h2>${reasons
          .map(([w, n]) => `<div class="row"><div><div class="why">${esc(w)}</div><div class="bar" style="width:${Math.max(4, Math.round((100 * n) / top))}%"></div></div><div class="count">${num(n)}</div></div>`)
          .join("")}`
      : ""
  }
</section>

<section>
  <h2>Watching your back</h2>
  <p class="lead">Quiet protection that never needed you.</p>
  <div class="cards">
    ${card(g.sandboxRuns, "project runs kept in the sandbox", "your project's code ran sealed off from the rest of your computer")}
    ${card(g.outsideChanges, "outside changes noticed", "files changed by something other than your assistant, recorded")}
    ${card(g.sealed, "sessions locked away", "conversations sealed with your Enclaweder between sessions")}
  </div>
</section>

<footer>Counted from Enclawed's tamper-evident record on this computer. This page stays on your computer; nothing in it was sent anywhere. Made with <code>ecwctl stats --page</code>.</footer>
</main>
</body>
</html>
`;
}

/** `ecwctl stats --page [--days N]`: write the page and say where it is. */
export function writeGoodPage({ env = process.env, days = 30, now = Date.now(), out }) {
  const html = renderGoodPage(collectGood(env, { days, now }));
  const dir = appStateDir(env);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const file = path.join(dir, "what-enclawed-did.html");
  const tmp = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, html, { mode: 0o600 });
  fs.renameSync(tmp, file);
  out.write(`What Enclawed did for you, the last ${days} day(s): file://${file}\nOpen it in your browser (on another computer through SSH: copy the file over, e.g. scp).\n`);
  return 0;
}
