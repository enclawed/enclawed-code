// `ecwctl stats [--days N] [--json]`: how often Enclawed Code asked you, from its audit log (it
// only reads, so Claude may run it too). Plain: this session and today. --days N: every session
// of the last N days. For each: tool calls, questions, the rate, your prompts and questions per
// prompt, how you answered; and why it asked, in plain words, by the engine's first specific
// reason code (each question counted once).

import fs from "node:fs";
import os from "node:os";
import { segmentFiles } from "./audit.mjs";
import { auditLogPath } from "./paths.mjs";
import { sanitizeText } from "./untrusted.mjs";

const DAY_MS = 86_400_000;
const MAX_DAYS = 90;

// The engine's reason codes, in plain words (the first specific one of a question names it).
const PLAIN = [
  [/^file-changed-outside-agent/, "a file changed outside the agent, and the command may load it"],
  [/^history:snapshot|snapshot/, "the project could not be snapshotted first"],
  [/^shell:argument-not-read-only$|^project-script$|^shell:program-unverified$|^process-cmdline$/, "it runs code Enclawed cannot check, and could not run it in the sandbox"],
  [/^shell:redirect$/, "it writes output by redirection"],
  [/^shell:shell-expansion$/, "it uses values known only when it runs"],
  [/^shell:env-assignment$/, "it sets variables for the command"],
  [/^shell:shell-metacharacter$/, "shell syntax Enclawed does not read"],
  [/^in-place-edit$/, "it edits a file in place"],
  [/^git-commit/, "a git commit that needs a person"],
  [/^read-only-command$/, "a read-only command Enclawed could not confirm"],
  [/^tool-not-allowlisted$/, "a tool your policy does not list"],
  [/^session-internal$/, "Claude Code's own session files"],
  [/^exec-config-path$/, "it changes a file that decides what runs later"],
  [/^scratch-file-operations$/, "file operations outside the project"],
  [/^credential-path$/, "it touches a credential file"],
  [/^git-clone/, "a git clone"],
  [/^shell:command-not-allowlisted$/, "a command Enclawed does not know to be read-only"],
  [/^fs:outside-allowed-roots$/, "it changes a file outside the project"],
  [/^fs:over-retention-budget$|^fs:history-full$/, "the history was full, so no copy could be kept"],
  [/^fs:/, "it changes a file Enclawed could not keep a copy of"],
  [/^host-not-allowlisted$|^egress-host-not-allowlisted$/, "it reaches a website you have not allowed"],
  [/^secret-path$/, "it reaches a secret"],
];
const GENERIC = new Set(["shell:command-not-allowlisted"]);

/** The plain reason of one question, from its codes. */
export function plainReason(codes) {
  const list = (Array.isArray(codes) ? codes : []).filter((c) => typeof c === "string");
  const c = list.find((x) => !GENERIC.has(x)) ?? list[0] ?? null;
  if (!c) {
    return "no reason code recorded";
  }
  for (const [re, words] of PLAIN) {
    if (re.test(c)) {
      return words;
    }
  }
  return sanitizeText(c, { max: 80 });
}

export function* records(file, since) {
  const segs = segmentFiles(file).map((s) => s.file);
  for (const f of [...segs, file]) {
    try {
      if (f !== file && fs.statSync(f).mtimeMs < since) {
        continue; // a segment last written before the window holds nothing in it
      }
    } catch {
      continue;
    }
    let text;
    try {
      text = fs.readFileSync(f, "utf8");
    } catch {
      continue;
    }
    for (const line of text.split("\n")) {
      if (!line) {
        continue;
      }
      try {
        const r = JSON.parse(line);
        if (typeof r?.ts === "number" && r.ts >= since) {
          yield r;
        }
      } catch {
        /* a line verification reports */
      }
    }
  }
}

/** Every session in the window: counts and reasons, oldest first. */
export function sessionStats(env = process.env, { since, now = Date.now() } = {}) {
  const by = new Map();
  const get = (id) => {
    if (!by.has(id)) {
      by.set(id, { id, project: null, first: null, last: null, calls: 0, asked: 0, approved: 0, denied: 0, prompts: 0, nonce: null, reasons: new Map() });
    }
    return by.get(id);
  };
  for (const r of records(auditLogPath(env), since ?? now - DAY_MS)) {
    const p = r.payload;
    // (`ecwctl probe` decisions are not a session of yours.)
    if (!p || typeof p !== "object" || typeof p.sessionId !== "string" || p.sessionId === "probe") {
      continue;
    }
    if (r.type === "claude-code.prompt.submit") {
      get(p.sessionId).prompts++;
      continue;
    }
    if (r.type !== "claude-code.tool.pre") {
      continue;
    }
    const s = get(p.sessionId);
    s.calls++;
    s.first ??= r.ts;
    s.last = r.ts;
    s.project = typeof p.projectDir === "string" ? p.projectDir : typeof p.cwd === "string" ? p.cwd : s.project;
    if (typeof p.launcherNonce === "string") {
      s.nonce = p.launcherNonce;
    }
    if (p.decision === "ask") {
      s.asked++;
      if (p.answered === "allow") {
        s.approved++;
      } else if (p.answered === "deny") {
        s.denied++;
      }
      const why = plainReason(p.codes);
      s.reasons.set(why, (s.reasons.get(why) ?? 0) + 1);
    }
  }
  return [...by.values()].filter((s) => s.calls > 0).toSorted((a, b) => a.first - b.first);
}

const pct = (a, b) => (b ? `${((100 * a) / b).toFixed(1)}%` : "-");
const tilde = (p) => {
  const h = os.homedir();
  return typeof p === "string" ? (h && p.startsWith(`${h}/`) ? `~/${p.slice(h.length + 1)}` : p) : "?";
};
const when = (ts) => new Date(ts).toLocaleString(undefined, { month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" });

function sum(list) {
  const t = { calls: 0, asked: 0, approved: 0, denied: 0, prompts: 0, reasons: new Map() };
  for (const s of list) {
    for (const k of ["calls", "asked", "approved", "denied", "prompts"]) {
      t[k] += s[k];
    }
    for (const [w, n] of s.reasons) {
      t.reasons.set(w, (t.reasons.get(w) ?? 0) + n);
    }
  }
  return t;
}

function line(label, s) {
  const n = (k, one, many) => `${k} ${k === 1 ? one : many}`;
  return `${label}: ${n(s.calls, "tool call", "tool calls")}, ${n(s.asked, "question", "questions")} (${pct(s.asked, s.calls)}), ${n(s.prompts, "prompt", "prompts")} of yours${s.prompts ? ` (${(s.asked / s.prompts).toFixed(2)} questions per prompt)` : ""}; you approved ${s.approved}, denied ${s.denied}\n`;
}

function reasonsText(reasons) {
  const rows = [...reasons].toSorted((a, b) => b[1] - a[1]);
  return rows.length ? `  why it asked:\n${rows.map(([w, n]) => `    ${String(n).padStart(4)}  ${w}\n`).join("")}` : "";
}

const json = (s) => ({ ...s, project: s.project ? tilde(s.project) : null, reasons: Object.fromEntries(s.reasons) });

/** The command. */
export function statsCommand(args, { out, env = process.env, now = Date.now() }) {
  let days = null;
  let asJson = false;
  let page = false;
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--page") {
      page = true;
    } else if (args[i] === "--json") {
      asJson = true;
    } else if (args[i] === "--days" && /^[1-9][0-9]?$/.test(args[i + 1] ?? "") && Number(args[i + 1]) <= MAX_DAYS) {
      days = Number(args[++i]);
    } else {
      out.write(`usage: ecwctl stats [--days N] [--json] | --page [--days N]   how often Enclawed Code asked you; --page: what Enclawed did for you, as a page (N up to ${MAX_DAYS})\n`);
      return 2;
    }
  }
  if (page) {
    // What Enclawed did for you, as a page anyone can read (stats-page.mjs): the last 30 days unless --days.
    return import("./stats-page.mjs").then((m) => m.writeGoodPage({ env, days: days ?? 30, now, out }));
  }
  const midnight = new Date(now);
  midnight.setHours(0, 0, 0, 0);
  const since = days ? now - days * DAY_MS : Math.min(midnight.getTime(), now - DAY_MS);
  const all = sessionStats(env, { since, now });
  if (days) {
    const total = sum(all);
    if (asJson) {
      out.write(`${JSON.stringify({ days, sessions: all.map(json), total: json(total) }, null, 2)}\n`);
      return 0;
    }
    if (!all.length) {
      out.write(`no tool calls recorded in the last ${days} day(s)\n`);
      return 0;
    }
    out.write(`The last ${days} day(s), by session:\n`);
    for (const s of all) {
      out.write(line(`  ${s.id.slice(0, 8)}  ${when(s.first)}  ${tilde(s.project)}`, s));
    }
    out.write(line("All of them", total));
    out.write(reasonsText(total.reasons));
    return 0;
  }
  // This session: the newest launch's (as `ecwctl why` finds it); today: since local midnight.
  const current = all.at(-1) ?? null;
  const today = sum(all.map((s) => ({ ...s })).filter((s) => s.last >= midnight.getTime()));
  if (asJson) {
    out.write(`${JSON.stringify({ session: current ? json(current) : null, today: json(today) }, null, 2)}\n`);
    return 0;
  }
  if (!current) {
    out.write("no tool calls recorded today\n");
    return 0;
  }
  out.write(line(`This session (${current.id.slice(0, 8)}, ${tilde(current.project)}, since ${when(current.first)})`, current));
  out.write(reasonsText(current.reasons));
  out.write(line("Today, all sessions", today));
  out.write("(ecwctl stats --days 7: every session of the last 7 days)\n");
  return 0;
}
