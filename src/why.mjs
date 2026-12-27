// `ecwctl why [N|last] [--last N]`: the last decisions of this session, for the person or for Claude
// (it only reads, so Claude may run it to explain "why was I asked"). From Enclawed Code's audit log:
// each decided call's tool, the decision and the answer, the engine's codes and the reason it gave
// (the reason as recorded: sanitized, secrets never in it); never the call's input.
//
// "This session": the newest launch's calls (its launcherNonce), else the newest calls in the log.

import fs from "node:fs";
import { segmentFiles } from "./audit.mjs";
import { auditLogPath } from "./paths.mjs";
import { sanitizeText } from "./untrusted.mjs";

const MAX = 50;

function* records(file) {
  // The newest segment and the live file only: recent decisions.
  const segs = segmentFiles(file).map((s) => s.file);
  for (const f of [...segs.slice(-1), file]) {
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
        yield JSON.parse(line);
      } catch {
        /* a line verification reports */
      }
    }
  }
}

/** The last `n` decided calls of the newest session, oldest first. */
export function lastDecisions(env = process.env, n = 1) {
  const all = [...records(auditLogPath(env))];
  const pres = all.filter((r) => r?.type === "claude-code.tool.pre" && r.payload && typeof r.payload.tool === "string");
  const nonce = [...pres].reverse().find((r) => typeof r.payload.launcherNonce === "string")?.payload.launcherNonce ?? null;
  const mine = nonce ? pres.filter((r) => r.payload.launcherNonce === nonce) : pres;
  return mine.slice(-Math.min(Math.max(1, n), MAX)).map((r) => {
    const p = r.payload;
    return {
      at: typeof r.ts === "number" ? new Date(r.ts).toISOString() : null,
      tool: sanitizeText(p.tool, { max: 120 }),
      decision: typeof p.decision === "string" ? p.decision : null,
      answer: typeof p.answer === "string" ? p.answer : null,
      codes: Array.isArray(p.codes) ? p.codes.filter((c) => typeof c === "string").slice(0, 20) : [],
      reason: sanitizeText(String(p.answerReason ?? p.reason ?? ""), { max: 1500 }),
    };
  });
}

/** The command. */
export function whyCommand(args, { out, env = process.env }) {
  let n = 1;
  const a = args.filter((x) => x !== "last");
  if (a[0] === "--last" && /^[1-9][0-9]{0,1}$/.test(a[1] ?? "")) {
    n = Number(a[1]);
  } else if (/^[1-9][0-9]{0,1}$/.test(a[0] ?? "")) {
    n = Number(a[0]);
  } else if (a.length) {
    out.write("usage: ecwctl why [last | N | --last N]   the last decisions of this session and why (N up to 50)\n");
    return 2;
  }
  const ds = lastDecisions(env, n);
  if (!ds.length) {
    out.write("no decided call recorded yet\n");
    return 0;
  }
  for (const d of ds) {
    out.write(`${d.at ?? "?"}  ${d.tool}: ${d.decision ?? "?"}${d.answer && d.answer !== d.decision ? ` -> ${d.answer}` : ""}${d.codes.length ? `  [${d.codes.join(", ")}]` : ""}\n  ${d.reason || "(no reason recorded)"}\n`);
  }
  return 0;
}
