// The person's answer when the history is full and their policy says to ask
// (enclawed.policy.history.whenFull "ask"; the engine's fs:history-full).
// One question each time the history fills: erase the oldest history, let it
// grow as needed (the filesystem it is on stays at or under 80% used), or let
// writes go without a copy. The launcher writes the answer into the session's
// own directory (never writable by the agent); each hook reads it:
//   - "erase" / "extend": the session's history store does that from now on
//     (history.whenFull for this session), and the asked write keeps its copy:
//     the hook copies its files before it runs (hook.mjs keepCopyWithChoice).
//     The call itself stays decided as asked and approved: the launcher and the
//     Enclaweder count only a call's first decision, so it is never decided again;
//   - "none": a write whose only reason to ask is the full history runs
//     without a copy, until the history has room again; the next time it
//     fills, the question comes back.
import fs from "node:fs";
import path from "node:path";

export const HISTORY_FULL_FILE = "history-full.json";
export const HISTORY_CODE = "fs:history-full";
export const HISTORY_CHOICES = Object.freeze(["erase", "extend", "none"]);

/** The session's answer, or null. */
export function readHistoryChoice(sessionDir) {
  if (typeof sessionDir !== "string" || !sessionDir) {
    return null;
  }
  try {
    const doc = JSON.parse(fs.readFileSync(path.join(sessionDir, HISTORY_FULL_FILE), "utf8"));
    return HISTORY_CHOICES.includes(doc?.choice) ? doc.choice : null;
  } catch {
    return null;
  }
}

/** Record the person's answer (the launcher, after its prompt). */
export function writeHistoryChoice(sessionDir, choice, now = Date.now()) {
  if (!HISTORY_CHOICES.includes(choice)) {
    throw new Error(`not a history choice: ${choice}`);
  }
  const file = path.join(sessionDir, HISTORY_FULL_FILE);
  const tmp = `${file}.${process.pid}.${now}.tmp`;
  fs.writeFileSync(tmp, `${JSON.stringify({ v: 1, choice, at: new Date(now).toISOString() })}\n`, { mode: 0o600, flag: "wx" });
  fs.renameSync(tmp, file);
}

/** Forget the answer: the history had room again ("none"), so the next time it fills, it is asked. */
export function clearHistoryChoice(sessionDir) {
  try {
    fs.rmSync(path.join(sessionDir, HISTORY_FULL_FILE), { force: true });
  } catch {
    /* gone */
  }
}

/** The history limits a session's answer gives: "erase" and "extend" become its whenFull. */
export function limitsWithChoice(limits, choice) {
  return choice === "erase" || choice === "extend" ? { ...limits, whenFull: choice } : limits;
}

/** The asked call's codes: whether the full history is a reason, and whether it is the only one. */
export function historyFullOf(codes) {
  const list = Array.isArray(codes) ? codes.filter((c) => typeof c === "string") : [];
  if (!list.includes(HISTORY_CODE)) {
    return null;
  }
  return { only: list.every((c) => c === HISTORY_CODE) };
}
