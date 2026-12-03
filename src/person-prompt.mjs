// The person's latest prompt, for the engine's EngineOptions.personPrompt (enclawed 2.0.9,
// version 1: a line the engine would ask about may be approved by the person's own prompt of the
// same turn; the engine decides what it approves).
//
// Captured at Claude Code's UserPromptSubmit hook, which carries the prompt the person submitted
// and its prompt_id; every tool call's hook input carries the prompt_id of the prompt it serves
// (Claude Code 2.1.332's common hook fields), which is the turn id (PreActionEvent.turnId). Only a
// launcher session's main agent's prompt is kept (a subagent's hook input carries agent_id; it
// submits no prompt of the person). Never tool output, a file or model text: the text is what
// the hook input's `prompt` holds. Kept in the session's protected directory (0600; the agent
// cannot write it), the latest one only; the audit log records its digest and length, never the text.

import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export const PERSON_PROMPT_FILE = "person-prompt.json";
// The engine reads at most this much (person-prompt.ts MAX_PROMPT_CHARS).
const MAX_CHARS = 20_000;

const nonEmpty = (v) => typeof v === "string" && v !== "";

/** UserPromptSubmit: keep the person's prompt as the session's latest. Returns the audit facts, or null when nothing was kept. */
export function recordPersonPrompt(sessionDir, input, now = Date.now()) {
  if (!nonEmpty(sessionDir) || input?.hook_event_name !== "UserPromptSubmit") {
    return null;
  }
  if (nonEmpty(input.agent_id) || typeof input.prompt !== "string" || input.prompt === "" || !nonEmpty(input.prompt_id) || input.prompt_id.length > 200) {
    return null;
  }
  const text = input.prompt.length > MAX_CHARS ? null : input.prompt;
  const file = path.join(sessionDir, PERSON_PROMPT_FILE);
  if (text === null) {
    // Longer than the engine reads: no prompt approves anything this turn (an older one must not either).
    fs.rmSync(file, { force: true });
    return { turnId: input.prompt_id, chars: input.prompt.length, kept: false };
  }
  const doc = { v: 1, text, at: now, turnId: input.prompt_id };
  const tmp = `${file}.${process.pid}.${now}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(doc), { mode: 0o600, flag: "wx" });
  fs.renameSync(tmp, file);
  return { turnId: input.prompt_id, chars: text.length, sha256: createHash("sha256").update(text).digest("hex"), kept: true };
}

/** The session's latest prompt as the engine takes it, or null (absent, not ours, not well formed). */
export function readPersonPrompt(sessionDir) {
  if (!nonEmpty(sessionDir)) {
    return null;
  }
  let fd;
  try {
    fd = fs.openSync(path.join(sessionDir, PERSON_PROMPT_FILE), fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0));
  } catch {
    return null;
  }
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile() || (process.getuid && st.uid !== process.getuid()) || (st.mode & 0o077) !== 0) {
      return null;
    }
    const d = JSON.parse(fs.readFileSync(fd, "utf8"));
    return d?.v === 1 && typeof d.text === "string" && nonEmpty(d.turnId) && Number.isFinite(d.at) ? { v: 1, text: d.text, at: d.at, turnId: d.turnId } : null;
  } catch {
    return null;
  } finally {
    fs.closeSync(fd);
  }
}

/** The turn a tool call serves (its hook input's prompt_id), for PreActionEvent.turnId; null when none. */
export function turnIdOf(input) {
  return nonEmpty(input?.prompt_id) && input.prompt_id.length <= 200 ? input.prompt_id : null;
}
