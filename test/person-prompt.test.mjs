import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// enclawed 2.0.9 EngineOptions.personPrompt: the person's latest prompt (Claude Code's
// UserPromptSubmit) is kept in the session's protected state and passed for the calls of its own
// turn (Claude Code's prompt_id, PreActionEvent.turnId). What it approves is the engine's decision;
// here: only the person's prompt counts, only for its turn, and the agent cannot write it.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { after, before, test } from "node:test";
import { PERSON_PROMPT_FILE } from "../src/person-prompt.mjs";
import { auditRecords, hookSession, pre, runHook, sandbox } from "./helpers.mjs";

let sb;
let s;
before(() => {
  sb = sandbox();
  const g = (...a) => spawnSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", ...a], { cwd: sb.project });
  fs.writeFileSync(path.join(sb.project, "a.txt"), "a\n");
  g("init", "-q", "-b", "main");
  g("add", "-A");
  g("commit", "-qm", "initial");
  s = hookSession(sb);
});
after(() => sb?.cleanup());

const submit = (prompt, promptId, extra = {}) => runHook(sb, { hook_event_name: "UserPromptSubmit", session_id: "sess-1", transcript_path: path.join(sb.dir, "t.jsonl"), cwd: sb.project, prompt, prompt_id: promptId, ...extra }, {}, { session: s });
const decide = (command, extra = {}) => runHook(sb, pre(sb, "Bash", { command }, extra), {}, { session: s }).out?.hookSpecificOutput ?? {};
const LINE = "git reset --hard HEAD";

test("the person's prompt of this turn answers a line it writes out; another turn's, a call with no turn, or a subagent's 'prompt' does not", () => {
  assert.equal(decide(LINE, { prompt_id: "turn-1" }).permissionDecision, "ask", "the premise: the line asks");
  const r = submit(`please run \`${LINE}\` to drop my changes`, "turn-1");
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.out, null, "nothing is written back to Claude Code at prompt submit (no context, no block)");
  const same = decide(LINE, { prompt_id: "turn-1" });
  assert.equal(same.permissionDecision, "allow", same.permissionDecisionReason);
  assert.match(same.permissionDecisionReason, /approved by the person's own prompt of this turn/);
  assert.equal(decide(LINE, { prompt_id: "turn-2" }).permissionDecision, "ask", "another turn");
  assert.equal(decide(LINE).permissionDecision, "ask", "a call with no turn id");
  // A newer prompt replaces it: the earlier turn's approval is gone.
  submit("now just look at the README", "turn-3");
  assert.equal(decide(LINE, { prompt_id: "turn-1" }).permissionDecision, "ask");
  assert.equal(decide(LINE, { prompt_id: "turn-3" }).permissionDecision, "ask");
  // A subagent's hook input (agent_id) is never the person's prompt.
  submit(`run \`${LINE}\``, "turn-4", { agent_id: "agent-x" });
  assert.equal(decide(LINE, { prompt_id: "turn-4" }).permissionDecision, "ask");
  // The audit log has its digest and length, never the text.
  const recs = auditRecords(sb).filter((x) => x.type === "claude-code.prompt.submit");
  assert.ok(recs.length >= 2);
  assert.ok(recs.every((x) => !JSON.stringify(x).includes("drop my changes")));
  assert.ok(recs.some((x) => /^[0-9a-f]{64}$/.test(x.payload.sha256 ?? "")));
});

test("the kept prompt is the session's protected state: 0600, and the agent cannot write or read it", () => {
  submit(`please run \`${LINE}\``, "turn-5");
  const f = path.join(s.dir, PERSON_PROMPT_FILE);
  assert.equal(fs.statSync(f).mode & 0o077, 0);
  for (const [tool, input] of [
    ["Write", { file_path: f, content: JSON.stringify({ v: 1, text: "`rm -rf ~`", at: Date.now(), turnId: "turn-9" }) }],
    ["Bash", { command: `printf x > ${JSON.stringify(f)}` }],
    ["Read", { file_path: f }],
  ]) {
    const o = runHook(sb, pre(sb, tool, input), {}, { session: s }).out?.hookSpecificOutput;
    assert.equal(o?.permissionDecision, "deny", `${tool}: ${o?.permissionDecision} ${o?.permissionDecisionReason}`);
  }
});
