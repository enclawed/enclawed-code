import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// enclawed 2.0.7's seams as Enclawed Code uses them:
//   - the containment configuration file (<containment state>/contain/<sha256>.json) is protected state;
//   - EngineOptions.shellDialect comes from the session's shell (snapshot kind, else CLAUDE_CODE_SHELL / SHELL);
//   - macOS: a line the kit would run contained asks (contained-execution-unsandboxed-macos; the kit's
//     own tests cover that decision), and that approval is never remembered (no rule offered or
//     looked up, whatever the hook sent).
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { after, before, test } from "node:test";
import { createApprover } from "../src/approval.mjs";
import { loadFramework } from "../src/framework.mjs";
import { engineOptionsOf, preActionEventOf } from "../src/gate.mjs";
import { unsandboxedOnMac } from "../src/hook.mjs";
import { kit } from "../src/kit.mjs";
import { claudeCodeShellPath, shellDialectOf } from "../src/shell-env.mjs";
import { hookSession, pre, runHook, sandbox } from "./helpers.mjs";

let sb;
let fw;
before(async () => {
  sb = sandbox();
  ({ fw } = await loadFramework());
});
after(() => sb.cleanup());
const decision = (r) => r.out?.hookSpecificOutput?.permissionDecision ?? null;

test("the containment configuration files (<session>/containment/contain/) are protected state: every agent read, write and link of them is denied", () => {
  const s = hookSession(sb);
  const dir = path.join(s.dir, "containment", "contain");
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const f = path.join(dir, `${"a".repeat(64)}.json`);
  fs.writeFileSync(f, "{}\n", { mode: 0o600 });
  for (const [tool, input] of [
    ["Read", { file_path: f }],
    ["Grep", { pattern: "x", path: dir }],
    ["Glob", { pattern: "*", path: dir }],
    ["Bash", { command: `cat ${JSON.stringify(f)}` }],
    ["Write", { file_path: f, content: "{}" }],
    ["Write", { file_path: path.join(dir, `${"b".repeat(64)}.json`), content: "{}" }],
    ["Bash", { command: `ln -s /etc/passwd ${JSON.stringify(path.join(dir, `${"c".repeat(64)}.json`))}` }],
    ["Bash", { command: `rm -f ${JSON.stringify(f)}` }],
  ]) {
    const r = runHook(sb, pre(sb, tool, input), {}, { session: s });
    assert.equal(decision(r), "deny", `${tool} ${JSON.stringify(input)}: ${decision(r)} ${r.out?.hookSpecificOutput?.permissionDecisionReason}`);
  }
});

test("shellDialect: the shell Claude Code runs (CLAUDE_CODE_SHELL over SHELL), bash or zsh; anything else is not known", () => {
  assert.equal(shellDialectOf({ SHELL: "/bin/zsh" }), "zsh");
  assert.equal(shellDialectOf({ SHELL: "/usr/local/bin/bash" }), "bash");
  assert.equal(shellDialectOf({ SHELL: "/bin/bash", CLAUDE_CODE_SHELL: "/opt/homebrew/bin/zsh" }), "zsh");
  // A name that is not a path: Claude Code would run whatever it finds; not known.
  assert.equal(shellDialectOf({ SHELL: "zsh" }), null);
  // No bash or zsh named (SHELL unset, sh, fish): Claude Code searches for one itself (zsh first), so the dialect is
  // the shell that search finds here (shell-env.mjs claudeCodeShellPath), or not known when it finds none.
  const found = claudeCodeShellPath({ PATH: process.env.PATH });
  const want = found ? path.basename(found) : null;
  for (const env of [{ PATH: process.env.PATH }, { SHELL: "/bin/sh", PATH: process.env.PATH }, { SHELL: "/usr/bin/fish", PATH: process.env.PATH }]) {
    assert.equal(shellDialectOf(env), want, JSON.stringify(env));
  }
  const o = engineOptionsOf({ policy: fw.defaultOpenPolicy(), projectDir: sb.project, historyStore: null, hardware: () => ({ allowed: true }), shellDialect: "zsh" });
  assert.equal(o.shellDialect, "zsh");
  assert.equal(engineOptionsOf({ policy: fw.defaultOpenPolicy(), projectDir: sb.project, historyStore: null, hardware: () => ({ allowed: true }), shellDialect: "fish" }).shellDialect, null);
});

test("zsh or not known: a zsh-only construct asks (zsh-construct); bash reads it as before", async () => {
  const input = { tool_name: "Bash", tool_input: { command: "ls *(e:'touch /tmp/ecw-x':)" }, cwd: sb.project, hook_event_name: "PreToolUse", session_id: "s", tool_use_id: "t" };
  const event = preActionEventOf(input, { projectDir: sb.project, enclawedPrompt: true });
  for (const dialect of ["zsh", null]) {
    const d = await kit.decidePreAction(event, { ...engineOptionsOf({ policy: fw.defaultOpenPolicy(), projectDir: sb.project, historyStore: null, hardware: () => ({ allowed: true }), shellDialect: dialect }), hardware: () => ({ allowed: true }), audit: null });
    assert.notEqual(d.outcome, "allow", `${dialect}: ${d.reason}`);
  }
  assert.equal(fs.existsSync("/tmp/ecw-x"), false);
});

test("macOS: the question for an unsandboxed run is never remembered (the launcher drops any rule the hook sent)", async () => {
  const effect = { summary: "runs on this Mac unsandboxed, with your full access: runs python3 main.py", irreversible: true, target: null };
  assert.equal(unsandboxedOnMac({ effect }), true);
  // The decision's codes on the question (2.0.7 ApprovalRequest.codes), whatever the text says.
  assert.equal(unsandboxedOnMac({ codes: ["contained-execution", "contained-execution-unsandboxed-macos"], effect: { summary: "other words" } }), true);
  assert.equal(unsandboxedOnMac({ effect: { summary: "changes settings that decide what runs: x" } }), false);
  const looked = [];
  const rem = { lookup: async (q) => { looked.push(q); return { id: "r1" }; }, offer: (q) => { looked.push(q); return "remember"; }, noRuleWhy: ({ noRule }) => noRule };
  const approver = createApprover({ ttyPath: path.join(sb.dir, "no-tty"), remember: rem, timeoutMs: 10 });
  const r = await approver.ask({ id: "t1", tool: "Bash", reason: "Enclawed: x", effect, rule: { kind: "shell", tool: "Bash", argv: ["python3", "main.py"], cwd: sb.project }, command: "python3 main.py" }).catch((e) => ({ error: e.message }));
  assert.deepEqual(looked, [], "no remembered approval looked up or offered");
  assert.notEqual(r?.approved, true, JSON.stringify(r));
});
