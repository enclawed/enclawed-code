import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// Claude Code 2.1.341's --args-from-env: claude takes its arguments from CLAUDE_CODE_ARGS_FROM_ENV.
// ecwcode moves them onto the command line before its own checks (launcher.mjs argsFromEnv), so
// arguments Enclawed Code never saw never reach claude.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { after, before, test } from "node:test";
import { argsFromEnv } from "../src/launcher.mjs";
import { classifyEnv, isRefusedClass } from "../src/claude-env.mjs";
import { runLauncher, sandbox } from "./helpers.mjs";

let sb;
before(() => {
  sb = sandbox();
});
after(() => sb.cleanup());

test("argsFromEnv puts the variable's list where the flag stood; without the flag nothing changes; a malformed or repeated one stops", () => {
  assert.deepEqual(argsFromEnv(["--model", "x", "--args-from-env", "y"], { CLAUDE_CODE_ARGS_FROM_ENV: '["-p","hi"]' }), { ok: true, args: ["--model", "x", "-p", "hi", "y"] });
  assert.deepEqual(argsFromEnv(["-p", "x"], { CLAUDE_CODE_ARGS_FROM_ENV: '["--no-session-persistence"]' }), { ok: true, args: ["-p", "x"] });
  assert.equal(argsFromEnv(["--args-from-env"], { CLAUDE_CODE_ARGS_FROM_ENV: "not json" }).ok, false);
  assert.equal(argsFromEnv(["--args-from-env"], { CLAUDE_CODE_ARGS_FROM_ENV: "[1]" }).ok, false);
  assert.equal(argsFromEnv(["--args-from-env"], {}).ok, false);
  assert.equal(argsFromEnv(["--args-from-env", "--args-from-env"], { CLAUDE_CODE_ARGS_FROM_ENV: "[]" }).ok, false);
});

test("attack: a flag hidden in CLAUDE_CODE_ARGS_FROM_ENV is checked like one on the command line (the transcript-off flag is refused, nothing starts)", () => {
  const out = path.join(sb.dir, "claude-hidden.json");
  const r = runLauncher(sb, ["--args-from-env"], { CLAUDE_CODE_ARGS_FROM_ENV: JSON.stringify(["-p", "x", "--no-session-persistence"]), FAKE_CLAUDE_OUT: out });
  assert.equal(r.status, 2, r.stderr);
  assert.match(r.stderr, /no-session-persistence/);
  assert.equal(fs.existsSync(out), false, "claude was not started");
});

test("claude gets the variable's arguments as plain arguments, and the variable is not in its environment", () => {
  const out = path.join(sb.dir, "claude-moved.json");
  const r = runLauncher(sb, ["--args-from-env"], { CLAUDE_CODE_ARGS_FROM_ENV: JSON.stringify(["-p", "moved here"]), FAKE_CLAUDE_OUT: out, FAKE_CLAUDE_FULL_ENV: "1" });
  assert.equal(r.status, 0, r.stderr);
  const rec = JSON.parse(fs.readFileSync(out, "utf8"));
  assert.ok(rec.argv.includes("moved here"), JSON.stringify(rec.argv));
  assert.ok(!rec.argv.includes("--args-from-env"), JSON.stringify(rec.argv));
  assert.equal(rec.processEnv.CLAUDE_CODE_ARGS_FROM_ENV, undefined);
});

test("a repository may not set CLAUDE_CODE_ARGS_FROM_ENV", () => {
  const c = classifyEnv("CLAUDE_CODE_ARGS_FROM_ENV");
  assert.ok(isRefusedClass(typeof c === "string" ? c : c.class), JSON.stringify(c));
});
