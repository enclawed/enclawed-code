import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// The shell's environment reaches the engine in a REAL Claude Code session, also resumed (ecwcode --resume), with the REAL Claude Code binary and a
// stand-in for the Anthropic API (test/fixtures/fake-anthropic.mjs; no login,
// no model, no network). Claude Code writes its shell snapshot (the aliases and
// functions of the person's login shell) only when its Bash tool first runs a
// command, after the PreToolUse hook decided it: at that first decision the
// shell's definitions cannot be known. With bash, the line still runs, contained
// (a launch line no alias or function can intercept), instead of needing a
// person; later calls find the snapshot. Headless, so nothing is asked.
//
// Needs the real claude (ECWCODE_REAL_CLAUDE, else ~/.local/bin/claude of
// ECWCODE_REAL_HOME or this user) and containment; skipped without them.
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, before, test } from "node:test";
import { containment } from "../src/kit.mjs";
import { ROOT, auditRecords, runLauncher, sandbox } from "./helpers.mjs";

const REAL = process.env.ECWCODE_REAL_CLAUDE ?? path.join(process.env.ECWCODE_REAL_HOME ?? os.homedir(), ".local", "bin", "claude");
const haveReal = (() => {
  try {
    fs.accessSync(fs.realpathSync(REAL), fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
})();
const contained = (() => {
  try {
    return containment.containmentSupport().ok === true;
  } catch {
    return false;
  }
})();
const skip = (process.platform !== "linux" && "Linux only") || (!haveReal && "no real claude") || (!contained && "no containment here") || false;
const FAKE_API = path.join(ROOT, "test", "fixtures", "fake-anthropic.mjs");
const KEY = "sk-ant-api03-fake-key-for-tests-only-000000000000";

let sb;
before(() => {
  if (skip) {
    return;
  }
  sb = sandbox();
  fs.rmSync(path.join(sb.bin, "claude"));
  fs.symlinkSync(fs.realpathSync(REAL), path.join(sb.bin, "claude"));
  fs.writeFileSync(
    path.join(sb.home, ".claude.json"),
    JSON.stringify({ hasCompletedOnboarding: true, theme: "dark", numStartups: 5, customApiKeyResponses: { approved: [KEY.slice(-20)], rejected: [] }, projects: { [sb.project]: { hasTrustDialogAccepted: true, hasCompletedProjectOnboarding: true } } }),
  );
  fs.mkdirSync(path.join(sb.home, ".claude"), { recursive: true });
  // The person's shell has an alias and a function (a snapshot carries both).
  fs.writeFileSync(path.join(sb.home, ".bashrc"), "alias ll='ls -alF'\nmkcd() { mkdir -p \"$1\" && cd \"$1\"; }\n");
  fs.writeFileSync(path.join(sb.project, "README.md"), "x\n");
  const g = (...a) => spawnSync("git", ["-c", "init.defaultBranch=main", "-c", "user.name=t", "-c", "user.email=t@example.invalid", ...a], { cwd: sb.project, env: { ...sb.env, GIT_CONFIG_NOSYSTEM: "1" } });
  g("init", "-q");
  g("add", "-A");
  g("commit", "-qm", "initial");
});
after(() => sb?.cleanup());

async function fakeApi(steps, find = []) {
  const dir = fs.mkdtempSync(path.join(sb.dir, "api-"));
  const script = path.join(dir, "script.json");
  const portFile = path.join(dir, "port");
  const log = path.join(dir, "api.jsonl");
  fs.writeFileSync(script, JSON.stringify(steps));
  const child = spawn(process.execPath, [FAKE_API, script, portFile], { env: { ...process.env, FAKE_ANTHROPIC_LOG: log, FAKE_ANTHROPIC_FIND: find.join("|") }, stdio: "ignore" });
  for (let i = 0; i < 100 && !fs.existsSync(portFile); i++) {
    await new Promise((r) => setTimeout(r, 50));
  }
  const port = fs.readFileSync(portFile, "utf8").trim();
  return {
    env: { ANTHROPIC_BASE_URL: `http://127.0.0.1:${port}`, ANTHROPIC_API_KEY: KEY, DISABLE_AUTOUPDATER: "1", CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: "1", DISABLE_TELEMETRY: "1", SHELL: "/bin/bash" },
    requests: () => (fs.existsSync(log) ? fs.readFileSync(log, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l)) : []),
    stop: () => child.kill(),
  };
}


/** The shell facts the hook recorded for each decided Bash call (a "shell" entry appears when something is unknown). */
const shellFacts = () => auditRecords(sb).filter((r) => r.type === "claude-code.tool.pre" && r.payload?.tool === "Bash").map((r) => ({ command: r.payload?.input?.command ?? r.payload?.command ?? null, shell: r.payload?.shell ?? null }));

test("a launcher session passes the session environment to the engine after the first call, also when resumed (ecwcode --resume)", { skip }, async () => {
  const lines = ["git status --short", "git add README.md"];
  const api = await fakeApi([{ tool: "Bash", input: { command: lines[0], description: "a" } }, { tool: "Bash", input: { command: lines[1], description: "b" } }, { text: "done" }]);
  let first;
  try {
    first = runLauncher(sb, ["-p", "look"], api.env);
    assert.equal(first.status, 0, first.stderr);
  } finally {
    api.stop();
  }
  const facts1 = shellFacts();
  console.log("FIRST", JSON.stringify(facts1));
  // The session id Claude Code used, from its transcript directory.
  const sid = auditRecords(sb).find((r) => r.type === "claude-code.session.start")?.payload?.sessionId;
  assert.ok(sid, "no session id");
  const api2 = await fakeApi([{ tool: "Bash", input: { command: lines[0], description: "c" } }, { tool: "Bash", input: { command: lines[1], description: "d" } }, { text: "done" }]);
  try {
    const r = runLauncher(sb, ["--resume", sid, "-p", "again"], api2.env);
    assert.equal(r.status, 0, r.stderr);
  } finally {
    api2.stop();
  }
  const facts = shellFacts();
  console.log("ALL", JSON.stringify(facts));
  // After the first call of each launch (Claude Code has written its snapshot), the environment is known:
  // in the first launch and in the resumed one. (Each launch's first call gets it from Enclawed Code's own
  // capture when the login files export nothing else: test/first-shell.test.mjs.)
  assert.equal(facts[1].shell?.environment ?? "known", "known", JSON.stringify(facts[1]));
  assert.equal(facts.at(-1).shell?.environment ?? "known", "known", JSON.stringify(facts.at(-1)));
});
