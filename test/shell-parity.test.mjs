import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// The same person, the same project, the same calls: a session whose shell is zsh asks no more and no
// less than one whose shell is bash (Mac users run zsh). Both snapshots made by the real shells the
// way Claude Code 2.1.331 makes them, from one rc both shells read alike.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { after, before, test } from "node:test";
import { readClaudeEnvironment, recordClaudeEnvironment, shellEnvironment } from "../src/shell-env.mjs";
import { makeClaudeSnapshot } from "./fixtures/claude-snapshot.mjs";
import { hookSession, pre, runHook, sandbox } from "./helpers.mjs";

const ZSH = [process.env.ECW_TEST_ZSH, "/bin/zsh", "/usr/bin/zsh"].find((z) => z && fs.existsSync(z)) ?? null;
const skip = (!ZSH && "no zsh here (set ECW_TEST_ZSH)") || (process.platform !== "linux" && "Claude Code's Linux shell");
const ZSH_ROOT = ZSH && !ZSH.startsWith("/bin/") && !ZSH.startsWith("/usr/bin/") ? path.resolve(path.dirname(ZSH), "..", "..") : null;
const RC = `alias ll='ls -lh'\nalias gst='git status'\nmkcd() { mkdir -p "$1" && cd "$1"; }\nexport EDITOR=vim\n`;
const SESSION_ID = "0b6c2f6e-5d1a-4c55-9a43-7f1e2d3c4b5c";
let sb;
const sessions = {};

function session(kind, rc = RC) {
  const base = fs.mkdtempSync(path.join(sb.dir, `${kind}-`));
  const home = path.join(base, "home");
  fs.mkdirSync(home, { recursive: true });
  fs.writeFileSync(path.join(home, kind === "zsh" ? ".zshrc" : ".bashrc"), rc);
  if (kind === "zsh" && ZSH_ROOT) {
    fs.writeFileSync(path.join(home, ".zshenv"), `module_path=(${path.join(ZSH_ROOT, "usr", "lib", "x86_64-linux-gnu", "zsh", "5.9")})\n`);
  }
  const cfg = path.join(base, "ctx");
  fs.mkdirSync(cfg, { recursive: true });
  const shell = kind === "zsh" ? ZSH : "/bin/bash";
  const env = { ...sb.env, HOME: home, SHLVL: "1", CLAUDE_CONFIG_DIR: cfg, ECWCODE_SESSION: "1", SHELL: shell };
  const s = hookSession(sb, { HOME: home }, { claudeShell: false });
  const settingsFile = path.join(s.dir, "settings.json");
  const pathMarker = path.join(s.dir, "no-programs");
  fs.mkdirSync(pathMarker, { mode: 0o500 });
  env.PATH = `${env.PATH}:${pathMarker}`;
  fs.writeFileSync(settingsFile, JSON.stringify({ env: {} }));
  makeClaudeSnapshot({ configDir: cfg, home, pathValue: env.PATH, env: { ...env, LANG: "C.UTF-8" }, shell: kind, shellPath: shell });
  recordClaudeEnvironment({ sessionDir: s.dir, nonce: s.session.nonce, env, settingsFile, settingSources: ["user"], pathMarker });
  return { s, home };
}

before(() => {
  sb = sandbox();
  if (skip) {
    return;
  }
  const git = (...a) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.test", "-c", "commit.gpgsign=false", ...a], { cwd: sb.project, stdio: "pipe" });
  git("init", "-q", "-b", "main");
  fs.writeFileSync(path.join(sb.project, ".gitignore"), ".env\n");
  fs.writeFileSync(path.join(sb.project, ".env"), "DB_PASSWORD=hunter2-not-real\n");
  fs.writeFileSync(path.join(sb.project, "package.json"), JSON.stringify({ name: "p", scripts: { test: "node -e 1" } }));
  fs.writeFileSync(path.join(sb.project, "main.py"), "print(1)\n");
  git("add", "-A");
  git("commit", "-qm", "base");
  sessions.bash = session("bash");
  sessions.zsh = session("zsh");
});
after(() => sb.cleanup());

const CALLS = ["ls", "git status", "ll", "gst", "mkcd build", "cat .env", 'python3 -c "print(1)"', "python3 main.py", "npm test", "rm -rf build", "git log --oneline | head -3", "grep -r TODO ."];
const decide = (ses, command) => runHook(sb, pre(sb, "Bash", { command }, { session_id: SESSION_ID }), { HOME: ses.home }, { session: ses.s }).out?.hookSpecificOutput ?? {};
// What the person sees: a question (ask), a refusal (deny), or nothing (allow, bare or contained).
const seen = (o) => (o.permissionDecision === "allow" ? "runs" : o.permissionDecision);

test("zsh and bash sessions: both shells' snapshots are read", { skip }, () => {
  for (const kind of ["bash", "zsh"]) {
    const e = shellEnvironment({ record: readClaudeEnvironment(sessions[kind].s.session), input: pre(sb, "Bash", { command: "ls" }, { session_id: SESSION_ID }), managedDocs: [] });
    assert.notEqual(e.definitions, "unknown", `${kind}: ${e.why}`);
  }
});

test("with an alias whose value holds quotes as well, zsh still asks exactly where bash asks", { skip }, () => {
  const extra = `${RC}alias say_it='echo "it'\\''s fine"'\n`;
  const b = session("bash", extra);
  const z = session("zsh", extra);
  const rows = ["ll", "gst", "ls", "mkcd x"].map((c) => ({ c, bash: seen(decide(b, c)), zsh: seen(decide(z, c)) }));
  assert.deepEqual(rows.filter((r) => r.bash !== r.zsh), [], JSON.stringify(rows));
});

test("zsh asks exactly where bash asks (the same calls, the same person)", { skip }, () => {
  const rows = CALLS.map((c) => { const b = decide(sessions.bash, c); const z = decide(sessions.zsh, c); return { c, bash: seen(b), zsh: seen(z), ...(seen(b) !== seen(z) || c.startsWith("mkcd") ? { why: { bash: String(b.permissionDecisionReason).slice(0, 300), zsh: String(z.permissionDecisionReason).slice(0, 300) } } : {}) }; });
  console.log(JSON.stringify(rows));
  const asks = (k) => rows.filter((r) => r[k] !== "runs").length;
  console.log(`prompts: bash ${asks("bash")}, zsh ${asks("zsh")}`);
  assert.deepEqual(rows.filter((r) => r.bash !== r.zsh), [], "a call decided differently");
  // What enclawed 2.0.7 decides for each (aliases expanded as the shell does; a function asks).
  const by = Object.fromEntries(rows.map((r) => [r.c, r.bash]));
  assert.equal(by.ll, "runs");
  assert.equal(by.gst, "runs");
  // A shell function is the person's own code: asked (never contained, where it does not exist).
  assert.equal(by["mkcd build"], "ask");
  assert.equal(by["cat .env"], "ask");
});
