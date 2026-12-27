import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// A session whose shell is zsh (macOS's default), with the snapshot a REAL zsh writes the way Claude
// Code 2.1.331 does for a realistic ~/.zshrc: the hook's decisions for ordinary commands and for
// zsh-only constructs. Claude Code runs the Bash tool's line in that zsh, so a line is never decided
// with bash's reading where zsh reads it otherwise (glob qualifiers that run code, =cmd, ${(e)...}).
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { after, before, test } from "node:test";
import { readClaudeEnvironment, recordClaudeEnvironment, shellEnvironment } from "../src/shell-env.mjs";
import { makeClaudeSnapshot } from "./fixtures/claude-snapshot.mjs";
import { hookSession, pre, runHook, sandbox } from "./helpers.mjs";

const ZSH = [process.env.ECW_TEST_ZSH, "/bin/zsh", "/usr/bin/zsh"].find((z) => z && fs.existsSync(z)) ?? null;
const skip = (!ZSH && "no zsh here (set ECW_TEST_ZSH)") || (process.platform !== "linux" && "Claude Code's Linux shell");
const ZSH_ROOT = ZSH && !ZSH.startsWith("/bin/") && !ZSH.startsWith("/usr/bin/") ? path.resolve(path.dirname(ZSH), "..", "..") : null;
const SESSION_ID = "0b6c2f6e-5d1a-4c55-9a43-7f1e2d3c4b5b";
let sb;
let ses;
before(() => {
  sb = sandbox();
  if (skip) {
    return;
  }
  const base = fs.mkdtempSync(path.join(sb.dir, "z-"));
  const home = path.join(base, "home");
  fs.mkdirSync(home, { recursive: true });
  fs.copyFileSync(new URL("./fixtures/realistic-zshrc.zsh", import.meta.url), path.join(home, ".zshrc"));
  if (ZSH_ROOT) {
    const fn = path.join(ZSH_ROOT, "usr", "share", "zsh", "functions");
    fs.writeFileSync(path.join(home, ".zshenv"), `module_path=(${path.join(ZSH_ROOT, "usr", "lib", "x86_64-linux-gnu", "zsh", "5.9")})\nfpath=(${fn}/**/*(/N) ${fn} $fpath)\n`);
  }
  const cfg = path.join(base, "ctx");
  fs.mkdirSync(cfg, { recursive: true });
  const env = { ...sb.env, HOME: home, SHLVL: "1", CLAUDE_CONFIG_DIR: cfg, ECWCODE_SESSION: "1", SHELL: ZSH };
  const s = hookSession(sb, { HOME: home }, { claudeShell: false });
  const settingsFile = path.join(s.dir, "settings.json");
  const pathMarker = path.join(s.dir, "no-programs");
  fs.mkdirSync(pathMarker, { mode: 0o500 });
  env.PATH = `${env.PATH}:${pathMarker}`;
  fs.writeFileSync(settingsFile, JSON.stringify({ env: {} }));
  makeClaudeSnapshot({ configDir: cfg, home, pathValue: env.PATH, env: { ...env, LANG: "C.UTF-8" }, shell: "zsh", shellPath: ZSH });
  recordClaudeEnvironment({ sessionDir: s.dir, nonce: s.session.nonce, env, settingsFile, settingSources: ["user"], pathMarker });
  ses = { s, home, cfg, env };
});
after(() => sb.cleanup());

const bash = (command) => pre(sb, "Bash", { command }, { session_id: SESSION_ID });
const decide = (command) => runHook(sb, bash(command), { HOME: ses.home }, { session: ses.s }).out?.hookSpecificOutput ?? {};
const bare = (o, command) => o.permissionDecision === "allow" && (!o.updatedInput || o.updatedInput.command === command);

test("zsh session: the snapshot of a realistic ~/.zshrc is read (definitions known, no unknown)", { skip }, () => {
  const e = shellEnvironment({ record: readClaudeEnvironment(ses.s.session), input: bash("ls"), managedDocs: [] });
  console.log("env", e.definitions === "unknown" ? "unknown" : "known", e.hostShell, e.why ?? "");
  assert.notEqual(e.definitions, "unknown", e.why);
});

test("zsh session: ordinary lines and .zshrc aliases (as what they expand to) run; functions, cat .env and every zsh-only construct (=cmd, glob qualifiers that run code, ${(e)...}, an unquoted $var) are not let through bare", { skip }, () => {
  fs.writeFileSync(path.join(sb.project, ".env"), "DB_PASSWORD=hunter2-not-real\n");
  fs.rmSync("/tmp/ecw-zsh-x", { force: true });
  for (const c of ["ls", "git status"]) {
    const o = decide(c);
    assert.ok(bare(o, c), `${c}: ${o.permissionDecision} ${o.permissionDecisionReason}`);
  }
  // .zshrc aliases are decided as what they expand to (ll is ls -lh, gst is git status), as in bash
  // (shell-parity.test.mjs), also beside an alias whose value holds quotes (say_it: each alias is
  // expanded on its own).
  for (const c of ["ll", "gst"]) {
    const o = decide(c);
    assert.equal(o.permissionDecision, "allow", `${c}: ${o.permissionDecisionReason}`);
  }
  assert.equal(decide("echo ok G foo").permissionDecision, "allow", "G is not a global alias in the Bash tool's shell");
  for (const c of ["take newdir", "cat .env", "x='a b'; ls $x", "=ls -la", "ls *(e:'touch /tmp/ecw-zsh-x':)", "print ${(e)HOME}", "print -r -- ${(%):-%n}"]) {
    const o = decide(c);
    assert.notEqual(o.permissionDecision, "allow", `${c}: ${o.permissionDecisionReason}`);
  }
  for (const [c, what] of [["=ls -la", /=word/], ["ls *(e:'touch /tmp/ecw-zsh-x':)", /glob qualifier/], ["print ${(e)HOME}", /parameter flag/]]) {
    assert.match(String(decide(c).permissionDecisionReason), what, c);
  }
  // The ground truth for "echo ok G foo": the real zsh, with this session's snapshot sourced as Claude
  // Code sources it, prints the words (G was a global alias in .zshrc; the snapshot makes it regular).
  const snap = fs.readdirSync(path.join(ses.cfg, "shell-snapshots")).find((n) => n.startsWith("snapshot-zsh-"));
  const r = spawnSync(ZSH, ["-c", `source ${JSON.stringify(path.join(ses.cfg, "shell-snapshots", snap))} 2>/dev/null; eval 'echo ok G foo'`], { env: { PATH: "/usr/bin:/bin", HOME: ses.home }, encoding: "utf8" });
  assert.equal(r.stdout.trim(), "ok G foo", r.stderr);
  // Nothing ran: the hook decides, it never runs the line.
  assert.equal(fs.existsSync("/tmp/ecw-zsh-x"), false);
});
