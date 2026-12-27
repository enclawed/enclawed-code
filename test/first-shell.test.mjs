import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// The first Bash call of a session, before Claude Code has written its shell snapshot
// (src/first-shell.mjs): the hook runs the person's login shell itself, as Claude Code runs it
// for that first command (the snapshot it writes then, or the login shell it falls back to), so
// the shell's definitions are known exactly and read-only lines run without asking. A function
// named after a program still makes that word ask; a startup file changed after the capture
// makes the shell unknown again. Bash and zsh.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { after, before, test } from "node:test";
import { FIRST_SHELL_RECORD, mergeFirstShell, sourcedByText, tracedPaths } from "../src/first-shell.mjs";
import { recordClaudeEnvironment } from "../src/shell-env.mjs";
import { hookSession, pre, runHook, sandbox } from "./helpers.mjs";

const ZSH = [process.env.ECW_TEST_ZSH, "/var/tmp/zsh-local/root/usr/bin/zsh", "/bin/zsh", "/usr/bin/zsh"].find((z) => z && fs.existsSync(z)) ?? null;
const ZSH_ROOT = ZSH && !ZSH.startsWith("/bin/") && !ZSH.startsWith("/usr/bin/") ? path.resolve(path.dirname(ZSH), "..", "..") : null;
const linux = process.platform === "linux" ? false : "Claude Code's Linux shell";
const SESSION_ID = "5f0c2a1e-7d3b-4c8e-9a10-2b3c4d5e6f70";

let sb;
before(() => {
  sb = sandbox();
  fs.writeFileSync(path.join(sb.project, "README.md"), "x\n");
  const g = (...a) => spawnSync("git", ["-c", "init.defaultBranch=main", "-c", "user.name=t", "-c", "user.email=t@example.invalid", ...a], { cwd: sb.project, env: { ...sb.env, GIT_CONFIG_NOSYSTEM: "1" } });
  g("init", "-q");
  g("add", "-A");
  g("commit", "-qm", "initial");
});
after(() => sb?.cleanup());

/**
 * A fresh launcher session as a launch leaves it (the record of claude's environment, its PATH
 * marker) with NO shell snapshot yet, its HOME holding `files` (name -> text).
 */
function freshSession(shell, files, { asUserLogin = false } = {}) {
  const home = fs.mkdtempSync(path.join(sb.dir, "home-"));
  for (const [n, t] of Object.entries(files)) {
    fs.writeFileSync(path.join(home, n), t);
  }
  if (shell === ZSH && ZSH_ROOT) {
    // The private zsh's modules and functions (as test/zsh-session.test.mjs).
    const fn = path.join(ZSH_ROOT, "usr", "share", "zsh", "functions");
    fs.appendFileSync(path.join(home, ".zshenv"), `module_path=(${path.join(ZSH_ROOT, "usr", "lib", "x86_64-linux-gnu", "zsh", "5.9")})\nfpath=(${fn}/**/*(/N) ${fn} $fpath)\n`);
  }
  const s = hookSession(sb, { HOME: home }, { claudeShell: false });
  const pathMarker = path.join(s.dir, "no-programs");
  fs.mkdirSync(pathMarker, { mode: 0o500 });
  // asUserLogin: claude started from a person's login terminal, whose environment already holds what the
  // system's login files export (/etc/profile and profile.d), as a real session's does.
  let base = { ...sb.env, HOME: home };
  if (asUserLogin) {
    const r = spawnSync(shell, ["-l", "-c", "env -0"], { env: { ...base, SHELL: shell, SHLVL: "1" }, encoding: "utf8" });
    for (const kv of r.stdout.split("\0")) {
      const i = kv.indexOf("=");
      if (i > 0 && !["SHLVL", "PWD", "OLDPWD", "_"].includes(kv.slice(0, i))) {
        base[kv.slice(0, i)] = kv.slice(i + 1);
      }
    }
  }
  const env = { ...base, HOME: home, SHELL: shell, SHLVL: "1", PATH: `${base.PATH}:${pathMarker}` };
  const settingsFile = path.join(s.dir, "settings.json");
  fs.writeFileSync(settingsFile, "{}\n");
  recordClaudeEnvironment({ sessionDir: s.dir, nonce: s.session.nonce, env, settingsFile, settingSources: ["user"], pathMarker });
  const decide = (command) => runHook(sb, pre(sb, "Bash", { command }, { session_id: SESSION_ID }), { HOME: home, SHELL: shell }, { session: s }).out?.hookSpecificOutput ?? {};
  return { s, home, decide, snapshots: () => (fs.existsSync(path.join(home, ".claude", "shell-snapshots")) ? fs.readdirSync(path.join(home, ".claude", "shell-snapshots")) : []) };
}

// Allowed as written: no containment line in place of the command, no question.
const bare = (o, command) => o.permissionDecision === "allow" && (!o.updatedInput || o.updatedInput.command === command);
const FIRST = ["git status --short; git log --oneline -3", "ecwctl files | head"];
const BASHRC = "alias ll='ls -alF'\nmkcd() { mkdir -p \"$1\" && cd \"$1\"; }\n";

for (const [name, shell, files, skip] of [
  ["bash", "/bin/bash", { ".bashrc": BASHRC }, linux],
  ["zsh", ZSH, { ".zshrc": fs.readFileSync(new URL("./fixtures/realistic-zshrc.zsh", import.meta.url), "utf8") }, linux || (!ZSH && "no zsh here (set ECW_TEST_ZSH)")],
]) {
  test(`${name}: a fresh session's first read-only lines run without asking although Claude Code has written no snapshot yet`, { skip }, () => {
    const f = freshSession(shell, files);
    assert.deepEqual(f.snapshots(), [], "a snapshot existed: this is not the first call");
    for (const c of FIRST) {
      const o = f.decide(c);
      assert.ok(bare(o, c), `${c}: ${o.permissionDecision} ${o.permissionDecisionReason} ${JSON.stringify(o.updatedInput ?? null)}`);
    }
    assert.ok(fs.existsSync(path.join(f.s.dir, FIRST_SHELL_RECORD)), "no capture was recorded");
  });

  test(`${name}: a startup file changed after the capture makes the first command's shell unknown again`, { skip }, () => {
    const f = freshSession(shell, files);
    assert.ok(bare(f.decide("git status --short"), "git status --short"));
    fs.appendFileSync(path.join(f.home, name === "zsh" ? ".zshrc" : ".bashrc"), "# changed\n");
    const o = f.decide("git status --short");
    assert.ok(!bare(o, "git status --short"), `${o.permissionDecision} ${o.permissionDecisionReason}`);
  });
}

test("bash: a function named git in ~/.bashrc makes `git status` ask on the first call, as it does with a snapshot", { skip: linux }, () => {
  const f = freshSession("/bin/bash", { ".bashrc": `${BASHRC}git() { command git "$@"; }\n` });
  const o = f.decide("git status");
  assert.ok(!bare(o, "git status"), `${o.permissionDecision} ${o.permissionDecisionReason}`);
  assert.match(String(o.permissionDecisionReason ?? JSON.stringify(o)), /git|function|alias/);
  // A file sourced by a startup file (here behind a hidden trace) is change-checked too.
  const g = freshSession("/bin/bash", { ".bash_profile": '. "$HOME/.a" 2>/dev/null\n', ".a": '. "$HOME/.b"\n', ".b": "alias zz=ls\n" });
  assert.ok(bare(g.decide("git status --short"), "git status --short"));
  fs.appendFileSync(path.join(g.home, ".b"), "git() { :; }\n");
  assert.ok(!bare(g.decide("git status --short"), "git status --short"), "a change in a nested startup file went unseen");
});

test("the merge: an alias only one of the two shells expands is not taken as either; a trace that turns itself off is refused", () => {
  const snap = (body) => `# Snapshot file\nunalias -a 2>/dev/null || true\n${body}export PATH=''\n`;
  const m = mergeFirstShell({
    dialect: "bash",
    login: snap("alias -- la='ls -A'\nalias -- ll='ls -l'\n"),
    snapshot: snap("alias -- ll='ls -l'\nalias -- la='ls -A'\nalias -- gs='git status'\n"),
    loginNames: "declare -f _comp\n",
    snapshotNames: "",
    env: {},
  });
  assert.ok(m.ok);
  // The login shell here did not turn expand_aliases on: none of its aliases expands there.
  assert.deepEqual(m.definitions.aliases, {});
  assert.deepEqual(m.definitions.functions, ["_comp", "gs", "la", "ll"]);
  const m2 = mergeFirstShell({ dialect: "bash", login: snap("shopt -s expand_aliases\nalias -- ll='ls -l'\n"), snapshot: snap("alias -- ll='ls -l'\n"), loginNames: "", snapshotNames: "", env: {} });
  assert.deepEqual(m2.definitions.aliases, { ll: "ls -l" });
  assert.equal(tracedPaths("+ . /etc/x\n++ set +x\n", "/"), null);
  assert.equal(tracedPaths("+ exec 2>/dev/null\n", "/"), null);
  assert.deepEqual([...tracedPaths("+ '[' -r /etc/profile.d/a.sh ']'\n+ . /etc/profile.d/a.sh\n+/etc/zsh/zshenv:3> source /z/y\n", "/")], ["/etc/profile.d/a.sh", "/z/y"]);
  assert.deepEqual(sourcedByText('[ -f ~/.x ] && . ~/.x\nsource "$HOME/.y"\n. "$ZSH/oh-my-zsh.sh"\n', "/h"), ["/h/.x", "/h/.y"]);
});

test("the first call also gets the session's environment when both shells it may run in export exactly Claude Code's (resumed sessions too: every launch's first call); a startup file exporting something else leaves it unknown", { skip: linux }, () => {
  const factOf = (f) => {
    const recs = fs.readFileSync(f.s.session.auditLog, "utf8").trim().split("\n").map((l) => JSON.parse(l)).filter((r) => r.type === "claude-code.tool.pre" && r.payload?.tool === "Bash");
    return recs.at(-1).payload.shell ?? null;
  };
  const plain = freshSession("/bin/bash", { ".bashrc": BASHRC }, { asUserLogin: true });
  plain.decide("git status --short");
  const exporting = freshSession("/bin/bash", { ".bashrc": `${BASHRC}export FOO_FROM_RC=1\n` }, { asUserLogin: true });
  exporting.decide("git status --short");
  const facts = [factOf(plain), factOf(exporting)];
  // A "shell" entry is recorded only when something is unknown.
  assert.equal(facts[0]?.environment ?? "known", "known", JSON.stringify(facts[0]));
  assert.equal(facts[1]?.environment, "unknown", JSON.stringify(facts[1]));
});
