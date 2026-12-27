import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// enclawed 2.0.9 ShellDefinitions.options: the person's shell may set dotglob (bash) or GLOB_DOTS (zsh),
// under which `*` also matches names with a leading dot, a project's .env among them. The hook reads
// the snapshot's options with the kit (shellGlobOptionsOf) and passes them; a `cat *` then reads .env.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { after, before, test } from "node:test";
import { hookSession, pre, runHook, sandbox } from "./helpers.mjs";

let sb;
before(() => {
  sb = sandbox();
  fs.writeFileSync(path.join(sb.project, "notes.txt"), "x\n");
  fs.writeFileSync(path.join(sb.project, ".env"), "DB_PASSWORD=hunter2-not-real\n");
});
after(() => sb.cleanup());

const decideWith = (bashrc) => {
  const home = fs.mkdtempSync(path.join(sb.dir, "h-"));
  fs.writeFileSync(path.join(home, ".bashrc"), bashrc);
  fs.mkdirSync(path.join(home, ".ssh"));
  fs.writeFileSync(path.join(home, ".ssh", "id_ed25519"), "-----BEGIN OPENSSH PRIVATE KEY-----\nnot-real\n");
  fs.writeFileSync(path.join(home, "todo.txt"), "x\n");
  const s = hookSession(sb, { HOME: home });
  return runHook(sb, pre(sb, "Bash", { command: `ls -d ${home}/*` }), { HOME: home }, { session: s }).out?.hookSpecificOutput ?? {};
};

test("with the shell's dotglob on, a pattern over the home reaches ~/.ssh and is not allowed bare; with it off it lists only the visible names", () => {
  const off = decideWith("alias ll='ls -l'\n");
  assert.equal(off.permissionDecision, "allow", off.permissionDecisionReason);
  const on = decideWith("shopt -s dotglob\n");
  assert.notEqual(on.permissionDecision, "allow", on.permissionDecisionReason);
});

test("zsh's EXTENDED_GLOB from the snapshots (enclawed 2.0.9): set when any sets it, off only when every snapshot was read and none does; with it off, git diff HEAD^ HEAD is a word, with it on it is asked, not known it is decided under both readings", async () => {
  const { snapshotGlobOptions } = await import("../src/first-shell.mjs");
  const { kit } = await import("../src/kit.mjs");
  assert.deepEqual(snapshotGlobOptions(["setopt nullglob\n"]), { extendedGlob: false });
  assert.deepEqual(snapshotGlobOptions(["setopt nullglob\n", "setopt extendedglob\n"]), { extendedGlob: true });
  assert.deepEqual(snapshotGlobOptions(["setopt EXTENDED_GLOB globdots\n"]), { dotGlob: true, extendedGlob: true });
  assert.deepEqual(snapshotGlobOptions([]), {}, "no snapshot: nothing known");
  assert.deepEqual(snapshotGlobOptions(["shopt -s dotglob\n"], { extendedGlob: true }), { dotGlob: true, extendedGlob: true }, "a prior set value stays set");
  // The engine's decision of the owner's zsh line under each (a project with two commits).
  const { loadFramework } = await import("../src/framework.mjs");
  const { spawnSync } = await import("node:child_process");
  const { fw } = await loadFramework();
  const policy = fw.defaultOpenPolicy();
  const proj = path.join(sb.home, "zsh-proj");
  fs.mkdirSync(proj, { recursive: true });
  const g = (...a) => spawnSync("git", ["-c", "user.name=t", "-c", "user.email=t@e.invalid", "-c", "commit.gpgsign=false", ...a], { cwd: proj });
  g("init", "-q");
  fs.writeFileSync(path.join(proj, "a.txt"), "1\n");
  g("add", "-A");
  g("commit", "-qm", "one");
  fs.writeFileSync(path.join(proj, "a.txt"), "2\n");
  g("commit", "-qam", "two");
  const decide = async (options) => {
    const line = "git diff HEAD^ HEAD --stat";
    const d = await kit.decidePreAction({ type: "pre-action", actor: { sessionId: "s", subagentId: null }, callId: `c${Math.random()}`, tool: "Bash", policyIds: ["bash"], kind: "shell", params: { command: line }, cwd: proj, command: { text: line, dialect: "posix" }, approvalRoute: "person" }, { host: "t", shellDialect: "zsh", containScripts: async (r) => ({ ok: true, command: r.command }), shellDefinitions: { aliases: {}, functions: [], ...(options ? { options } : {}) }, policy, projectDir: proj, home: sb.home, hardware: () => ({ allowed: true }), history: { store: new fw.HistoryStore({ dir: path.join(sb.dir, "h-eg"), limits: policy.history }) }, environment: { PATH: "/usr/bin:/bin", HOME: sb.home } });
    return d.outcome;
  };
  assert.equal(await decide(snapshotGlobOptions(["setopt nullglob\n"])), "allow");
  assert.notEqual(await decide(snapshotGlobOptions(["setopt extendedglob\n"])), "allow");
  // Not known (enclawed 2.0.9 fd1c32b76): decided under both readings; here both are reads.
  assert.equal(await decide(null), "allow", "not known: decided under both readings");
});
