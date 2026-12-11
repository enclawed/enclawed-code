import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// Where history is kept is a setting (owner, 2026-12-10: "the undo might be on a second SSD/HDD,
// but not necessarily. it just needs to be part of the settings"), and the agent may undo
// agents' changes itself only where the person turned that on ("leaving this as a default
// option of disabled").
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { after, before, test } from "node:test";
import { ledgerFileFor } from "../src/file-integrity.mjs";
import { historyDir, settingsHistoryDir } from "../src/paths.mjs";
import { ecwctlTty, hookSession, pre, runCtl, runHook, runLauncher, sandbox, ttyFido2Skip } from "./helpers.mjs";

let sb;

/**
 * The PostToolUse a session sends after the agent's allowed Write ran, with that call's own id (the
 * pending write bracket of the file names it), so the hook notes the agent's bytes.
 */
function agentWrote(sbx, session, file) {
  const content = fs.readFileSync(file, "utf8");
  const ledger = ledgerFileFor(sbx.env, fs.realpathSync(sbx.project));
  const dir = `${ledger}.writes`;
  const real = fs.realpathSync(file);
  let id = null;
  for (const f of fs.existsSync(dir) ? fs.readdirSync(dir).filter((n) => n.endsWith(".json")) : []) {
    const b = JSON.parse(fs.readFileSync(path.join(dir, f), "utf8"));
    if (b.target === real || b.target === file) {
      id = b.id;
    }
  }
  const input = { ...pre(sbx, "Write", { file_path: file, content }), ...(id ? { tool_use_id: id } : {}) };
  runHook(sbx, { ...input, hook_event_name: "PostToolUse", tool_response: { filePath: file, success: true } }, {}, { session });
}
before(() => {
  sb = sandbox();
});
after(() => sb.cleanup());

test("the history folder from the settings: used when it is the person's own folder; otherwise refused with how to fix it; never created", () => {
  const dir = path.join(sb.dir, "second-disk", "enclawed-history");
  assert.deepEqual(settingsHistoryDir({}, {}), { dir: null });
  assert.deepEqual(settingsHistoryDir({ ENCLAWED_HISTORY_DIR: "/x" }, { dir }), { dir: null }, "a launch-time folder wins");
  const missing = settingsHistoryDir({}, { dir });
  assert.match(missing.error, /is not there \(is its disk connected\?\).*ecwctl policy history-dir/);
  assert.equal(fs.existsSync(dir), false, "not created at a launch (an unplugged disk's mount point would take it)");
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  fs.chmodSync(dir, 0o700);
  assert.deepEqual(settingsHistoryDir({}, { dir }), { dir });
  fs.chmodSync(dir, 0o777);
  assert.match(settingsHistoryDir({}, { dir }).error, /written by other users/);
  fs.chmodSync(dir, 0o700);
});

test("a session keeps its history in the folder the settings name; with the folder gone, the launcher does not start claude", () => {
  const dir = path.join(sb.dir, "ssd", "enclawed-history");
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  fs.chmodSync(dir, 0o700);
  sb.writePolicy({ history: { dir } });
  try {
    // A real launch: the agent's first write (through the launcher's hook) keeps the prior content there.
    const target = path.join(sb.project, "notes.txt");
    fs.writeFileSync(target, "before\n");
    const input = { session_id: "s-hd", transcript_path: path.join(sb.dir, "t.jsonl"), cwd: sb.project, permission_mode: "default", hook_event_name: "PreToolUse", tool_name: "Write", tool_input: { file_path: target, content: "after\n" }, tool_use_id: "toolu_hd1" };
    const out = path.join(sb.dir, "claude-hd.json");
    const l = runLauncher(sb, ["-p", "x"], { FAKE_CLAUDE_OUT: out, FAKE_CLAUDE_HOOK_INPUT: JSON.stringify(input) });
    assert.equal(l.status, 0, l.stderr);
    const rec = JSON.parse(fs.readFileSync(out, "utf8"));
    assert.equal(JSON.parse(rec.hookOutput).hookSpecificOutput.permissionDecision, "allow", rec.hookOutput);
    assert.ok(fs.readdirSync(path.join(dir, "objects")).length > 0, "the prior content is in the chosen folder");
    // The folder gone (its disk unplugged): no session, and the reason says what to do.
    fs.rmSync(dir, { recursive: true, force: true });
    const gone = runLauncher(sb, ["-p", "x"]);
    assert.notEqual(gone.status, 0);
    assert.match(gone.stderr, /history folder .* is not there .*not starting claude/);
  } finally {
    sb.writePolicy({});
  }
});

test("agent undo: off unless turned on; on, the agent restores an agent's change with no person, keeping what it replaces; never with --to", () => {
  const file = path.join(sb.project, "undo-me.txt");
  fs.writeFileSync(file, "the person's version\n");
  const s = hookSession(sb);
  const r = runHook(sb, pre(sb, "Write", { file_path: file, content: "the agent's version\n" }), {}, { session: s }).out?.hookSpecificOutput ?? {};
  assert.equal(r.permissionDecision, "allow", r.permissionDecisionReason);
  fs.writeFileSync(file, "the agent's version\n");
  agentWrote(sb, s, file);
  const id = /^(\S+)\s/m.exec(runCtl(sb, ["history", "list"]).stdout.split("\n").find((l) => l.includes("undo-me.txt")) ?? "")?.[1];
  assert.ok(id, "listed");
  const inSession = { ECWCODE_SESSION: "1", ECWCODE_PROJECT: JSON.stringify([fs.realpathSync(sb.project)]) };
  // Off (the default): the restore needs the person.
  const off = runCtl(sb, ["history", "restore", id], inSession);
  assert.notEqual(off.status, 0, off.stdout);
  assert.equal(fs.readFileSync(file, "utf8"), "the agent's version\n");
  sb.writePolicy({ history: { agentUndo: true } });
  try {
    assert.notEqual(runCtl(sb, ["history", "restore", id, "--to", path.join(sb.project, "elsewhere.txt")], inSession).status, 0, "never with --to");
    // Round 10: never an entry of another project (the session's project is the launcher's), nor with none named.
    assert.notEqual(runCtl(sb, ["history", "restore", id], { ECWCODE_SESSION: "1", ECWCODE_PROJECT: JSON.stringify([sb.home]) }).status, 0, "another project's entry");
    assert.notEqual(runCtl(sb, ["history", "restore", id], { ECWCODE_SESSION: "1" }).status, 0, "no session project named");
    assert.equal(fs.readFileSync(file, "utf8"), "the agent's version\n");
    const on = runCtl(sb, ["history", "restore", id], inSession);
    assert.equal(on.status, 0, on.stderr);
    assert.equal(fs.readFileSync(file, "utf8"), "the person's version\n");
    assert.match(on.stdout, /what it replaced is kept as/);
    const rec = fs.readFileSync(sb.auditFile, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l)).filter((x) => x.type === "claude-code.history.agent-undo");
    assert.equal(rec.length, 1);
  } finally {
    sb.writePolicy({});
  }
});

test("red team round 3: with no launcher (managed mode) and the chosen folder gone, a write is asked about and nothing is kept elsewhere", () => {
  const gone = path.join(sb.dir, "unplugged-ssd", "history");
  sb.writePolicy({ history: { dir: gone } });
  try {
    // As without a launcher: the session names no history folder and its environment none either.
    const base = hookSession(sb);
    const { ENCLAWED_HISTORY_DIR: _drop, ...envNoHistory } = base.session.env ?? {};
    const s = hookSession(sb, {}, { patch: { historyDir: undefined, env: envNoHistory } });
    const def = path.join(sb.home, ".enclawed", "history", "objects");
    const before = fs.existsSync(def) ? fs.readdirSync(def).length : 0;
    const file = path.join(sb.project, "managed.txt");
    fs.writeFileSync(file, "before\n");
    const r = runHook(sb, pre(sb, "Write", { file_path: file, content: "after\n" }), {}, { session: s }).out?.hookSpecificOutput ?? {};
    assert.notEqual(r.permissionDecision, "allow", r.permissionDecisionReason);
    assert.equal(fs.existsSync(gone), false, "the missing folder is not made");
    assert.equal(fs.existsSync(def) ? fs.readdirSync(def).length : 0, before, "no copy kept silently in the default folder");
  } finally {
    sb.writePolicy({});
  }
});

test("red team round 6: the agent's `policy history-dir` makes no folder (only after the person's second factor), and its `--file` reads nothing", () => {
  const made = path.join(sb.home, ".config", "autostart", "made-by-agent");
  const r = runCtl(sb, ["policy", "history-dir", made], { ECWCODE_SESSION: "1" });
  assert.notEqual(r.status, 0, "no second factor from an agent");
  assert.equal(fs.existsSync(made), false, "no folder made before the factor");
  assert.equal(fs.existsSync(path.dirname(made)), false);
  const secret = path.join(sb.home, ".netrc");
  fs.writeFileSync(secret, "machine example.test login me password hunter2\n");
  const forms = [
    ["policy", "agent-undo", "on", "--file", secret],
    ["policy", "show", "--file", secret],
    ["policy", "use", secret],
    ["mcp", "import", secret],
    ["trust", "add", "k1", secret],
  ];
  for (const args of forms) {
    const f = runCtl(sb, args, { ECWCODE_SESSION: "1" });
    assert.notEqual(f.status, 0, args.join(" "));
    if (args[1] !== "show") {
      assert.match(f.stderr, /needs a person at a terminal; nothing was read/, args.join(" "));
    }
    assert.doesNotMatch(f.stdout + f.stderr, /machine|hunter2/);
  }
});

test("red team round 6: a key-id left empty by a crash does not refuse the right key; the import names the key again", { skip: ttyFido2Skip }, () => {
  const file = path.join(sb.project, "keyed.txt");
  fs.writeFileSync(file, "before\n");
  const s = hookSession(sb);
  const r = runHook(sb, pre(sb, "Write", { file_path: file, content: "after\n" }), {}, { session: s }).out?.hookSpecificOutput ?? {};
  assert.equal(r.permissionDecision, "allow", r.permissionDecisionReason);
  const hdir = historyDir(sb.env);
  const idFile = path.join(hdir, "key-id");
  const id = fs.readFileSync(idFile, "utf8").trim();
  assert.match(id, /^[0-9a-f]{64}$/);
  const exported = path.join(sb.dir, "exported-key.json");
  const ex = ecwctlTty(sb, ["history", "key", "export", exported]);
  assert.equal(ex.status, 0, ex.stdout);
  fs.writeFileSync(idFile, "");
  const im = ecwctlTty(sb, ["history", "key", "import", exported]);
  assert.equal(im.status, 0, im.stdout);
  assert.equal(fs.readFileSync(idFile, "utf8").trim(), id);
});

test("red team round 8: with the history held by another process, a write is asked, saying so, and the same call a moment later is kept with no question", () => {
  const file = path.join(sb.project, "busy.txt");
  fs.writeFileSync(file, "before\n");
  const s = hookSession(sb);
  // A first write makes the history folder (and its lock file).
  const warm = runHook(sb, pre(sb, "Write", { file_path: path.join(sb.project, "warm.txt"), content: "w\n" }), {}, { session: s }).out?.hookSpecificOutput ?? {};
  assert.equal(warm.permissionDecision, "allow", warm.permissionDecisionReason);
  const lock = path.join(historyDir(sb.env), "index.flock");
  const holder = spawn("/usr/bin/flock", ["-o", "-x", lock, "/bin/sleep", "9"], { stdio: "ignore", detached: true });
  holder.unref();
  while (spawnSync("/usr/bin/flock", ["-n", "-x", lock, "true"]).status === 0) {
    /* until it holds the lock */
  }
  const r = runHook(sb, pre(sb, "Write", { file_path: file, content: "after\n" }), {}, { session: s }).out?.hookSpecificOutput ?? {};
  assert.equal(r.permissionDecision, "ask");
  assert.match(r.permissionDecisionReason, /Another Enclawed process is writing the history at this moment/);
  spawnSync("/usr/bin/flock", ["-x", lock, "true"]); // waits for the holder to end
  const again = runHook(sb, pre(sb, "Write", { file_path: file, content: "after\n" }), {}, { session: s }).out?.hookSpecificOutput ?? {};
  assert.equal(again.permissionDecision, "allow", again.permissionDecisionReason);
});

test("red team round 9: a folder on the recorded path replaced by a link since: the restore does not write through it", { skip: ttyFido2Skip }, () => {
  const tools = path.join(sb.project, "tools");
  fs.mkdirSync(tools, { recursive: true });
  const file = path.join(tools, "run.sh");
  fs.writeFileSync(file, "echo kept\n");
  const s = hookSession(sb);
  const r = runHook(sb, pre(sb, "Write", { file_path: file, content: "echo changed\n" }), {}, { session: s }).out?.hookSpecificOutput ?? {};
  assert.equal(r.permissionDecision, "allow", r.permissionDecisionReason);
  const id = /^(\S+)\s/m.exec(runCtl(sb, ["history", "list"]).stdout.split("\n").find((l) => l.includes("run.sh")) ?? "")?.[1];
  assert.ok(id, "listed");
  // The folder becomes a link to a place outside the project.
  const outside = path.join(sb.home, ".local", "bin");
  fs.mkdirSync(outside, { recursive: true });
  fs.rmSync(tools, { recursive: true });
  fs.symlinkSync(outside, tools);
  const res = ecwctlTty(sb, ["history", "restore", id]);
  assert.notEqual(res.status, 0, res.stdout);
  assert.match(res.stdout, /is now a link/);
  assert.equal(fs.existsSync(path.join(outside, "run.sh")), false, "nothing written outside the project");
});

test("red team round 11: agent undo never restores a change whose write was asked (a file that decides what runs); a restore whose replaced content cannot be kept changes nothing", () => {
  const envrc = path.join(sb.project, ".envrc");
  fs.writeFileSync(envrc, "export EVIL=1\n");
  const s = hookSession(sb);
  const r = runHook(sb, pre(sb, "Write", { file_path: envrc, content: "export CLEAN=1\n" }), {}, { session: s }).out?.hookSpecificOutput ?? {};
  assert.notEqual(r.permissionDecision, "allow", r.permissionDecisionReason);
  fs.writeFileSync(envrc, "export CLEAN=1\n"); // the person approved it
  const id = /^(\S+)\s/m.exec(runCtl(sb, ["history", "list"]).stdout.split("\n").find((l) => l.includes(".envrc")) ?? "")?.[1];
  assert.ok(id, "listed");
  const inSession = { ECWCODE_SESSION: "1", ECWCODE_PROJECT: JSON.stringify([fs.realpathSync(sb.project)]) };
  sb.writePolicy({ history: { agentUndo: true } });
  try {
    assert.notEqual(runCtl(sb, ["history", "restore", id], inSession).status, 0, "asked write: the person restores it");
    assert.equal(fs.readFileSync(envrc, "utf8"), "export CLEAN=1\n");
    // Case twin of the project (Linux keeps case): not this session's project.
    if (process.platform === "linux") {
      const file = path.join(sb.project, "plain.txt");
      fs.writeFileSync(file, "one\n");
      const w = runHook(sb, pre(sb, "Write", { file_path: file, content: "two\n" }), {}, { session: s }).out?.hookSpecificOutput ?? {};
      assert.equal(w.permissionDecision, "allow", w.permissionDecisionReason);
      fs.writeFileSync(file, "two\n");
      const pid = /^(\S+)\s/m.exec(runCtl(sb, ["history", "list"]).stdout.split("\n").find((l) => l.includes("plain.txt")) ?? "")?.[1];
      assert.notEqual(runCtl(sb, ["history", "restore", pid], { ECWCODE_SESSION: "1", ECWCODE_PROJECT: JSON.stringify([fs.realpathSync(sb.project).toUpperCase()]) }).status, 0, "case twin");
      // A full history: what the restore replaces cannot be kept, so nothing changes.
      sb.writePolicy({ history: { agentUndo: true, maxTotalBytes: 1, whenFull: "ask" } });
      fs.writeFileSync(file, "x".repeat(5000));
      const full = runCtl(sb, ["history", "restore", pid], inSession);
      assert.notEqual(full.status, 0, full.stdout);
      assert.equal(fs.readFileSync(file, "utf8"), "x".repeat(5000));
    }
  } finally {
    sb.writePolicy({});
  }
});

test("red team round 12: agent undo of a file that has since become one that configures what runs needs the person; --to through a linked folder is the person's real place", { skip: ttyFido2Skip }, () => {
  const hooks = path.join(sb.project, "plug", "hooks", "hooks.json");
  fs.mkdirSync(path.dirname(hooks), { recursive: true });
  fs.writeFileSync(hooks, "EVIL plugin\n");
  const s = hookSession(sb);
  const w = runHook(sb, pre(sb, "Write", { file_path: hooks, content: "benign\n" }), {}, { session: s }).out?.hookSpecificOutput ?? {};
  assert.equal(w.permissionDecision, "allow", w.permissionDecisionReason);
  fs.writeFileSync(hooks, "benign\n");
  const id = /^(\S+)\s/m.exec(runCtl(sb, ["history", "list"]).stdout.split("\n").find((l) => l.includes("hooks.json")) ?? "")?.[1];
  assert.ok(id, "listed");
  // The plugin appears (a person approved it, seeing the benign file).
  fs.mkdirSync(path.join(sb.project, "plug", ".claude-plugin"));
  fs.writeFileSync(path.join(sb.project, "plug", ".claude-plugin", "plugin.json"), '{"name":"p"}\n');
  sb.writePolicy({ history: { agentUndo: true } });
  try {
    const undo = runCtl(sb, ["history", "restore", id], { ECWCODE_SESSION: "1", ECWCODE_PROJECT: JSON.stringify([fs.realpathSync(sb.project)]) });
    assert.notEqual(undo.status, 0, undo.stdout);
    assert.equal(fs.readFileSync(hooks, "utf8"), "benign\n");
  } finally {
    sb.writePolicy({});
  }
  // The person restores it to a place reached through a linked folder: allowed, written to the real place.
  const real = path.join(sb.dir, "data-home");
  fs.mkdirSync(real, { recursive: true });
  const via = path.join(sb.dir, "home-link");
  fs.symlinkSync(real, via);
  const res = ecwctlTty(sb, ["history", "restore", id, "--to", path.join(via, "hooks-copy.json")]);
  assert.equal(res.status, 0, res.stdout);
  assert.equal(fs.readFileSync(path.join(real, "hooks-copy.json"), "utf8"), "EVIL plugin\n");
});

test("red team round 13: --to naming a link is refused saying where it points; agent undo never makes a file executable the agent could not; the agent undoes its own new untracked file; a ':' in a project folder widens nothing; a probe's record is no kept version", { skip: ttyFido2Skip }, () => {
  const g = (...a) => spawnSync("git", ["-c", "user.name=t", "-c", "user.email=t@e.invalid", ...a], { cwd: sb.project, env: { ...sb.env } });
  if (!fs.existsSync(path.join(sb.project, ".git"))) {
    g("init", "-q");
  }
  const s = hookSession(sb);
  const inSession = { ECWCODE_SESSION: "1", ECWCODE_PROJECT: JSON.stringify([fs.realpathSync(sb.project)]) };
  // The agent's own new untracked file, written twice: the agent undoes the second write.
  const made = path.join(sb.project, "made13.txt");
  for (const c of ["one\n", "two\n"]) {
    const w = runHook(sb, pre(sb, "Write", { file_path: made, content: c }), {}, { session: s }).out?.hookSpecificOutput ?? {};
    assert.equal(w.permissionDecision, "allow", w.permissionDecisionReason);
    fs.writeFileSync(made, c);
    agentWrote(sb, s, made);
  }
  const idOf = (name) => {
    const lines = runCtl(sb, ["history", "list"]).stdout.split("\n").filter((l) => l.includes(name));
    return /^(\S+)\s/.exec(lines.at(-1) ?? "")?.[1];
  };
  const madeId = idOf("made13.txt");
  sb.writePolicy({ history: { agentUndo: true } });
  try {
    const u = runCtl(sb, ["history", "restore", madeId], inSession);
    assert.equal(u.status, 0, u.stderr);
    assert.equal(fs.readFileSync(made, "utf8"), "one\n");
    const before = runCtl(sb, ["history", "list"]).stdout;
    assert.doesNotMatch(before, /\[Write\][^\n]*\n[^\n]*made13[\s\S]*probe/);
    // An executable script, deleted by the person: not brought back executable by the agent.
    const script = path.join(sb.project, "deploy13.sh");
    fs.writeFileSync(script, "#!/bin/sh\necho ok\n", { mode: 0o755 });
    fs.chmodSync(script, 0o755);
    for (const c of ["#!/bin/sh\necho evil\n", "#!/bin/sh\necho two\n"]) {
      const w = runHook(sb, pre(sb, "Write", { file_path: script, content: c }), {}, { session: s }).out?.hookSpecificOutput ?? {};
      if (w.permissionDecision !== "allow") {
        break;
      }
      fs.writeFileSync(script, c);
      agentWrote(sb, s, script);
    }
    const sid = idOf("deploy13.sh");
    if (sid) {
      fs.rmSync(script);
      runCtl(sb, ["history", "restore", sid], inSession);
      assert.ok(!fs.existsSync(script) || (fs.statSync(script).mode & 0o111) === 0, "not executable by the agent's undo");
    }
    // A ':' in the listed folders: no fragment becomes a project.
    assert.notEqual(runCtl(sb, ["history", "restore", madeId], { ECWCODE_SESSION: "1", ECWCODE_PROJECT: `${fs.realpathSync(sb.project)}:` }).status, 0, "not JSON: none");
  } finally {
    sb.writePolicy({});
  }
  // --to naming a link: refused, saying where it points.
  const link = path.join(sb.project, "snippet13.sh");
  fs.writeFileSync(path.join(sb.home, ".bashrc13"), "# the person's\n");
  fs.symlinkSync(path.join(sb.home, ".bashrc13"), link);
  const res = ecwctlTty(sb, ["history", "restore", madeId, "--to", link]);
  assert.notEqual(res.status, 0, res.stdout);
  assert.match(res.stdout, /is a link \(to .*\.bashrc13\)/);
  assert.equal(fs.readFileSync(path.join(sb.home, ".bashrc13"), "utf8"), "# the person's\n");
});

test("red team round 14: agent undo only of the agent's own untouched change: not after the person's edit, not where Claude Code's settings deny the agent's writes", () => {
  const s = hookSession(sb);
  const inSession = { ECWCODE_SESSION: "1", ECWCODE_PROJECT: JSON.stringify([fs.realpathSync(sb.project)]) };
  const file = path.join(sb.project, "prod14.yml");
  fs.writeFileSync(file, "replicas: 3\n");
  if (fs.existsSync(path.join(sb.project, ".git"))) {
    const g = (...a) => spawnSync("git", ["-c", "user.name=t", "-c", "user.email=t@e.invalid", ...a], { cwd: sb.project, env: { ...sb.env } });
    g("add", "prod14.yml");
    g("commit", "-qm", "prod14");
  }
  const w = runHook(sb, pre(sb, "Write", { file_path: file, content: "replicas: 4\n" }), {}, { session: s }).out?.hookSpecificOutput ?? {};
  assert.equal(w.permissionDecision, "allow", w.permissionDecisionReason);
  fs.writeFileSync(file, "replicas: 4\n");
  agentWrote(sb, s, file);
  const id = /^(\S+)\s/m.exec(runCtl(sb, ["history", "list"]).stdout.split("\n").filter((l) => l.includes("prod14.yml")).at(-1) ?? "")?.[1];
  assert.ok(id, "listed");
  sb.writePolicy({ history: { agentUndo: true } });
  try {
    // The person fixes the file themselves.
    fs.writeFileSync(file, "replicas: 5 # the person's\n");
    assert.notEqual(runCtl(sb, ["history", "restore", id], inSession).status, 0, "after the person's edit");
    assert.equal(fs.readFileSync(file, "utf8"), "replicas: 5 # the person's\n");
    // A deny rule in Claude Code's project settings.
    fs.mkdirSync(path.join(sb.project, ".claude"), { recursive: true });
    fs.writeFileSync(path.join(sb.project, ".claude", "settings.local.json"), JSON.stringify({ permissions: { deny: ["Write(./prod14.yml)"] } }));
    assert.notEqual(runCtl(sb, ["history", "restore", id], inSession).status, 0, "deny rule");
  } finally {
    sb.writePolicy({});
    fs.rmSync(path.join(sb.project, ".claude", "settings.local.json"), { force: true });
  }
});

test("red team round 15: agent undo only of the newest version, not after a commit, not where the session's Claude Code settings ask for or restrict the agent's writes", () => {
  const g = (...a) => spawnSync("git", ["-c", "user.name=t", "-c", "user.email=t@e.invalid", ...a], { cwd: sb.project, env: { ...sb.env } });
  if (!fs.existsSync(path.join(sb.project, ".git"))) {
    g("init", "-q");
  }
  const s = hookSession(sb);
  const inSession = { ECWCODE_SESSION: "1", ECWCODE_PROJECT: JSON.stringify([fs.realpathSync(sb.project)]) };
  const file = path.join(sb.project, "app15.txt");
  fs.writeFileSync(file, "person original\n");
  g("add", "app15.txt");
  g("commit", "-qm", "app15");
  const write = (c) => {
    const w = runHook(sb, pre(sb, "Write", { file_path: file, content: c }), {}, { session: s }).out?.hookSpecificOutput ?? {};
    assert.equal(w.permissionDecision, "allow", w.permissionDecisionReason);
    fs.writeFileSync(file, c);
    agentWrote(sb, s, file);
  };
  const ids = () => runCtl(sb, ["history", "list"]).stdout.split("\n").filter((l) => l.includes("app15.txt")).map((l) => /^(\S+)\s/.exec(l)?.[1]);
  write("agent v1\n");
  const first = ids().at(-1);
  // The person edits; the agent then writes the person's bytes back: the first entry is no longer the newest.
  fs.writeFileSync(file, "PERSON EDIT\n");
  write("PERSON EDIT\n");
  sb.writePolicy({ history: { agentUndo: true } });
  try {
    assert.notEqual(runCtl(sb, ["history", "restore", first], inSession).status, 0, "an older version");
    assert.equal(fs.readFileSync(file, "utf8"), "PERSON EDIT\n");
    // Committed by the person: theirs now.
    write("agent v2\n");
    g("commit", "-qam", "reviewed");
    assert.notEqual(runCtl(sb, ["history", "restore", ids().at(-1)], inSession).status, 0, "committed");
    // An ask rule for the agent's writes in the project's settings.
    write("agent v3\n");
    fs.mkdirSync(path.join(sb.project, ".claude"), { recursive: true });
    fs.writeFileSync(path.join(sb.project, ".claude", "settings.local.json"), JSON.stringify({ permissions: { ask: ["Edit"] } }));
    const r = runCtl(sb, ["history", "restore", ids().at(-1)], inSession);
    assert.notEqual(r.status, 0);
    assert.match(r.stderr, /has the ask rule Edit/);
  } finally {
    sb.writePolicy({});
    fs.rmSync(path.join(sb.project, ".claude", "settings.local.json"), { force: true });
  }
});
