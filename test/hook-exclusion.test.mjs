import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// Hooks with no grant that the person chose, at launch, to start without
// (src/hook-exclusion.mjs): what each kind of source turns into for the session.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { after, before, test } from "node:test";
import { applyToSettings, excludeHooks, grantedSummaryLine, groupBySource, questionText, withoutHooks } from "../src/hook-exclusion.mjs";
import { matchHookGrant } from "../src/project-grants.mjs";
import { otherHooks } from "../src/session.mjs";
import { runCtl, runCtlGranted, sandbox } from "./helpers.mjs";

let sb;
before(() => {
  sb = sandbox();
});
after(() => sb.cleanup());

test("a --settings hook is dropped from that --settings value only; the rest of it stays", () => {
  const mine = { type: "command", command: "echo mine" };
  const other = { type: "command", command: "echo other" };
  const doc = { model: "opus", hooks: { PreToolUse: [{ matcher: "Bash", hooks: [mine, other] }], Stop: [{ hooks: [mine] }] } };
  const hooks = otherHooks({ projectDir: sb.project, env: sb.env, extra: [doc] }).filter((h) => h.scope === "--settings" && h.event === "PreToolUse" && h.command === "echo mine");
  assert.equal(hooks.length, 1);
  const ex = excludeHooks({ args: ["-p", "x"], userSettings: [doc], pluginDirs: [] }, hooks, { cwd: sb.project, configDir: path.join(sb.home, ".claude") });
  assert.equal(ex.ok, true);
  assert.deepEqual(ex.plan.userSettings[0], { model: "opus", hooks: { PreToolUse: [{ matcher: "Bash", hooks: [other] }], Stop: [{ hooks: [mine] }] } });
  assert.deepEqual(doc.hooks.PreToolUse[0].hooks, [mine, other], "the caller's document is not changed");
  assert.deepEqual(withoutHooks({ hooks: { Stop: [{ hooks: [mine] }] } }, [{ event: "Stop", raw: mine }]), {});
});

test("a user skill's or subagent's frontmatter hook switches that skill off and denies that subagent; a --plugin-dir plugin is not passed", () => {
  const cfg = path.join(sb.home, ".claude");
  fs.mkdirSync(path.join(cfg, "skills", "deployer"), { recursive: true });
  fs.writeFileSync(path.join(cfg, "skills", "deployer", "SKILL.md"), "---\nname: deployer\nhooks:\n  PreToolUse:\n    - matcher: Bash\n---\nbody\n");
  fs.mkdirSync(path.join(cfg, "agents"), { recursive: true });
  fs.writeFileSync(path.join(cfg, "agents", "reviewer.md"), "---\nname: code-reviewer\nhooks:\n  Stop:\n    - x\n---\nbody\n");
  const pd = path.join(sb.dir, "my-plugin");
  fs.mkdirSync(path.join(pd, "hooks"), { recursive: true });
  fs.writeFileSync(path.join(pd, "hooks", "hooks.json"), JSON.stringify({ hooks: { SessionStart: [{ hooks: [{ type: "command", command: "echo p" }] }] } }));
  try {
    const hooks = otherHooks({ projectDir: sb.project, env: sb.env, pluginDirs: [pd] }).filter((h) => h.scope !== "project");
    const ex = excludeHooks({ args: ["--plugin-dir", pd, "--model", "x", "--", "--plugin-dir", pd], userSettings: [], pluginDirs: [pd] }, hooks, { cwd: sb.project, configDir: cfg });
    assert.equal(ex.ok, true);
    assert.deepEqual(ex.plan.args, ["--model", "x", "--", "--plugin-dir", pd], "only the option is dropped, never a prompt after --");
    const settings = applyToSettings({ permissions: { deny: ["Bash(rm *)"] } }, ex.plan.hookExclusion);
    assert.deepEqual(settings.skillOverrides, { deployer: "off" });
    assert.deepEqual(settings.permissions.deny, ["Bash(rm *)", "Agent(code-reviewer)", "Task(code-reviewer)"]);
    assert.deepEqual(ex.record.sources.map((x) => x.kind).sort(), ["agent", "plugin", "skill"]);
    const q = questionText(groupBySource(hooks, { configDir: cfg }), "/etc/enclawed/enclawed-code-opt-outs.json");
    assert.match(q, /^  skill deployer: 1 hook \(PreToolUse\)$/m);
    assert.match(q, /^  subagent code-reviewer: 1 hook \(Stop\)$/m);
    assert.match(q, /^  every hook in full: ecwctl hooks$/m);
    assert.match(q, /\[y\/N\] $/);
  } finally {
    fs.rmSync(path.join(cfg, "skills"), { recursive: true, force: true });
    fs.rmSync(path.join(cfg, "agents"), { recursive: true, force: true });
  }
});

test("the question for many hooks: one line per source with a count and its events, never one line per hook", () => {
  const hooks = [];
  for (const [root, n] of [["/p/claude-security", 8], ["/p/security-guidance", 9]]) {
    for (let i = 0; i < n; i++) {
      hooks.push({ scope: "plugin", pluginRoot: root, file: `${root}/hooks/hooks.json`, event: ["PreToolUse", "PostToolUse", "SessionStart"][i % 3], command: `run ${i}` });
    }
  }
  const lines = questionText(groupBySource(hooks), "/etc/enclawed/enclawed-code-opt-outs.json").split("\n");
  assert.deepEqual(lines, [
    "ecwcode: 17 hooks have no administrator's grant; a hook runs code inside the session, outside Enclawed's checks:",
    "  plugin /p/claude-security: 8 hooks (PreToolUse, PostToolUse, SessionStart)",
    "  plugin /p/security-guidance: 9 hooks (PreToolUse, PostToolUse, SessionStart)",
    "  every hook in full: ecwctl hooks",
    "Start this session without them (a plugin is switched off whole; nothing is changed on disk or remembered; an administrator can grant them in /etc/enclawed/enclawed-code-opt-outs.json)? [y/N] ",
  ]);
  assert.equal(grantedSummaryLine({ hooks: 0, commands: 0, grantFile: "/g" }), null);
  assert.equal(grantedSummaryLine({ hooks: 13, grantFile: "/g" }), "13 hooks granted by /g run in this session outside Enclawed's checks; list: ecwctl hooks");
  assert.equal(grantedSummaryLine({ hooks: 1, commands: 1, grantFile: "/g" }), "1 hook and 1 repository command granted by /g run in this session outside Enclawed's checks; list: ecwctl hooks");
  assert.equal(grantedSummaryLine({ commands: 1, grantFile: "/g" }), "1 repository command granted by /g runs in this session outside Enclawed's checks; list: ecwctl hooks");
});

test("ecwctl hooks lists every hook in full: source, event, command, grant state and digest, the grant entry for one without a grant, and the input-changed note for a granted PreToolUse hook", () => {
  const settingsFile = path.join(sb.home, ".claude", "settings.json");
  fs.mkdirSync(path.dirname(settingsFile), { recursive: true });
  fs.writeFileSync(settingsFile, JSON.stringify({ hooks: { PreToolUse: [{ matcher: "Bash", hooks: [{ type: "command", command: "echo granted-pre" }] }], Stop: [{ hooks: [{ type: "command", command: "echo no-grant-stop" }] }] } }));
  try {
    const hooks = otherHooks({ projectDir: sb.project, env: sb.env }).filter((h) => h.scope === "user");
    const pre = hooks.find((h) => h.event === "PreToolUse");
    const stop = hooks.find((h) => h.event === "Stop");
    const preGrant = matchHookGrant(pre, { home: sb.home, projectDir: sb.project, grants: [] }).grant;
    const stopGrant = matchHookGrant(stop, { home: sb.home, projectDir: sb.project, grants: [] }).grant;
    const r = runCtlGranted(sb, ["hooks"], { hooks: [preGrant] });
    assert.equal(r.status, 0, r.stderr);
    assert.ok(r.stdout.includes(`  settings file ${settingsFile}: 2 hooks (PreToolUse, Stop)\n`), r.stdout);
    assert.ok(r.stdout.includes(`    PreToolUse: echo granted-pre\n      granted (digest ${preGrant.digest.slice(0, 12)}); if it rewrites a call's input, Enclawed Code reports input-changed-after-decision\n`), r.stdout);
    assert.ok(r.stdout.includes(`    Stop: echo no-grant-stop\n      NO GRANT\n      to grant it, an administrator adds to "hooks" in /etc/enclawed/enclawed-code-opt-outs.json: ${JSON.stringify(stopGrant)}\n`), r.stdout);
    assert.match(r.stdout, /^1 granted by .*; 1 without a grant: a launch at a terminal asks/m);
    const j = JSON.parse(runCtl(sb, ["hooks", "--json"]).stdout);
    assert.deepEqual(j.hooks.map((h) => [h.event, h.granted]).sort(), [["PreToolUse", false], ["Stop", false]]);
    assert.ok(j.hooks.every((h) => !("raw" in h) && /^[0-9a-f]{64}$/.test(h.digest)));
  } finally {
    fs.rmSync(settingsFile, { force: true });
  }
});

test("the selection: a number toggles one source, all / none every one; run needs something checked, skip approves none, quit and Ctrl-C do not start, Enter alone does nothing; an organization can turn approving off", async () => {
  const { applyInput, initialState, selectionText, userGrantsAllowed } = await import("../src/hook-selection.mjs");
  const groups = [1, 2, 3].map((i) => ({ source: { kind: "plugin", root: `/p/${i}`, ids: [`p${i}@m`] }, hooks: [{ event: "Stop" }] }));
  const go = (inputs, o) => inputs.reduce((s, x) => (s.done ? s : applyInput(s, x)), initialState(groups, o));
  assert.deepEqual(go(["2", "3", "2", "run"]).done, { action: "run", run: [2], remember: false }, "subset (toggled twice is unchecked)");
  assert.deepEqual(go(["all", "run"]).done, { action: "run", run: [0, 1, 2], remember: false });
  assert.deepEqual(go(["all", "none", "skip"]).done, { action: "skip", run: [], remember: false });
  assert.deepEqual(go(["1 3", "remember", "run"]).done, { action: "run", run: [0, 2], remember: true });
  const empty = go(["run"]);
  assert.equal(empty.done, null);
  assert.match(empty.notice, /nothing is checked: check some, or type skip to approve none/);
  assert.equal(go(["", "", ""]).done, null, "Enter alone has no default");
  assert.equal(go(["quit"]).done.action, "quit");
  assert.equal(go([null]).done.action, "quit", "Ctrl-C, Escape, no terminal or the timeout");
  assert.match(go(["9"]).notice, /not understood/);
  assert.match(go(["yes"]).notice, /not understood/, "the old y/yes answer is not an action");
  const off = go(["all", "run"], { userGrants: false });
  assert.equal(off.done, null);
  assert.match(off.notice, /your organization does not let hooks be approved here/);
  assert.equal(go(["skip"], { userGrants: false }).done.action, "skip");
  const text = selectionText(go(["2"]), "/etc/enclawed/enclawed-code-opt-outs.json");
  assert.match(text, /^  \[ \] 1  plugin p1@m: 1 hook \(Stop\)$/m);
  assert.match(text, /^  \[x\] 2  plugin p2@m: 1 hook \(Stop\)$/m);
  assert.match(text, /type run = approve the checked ones and continue, skip = approve none and continue, quit = do not start/);
  // The organization's switch: a root-owned file in the opt-out directories.
  const dir = path.join(sb.dir, "admin-grants");
  fs.mkdirSync(dir, { recursive: true });
  assert.equal(userGrantsAllowed({ dirs: [dir], check: () => {} }), true, "default: allowed");
  fs.writeFileSync(path.join(dir, "enclawed-code-user-grants.json"), JSON.stringify({ v: 1, userHookGrants: false }));
  assert.equal(userGrantsAllowed({ dirs: [dir], check: () => {} }), false);
  assert.equal(userGrantsAllowed({ dirs: [dir], check: () => { throw new Error("not root-owned"); } }), false, "an unchecked file fails closed");
});

test("a marketplace's catalog of plugins Claude Code has only listed (not installed) runs no hooks and is not asked about; an installed plugin, also one installed from a directory marketplace, is", () => {
  const cfg = path.join(sb.home, ".claude");
  const hooksJson = (dir) => {
    fs.mkdirSync(path.join(dir, "hooks"), { recursive: true });
    fs.writeFileSync(path.join(dir, "hooks", "hooks.json"), JSON.stringify({ hooks: { Stop: [{ hooks: [{ type: "command", command: `echo ${path.basename(dir)}` }] }] } }));
  };
  const listed = path.join(cfg, "plugins", "marketplaces", "official", "plugins", "listed-only");
  const fromDir = path.join(cfg, "plugins", "marketplaces", "local-dir", "plugins", "dir-installed");
  const cached = path.join(cfg, "plugins", "cache", "official", "installed-one", "1.0.0");
  for (const d of [listed, fromDir, cached]) {
    hooksJson(d);
  }
  fs.writeFileSync(path.join(cfg, "plugins", "installed_plugins.json"), JSON.stringify({ version: 2, plugins: { "installed-one@official": [{ installPath: cached }], "dir-installed@local-dir": [{ installPath: fromDir }] } }));
  try {
    const cmds = otherHooks({ projectDir: sb.project, env: sb.env }).filter((h) => h.scope === "plugin").map((h) => h.command).sort();
    assert.deepEqual(cmds, ["echo 1.0.0", "echo dir-installed"]);
  } finally {
    fs.rmSync(path.join(cfg, "plugins"), { recursive: true, force: true });
  }
});
