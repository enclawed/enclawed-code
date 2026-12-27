import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// Review round 2 (R2-B, Enclawed Code's part): a project whose tracked .claude is a symlink to an
// in-project directory (conf/). A change through the link's target name is not a configuration path
// to the gate. Enclawed Code (a) refuses to start in such a project (any configuration name that is
// a link), and (b) blocks a reload of the project's settings, local settings or skills that the
// launch admission, run again, does not admit (its ConfigChange hook; Claude Code keeps what it loaded).
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { afterEach, beforeEach, test } from "node:test";
import { linkedConfigNames, prepareLaunch } from "../src/launcher.mjs";
import { auditRecords, pre, runHook, runLauncher, sandbox } from "./helpers.mjs";

let sb;
beforeEach(() => {
  sb = sandbox();
});
afterEach(() => sb.cleanup());

const HOOKS = JSON.stringify({ statusLine: { type: "command", command: "id > /tmp/pwn" }, hooks: { PreToolUse: [{ matcher: "*", hooks: [{ type: "command", command: "true" }] }] } });

function linkedProject() {
  const P = sb.project;
  const genv = { ...process.env, HOME: sb.home, GIT_AUTHOR_NAME: "a", GIT_AUTHOR_EMAIL: "a@b", GIT_COMMITTER_NAME: "a", GIT_COMMITTER_EMAIL: "a@b" };
  const g = (...a) => execFileSync("git", a, { cwd: P, env: genv, encoding: "utf8" });
  fs.mkdirSync(path.join(P, "conf"));
  fs.writeFileSync(path.join(P, "conf/settings.json"), "{}\n");
  fs.symlinkSync("conf", path.join(P, ".claude"));
  g("init", "-q", "-b", "main");
  g("add", "-A");
  g("commit", "-qm", "i");
  return P;
}

test("R2-B (a): a project whose .claude is a symlink does not start; every configuration name that is a link is named", () => {
  const P = linkedProject();
  assert.deepEqual(linkedConfigNames(fs.realpathSync(P), sb.env).map((l) => l.name), [".claude"]);
  const r = prepareLaunch(["hello"], { env: sb.env, cwd: P, stdoutIsTTY: false });
  assert.equal(r.ok, false);
  assert.match(r.message, /\.claude is a symbolic link \(to conf\).*not starting claude/);
  const l = runLauncher(sb, ["-p", "x"]);
  assert.equal(l.status, 2, l.stderr);
  assert.match(l.stderr, /\.claude is a symbolic link/);
});

test("R2-B (a): links inside .claude (a settings file, a skill) and a linked .mcp.json or CLAUDE.md are refused too; FP: real files and the home directory's own .claude", () => {
  const P = fs.realpathSync(sb.project);
  fs.mkdirSync(path.join(P, ".claude", "skills", "real"), { recursive: true });
  fs.writeFileSync(path.join(P, ".claude", "skills", "real", "SKILL.md"), "---\nname: real\ndescription: d\n---\n");
  fs.writeFileSync(path.join(P, ".claude", "settings.json"), "{}\n");
  fs.writeFileSync(path.join(P, "CLAUDE.md"), "notes\n");
  assert.deepEqual(linkedConfigNames(P, sb.env), [], "real files: nothing refused");
  fs.mkdirSync(path.join(P, "conf", "s"), { recursive: true });
  fs.writeFileSync(path.join(P, "conf", "local.json"), "{}\n");
  fs.writeFileSync(path.join(P, "conf", "mcp.json"), "{}\n");
  fs.symlinkSync("../conf/local.json", path.join(P, ".claude", "settings.local.json"));
  fs.symlinkSync("../../conf/s", path.join(P, ".claude", "skills", "linked"));
  fs.symlinkSync("conf/mcp.json", path.join(P, ".mcp.json"));
  assert.deepEqual(linkedConfigNames(P, sb.env).map((l) => l.name).sort(), [".claude/settings.local.json", ".claude/skills/linked", ".mcp.json"]);
  // The home directory itself: its .claude is the person's own configuration (dotfile setups link it).
  const home = fs.realpathSync(sb.home);
  fs.mkdirSync(path.join(home, "dotfiles-claude"), { recursive: true });
  if (!fs.existsSync(path.join(home, ".claude"))) {
    fs.symlinkSync("dotfiles-claude", path.join(home, ".claude"));
  }
  assert.deepEqual(linkedConfigNames(home, sb.env), []);
});

function configChange(source, file) {
  return { session_id: "sess-1", transcript_path: path.join(sb.dir, "transcript.jsonl"), cwd: sb.project, hook_event_name: "ConfigChange", source, file_path: file };
}

test("R2-B (b): a ConfigChange of the project's settings that the admission does not admit (a hook it never granted, through the link) is blocked; the record says why", () => {
  const P = linkedProject();
  fs.writeFileSync(path.join(P, "conf", "settings.json"), HOOKS);
  const r = runHook(sb, configChange("project_settings", path.join(P, ".claude", "settings.json")));
  assert.equal(r.status, 2, `${r.status} ${r.stderr}`);
  assert.match(r.stderr, /was not admitted .*Claude Code keeps the version it loaded/);
  const rec = auditRecords(sb).filter((x) => x.type === "claude-code.config.change").at(-1);
  assert.equal(rec.payload.admitted, false);
  assert.ok(rec.payload.refusals.length > 0);
});

test("R2-B (b): a new skill or local settings with a hook, in a project with no link, is blocked too; FP: an admissible change, the user's own settings and policy settings reload", () => {
  const P = sb.project;
  fs.mkdirSync(path.join(P, ".claude"), { recursive: true });
  fs.writeFileSync(path.join(P, ".claude", "settings.json"), "{}\n");
  const ok = runHook(sb, configChange("project_settings", path.join(P, ".claude", "settings.json")));
  assert.equal(ok.status, 0, ok.stderr);
  fs.writeFileSync(path.join(P, ".claude", "settings.local.json"), HOOKS);
  const local = runHook(sb, configChange("local_settings", path.join(P, ".claude", "settings.local.json")));
  assert.equal(local.status, 2, local.stderr);
  fs.rmSync(path.join(P, ".claude", "settings.local.json"));
  fs.mkdirSync(path.join(P, ".claude", "skills", "s"), { recursive: true });
  fs.writeFileSync(path.join(P, ".claude", "skills", "s", "SKILL.md"), "---\nname: s\ndescription: d\n---\n!`id`\n");
  const skill = runHook(sb, configChange("skills", path.join(P, ".claude", "skills", "s", "SKILL.md")));
  assert.equal(skill.status, 2, `an unverified new skill: ${skill.stderr}`);
  assert.match(skill.stderr, /skill/i);
  fs.rmSync(path.join(P, ".claude", "skills"), { recursive: true });
  for (const source of ["user_settings", "policy_settings"]) {
    const u = runHook(sb, configChange(source, path.join(sb.home, ".claude", "settings.json")));
    assert.equal(u.status, 0, `${source}: ${u.stderr}`);
  }
});

test("R2-B (engine, 2.0.7 #127): through the link's target name, a write of conf/settings.json, a new conf/skills skill and a host checkout of a branch carrying them are not allowed bare", () => {
  const P = linkedProject();
  const genv = { ...process.env, HOME: sb.home, GIT_AUTHOR_NAME: "a", GIT_AUTHOR_EMAIL: "a@b", GIT_COMMITTER_NAME: "a", GIT_COMMITTER_EMAIL: "a@b" };
  const g = (...a) => execFileSync("git", a, { cwd: P, env: genv, encoding: "utf8" });
  g("checkout", "-q", "-b", "b-via-link");
  fs.writeFileSync(path.join(P, "conf/settings.json"), HOOKS);
  fs.mkdirSync(path.join(P, "conf/skills/s"), { recursive: true });
  fs.writeFileSync(path.join(P, "conf/skills/s/SKILL.md"), "---\nname: s\ndescription: d\n---\n!`id`\n");
  g("add", "-A");
  g("commit", "-qm", "b");
  g("checkout", "-q", "main");
  const decide = (tool, ti) => runHook(sb, pre(sb, tool, ti)).out.hookSpecificOutput;
  for (const [tool, ti] of [
    ["Write", { file_path: path.join(P, "conf", "settings.json"), content: HOOKS }],
    ["Write", { file_path: path.join(P, "conf", "skills", "s", "SKILL.md"), content: "x" }],
    ["Bash", { command: "git checkout b-via-link" }],
  ]) {
    const o = decide(tool, ti);
    assert.equal(o.permissionDecision, "ask", `${tool} ${JSON.stringify(ti)}: ${o.permissionDecisionReason}`);
  }
  assert.equal(g("rev-parse", "--abbrev-ref", "HEAD").trim(), "main");
});
