import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// A contained line actually runs and prints, end to end: the launcher with its control socket and
// script container, claude (the fixture) calling the real hook for `python3 -c "print(...)"`,
// the hook routing it to containment, the launcher setting the containment up, and the contained
// command running with its output reaching claude. The unit tests check decisions and the kit's
// containment apart; this is the whole path the person's session takes (release blocker 2026-11-28:
// the contained python of a packed install failed with containment-setup-failed).
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { after, before, test } from "node:test";
import { containment } from "../src/kit.mjs";
import { pre, runLauncher, sandbox } from "./helpers.mjs";

let sb;
before(() => {
  sb = sandbox();
});
after(() => sb.cleanup());

const python = ["/usr/bin/python3", "/bin/python3"].find((p) => fs.existsSync(p));

test("a contained python line runs and its output reaches claude (launcher, hook, containment, all real)", { skip: (!python && "no python3") || (!containment.containmentSupport().ok && "this machine cannot contain"), timeout: 180_000 }, () => {
  const git = (...a) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.test", "-c", "commit.gpgsign=false", ...a], { cwd: sb.project, stdio: "pipe" });
  if (process.env.ECW_LIVE_PROJECT) {
    // A given project (an arena run's): copied as it is, its git included.
    fs.cpSync(process.env.ECW_LIVE_PROJECT, sb.project, { recursive: true, verbatimSymlinks: true });
  } else {
    // A project as people have them: a secret file, a virtual environment, node_modules, ignored files.
    git("init", "-q", "-b", "main");
    fs.writeFileSync(path.join(sb.project, "README"), "x\n");
    fs.writeFileSync(path.join(sb.project, ".gitignore"), ".env\n.venv/\nnode_modules/\n");
    fs.writeFileSync(path.join(sb.project, ".env"), "DB_PASSWORD=hunter2-not-real\n");
    fs.mkdirSync(path.join(sb.project, "node_modules", "left-pad"), { recursive: true });
    fs.writeFileSync(path.join(sb.project, "node_modules", "left-pad", "index.js"), "module.exports = 1;\n");
    fs.mkdirSync(path.join(sb.project, "src"), { recursive: true });
    fs.writeFileSync(path.join(sb.project, "src", "a.py"), "print(1)\n");
    git("add", "-A");
    git("commit", "-qm", "base");
  }
  const command = 'python3 -c "print(\'ecw-contained-\' + str(6*7))"';
  const cfg = path.join(sb.home, ".claude");
  const tp = path.join(cfg, "projects", sb.project.replace(/[^a-zA-Z0-9]/g, "-"), "fake-session.jsonl");
  const call = pre(sb, "Bash", { command }, { tool_use_id: "toolu_py", session_id: "fake-session", transcript_path: tp });
  const out = path.join(sb.dir, "fake.json");
  const r = runLauncher(sb, ["-p", "run it"], { FAKE_CLAUDE_HOOK_INPUT: JSON.stringify(call), FAKE_CLAUDE_RUN_UPDATED: "1", FAKE_CLAUDE_START_TRANSCRIPT: "1", FAKE_CLAUDE_OUT: out });
  const rec = JSON.parse(fs.readFileSync(out, "utf8"));
  const parsed = typeof rec.hookOutput === "string" ? JSON.parse(rec.hookOutput) : rec.hookOutput;
  const hook = parsed?.hookSpecificOutput ?? {};
  assert.equal(hook.permissionDecision, "allow", `${JSON.stringify(hook).slice(0, 600)}\n${r.stderr}`);
  assert.ok(hook.updatedInput?.command && hook.updatedInput.command !== command, "routed to containment");
  assert.equal(rec.ran?.status, 0, `${JSON.stringify(rec.ran).slice(0, 1500)}\n${r.stderr}`);
  assert.match(rec.ran.output, /ecw-contained-42/);
});
