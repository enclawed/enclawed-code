import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// Red team round 16: a stored object a git command prints is checked like a read of the file.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { after, before, test } from "node:test";
import { hookSession, pre, runHook, sandbox } from "./helpers.mjs";

let sb;
before(() => {
  sb = sandbox();
});
after(() => sb.cleanup());

test("git show REV:path / git cat-file of a committed secret is asked about, whatever follows it", () => {
  const g = (...a) => spawnSync("git", ["-c", "user.name=t", "-c", "user.email=t@e.invalid", ...a], { cwd: sb.project, env: { ...sb.env }, encoding: "utf8" });
  g("init", "-q");
  fs.writeFileSync(path.join(sb.project, ".env"), "API_KEY=Zq7vR2mK9pL4xT8wN3bY6cH1\n");
  fs.writeFileSync(path.join(sb.project, "notes.txt"), "plain notes\n");
  g("add", "-A");
  g("commit", "-qm", "with secret");
  const oid = g("rev-parse", "HEAD:.env").stdout.trim();
  // The file is gone from the tree; the object is still in the history.
  fs.rmSync(path.join(sb.project, ".env"));
  const s = hookSession(sb);
  const decide = (command) => runHook(sb, pre(sb, "Bash", { command }), {}, { session: s }).out?.hookSpecificOutput ?? {};
  for (const c of ["git show HEAD:.env | base64", "git show HEAD:.env", `git cat-file -p ${oid.slice(0, 10)} | xxd`, `git cat-file blob ${oid}`]) {
    const d = decide(c);
    assert.notEqual(d.permissionDecision, "allow", c);
    assert.match(String(d.permissionDecisionReason), /holds|environment file|secret/, c);
  }
  assert.equal(decide("git show HEAD:notes.txt").permissionDecision, "allow");
});
