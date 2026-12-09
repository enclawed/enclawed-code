import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// A session of Enclawed Code is resumed only under Enclawed Code (session-stash.mjs): at its end its
// own files leave Claude Code's directory, so plain `claude --resume <id>` / `claude -c` cannot
// continue it outside Enclawed; `ecwcode --resume <id>` puts them back. With the REAL Claude Code
// binary and a stand-in for the Anthropic API (no login, no model).
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, before, test } from "node:test";
import { idsToRestore, restoreSession, sessionFilesOf, stashPastSessions, stashSession, stashedSessions } from "../src/session-stash.mjs";
import { ROOT, auditRecords, issueTestTicket, fakeFido2Env, launcherArgv, sandbox, reviewedRealClaude } from "./helpers.mjs";

const ID = "0f0e0d0c-1111-4222-8333-444455556666";
const OTHER = "aaaaaaaa-1111-4222-8333-444455556666";

test("a session's own files, by its id, leave Claude Code's directory and come back; nothing else is touched", () => {
  const dir = fs.mkdtempSync(path.join(process.env.TMPDIR ?? os.tmpdir(), "stash-"));
  try {
    const cfg = path.join(dir, "claude");
    const env = { ...process.env, ENCLAWED_STATE_DIR: path.join(dir, "state"), HOME: dir };
    const put = (rel, text = "x") => {
      fs.mkdirSync(path.dirname(path.join(cfg, rel)), { recursive: true });
      fs.writeFileSync(path.join(cfg, rel), text);
    };
    put(`projects/-p/${ID}.jsonl`, "transcript");
    put(`projects/-p/${ID}/subagents/a.jsonl`);
    put(`todos/${ID}-agent-${ID}.json`);
    put(`file-history/${ID}/f@v1`);
    put(`session-env/${ID}/hook-0.sh`);
    put(`debug/${ID}.txt`);
    // Not this session's: another session, memory, settings, the login.
    put(`projects/-p/${OTHER}.jsonl`);
    put("projects/-p/memory/MEMORY.md");
    put("settings.json", "{}");
    put(".credentials.json", "{}");
    assert.equal(sessionFilesOf(cfg, ID).length, 5); // session-env/<id> stays: one launch's hook environment
    assert.deepEqual(sessionFilesOf(cfg, "../etc"), []);
    const moved = stashSession({ configDir: cfg, id: ID, project: "/p", env });
    assert.equal(moved.length, 5);
    assert.deepEqual(sessionFilesOf(cfg, ID), []);
    assert.ok(fs.existsSync(path.join(cfg, `session-env/${ID}/hook-0.sh`)), "a launch's hook environment stays");
    for (const keep of [`projects/-p/${OTHER}.jsonl`, "projects/-p/memory/MEMORY.md", "settings.json", ".credentials.json"]) {
      assert.ok(fs.existsSync(path.join(cfg, keep)), keep);
    }
    assert.deepEqual(stashedSessions(env).map((s) => [s.id, s.project]), [[ID, "/p"]]);
    // Which launches put it back.
    assert.deepEqual(idsToRestore(["--resume", ID], { project: "/q", env }), [ID]);
    assert.deepEqual(idsToRestore([`--resume=${ID}`], { project: "/q", env }), [ID]);
    assert.deepEqual(idsToRestore(["-c"], { project: "/p", env }), [ID]);
    assert.deepEqual(idsToRestore(["-r"], { project: "/p", env }), [ID]);
    assert.deepEqual(idsToRestore(["-c"], { project: "/q", env }), []);
    assert.deepEqual(idsToRestore(["-p", "hi"], { project: "/p", env }), []);
    const back = restoreSession({ configDir: cfg, id: ID, env });
    assert.equal(back.length, 5);
    assert.equal(fs.readFileSync(path.join(cfg, `projects/-p/${ID}.jsonl`), "utf8"), "transcript");
    assert.deepEqual(stashedSessions(env), []);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("once per installation, the sessions Enclawed Code ran before are kept apart too; one still running (changed in the last 10 minutes) is left for its own end", () => {
  const dir = fs.mkdtempSync(path.join(process.env.TMPDIR ?? os.tmpdir(), "stash-past-"));
  try {
    const cfg = path.join(dir, "claude");
    const env = { ...process.env, ENCLAWED_STATE_DIR: path.join(dir, "state"), HOME: dir };
    const OLD = "11111111-1111-4222-8333-444455556666";
    const LIVE = "22222222-1111-4222-8333-444455556666";
    const PLAIN = "33333333-1111-4222-8333-444455556666"; // a plain claude session: not in the audit log
    for (const id of [OLD, LIVE, PLAIN]) {
      fs.mkdirSync(path.join(cfg, "projects", "-p"), { recursive: true });
      fs.writeFileSync(path.join(cfg, "projects", "-p", `${id}.jsonl`), "t");
    }
    const old = (Date.now() - 3600_000) / 1000;
    fs.utimesSync(path.join(cfg, "projects", "-p", `${OLD}.jsonl`), old, old);
    const auditFile = path.join(dir, "audit.jsonl");
    fs.writeFileSync(auditFile, [OLD, LIVE].map((id) => JSON.stringify({ type: "claude-code.tool.pre", payload: { sessionId: id, cwd: "/p", projectDir: "/p" } })).join("\n") + "\n");
    assert.deepEqual(stashPastSessions({ configDir: cfg, auditFile, env }), [OLD]);
    assert.deepEqual(sessionFilesOf(cfg, OLD), []);
    assert.equal(sessionFilesOf(cfg, LIVE).length, 1, "a running one is left for its own end");
    assert.equal(sessionFilesOf(cfg, PLAIN).length, 1, "a plain claude session is not Enclawed Code's to move");
    assert.deepEqual(stashPastSessions({ configDir: cfg, auditFile, env }), [], "once");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// ---- with the real Claude Code binary

const REAL = process.env.ECWCODE_REAL_CLAUDE ?? path.join(process.env.ECWCODE_REAL_HOME ?? os.homedir(), ".local", "bin", "claude");
const haveReal = (() => {
  try {
    fs.accessSync(fs.realpathSync(REAL), fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
})();
const reviewed = await reviewedRealClaude();
const skip = (!haveReal && "no real claude") || (!reviewed.path && reviewed.why) || (process.platform !== "linux" && "Linux only") || false;
const FAKE_API = path.join(ROOT, "test", "fixtures", "fake-anthropic.mjs");
const KEY = "sk-ant-api03-fake-key-for-tests-only-000000000000";
let sb;
before(() => {
  if (skip) {
    return;
  }
  sb = sandbox();
  fs.writeFileSync(
    path.join(sb.home, ".claude.json"),
    JSON.stringify({ hasCompletedOnboarding: true, theme: "dark", numStartups: 5, customApiKeyResponses: { approved: [KEY.slice(-20)], rejected: [] }, projects: { [sb.project]: { hasTrustDialogAccepted: true, hasCompletedProjectOnboarding: true } } }),
  );
  fs.mkdirSync(path.join(sb.home, ".claude"), { recursive: true });
  spawnSync("git", ["init", "-q"], { cwd: sb.project });
});
after(() => sb?.cleanup());

async function fakeApi(steps) {
  const dir = fs.mkdtempSync(path.join(sb.dir, "api-"));
  const script = path.join(dir, "script.json");
  const portFile = path.join(dir, "port");
  fs.writeFileSync(script, JSON.stringify(steps));
  const child = spawn(process.execPath, [FAKE_API, script, portFile], { stdio: "ignore" });
  for (let i = 0; i < 100 && !fs.existsSync(portFile); i++) {
    await new Promise((r) => setTimeout(r, 50));
  }
  const port = fs.readFileSync(portFile, "utf8").trim();
  return { env: { ANTHROPIC_BASE_URL: `http://127.0.0.1:${port}`, ANTHROPIC_API_KEY: KEY, DISABLE_AUTOUPDATER: "1", CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: "1", DISABLE_TELEMETRY: "1" }, stop: () => child.kill() };
}

test("with the real Claude Code: after an Enclawed Code session, plain `claude --resume <id>` and `claude -c` do not continue it; `ecwcode --resume <id>` does", { skip, timeout: 300_000 }, async () => {
  const api = await fakeApi([{ text: "first answer" }, { text: "second answer" }, { text: "third answer" }, { text: "fourth answer" }]);
  try {
    issueTestTicket(sb);
    const env = { ...sb.env, ...fakeFido2Env(sb), ECWCODE_CLAUDE_PATH: reviewed.path, ...api.env };
    const r1 = spawnSync(process.execPath, launcherArgv(sb, ["-p", "hello", "--model", "sonnet"]), { env, cwd: sb.project, encoding: "utf8", timeout: 180_000 });
    assert.equal(r1.status, 0, `${r1.stdout}\n${r1.stderr}`);
    const kept = auditRecords(sb).filter((x) => x.type === "claude-code.session.kept-apart");
    assert.equal(kept.length, 1, JSON.stringify(auditRecords(sb).map((x) => x.type)));
    const id = kept[0].payload.ids[0];
    const cfg = path.join(sb.home, ".claude");
    assert.deepEqual(sessionFilesOf(cfg, id), [], "no file of the session is left in Claude Code's directory");
    // Plain Claude Code, the person's way around Enclawed: the session is not there to continue.
    const plainEnv = { ...sb.env, ...api.env };
    for (const args of [["-p", "--resume", id, "go on"], ["-p", "-c", "go on"]]) {
      const p = spawnSync(reviewed.path, [...args, "--model", "sonnet"], { env: plainEnv, cwd: sb.project, encoding: "utf8", timeout: 120_000 });
      const out = `${p.stdout}\n${p.stderr}`;
      // `--resume <id>`: not found. `-c`: at most a conversation of its own (an earlier plain one),
      // never the Enclawed session: no transcript Claude Code can see holds that session's words.
      if (args.includes("--resume")) {
        assert.ok(p.status !== 0 || /no conversation found|not found/i.test(out), `plain claude --resume found it: ${out}`);
      }
      const seen = spawnSync("grep", ["-rl", "-e", "first answer", "-e", "hello", path.join(cfg, "projects")], { encoding: "utf8" }).stdout.trim();
      assert.equal(seen, "", `the Enclawed session's words are visible to plain claude after ${args.join(" ")}: ${seen}`);
    }
    // Under Enclawed Code it resumes, and is kept apart again afterwards.
    issueTestTicket(sb); // a launch takes one unlock ticket
    const r2 = spawnSync(process.execPath, launcherArgv(sb, ["-p", "--resume", id, "go on", "--model", "sonnet"]), { env: { ...env, ...fakeFido2Env(sb) }, cwd: sb.project, encoding: "utf8", timeout: 180_000 });
    assert.equal(r2.status, 0, `${r2.stdout}\n${r2.stderr}`);
    assert.ok(auditRecords(sb).some((x) => x.type === "claude-code.session.restored" && x.payload.ids.includes(id)));
    assert.deepEqual(sessionFilesOf(cfg, id), []);
  } finally {
    api.stop();
  }
});
