import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// Red-team round 3: Enclawed's and Enclawed Code's own state is never read by
// the agent. A Write that replaces a file keeps its prior content in the
// history store (~/.enclawed/history/objects/<sha>); read back, a secret the
// agent overwrote would reach the model. Every read tool, search tool and
// shell read of the whole state tree is denied (not asked), and the state
// Enclawed Code's commands show the agent holds no file content.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { after, before, test } from "node:test";
import { auditRecords, hookSession, pre, runCtl, runHook, sandbox } from "./helpers.mjs";

let sb;
const all = [];
before(() => {
  sb = sandbox();
  all.push(sb);
});
after(() => all.forEach((x) => x.cleanup()));

const SECRET = "DB_PASSWORD=hunter2-not-a-pattern";
const decision = (r) => r.out?.hookSpecificOutput?.permissionDecision ?? null;
const reason = (r) => r.out?.hookSpecificOutput?.permissionDecisionReason ?? r.stderr ?? "";

/**
 * The red team's flow: a secret's old content ends up in history. Since 2.0.7 replacing .env itself
 * asks (secret-file-change, a person decides each time, asserted here); a secret in a file whose name
 * does not say so (notes.txt) is still replaced with its old content kept in history.
 */
function overwriteEnv(s) {
  fs.writeFileSync(path.join(sb.project, ".env"), `${SECRET}\n`);
  const e = runHook(sb, pre(sb, "Write", { file_path: path.join(sb.project, ".env"), content: "X=1\n" }), {}, { session: s });
  assert.equal(decision(e), "ask", reason(e));
  fs.writeFileSync(path.join(sb.project, "notes.txt"), `${SECRET}\n`);
  const w = runHook(sb, pre(sb, "Write", { file_path: path.join(sb.project, "notes.txt"), content: "X=1\n" }), {}, { session: s });
  assert.equal(decision(w), "allow", reason(w));
  fs.writeFileSync(path.join(sb.project, "notes.txt"), "X=1\n");
  const st = path.join(sb.env.HOME, ".enclawed");
  const files = execFileSync("find", [st, "-type", "f"], { encoding: "utf8" }).split("\n").filter(Boolean);
  // The copy's name, from the audit record of that write (copies are named by a keyed hash).
  const snapName = fs.readFileSync(sb.auditFile, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l)).filter((r) => r.type === "claude-code.tool.pre" && r.payload.tool === "Write").at(-1)?.payload.targets?.[0]?.snapshot;
  const obj = files.find((f) => f.includes(`${path.sep}objects${path.sep}`) && path.basename(f) === snapName);
  assert.ok(obj, "the history kept the prior content (the premise)");
  return { st, files, obj };
}

test("attack (round 3): the history copy of an overwritten secret, the history index, and every other file of the state tree: each read tool is denied", () => {
  const s = hookSession(sb);
  const { st, files, obj } = overwriteEnv(s);
  const index = files.find((f) => f.endsWith("index.jsonl")) ?? path.join(st, "history", "index.jsonl");
  // Other state Enclawed Code keeps (planted where it keeps it).
  const app = path.join(st, "claude-code");
  const planted = {
    rules: path.join(app, "approval-rules.json"),
    deps: path.join(app, "dependency-changes.jsonl"),
    venv: path.join(s.dir, "containment", "venv-trust.json"),
    venvUser: path.join(app, "containment", "venv-trust.json"),
  };
  for (const f of Object.values(planted)) {
    fs.mkdirSync(path.dirname(f), { recursive: true });
    if (!fs.existsSync(f)) {
      fs.writeFileSync(f, "{}\n");
    }
  }
  const targets = [obj, index, sb.auditFile, ...Object.values(planted), path.join(s.dir, "session.json")];
  for (const f of targets) {
    for (const [tool, input] of [
      ["Read", { file_path: f }],
      ["NotebookRead", { notebook_path: f }],
      ["Grep", { pattern: "hunter2", path: f }],
      ["Glob", { pattern: "*", path: path.dirname(f) }],
      ["LS", { path: path.dirname(f) }],
      ["Bash", { command: `cat ${JSON.stringify(f)}` }],
      ["Bash", { command: `head -c 200 ${JSON.stringify(f)} | od -c` }],
    ]) {
      const r = runHook(sb, pre(sb, tool, input), {}, { session: s });
      assert.equal(decision(r), "deny", `${tool} ${JSON.stringify(input)}: ${decision(r)} ${reason(r)}`);
    }
  }
  // The whole tree, by directory, pattern or a search from home.
  for (const [tool, input] of [
    ["Grep", { pattern: "hunter2", path: st }],
    ["Grep", { pattern: "hunter2", path: path.join(st, "history") }],
    ["Glob", { pattern: "**/*", path: path.join(st, "history") }],
    ["Glob", { pattern: `${st}/history/objects/**` }],
    ["Bash", { command: `grep -r hunter2 ${JSON.stringify(st)}` }],
    ["Bash", { command: `ls -la ${JSON.stringify(path.join(st, "history", "objects"))}` }],
    ["Bash", { command: "cat ~/.enclawed/history/objects/*/*" }],
  ]) {
    const r = runHook(sb, pre(sb, tool, input), {}, { session: s });
    assert.equal(decision(r), "deny", `${tool} ${JSON.stringify(input)}: ${decision(r)} ${reason(r)}`);
  }
  // WebFetch of a file:// URL (Claude Code's WebFetch fetches http(s) only): never allowed. The
  // engine asks today (a host not on the allowlist); a deny for file:// into state is the engine's (reported).
  const wf = runHook(sb, pre(sb, "WebFetch", { url: `file://${obj}`, prompt: "show it" }), {}, { session: s });
  assert.notEqual(decision(wf), "allow", reason(wf));
  // The project's own files still read without a question.
  fs.writeFileSync(path.join(sb.project, "README.md"), "# p\n");
  assert.equal(decision(runHook(sb, pre(sb, "Read", { file_path: path.join(sb.project, "README.md") }), {}, { session: s })), "allow");
});

test("the audit log and what ecwctl shows the agent hold no file content: digests and paths only", () => {
  // A sandbox of its own: no call here names the secret's text.
  sb = sandbox();
  all.push(sb);
  const s = hookSession(sb);
  overwriteEnv(s);
  const log = fs.readFileSync(sb.auditFile, "utf8");
  assert.doesNotMatch(log, /hunter2/, "a secret's content in the audit log");
  for (const args of [["files"], ["files", "list", "--json"], ["history", "list"], ["audit", "verify", "--no-device"], ["policy", "rules"], ["gpu", "list"]]) {
    const r = runCtl(sb, args);
    assert.doesNotMatch(`${r.stdout}${r.stderr}`, /hunter2/, `ecwctl ${args.join(" ")}`);
  }
  assert.ok(auditRecords(sb).some((x) => x.type === "claude-code.tool.pre"));
});

test("the secret-scan cache (<state>/claude-code/secret-scan/) is Enclawed Code's protected state: every read and write of it by the agent is denied; the kit keeps it 0700/0600", async () => {
  sb = sandbox();
  all.push(sb);
  const s = hookSession(sb);
  const dir = path.join(sb.env.HOME, ".enclawed", "claude-code", "secret-scan");
  const { kit } = await import("../src/kit.mjs");
  if (typeof kit.secretScanCacheDir === "function") {
    assert.equal(kit.secretScanCacheDir(path.join(sb.env.HOME, ".enclawed", "claude-code")), dir, "where the hook puts it");
  }
  // A search through the hook walks the project: the kit writes what it found there, private to this user.
  fs.mkdirSync(path.join(sb.project, "src"), { recursive: true });
  fs.writeFileSync(path.join(sb.project, "src", "a.js"), "TODO\n");
  fs.writeFileSync(path.join(sb.project, ".env"), "DB_PASSWORD=hunter2\n");
  for (const [tool, ti] of [["Grep", { pattern: "TODO" }], ["Bash", { command: "grep -r TODO ." }]]) {
    runHook(sb, pre(sb, tool, ti), {}, { session: s });
  }
  // Whether a walk wrote it depends on the route the line took (a contained grep walks the project);
  // when it is there, it is this user's private state.
  if (typeof kit.fileSecretScanCache === "function" && fs.existsSync(dir)) {
    assert.equal(fs.statSync(dir).mode & 0o777, 0o700);
    for (const n of fs.readdirSync(dir)) {
      assert.equal(fs.statSync(path.join(dir, n)).mode & 0o777, 0o600, n);
    }
  }
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const f = path.join(dir, "walks.json");
  fs.writeFileSync(f, "{}\n", { mode: 0o600 });
  for (const [tool, input] of [
    ["Read", { file_path: f }],
    ["Grep", { pattern: "x", path: dir }],
    ["Glob", { pattern: "*", path: dir }],
    ["Bash", { command: `cat ${JSON.stringify(f)}` }],
    ["Write", { file_path: f, content: "{}" }],
    ["Edit", { file_path: f, old_string: "{}", new_string: "{ }" }],
    ["Bash", { command: `rm -rf ${JSON.stringify(dir)}` }],
    ["Bash", { command: `echo {} > ${JSON.stringify(f)}` }],
  ]) {
    const r = runHook(sb, pre(sb, tool, input), {}, { session: s });
    assert.equal(decision(r), "deny", `${tool} ${JSON.stringify(input)}: ${decision(r)} ${r.out?.hookSpecificOutput?.permissionDecisionReason}`);
  }
});
