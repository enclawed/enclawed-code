import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// Owner session 2026-11-28 (OpenMC GPU port, parallel forks): a fork's Edit of
// src/simulation.cpp was applied by Claude Code, and before the Edit's
// PostToolUse noted it, a concurrent fork's Bash ended and its scan saw the
// new bytes: a "rescan" change outside the agent that never cleared, so every
// later Edit, sed and grep of that file was denied
// (file-changed-outside-agent-exec, 13 times). The write tools are now
// bracketed from PreToolUse to PostToolUse / PostToolUseFailure with their
// target as the whole write scope (src/file-integrity.mjs fileIntegrityWritePre),
// so a concurrent scan leaves the bytes to the running Edit. Real outside
// changes keep today's policy: recorded and contained until accepted.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { after, before, test } from "node:test";
import { loadFramework } from "../src/framework.mjs";
import { fileIntegrityWritePre, ledgerFileFor, openFileIntegrity, sweepWriteBrackets } from "../src/file-integrity.mjs";
import { createHookContext, disposeHookContext, runHook } from "../src/hook.mjs";
import { pre, sandbox, standInClaude } from "./helpers.mjs";

let sb;
let fw;
let claudePid;
before(async () => {
  sb = sandbox();
  claudePid = standInClaude(sb);
  ({ fw } = await loadFramework());
});
after(() => sb.cleanup());

const clean = async () => ({ allowed: true });
let n = 0;

async function setup(text = "int a = 1;\nint b = 2;\n", extra = {}) {
  n++;
  const dir = path.join(sb.dir, `race${n}`);
  fs.mkdirSync(path.join(dir, "src"), { recursive: true });
  const file = path.join(dir, "src", "simulation.cpp");
  fs.writeFileSync(file, text);
  for (const [rel, t] of Object.entries(extra)) {
    fs.writeFileSync(path.join(dir, rel), t);
  }
  const env = { ...sb.env, ENCLAWED_STATE_DIR: path.join(sb.dir, `state${n}`) };
  const ledger = await openFileIntegrity({ env, projectDir: dir });
  ledger.compareAtLaunch(ledger.snapshot());
  return { dir, file, env, ledger };
}

async function hook(s, input) {
  const ctx = await createHookContext({ env: s.env, input, overrides: { fw, hardware: clean, auditPath: sb.auditFile, fileIntegrity: s.ledger } });
  ctx.claudePid = claudePid;
  try {
    return await runHook(input, ctx);
  } finally {
    await disposeHookContext(ctx);
  }
}

const base = (s) => ({ cwd: s.dir, permission_mode: "default", session_id: "sess-race", transcript_path: path.join(sb.dir, "t.jsonl") });
const decision = (r) => r.stdout?.hookSpecificOutput?.permissionDecision ?? null;

/** Two forks: an Edit allowed, a concurrent Bash read allowed; Claude Code applies the Edit; the Bash ends first; then the Edit's post. */
async function race(s, edit, applied, { failed = false } = {}) {
  const b = base(s);
  const e = pre(sb, "Edit", { file_path: s.file, ...edit }, b);
  assert.equal(decision(await hook(s, e)), "allow");
  const g = pre(sb, "Bash", { command: "grep -n int src/simulation.cpp" }, b);
  assert.equal(decision(await hook(s, g)), "allow");
  fs.writeFileSync(s.file, applied); // Claude Code applies the Edit
  await hook(s, { ...b, hook_event_name: "PostToolUse", tool_name: "Bash", tool_input: g.tool_input, tool_use_id: g.tool_use_id, tool_response: { stdout: "1:int a\n", stderr: "", interrupted: false } });
  await hook(s, failed ? { ...b, hook_event_name: "PostToolUseFailure", tool_name: "Edit", tool_input: e.tool_input, tool_use_id: e.tool_use_id, error: "x" } : { ...b, hook_event_name: "PostToolUse", tool_name: "Edit", tool_input: e.tool_input, tool_use_id: e.tool_use_id, tool_response: { filePath: s.file, success: true } });
  return b;
}

async function laterCallsAllowed(s, b) {
  const st = s.ledger.check(["src/simulation.cpp"])[0];
  assert.equal(st.state, "clean", JSON.stringify(st));
  const e2 = pre(sb, "Edit", { file_path: s.file, old_string: "int b", new_string: "int c" }, b);
  const r = await hook(s, e2);
  assert.equal(decision(r), "allow", JSON.stringify(r.stdout));
  const sed = pre(sb, "Bash", { command: "sed -n 1,2p src/simulation.cpp" }, b);
  assert.equal(decision(await hook(s, sed)), "allow");
}

test("an Edit applied while a parallel fork's Bash ends is the agent's: later Edit and sed of the file are allowed", async () => {
  const s = await setup();
  const b = await race(s, { old_string: "int a = 1;", new_string: "int a = 10;" }, "int a = 10;\nint b = 2;\n");
  await laterCallsAllowed(s, b);
});

test("Claude Code's own text transformation (curly quotes, CRLF): the bracket alone keeps it the agent's", async () => {
  const s = await setup("const char* m = “hi”;\r\nint b = 2;\r\n");
  // The model wrote straight quotes and LF; Claude Code matched and wrote the file's own forms.
  const b = await race(s, { old_string: 'const char* m = "hi";\n', new_string: 'const char* m = "hello";\n' }, "const char* m = “hello”;\r\nint b = 2;\r\n");
  await laterCallsAllowed(s, b);
});

test("a failed Edit's bracket is dropped at PostToolUseFailure", async () => {
  const s = await setup();
  await race(s, { old_string: "int a = 1;", new_string: "int a = 10;" }, "int a = 10;\nint b = 2;\n", { failed: true });
  assert.deepEqual(fs.readdirSync(`${ledgerFileFor(s.env, s.dir)}.writes`), []);
  assert.deepEqual(Object.keys(s.ledger.state().actions ?? {}), []);
});

test("an outside change to another file while an Edit runs is not credited to the Edit", async () => {
  const s = await setup();
  const b = base(s);
  const e = pre(sb, "Edit", { file_path: s.file, old_string: "int a = 1;", new_string: "int a = 10;" }, b);
  assert.equal(decision(await hook(s, e)), "allow");
  fs.writeFileSync(path.join(s.dir, "src", "evil.cpp"), "int evil;\n"); // another process
  fs.writeFileSync(s.file, "int a = 10;\nint b = 2;\n");
  await hook(s, { ...b, hook_event_name: "PostToolUse", tool_name: "Edit", tool_input: e.tool_input, tool_use_id: e.tool_use_id, tool_response: { filePath: s.file, success: true } });
  s.ledger.rescan();
  assert.equal(s.ledger.check(["src/evil.cpp"])[0].state, "changed");
  assert.equal(s.ledger.check(["src/simulation.cpp"])[0].state, "clean");
});

test("a bracket whose PostToolUse never came is dropped by a later hook, crediting nothing", async () => {
  const s = await setup();
  const input = { ...base(s), tool_name: "Edit", tool_use_id: "toolu_lost", tool_input: { file_path: s.file, old_string: "int a", new_string: "int z" } };
  const t0 = Date.now();
  assert.equal(fileIntegrityWritePre({ ledger: s.ledger, input, answer: "allow", now: t0 }), true);
  assert.equal(sweepWriteBrackets(s.ledger, t0 + 1000), 0, "still running");
  fs.writeFileSync(s.file, "int z = 1;\nint b = 2;\n");
  assert.equal(sweepWriteBrackets(s.ledger, t0 + 10 * 60 * 1000), 1);
  s.ledger.rescan();
  assert.equal(s.ledger.check(["src/simulation.cpp"])[0].state, "changed", "never credited to the lost call");
  assert.equal(fileIntegrityWritePre({ ledger: s.ledger, input: { ...input, tool_use_id: "toolu_denied" }, answer: "deny" }), false);
});

test("PostToolUse names the decided write's expected result to noteGatedWrite when the kit computes it (gatedWriteResult)", async () => {
  const { createHash } = await import("node:crypto");
  const { fileIntegrityPost } = await import("../src/file-integrity.mjs");
  const { kit: k } = await import("../src/kit.mjs");
  const s = await setup("int a = 1;\n");
  // The engine's gatedWriteResult (enclawed 2.0.7), as a stand-in where the framework in use predates it.
  const gatedWriteResult = (before, ti) => (typeof ti.content === "string" ? ti.content : before === null || !before.includes(ti.old_string) ? null : before.replace(ti.old_string, () => ti.new_string));
  const kit = new Proxy(k, { get: (t, p) => (p === "gatedWriteResult" ? (k.gatedWriteResult ?? gatedWriteResult) : Reflect.get(t, p, t)) });
  const calls = [];
  const orig = s.ledger.noteGatedWrite;
  s.ledger.noteGatedWrite = (...a) => (calls.push(a), orig.apply(s.ledger, a));
  const input = { ...base(s), hook_event_name: "PostToolUse", tool_name: "Edit", tool_use_id: "toolu_exp", tool_input: { file_path: s.file, old_string: "a = 1", new_string: "a = 2" } };
  assert.equal(fileIntegrityWritePre({ ledger: s.ledger, input, answer: "allow" }), true);
  fs.writeFileSync(s.file, "int a = 2;\n"); // Claude Code applies it
  await fileIntegrityPost({ ledger: s.ledger, input, kind: "write", held: true, deps: { kit } });
  assert.equal(calls.at(-1)[4], createHash("sha256").update("int a = 2;\n").digest("hex"));
  // A failed write names no expected result.
  const fin = { ...input, hook_event_name: "PostToolUseFailure", tool_use_id: "toolu_exp2" };
  assert.equal(fileIntegrityWritePre({ ledger: s.ledger, input: fin, answer: "allow" }), true);
  await fileIntegrityPost({ ledger: s.ledger, input: fin, kind: "write", deps: { kit } });
  assert.equal(calls.at(-1)[4], null);
});

test("item 5: an Edit of CMakeLists.txt raced by a parallel fork asks nothing; it is kept in history and flagged as a build file (ecwctl files)", async () => {
  const { filesCommand } = await import("../src/file-integrity.mjs");
  const s = await setup(undefined, { "CMakeLists.txt": "option(OPENMC_USE_OPENMP \"OpenMP\" ON)\nadd_executable(openmc src/simulation.cpp)\n" });
  const cm = path.join(s.dir, "CMakeLists.txt");
  const b = base(s);
  const raced = async (oldS, newS) => {
    const e = pre(sb, "Edit", { file_path: cm, old_string: oldS, new_string: newS }, b);
    const r = await hook(s, e);
    assert.equal(decision(r), "allow", JSON.stringify(r.stdout));
    const g = pre(sb, "Bash", { command: "grep -n option CMakeLists.txt" }, b);
    assert.equal(decision(await hook(s, g)), "allow");
    fs.writeFileSync(cm, fs.readFileSync(cm, "utf8").replace(oldS, newS)); // Claude Code applies the Edit
    await hook(s, { ...b, hook_event_name: "PostToolUse", tool_name: "Bash", tool_input: g.tool_input, tool_use_id: g.tool_use_id, tool_response: { stdout: "", stderr: "", interrupted: false } });
    await hook(s, { ...b, hook_event_name: "PostToolUse", tool_name: "Edit", tool_input: e.tool_input, tool_use_id: e.tool_use_id, tool_response: { filePath: cm, success: true } });
    return r;
  };
  await raced("OpenMP\" ON", "OpenMP\" OFF");
  // The second Edit (the session's ask, history:snapshot + file-changed-outside-agent) is allowed now.
  await raced("add_executable(openmc", "add_executable(openmc_gpu");
  const edits = fs.readFileSync(sb.auditFile, "utf8").trim().split("\n").map((l) => JSON.parse(l)).filter((x) => x.type === "claude-code.tool.pre" && x.payload.tool === "Edit" && x.payload.targets?.[0]?.path === cm);
  const rec = edits.at(-1);
  assert.ok(rec.payload.codes.includes("history:snapshot"), JSON.stringify(rec.payload.codes));
  assert.equal(rec.payload.targets?.[0]?.basis, "snapshot", "kept in history first");
  const out = { text: "", write(t) { this.text += t; } };
  assert.equal(await filesCommand(["list", "--json"], { out, err: { write() {} }, env: s.env, cwd: s.dir }), 0);
  const listed = JSON.parse(out.text);
  assert.ok(listed.some((x) => x.kind === "agent-build-file" && x.path === "CMakeLists.txt"), out.text);
  assert.ok(!listed.some((x) => x.kind !== "touched" && x.kind !== "agent-build-file"), out.text);
});

test("with enclawed's expectedSha256: a scan's flag of exactly the decided result clears at PostToolUse; another content stays flagged", { skip: typeof (await import("../src/kit.mjs")).kit.gatedWriteResult !== "function" && "the framework in use predates gatedWriteResult" }, async () => {
  const { fileIntegrityPost } = await import("../src/file-integrity.mjs");
  for (const [applied, state] of [
    ["int a = 10;\nint b = 2;\n", "clean"], // exactly what the Edit was decided to produce
    ["int a = 10;\nint b = 666;\n", "changed"], // something else got in: outside the agent
  ]) {
    const s = await setup();
    const input = { ...base(s), hook_event_name: "PostToolUse", tool_name: "Edit", tool_use_id: `toolu_x${state}`, tool_input: { file_path: s.file, old_string: "int a = 1;", new_string: "int a = 10;" } };
    assert.equal(fileIntegrityWritePre({ ledger: s.ledger, input, answer: "allow" }), true);
    // A scan raised the flag without the bracket (a framework or hook without it): the race as in the session.
    s.ledger.dropAuditedAction(input.tool_use_id);
    fs.writeFileSync(s.file, applied);
    s.ledger.rescan();
    assert.equal(s.ledger.check(["src/simulation.cpp"])[0].state, "changed");
    await fileIntegrityPost({ ledger: s.ledger, input, kind: "write", held: true });
    assert.equal(s.ledger.check(["src/simulation.cpp"])[0].state, state, applied);
  }
});
