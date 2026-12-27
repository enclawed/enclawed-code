import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// The history is full and the person's policy says to ask (enclawed.policy.history.whenFull "ask",
// the engine's fs:history-full): one question offers erase, extend, or no copy (history-full.mjs).
// The launcher keeps the answer in the session's directory; each hook applies it: erase and extend
// become the session's history.whenFull (the asked write is decided again and keeps its copy); "no
// copy" lets a write whose only reason is the full history run without asking until the history has
// room again.
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { after, before, test } from "node:test";
import { createApprover, promptText } from "../src/approval.mjs";
import { loadFramework } from "../src/framework.mjs";
import { HISTORY_FULL_FILE, historyFullOf, limitsWithChoice, readHistoryChoice, writeHistoryChoice } from "../src/history-full.mjs";
import { keepCopyWithChoice } from "../src/hook.mjs";
import { historyDir, stateDir } from "../src/paths.mjs";
import { ROOT, hookSession, pre, runHook, sandbox } from "./helpers.mjs";

// The size of one encrypted copy of up to 248 bytes (enclawed history-seal sealedSize: header,
// tag and content padded to 256 bytes).
const ONE_COPY = 1153 + 256;

const haveScript = spawnSync("script", ["--version"]).status === 0;
let sb;
let fw;
before(async () => {
  sb = sandbox();
  ({ fw } = await loadFramework());
});
after(() => sb.cleanup());

test("the answer, kept in the session's directory: erase and extend become its whenFull; anything else is no answer", () => {
  const dir = fs.mkdtempSync(path.join(sb.dir, "s-"));
  assert.equal(readHistoryChoice(dir), null);
  for (const c of ["erase", "extend", "none"]) {
    writeHistoryChoice(dir, c);
    assert.equal(readHistoryChoice(dir), c);
  }
  assert.throws(() => writeHistoryChoice(dir, "grow"));
  fs.writeFileSync(path.join(dir, HISTORY_FULL_FILE), JSON.stringify({ choice: "grow" }));
  assert.equal(readHistoryChoice(dir), null);
  const limits = { maxTotalBytes: 1, whenFull: "ask" };
  assert.equal(limitsWithChoice(limits, "erase").whenFull, "erase");
  assert.equal(limitsWithChoice(limits, "extend").whenFull, "extend");
  assert.equal(limitsWithChoice(limits, "none"), limits);
  assert.deepEqual(historyFullOf(["fs:history-full"]), { only: true });
  assert.deepEqual(historyFullOf(["fs:history-full", "exec-config-path"]), { only: false });
  assert.equal(historyFullOf(["fs:over-retention-budget"]), null);
});

test("the prompt offers the three answers", () => {
  const t = promptText({ tool: "Edit", reason: "Enclawed: x", effect: { summary: "changes files with no copy kept: edits /p/a.cpp" }, expected: "a kqz", timeoutMs: 300000, color: false, historyFull: { only: true } }).replace(/\r\n {2,}/g, " ");
  assert.match(t, /history is full[^"]*"a kqz"/);
  assert.match(t, /erase the oldest history[^"]*"a kqz erase"/);
  assert.match(t, /grow as needed[^"]*80% used[^"]*"a kqz extend"/);
});

/** The approver at a pty: the answer typed, and the choices it kept. */
function atPrompt(answer, only = true) {
  const prog = path.join(sb.dir, `full-${Math.random().toString(36).slice(2)}.mjs`);
  fs.writeFileSync(
    prog,
    `import { createApprover } from ${JSON.stringify(path.join(ROOT, "src", "approval.mjs"))};
const kept = [];
const a = createApprover({ code: () => "kqz", timeoutMs: 8000, historyChoice: () => null, setHistoryChoice: async (x) => kept.push(x) });
const r = await a.ask({ id: "toolu_1", tool: "Edit", reason: "Enclawed: the history is full", effect: { summary: "changes files with no copy kept: edits /p/a.cpp", target: { kind: "path", name: "/p/a.cpp" } }, historyFull: { only: ${only} } });
console.log("RESULT" + JSON.stringify({ r, kept }));
process.exit(0);`,
  );
  return new Promise((resolve) => {
    const c = spawn("script", ["-qec", `${process.execPath} ${prog}`, "/dev/null"], { stdio: ["pipe", "pipe", "pipe"] });
    let out = "";
    c.stdout.on("data", (d) => (out += d));
    setTimeout(() => c.stdin.write(answer), 1200);
    c.on("exit", () => resolve(JSON.parse(out.split("RESULT")[1].trim().split("\n")[0])));
  });
}

test("at the prompt: the text alone is no copy; with erase or extend, that; d denies and keeps nothing", { skip: !haveScript && "no script(1)", timeout: 90_000 }, async () => {
  for (const [typed, choice] of [["a kqz", "none"], ["a kqz erase", "erase"], ["a kqz extend", "extend"]]) {
    const r = await atPrompt(`${typed}\r`);
    assert.deepEqual([typed, r.r.approved, r.r.historyChoice, r.kept], [typed, true, choice, [{ id: "toolu_1", choice }]]);
  }
  const d = await atPrompt("d\r");
  assert.deepEqual([d.r.approved, d.r.historyChoice, d.kept], [false, undefined, []]);
});

test("attack: a standing \"no copy\" answers only a write whose one reason is the full history; anything else is asked", async () => {
  const kept = [];
  const a = createApprover({ ttyPath: path.join(sb.dir, "no-tty"), code: () => "kqz", timeoutMs: 2000, historyChoice: () => "none", setHistoryChoice: async (x) => kept.push(x) });
  const only = await a.ask({ id: "t1", tool: "Edit", reason: "x", effect: { summary: "changes files with no copy kept: edits /p/a" }, historyFull: { only: true } });
  assert.equal(only.approved, true);
  const more = await a.ask({ id: "t2", tool: "Edit", reason: "x", effect: { summary: "changes settings that decide what runs: edits /p/.envrc" }, historyFull: { only: false } });
  assert.equal(more.approved, false, "another reason: the prompt is asked (no terminal here: not approved)");
  const none = await a.ask({ id: "t3", tool: "Bash", reason: "x", effect: { summary: "runs code Enclawed can't check" } });
  assert.equal(none.approved, false);
  // Without the launcher's keeper (no session to keep it in), the history's answers are never offered.
  const plain = createApprover({ ttyPath: path.join(sb.dir, "no-tty"), code: () => "kqz", timeoutMs: 2000, historyChoice: () => "none" });
  assert.equal((await plain.ask({ id: "t4", tool: "Edit", reason: "x", effect: { summary: "s" }, historyFull: { only: true } })).approved, false);
});

test("the hook applies the session's answer: with erase the full history makes room and the edit runs; \"no copy\" is forgotten once there is room", async () => {
  // Room for one small copy (copies are stored encrypted and padded: ONE_COPY each).
  sb.writePolicy({ history: { maxTotalBytes: ONE_COPY, whenFull: "ask" } });
  const s = hookSession(sb);
  const file = path.join(sb.project, "union_build.cpp");
  fs.writeFileSync(file, "x".repeat(50));
  // The history already holds 90 old bytes.
  // The sandbox's own history (never a default: a store with no dir is the person's real one).
  const hdir = historyDir(sb.env);
  assert.ok(path.isAbsolute(hdir) && hdir.startsWith(`${sb.dir}${path.sep}`), `history dir ${hdir} is outside the sandbox`);
  // With the sandbox's own history key (enclawed history-seal), never the test runner's state folder.
  const savedState = process.env.ENCLAWED_STATE_DIR;
  process.env.ENCLAWED_STATE_DIR = stateDir(sb.env);
  let store;
  let p;
  try {
    store = new fw.HistoryStore({ dir: hdir, limits: { ...fw.defaultEnclavedPolicy().history, maxTotalBytes: 1e9 } });
    p = await store.put(Buffer.alloc(90, 7));
    await store.record({ path: "/old", realPath: "/old", op: "write", hash: p.hash, size: 90, tool: "write", toolCallId: null, agentId: null });
  } finally {
    if (savedState === undefined) delete process.env.ENCLAWED_STATE_DIR;
    else process.env.ENCLAWED_STATE_DIR = savedState;
  }
  const old = new Date(Date.now() - 10 * 60 * 1000);
  fs.utimesSync(store.objectPath(p.hash), old, old);
  const edit = () => runHook(sb, pre(sb, "Edit", { file_path: file, old_string: "xx", new_string: "yy" }), {}, { session: s }).out?.hookSpecificOutput ?? {};
  const asked = edit();
  assert.equal(asked.permissionDecision, "ask", JSON.stringify(asked));
  writeHistoryChoice(s.dir, "erase");
  const run = edit();
  assert.equal(run.permissionDecision, "allow", JSON.stringify(run));
  // "none" while there is room: forgotten, so the next time it fills the person is asked again.
  writeHistoryChoice(s.dir, "none");
  fs.rmSync(hdir, { recursive: true, force: true });
  edit();
  assert.equal(readHistoryChoice(s.dir), null);
});

test("erase or extend keeps this write's copy without deciding the call again (the first decision is the one the launcher and the Enclaweder count)", async () => {
  const hdir = fs.mkdtempSync(path.join(sb.dir, "hist-"));
  const proj = fs.mkdtempSync(path.join(sb.dir, "proj-"));
  const file = path.join(proj, "transport.cu");
  fs.writeFileSync(file, "y".repeat(50));
  const policy = fw.defaultOpenPolicy();
  const full = { ...policy.history, maxTotalBytes: ONE_COPY, whenFull: "ask" };
  const store = new fw.HistoryStore({ dir: hdir, limits: full });
  const old = await store.put(Buffer.alloc(90, 7));
  await store.record({ path: "/old", realPath: "/old", op: "write", hash: old.hash, size: 90, tool: "write", toolCallId: null, agentId: null });
  const ago = new Date(Date.now() - 10 * 60 * 1000);
  fs.utimesSync(store.objectPath(old.hash), ago, ago);
  const ctx = { fw, policy: { ...policy, history: full }, historyStore: store };
  const scoped = { projectDir: proj };
  const event = { tool: "Edit", policyIds: ["edit"], writes: [{ path: file, op: "edit" }] };
  const out = await keepCopyWithChoice(ctx, scoped, { cwd: proj, tool_use_id: "toolu_x" }, event, "erase");
  assert.equal(out.reversible, true, JSON.stringify(out));
  const kept = await ctx.historyStore.list(file);
  assert.equal(kept.length, 1);
  assert.equal(ctx.historyChoice, "erase");
  // The hook decides a call once: no second preAction after the person's answer.
  const src = fs.readFileSync(path.join(ROOT, "src", "hook.mjs"), "utf8");
  assert.equal((src.match(/\.preAction\(event, prompt\)/g) ?? []).length, 1);
});
