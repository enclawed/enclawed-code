import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// Shell calls that leave processes running after their PostToolUse
// (src/background-actions.mjs): a background `sed -i` or build writes during
// and after its PostToolUse, and those writes are the agent's (its checked
// action stays open until its processes are gone); a write by a process
// outside the session's tree stays a change outside the agent.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, before, test } from "node:test";
import { backgroundActions } from "../src/background-actions.mjs";
import { fileIntegrityPost, fileIntegrityPre, openFileIntegrity } from "../src/file-integrity.mjs";
import { kit } from "../src/kit.mjs";

const skip = process.platform !== "linux" && "Linux /proc";
let tmp;
before(() => {
  tmp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "ecw-bg-")));
});
after(() => fs.rmSync(tmp, { recursive: true, force: true }));

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const until = async (fn, ms = 15000) => {
  const end = performance.now() + ms;
  while (!fn() && performance.now() < end) {
    await sleep(50);
  }
  return fn();
};

/** A stand-in for claude: a long-lived process that starts, on a line on stdin, `sh -c LINE &` (a background tool command). */
function fakeClaude() {
  const c = spawn("/bin/sh", ["-c", 'while read -r line; do sh -c "$line" & done'], { stdio: ["pipe", "ignore", "inherit"] });
  return { pid: c.pid, run: (line) => c.stdin.write(`${line}\n`), kill: () => c.kill("SIGKILL") };
}

async function setup(name) {
  const dir = path.join(tmp, name);
  fs.mkdirSync(path.join(dir, "src"), { recursive: true });
  fs.writeFileSync(path.join(dir, "src", "a.cpp"), "int a = 1;\n");
  fs.writeFileSync(path.join(dir, "src", "b.cpp"), "int b = 1;\n");
  const env = { HOME: path.join(tmp, `${name}-home`), ENCLAWED_STATE_DIR: path.join(tmp, `${name}-state`) };
  const ledger = await openFileIntegrity({ env, projectDir: dir });
  ledger.compareAtLaunch(ledger.snapshot(ledger.state().files));
  return { dir, ledger };
}

/** One shell call through the hook's mapping (pre: begin the action; post: end it unless held). */
async function shellCall({ ledger, claude, tracker, id, command, scope, started = () => true }) {
  ledger.beginAuditedAction(id, scope);
  tracker.pre(id);
  claude.run(command);
  // Claude Code's PostToolUse comes back once the background command has started (and while it still runs).
  await until(() => started());
  await sleep(100);
  const held = tracker.post(id);
  await fileIntegrityPost({ ledger, input: { tool_use_id: id, tool_name: "Bash", tool_input: { command }, hook_event_name: "PostToolUse", cwd: ledger.root }, kind: "shell", held });
  return held;
}

test("a background build writing during and after its PostToolUse: the writes are the agent's, the action ends when its processes are gone", { skip, timeout: 60_000 }, async () => {
  const { dir, ledger } = await setup("build");
  const claude = fakeClaude();
  const ended = [];
  const tracker = backgroundActions({ root: () => claude.pid, endAction: (id) => (ended.push(id), ledger.endAuditedAction(id)), pollMs: 100, own: () => false });
  try {
    const out = path.join(dir, "build");
    const cmd = `mkdir -p ${out}; echo one > ${out}/a.o; sleep 1.2; echo two > ${out}/b.o; echo 'int b = 2;' > ${path.join(dir, "src", "b.cpp")}`;
    const held = await shellCall({ ledger, claude, tracker, id: "toolu_build", command: cmd, scope: null, started: () => fs.existsSync(path.join(out, "a.o")) });
    assert.equal(held, true, "held open past its PostToolUse");
    assert.deepEqual(ended, []);
    assert.ok(await until(() => ended.includes("toolu_build")), "ended once its processes exited");
    const st = ledger.state();
    for (const rel of ["build/a.o", "build/b.o", "src/b.cpp"]) {
      assert.equal(st.changed[rel], undefined, `${rel} is the agent's`);
      assert.ok(st.files[rel], `${rel} is in the record`);
    }
  } finally {
    claude.kill();
  }
});

test("a background sed -i: its target is the agent's; a file changed meanwhile by a process outside the session is a change outside the agent", { skip, timeout: 60_000 }, async () => {
  const { dir, ledger } = await setup("sed");
  const claude = fakeClaude();
  const ended = [];
  const tracker = backgroundActions({ root: () => claude.pid, endAction: (id) => (ended.push(id), ledger.endAuditedAction(id)), pollMs: 100, own: () => false });
  try {
    const target = path.join(dir, "src", "a.cpp");
    const held = await shellCall({ ledger, claude, tracker, id: "toolu_sed", command: `touch ${dir}/.started; sleep 1; sed -i 's/1/2/' ${target}`, scope: { writes: [target], reads: [target] }, started: () => fs.existsSync(path.join(dir, ".started")) });
    assert.equal(held, true);
    // Meanwhile a process that is not below claude writes another file of the project.
    await new Promise((r) => spawn("/bin/sh", ["-c", `echo 'int b = 9;' > ${path.join(dir, "src", "b.cpp")}`]).on("exit", r));
    assert.ok(await until(() => ended.includes("toolu_sed")));
    assert.equal(fs.readFileSync(target, "utf8"), "int a = 2;\n");
    // Checked as a use checks it (enclawed 2.0.3 records an outside change at its use, not when the action ends).
    assert.equal(ledger.check(["src/a.cpp"])[0].state, "clean", "the sed target is the agent's");
    assert.equal(ledger.check(["src/b.cpp"])[0].state, "changed", "the unrelated process's write is a change outside the agent");
  } finally {
    claude.kill();
  }
});

test("a call whose processes are all gone at its PostToolUse is not held; Enclawed Code's own processes are never followed; session end ends every held action", { skip, timeout: 30_000 }, async () => {
  const { ledger } = await setup("quick");
  const claude = fakeClaude();
  const ended = [];
  try {
    const t = backgroundActions({ root: () => claude.pid, endAction: (id, why) => ended.push([id, why.reason]), pollMs: 100, own: () => false });
    t.pre("q");
    claude.run("true");
    await sleep(300);
    assert.equal(t.post("q"), false);
    const own = backgroundActions({ root: () => claude.pid, endAction: (id, why) => ended.push([id, why.reason]), pollMs: 100, own: () => true });
    own.pre("h");
    claude.run("sleep 5");
    await sleep(300);
    assert.equal(own.post("h"), false, "a process taken for Enclawed Code's own is not followed");
    const t2 = backgroundActions({ root: () => claude.pid, endAction: (id, why) => ended.push([id, why.reason]), pollMs: 100, own: () => false });
    t2.pre("long");
    claude.run("sleep 3");
    await sleep(300);
    assert.equal(t2.post("long"), true);
    t2.endAll();
    assert.deepEqual(ended, [["long", "session-end"]]);
    assert.equal(kit.bracketsAuditedAction("shell"), true);
    void ledger;
    void fileIntegrityPre;
  } finally {
    claude.kill();
  }
});

test("a run_in_background Python job (the owner's hours-long scripts): held past its PostToolUse while its tree runs; stopped as KillShell stops it, the action ends (reason exited) and its end walk records its outputs and __pycache__ bytecode as the agent's", { skip, timeout: 60_000 }, async () => {
  const { dir, ledger } = await setup("pyjob");
  const claude = fakeClaude();
  const ended = [];
  const tracker = backgroundActions({ root: () => claude.pid, endAction: (id, why) => (ended.push([id, why.reason]), ledger.endAuditedAction(id)), pollMs: 100, own: () => false });
  try {
    fs.writeFileSync(path.join(dir, "src", "model.py"), "def step(i):\n    return i * 2\n");
    // Claude Code's background shell runs the line; the job imports a project module (bytecode in
    // src/__pycache__) and writes its output for as long as it runs.
    fs.writeFileSync(path.join(dir, "job.py"), "import sys, time\nsys.path.insert(0, 'src')\nimport model\nopen('started', 'w').write('1')\nwhile True:\n    open('out.txt', 'a').write(str(model.step(1)) + chr(10))\n    time.sleep(0.2)\n");
    const job = `cd ${dir} && python3 job.py`;
    const held = await shellCall({ ledger, claude, tracker, id: "toolu_pyjob", command: job, scope: null, started: () => fs.existsSync(path.join(dir, "started")) });
    assert.equal(held, true, "held open past its PostToolUse");
    await sleep(800);
    assert.deepEqual(ended, [], "still held while the job runs");
    // KillShell: the background shell and everything below it are stopped.
    const { procTable } = await import("../src/containment.mjs");
    const t = procTable();
    const below = (pid) => t.filter((p) => p.ppid === pid).flatMap((p) => [p.pid, ...below(p.pid)]);
    for (const pid of below(claude.pid)) {
      try {
        process.kill(pid, "SIGTERM");
      } catch {
        /* gone */
      }
    }
    assert.ok(await until(() => ended.some(([id]) => id === "toolu_pyjob")), "ended once its tree exited");
    assert.deepEqual(ended, [["toolu_pyjob", "exited"]]);
    const st = ledger.state();
    const pyc = Object.keys(st.files).filter((r) => r.startsWith("src/__pycache__/model.") && r.endsWith(".pyc"));
    assert.equal(pyc.length, 1, JSON.stringify(Object.keys(st.files)));
    for (const rel of ["out.txt", "started", pyc[0]]) {
      assert.equal(st.changed[rel], undefined, `${rel} is the agent's`);
      assert.ok(st.files[rel], `${rel} is in the record`);
    }
  } finally {
    claude.kill();
  }
});

test("a run_in_background Python job with the engine's scope (writes named, bytecode: true): the __pycache__ bytecode it writes over its whole life is its own; without bytecode in the scope the same bytecode is a change outside the agent", { skip, timeout: 90_000 }, async () => {
  for (const bytecode of [true, false]) {
    const { dir, ledger } = await setup(`pyscope-${bytecode}`);
    const claude = fakeClaude();
    const ended = [];
    const tracker = backgroundActions({ root: () => claude.pid, endAction: (id, why) => (ended.push([id, why.reason]), ledger.endAuditedAction(id)), pollMs: 100, own: () => false });
    try {
      fs.writeFileSync(path.join(dir, "src", "model.py"), "def step(i):\n    return i * 2\n");
      fs.writeFileSync(path.join(dir, "job.py"), "import sys, time\nsys.path.insert(0, 'src')\nopen('started', 'w').write('1')\ntime.sleep(0.6)\nimport model\nfor _ in range(4):\n    open('out.txt', 'a').write(str(model.step(1)) + chr(10))\n    time.sleep(0.2)\n");
      // Recorded before the call: the script and the module are the project's, not the job's writes.
      ledger.compareAtLaunch(ledger.snapshot(ledger.state().files));
      const out = [path.join(dir, "out.txt"), path.join(dir, "started")];
      // The bytecode is written after the PostToolUse (the import waits), while the action is held.
      const held = await shellCall({ ledger, claude, tracker, id: "toolu_py", command: `cd ${dir} && python3 job.py`, scope: { writes: out, reads: "any", ...(bytecode ? { bytecode: true } : {}) }, started: () => fs.existsSync(path.join(dir, "started")) });
      assert.equal(held, true);
      assert.ok(await until(() => ended.some(([id]) => id === "toolu_py")), "ended when the job exited");
      const pyc = fs.readdirSync(path.join(dir, "src", "__pycache__")).filter((n) => n.startsWith("model.") && n.endsWith(".pyc")).map((n) => `src/__pycache__/${n}`);
      assert.equal(pyc.length, 1);
      const state = ledger.check(pyc)[0].state;
      assert.equal(state, bytecode ? "clean" : "changed", `bytecode ${bytecode}: ${state}`);
      assert.equal(ledger.check(["out.txt"])[0].state, "clean", "its named write is its own");
    } finally {
      claude.kill();
    }
  }
});

test("held: the engine's own end of the checked action (its postAction) is a no-op on the held record, so the action stays open for the launcher", async () => {
  const { heldLedger } = await import("../src/hook.mjs");
  const { ledger } = await setup("held");
  ledger.beginAuditedAction("toolu_held", null);
  const h = heldLedger(ledger);
  assert.deepEqual(h.endAuditedAction("toolu_held"), { ended: false, outside: [], outsideReads: [] });
  assert.ok(Object.hasOwn(ledger.state().actions, "toolu_held"), "still open");
  assert.equal(typeof h.noteGatedWrite, "function", "every other method is the record's");
  assert.equal(ledger.endAuditedAction("toolu_held").ended, true, "the launcher's end closes it");
});
