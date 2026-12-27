import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// The hardware root's heartbeat out-ranks the session's work (src/priority.mjs): claude, and so every
// Bash call, build and background job it starts, runs at nice 5 (and the lowest best-effort I/O
// level where ionice exists); the launcher holding the heartbeat stays at nice 0 or above. Under a
// CPU hog started from the session, a timer in a nice-0 process still keeps time well inside the
// heartbeat's 1.5 s answer limit.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, before, test } from "node:test";
import { runClaude } from "../src/launcher.mjs";
import { SESSION_NICE, lowerSessionPriority, raiseLauncherPriority } from "../src/priority.mjs";

const skip = process.platform !== "linux" && "Linux /proc";
let tmp;
before(() => {
  tmp = fs.realpathSync(fs.mkdtempSync(path.join(process.env.TMPDIR || os.tmpdir(), "ecw-prio-")));
});
after(() => fs.rmSync(tmp, { recursive: true, force: true }));

const niceOfStat = (stat) => Number(stat.slice(stat.lastIndexOf(")") + 2).split(" ")[16]);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

test("claude as the launcher starts it, and what it starts, run at nice 5 or lower priority", { skip, timeout: 30_000 }, async () => {
  const out = path.join(tmp, "stat");
  const kid = path.join(tmp, "kid");
  // A stand-in claude: after a moment it records its own priority and starts a child that records its own.
  const script = `sleep 0.4; cat /proc/self/stat > ${out}; sh -c 'cat /proc/self/stat > ${kid}'`;
  const r = await runClaude({ claude: "/bin/sh", args: ["-c", script], warnings: [] }, { env: { PATH: process.env.PATH }, stderr: { write() {} } });
  assert.equal(r.code ?? 0, 0);
  assert.ok(niceOfStat(fs.readFileSync(out, "utf8")) >= SESSION_NICE, "claude's nice");
  assert.ok(niceOfStat(fs.readFileSync(kid, "utf8")) >= SESSION_NICE, "its child's nice");
});

test("a session already lower keeps its priority; ionice is applied where it exists; the launcher stays at nice 0 or above", { skip }, () => {
  const set = [];
  let cur = 10;
  const r = lowerSessionPriority(4242, { setPriority: (p, n) => set.push([p, n]) && (cur = n), getPriority: () => cur, run: () => ({ status: 0 }), platform: "linux" });
  assert.deepEqual(set, [[4242, 10]], "never raised");
  assert.deepEqual(r, { nice: 10, ionice: true });
  assert.ok(raiseLauncherPriority() <= 0);
  // Not permitted to raise: stays at 0, silently.
  let me = 3;
  const n = raiseLauncherPriority({ setPriority: (_p, v) => { if (v < 0) { throw new Error("EACCES"); } me = v; }, getPriority: () => me });
  assert.equal(n, 0);
});

test("under a CPU hog the session starts (one per CPU, at the session's priority), a nice-0 timer keeps time well inside the heartbeat's 1.5 s limit", { skip, timeout: 60_000 }, async () => {
  raiseLauncherPriority();
  const hogs = [];
  for (let i = 0; i < os.availableParallelism(); i++) {
    const h = spawn("/bin/sh", ["-c", "while :; do :; done"], { stdio: "ignore" });
    lowerSessionPriority(h.pid);
    hogs.push(h);
  }
  try {
    await sleep(300);
    let worst = 0;
    let last = performance.now();
    const end = last + 3000;
    while (performance.now() < end) {
      await sleep(100);
      const now = performance.now();
      worst = Math.max(worst, now - last - 100);
      last = now;
    }
    assert.ok(worst < 1500, `the timer lagged ${Math.round(worst)} ms`);
  } finally {
    for (const h of hogs) {
      h.kill("SIGKILL");
    }
  }
});
