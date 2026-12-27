import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// The audit log's lock (src/audit.mjs acquireLock), shared by every session of
// one user. A live session failed a PostToolUse audit with "audit log is
// locked" while another session ran: the lock was given up after a short wait
// and an abandoned lock was only broken after 30 s of wall-clock age (and this
// host's clock steps by about 16 s). Now a dead holder's lock is broken at
// once (by pid, process start time and boot id, never by mtime), a live holder
// is waited for and never robbed, and many processes appending at once keep a
// verifying chain.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { after, before, test } from "node:test";
import { LockedAuditLog, acquireLock, holderDead, parseHolder, verifyAuditLog } from "../src/audit.mjs";
import { loadFramework } from "../src/framework.mjs";
import { ROOT, sandbox } from "./helpers.mjs";

let sb;
let fw;
let file;
before(async () => {
  sb = sandbox();
  ({ fw } = await loadFramework());
  file = path.join(sb.dir, "lock-test", "audit.jsonl");
  fs.mkdirSync(path.dirname(file), { recursive: true });
});
after(() => sb.cleanup());

const lock = () => `${file}.lock`;

test("a lock left by a dead process is broken at once, whatever its mtime says (the wall clock steps)", async () => {
  fs.writeFileSync(lock(), JSON.stringify({ pid: 2 ** 22 + 17, start: 1, boot: null }));
  const future = new Date(Date.now() + 3600_000);
  fs.utimesSync(lock(), future, future); // a clock stepped back: the lock looks younger than now
  const t0 = performance.now();
  await acquireLock(lock(), 1000);
  assert.ok(performance.now() - t0 < 500);
  assert.equal(parseHolder(fs.readFileSync(lock(), "utf8")).pid, process.pid);
  fs.rmSync(lock());
});

test("a pid that now names another process (another start time) is a dead holder; another boot too; a live holder is not", () => {
  const alive = () => true;
  assert.equal(holderDead({ pid: 10, start: 5, boot: null }, { alive, startOf: () => 6, bootNow: () => "b" }), true);
  assert.equal(holderDead({ pid: 10, start: 5, boot: "a" }, { alive, startOf: () => 5, bootNow: () => "b" }), true);
  assert.equal(holderDead({ pid: 10, start: 5, boot: "b" }, { alive, startOf: () => 5, bootNow: () => "b" }), false);
  assert.equal(holderDead({ pid: 10, start: null, boot: null }, { alive, startOf: () => 7, bootNow: () => "b" }), false, "a legacy pid-only lock of a live pid");
  assert.equal(holderDead({ pid: 10, start: null, boot: null }, { alive: () => false }), true);
  assert.equal(holderDead(null), false, "unknown counts as alive");
  assert.equal(holderDead({ pid: 10, start: 5, boot: null, ns: "pid:[1]" }, { alive: () => false, nsNow: () => "pid:[2]" }), false, "a holder in another pid namespace is never taken for dead");
});

test("a live holder is waited for and never robbed: the lock is taken as soon as it lets go, and refused only after the bounded wait", async () => {
  fs.writeFileSync(lock(), JSON.stringify({ pid: process.pid, start: null, boot: null }));
  setTimeout(() => fs.rmSync(lock(), { force: true }), 400);
  const t0 = performance.now();
  await acquireLock(lock(), 3000);
  assert.ok(performance.now() - t0 >= 380, "waited for the holder");
  fs.rmSync(lock());
  fs.writeFileSync(lock(), `${process.pid}\n`);
  await assert.rejects(acquireLock(lock(), 300), /audit log is locked \(.*\) by a live process for longer than 300 ms/);
  assert.equal(fs.readFileSync(lock(), "utf8"), `${process.pid}\n`, "the live holder's lock is untouched");
  fs.rmSync(lock());
});

test("an empty lock (its writer died between creating and writing it) is broken after a short monotonic wait", async () => {
  fs.writeFileSync(lock(), "");
  const t0 = performance.now();
  await acquireLock(lock(), 5000);
  assert.ok(performance.now() - t0 >= 1900, "not broken while a writer may still be writing");
  fs.rmSync(lock());
});

test("concurrent sessions: 6 processes appending 25 records each at once, with a dead holder's lock in the way, keep one verifying chain with every record", { timeout: 120_000 }, async () => {
  const shared = path.join(sb.dir, "lock-test", "shared.jsonl");
  fs.writeFileSync(`${shared}.lock`, JSON.stringify({ pid: 2 ** 22 + 19, start: 1, boot: null }));
  const code = `
    import { LockedAuditLog } from ${JSON.stringify(path.join(ROOT, "src", "audit.mjs"))};
    import { loadFramework } from ${JSON.stringify(path.join(ROOT, "src", "framework.mjs"))};
    const { fw } = await loadFramework();
    const log = new LockedAuditLog(fw, ${JSON.stringify(shared)});
    for (let i = 0; i < 25; i++) await log.append({ type: "test.concurrent", actor: "t", level: null, payload: { w: process.argv[1], i } });
    await log.close();
  `;
  const runs = Array.from({ length: 6 }, (_, w) =>
    new Promise((resolve) => {
      const c = spawn(process.execPath, ["--input-type=module", "-e", code, String(w)], { stdio: ["ignore", "ignore", "pipe"], env: sb.env });
      let err = "";
      c.stderr.on("data", (d) => (err += d));
      c.on("exit", (status) => resolve({ status, err }));
    }),
  );
  for (const r of await Promise.all(runs)) {
    assert.equal(r.status, 0, r.err);
  }
  const v = await verifyAuditLog(fw, shared);
  assert.equal(v.ok, true, JSON.stringify(v));
  const recs = fs.readFileSync(shared, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l)).filter((r) => r.type === "test.concurrent");
  assert.equal(recs.length, 150);
  assert.equal(fs.existsSync(`${shared}.lock`), false);
});

test("records whose ts goes backwards (a wall clock that stepped) still verify", async () => {
  const f = path.join(sb.dir, "lock-test", "stepped.jsonl");
  const log = new LockedAuditLog(fw, f);
  const real = Date.now;
  try {
    Date.now = () => real() + 16_600;
    await log.append({ type: "test.step", actor: "t", level: null, payload: { n: 1 } });
    Date.now = () => real() - 16_600;
    await log.append({ type: "test.step", actor: "t", level: null, payload: { n: 2 } });
  } finally {
    Date.now = real;
  }
  await log.close();
  const recs = fs.readFileSync(f, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l));
  assert.ok(recs[1].ts < recs[0].ts, "the second record's ts is earlier");
  assert.equal((await verifyAuditLog(fw, f)).ok, true);
});
