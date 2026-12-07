import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// The audit log's continuity check (src/audit.mjs continuityGap) writes a gap record only for
// records really missing. A live owner session got two "tail-does-not-match-head (found
// unparseable)" gaps: the check read only the last 64 KiB of the log, so a record longer than that
// (a launch's file-integrity record) looked like a torn line. A writer stopped between appending a
// record and writing the head anchor (Claude Code stopping a hook) also left a false gap, and one
// stopped while writing the anchor left it empty. Now the last line is read whole, the anchor is
// written whole (rename), termination waits for the record and its anchor, and an anchor exactly
// one record behind a log that continues it is brought up to date (head-behind), never a gap.
// A log or anchor really truncated, replaced or emptied still gets a gap.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { after, before, test } from "node:test";
import { GAP_REVIEWED_TYPE, GAP_TYPE, HEAD_BEHIND_TYPE, LockedAuditLog, RECORD_LIST_MAX, RECORD_TEXT_MAX, boundedPayload, verifyAuditLog } from "../src/audit.mjs";
import { spawnSync } from "node:child_process";
import { loadFramework } from "../src/framework.mjs";
import { ROOT, sandbox } from "./helpers.mjs";

let sb;
let fw;
before(async () => {
  sb = sandbox();
  ({ fw } = await loadFramework());
});
after(() => sb.cleanup());

let n = 0;
const fresh = () => {
  const d = path.join(sb.dir, `cont-${n++}`);
  fs.mkdirSync(d, { recursive: true });
  return path.join(d, "audit.jsonl");
};
const recs = (file) => fs.readFileSync(file, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l));
const gapsIn = (file) => recs(file).filter((r) => r.type === GAP_TYPE);
const append = async (file, payload = {}) => {
  const log = new LockedAuditLog(fw, file);
  await log.append({ type: "test.rec", actor: "t", level: null, payload });
  await log.close();
  return log;
};

test("a record longer than 64 KiB is not a torn line: the next appends write no gap and the log verifies", async () => {
  const file = fresh();
  await append(file, { a: 1 });
  await append(file, { files: "y".repeat(200_000) });
  const log = await append(file, { a: 2 });
  await append(file, { files: "z".repeat(70_000) });
  await append(file, { a: 3 });
  assert.deepEqual(log.gaps, []);
  assert.deepEqual(gapsIn(file), []);
  assert.equal((await verifyAuditLog(fw, file)).ok, true);
});

test("the owner's log: 30 records of 137,371 bytes in a row, each followed by the next call: no gap on any call", async () => {
  const file = fresh();
  await append(file);
  const big = "build-cuda/_deps/x/file.cpp, ".repeat(Math.ceil(137_371 / 29)).slice(0, 137_000);
  for (let i = 0; i < 30; i++) {
    const log = await append(file, { i, reason: big });
    assert.deepEqual(log.gaps, [], `call ${i}`);
  }
  assert.deepEqual(gapsIn(file), []);
  assert.equal((await verifyAuditLog(fw, file)).ok, true);
});

test("a call's record is bounded: a long text keeps its start, its length and its digest; a long list of names its first entries, the count and the digest; objects and short values are kept", () => {
  const names = Array.from({ length: 1400 }, (_, i) => `build-cuda/_deps/lib/src/f${i}.cpp`);
  const p = boundedPayload({ reason: `changed outside the agent: ${names.join(", ")}`, paths: names, targets: [{ path: "a" }, { path: "b" }], codes: ["x"], n: 3, nested: { why: "y".repeat(10_000) } });
  assert.ok(JSON.stringify(p).length < 3 * RECORD_TEXT_MAX + RECORD_LIST_MAX * 60, String(JSON.stringify(p).length));
  assert.match(p.reason, /… \[cut: \d+ characters in all, sha256 [0-9a-f]{64}; files changed outside the agent: ecwctl files\]$/);
  assert.equal(p.paths.length, RECORD_LIST_MAX + 1);
  assert.match(p.paths.at(-1), /cut: 1400 entries in all, sha256 [0-9a-f]{64}/);
  assert.deepEqual(p.targets, [{ path: "a" }, { path: "b" }]);
  assert.deepEqual([p.codes, p.n], [["x"], 3]);
  assert.match(p.nested.why, /cut: 10000 characters/);
});

const writerCode = (file) => `
  import { LockedAuditLog, appSignalHandler } from ${JSON.stringify(path.join(ROOT, "src", "audit.mjs"))};
  import { loadFramework } from ${JSON.stringify(path.join(ROOT, "src", "framework.mjs"))};
  const { fw } = await loadFramework();
  const log = new LockedAuditLog(fw, ${JSON.stringify(file)});
  const [role, ms, other] = process.argv.slice(1);
  if (other === "other-handler") {
    // Like the framework's device close on SIGTERM (session-exit.ts): it runs once (a second signal is ignored
    // while it closes), and ends the process itself only when it was the sole handler at its first call.
    let closing = false;
    const onSig = () => {
      const others = process.listeners("SIGTERM").some((l) => l !== onSig);
      if (closing) {
        return;
      }
      closing = true;
      setTimeout(() => {
        if (!others) {
          process.removeListener("SIGTERM", onSig);
          process.kill(process.pid, "SIGTERM");
        }
      }, 20);
    };
    process.prependListener("SIGTERM", onSig);
  }
  if (other === "app-handler") {
    // Like the launcher: the program forwards the signal and decides itself when it ends.
    process.on("SIGTERM", appSignalHandler(() => {
      process.stderr.write("FORWARDED ");
      globalThis.appStop = true;
    }));
    await log.append({ type: "test.concurrent", actor: role, level: null, payload: { ready: true } });
    process.stderr.write("READY ");
  }
  if (other === "count-listeners") {
    await log.append({ type: "test.concurrent", actor: role, level: null, payload: { first: true } });
    const first = process.listenerCount("SIGTERM");
    for (let i = 0; i < 40; i++) {
      await log.append({ type: "test.concurrent", actor: role, level: null, payload: { i } });
      if (process.listenerCount("SIGTERM") !== first) { process.stderr.write("LISTENERS CHANGED"); process.exit(4); }
    }
    process.stderr.write("LISTENERS " + first);
    process.exit(0);
  }
  const until = performance.now() + Number(ms);
  for (let i = 0; (performance.now() < until || ms === "forever") && !globalThis.appStop; i++) {
    // A launcher writes large launch records now and then; hooks write small ones.
    const big = role.startsWith("launcher") && i % 7 === 0;
    await log.append({ type: "test.concurrent", actor: role, level: null, payload: { i, ...(big ? { files: "f".repeat(90_000) } : {}) } }, { waitMs: 20_000 });
  }
  await log.close();
  if (globalThis.appStop) { process.exit(7); }
  if (log.gaps.length) { process.stderr.write("GAP " + JSON.stringify(log.gaps)); process.exit(3); }
`;
const spawnWriter = (file, role, ms, other = "") => {
  const c = spawn(process.execPath, ["--input-type=module", "-e", writerCode(file), role, String(ms), other], { stdio: ["ignore", "ignore", "pipe"], env: sb.env });
  let err = "";
  c.stderr.on("data", (d) => (err += d));
  return { c, done: new Promise((resolve) => c.on("exit", (status, signal) => resolve({ status, signal, err }))) };
};

test("two launchers and four hooks appending at once for 6 s (large and small records): zero gaps, one verifying chain", { timeout: 120_000 }, async () => {
  const file = fresh();
  await append(file);
  const ws = ["launcher-a", "launcher-b", "hook-1", "hook-2", "hook-3", "hook-4"].map((r) => spawnWriter(file, r, 6000));
  for (const r of await Promise.all(ws.map((w) => w.done))) {
    assert.equal(r.status, 0, r.err);
  }
  assert.deepEqual(gapsIn(file), []);
  assert.equal((await verifyAuditLog(fw, file)).ok, true);
  assert.ok(recs(file).filter((r) => r.type === "test.concurrent").length > 50);
});

test("writers stopped by SIGTERM at random moments (as Claude Code stops a hook) leave no gap", { timeout: 300_000 }, async () => {
  const file = fresh();
  await append(file);
  for (let i = 0; i < 12; i++) {
    const w = spawnWriter(file, `hook-${i}`, "forever");
    await new Promise((r) => setTimeout(r, 350 + Math.floor(Math.random() * 400)));
    w.c.kill("SIGTERM");
    // It ends within moments: the signal waits only for the record in flight, then takes effect.
    const r = await Promise.race([w.done, new Promise((resolve) => setTimeout(() => resolve("still running"), 10_000))]);
    if (r === "still running") {
      w.c.kill("SIGKILL");
      assert.fail(`writer ${i} did not stop within 10 s of SIGTERM`);
    }
    assert.ok(r.signal === "SIGTERM" || r.status !== 0, `writer ${i} stopped: ${JSON.stringify(r)}`);
    const log = await append(file, { check: i });
    assert.deepEqual(log.gaps, [], `after stop ${i}`);
  }
  assert.deepEqual(gapsIn(file), []);
  assert.equal((await verifyAuditLog(fw, file)).ok, true);
});

test("the signal listener stays attached across appends (Node drops a signal caught by a listener removed before it is dispatched)", { timeout: 60_000 }, async () => {
  const file = fresh();
  await append(file);
  const r = await spawnWriter(file, "hook-count", "0", "count-listeners").done;
  assert.equal(r.status, 0, r.err);
  assert.match(r.err, /^LISTENERS [1-9]/);
});

test("writers stopped by SIGTERM at short random moments (30 stops, small records) all stop and leave no gap", { timeout: 300_000 }, async () => {
  const file = fresh();
  await append(file);
  for (let i = 0; i < 30; i++) {
    const w = spawnWriter(file, `hook-s${i}`, "forever");
    await new Promise((r) => setTimeout(r, 250 + Math.floor(Math.random() * 250)));
    w.c.kill("SIGTERM");
    const r = await Promise.race([w.done, new Promise((resolve) => setTimeout(() => resolve("still running"), 10_000))]);
    if (r === "still running") {
      w.c.kill("SIGKILL");
      assert.fail(`writer ${i} did not stop within 10 s of SIGTERM`);
    }
    assert.deepEqual((await append(file, { check: i })).gaps, [], `after stop ${i}`);
  }
  assert.deepEqual(gapsIn(file), []);
  assert.equal((await verifyAuditLog(fw, file)).ok, true);
});

test("with the program's own signal handler (appSignalHandler, as the launcher forwards signals), the program decides how it ends: its handler runs, its exit status stands, no gap", { timeout: 120_000 }, async () => {
  const file = fresh();
  await append(file);
  for (let i = 0; i < 6; i++) {
    const w = spawnWriter(file, `launcher-app${i}`, "forever", "app-handler");
    // Its handler is in place once it says so (loading the framework takes a while under load).
    await new Promise((resolve) => {
      let seen = "";
      w.c.stderr.on("data", (d) => {
        seen += d;
        if (seen.includes("READY")) {
          resolve();
        }
      });
    });
    await new Promise((r) => setTimeout(r, 50 + Math.floor(Math.random() * 300)));
    w.c.kill("SIGTERM");
    const r = await Promise.race([w.done, new Promise((resolve) => setTimeout(() => resolve("still running"), 10_000))]);
    if (r === "still running") {
      w.c.kill("SIGKILL");
      assert.fail(`writer ${i} with an app handler did not stop within 10 s`);
    }
    assert.match(r.err, /FORWARDED/);
    assert.equal(r.status, 7, JSON.stringify(r));
    assert.deepEqual((await append(file, { check: i })).gaps, [], `after stop ${i}`);
  }
  assert.deepEqual(gapsIn(file), []);
});

test("a writer with another SIGTERM handler that ends the process only as its sole handler (the framework's device close) still stops, every time, within moments", { timeout: 300_000 }, async () => {
  const file = fresh();
  await append(file);
  for (let i = 0; i < 12; i++) {
    const w = spawnWriter(file, `hook-o${i}`, "forever", "other-handler");
    await new Promise((r) => setTimeout(r, 350 + Math.floor(Math.random() * 400)));
    w.c.kill("SIGTERM");
    const r = await Promise.race([w.done, new Promise((resolve) => setTimeout(() => resolve("still running"), 10_000))]);
    if (r === "still running") {
      w.c.kill("SIGKILL");
      assert.fail(`writer ${i} with another handler did not stop within 10 s of SIGTERM`);
    }
    assert.deepEqual((await append(file, { check: i })).gaps, [], `after stop ${i}`);
  }
  assert.deepEqual(gapsIn(file), []);
});

test("an anchor exactly one record behind a log that continues it (a writer stopped between the two writes) is brought up to date: a head-behind record, no gap", async () => {
  const file = fresh();
  await append(file, { a: 1 });
  // The framework's own logger with an anchor sink that never writes: the record lands, the anchor stays behind.
  const raw = new fw.AuditLogger({ filePath: file, headAnchor: { id: "file", async write() {}, async read() { return null; } } });
  await raw.append({ type: "test.rec", actor: "t", level: null, payload: { a: 2 } });
  await raw.close();
  const log = await append(file, { a: 3 });
  assert.deepEqual(log.gaps, []);
  assert.deepEqual(gapsIn(file), []);
  assert.equal(recs(file).filter((r) => r.type === HEAD_BEHIND_TYPE).length, 1);
  assert.equal((await verifyAuditLog(fw, file)).ok, true);
});

test("attack: a log or anchor really truncated, replaced or emptied still gets a gap, and verify fails", async () => {
  const cases = {
    "last record removed": (file) => {
      const lines = fs.readFileSync(file, "utf8").split("\n").filter(Boolean);
      fs.writeFileSync(file, `${lines.slice(0, -1).join("\n")}\n`);
    },
    "last record removed, a forged one chained to the removed record's hash appended": (file) => {
      const lines = fs.readFileSync(file, "utf8").split("\n").filter(Boolean);
      const removed = JSON.parse(lines.at(-1));
      const forged = { ...JSON.parse(lines.at(-2)), prevHash: removed.recordHash, recordHash: "f".repeat(64) };
      fs.writeFileSync(file, `${[...lines.slice(0, -1), JSON.stringify(forged)].join("\n")}\n`);
    },
    "anchor replaced": (file) => fs.writeFileSync(`${file}.head`, `${"a".repeat(64)}\n`),
    "anchor emptied": (file) => fs.writeFileSync(`${file}.head`, ""),
    "log emptied": (file) => fs.writeFileSync(file, ""),
  };
  for (const [name, tamper] of Object.entries(cases)) {
    const file = fresh();
    for (let i = 0; i < 4; i++) {
      await append(file, { i, ...(i === 2 ? { files: "y".repeat(80_000) } : {}) });
    }
    tamper(file);
    const log = await append(file, { after: true });
    assert.equal(log.gaps.length, 1, name);
    assert.equal(gapsIn(file).length, 1, name);
    assert.equal((await verifyAuditLog(fw, file)).ok, false, name);
  }
  // A last line that is not a record: nothing is appended at all (the framework refuses the log).
  const file = fresh();
  await append(file);
  fs.appendFileSync(file, "not a record\n");
  await assert.rejects(append(file, { after: true }));
});

test("a reviewed gap: verify lists it as reviewed and passes; the gap record stays; a review naming another record does not cover it; review-gap needs a terminal and records the refusal", async () => {
  const file = fresh();
  await append(file);
  await append(file);
  fs.writeFileSync(`${file}.head`, `${"a".repeat(64)}\n`);
  await append(file, { after: true });
  const [gap] = recs(file).filter((r) => r.type === GAP_TYPE);
  assert.equal((await verifyAuditLog(fw, file)).ok, false);
  const log = new LockedAuditLog(fw, file);
  await log.append({ type: GAP_REVIEWED_TYPE, actor: "enclawed-code", level: null, payload: { gapRecordHash: "b".repeat(64) } });
  await log.close();
  assert.equal((await verifyAuditLog(fw, file)).ok, false, "a review of another record");
  const log2 = new LockedAuditLog(fw, file);
  await log2.append({ type: GAP_REVIEWED_TYPE, actor: "enclawed-code", level: null, payload: { gapRecordHash: gap.recordHash } });
  await log2.close();
  const v = await verifyAuditLog(fw, file);
  assert.equal(v.ok, true, JSON.stringify(v));
  assert.equal(v.reviewedGaps.length, 1);
  assert.equal(recs(file).filter((r) => r.type === GAP_TYPE).length, 1, "the gap record stays");
  // The command, off a terminal: refused and recorded, nothing reviewed.
  const home = path.join(path.dirname(file), "home");
  fs.mkdirSync(home, { recursive: true });
  const r = spawnSync(process.execPath, [path.join(ROOT, "bin", "ecwctl.mjs"), "audit", "review-gap", "deadbeef00"], { env: { ...sb.env, HOME: home }, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
  assert.equal(r.status, 1, r.stderr);
  assert.match(r.stderr, /requires an interactive terminal/);
});

test("the owner's three large record types are bounded: file-integrity events (thousands of paths, a long detail), history.pruned (records of 64 paths, every path kept), the launch's measured files (a count and a digest); audit verify still reads the launch's commitments", async () => {
  const { openFileIntegrity, pruneHistoryFor } = await import("../src/file-integrity.mjs");
  const { commitmentLaunchRecord } = await import("../src/commitments.mjs");
  const { kit } = await import("../src/kit.mjs");
  const dir = path.join(sb.dir, "bounded-proj");
  fs.mkdirSync(dir, { recursive: true });
  const recsOut = [];
  const audit = { append: async (r) => void recsOut.push(r) };
  const ledger = await openFileIntegrity({ env: { HOME: path.join(sb.dir, "bh"), ENCLAWED_STATE_DIR: path.join(sb.dir, "bstate") }, projectDir: dir, audit, deps: { kit } });
  const many = Array.from({ length: 1400 }, (_, i) => `build-cuda/_deps/lib/src/f${i}.cpp`);
  ledger.noteInspected(many, many.map((p) => `${p} sha256 0123456789abcdef`).join("; "));
  await new Promise((r) => setTimeout(r, 50));
  const fi = recsOut.find((r) => r.type === "claude-code.file-integrity.inspected");
  assert.ok(fi, JSON.stringify(recsOut.map((r) => r.type)));
  assert.ok(JSON.stringify(fi).length < 8000, String(JSON.stringify(fi).length));
  assert.equal(fi.payload.pathCount, 1400);
  assert.match(fi.payload.pathsSha256, /^[0-9a-f]{64}$/);
  assert.match(fi.payload.detail, /cut: \d+ characters in all, sha256 [0-9a-f]{64}/);
  // history.pruned: every path, in records of 64.
  recsOut.length = 0;
  await pruneHistoryFor({ root: dir, rels: many.slice(0, 500), history: { pruneFor: async () => ({ pruned: 500 }) }, audit, reason: {} });
  const pr = recsOut.filter((r) => r.type === "claude-code.history.pruned");
  assert.equal(pr.length, Math.ceil(500 / 64));
  assert.equal(pr.flatMap((r) => r.payload.paths).length, 500);
  assert.ok(pr.every((r) => JSON.stringify(r).length < 8000));
  // The launch record: the measured files as a count and a digest; the commitment still binds measurementDigest.
  const files = Array.from({ length: 433 }, (_, i) => ({ name: `src/m${i}.mjs`, sha256: "ab".repeat(32) }));
  const lr = commitmentLaunchRecord({ nonce: "cd".repeat(16), required: true, policy: { digest: "ef".repeat(32), canonical: "{}" }, measurement: { digest: "12".repeat(32), files }, device: null });
  assert.equal(lr.measured, undefined);
  assert.deepEqual(Object.keys(lr.measuredFiles).sort(), ["count", "sha256"]);
  assert.equal(lr.measuredFiles.count, 433);
  assert.equal(lr.measurementDigest, "12".repeat(32));
  assert.ok(JSON.stringify(lr).length < 2000);
});
