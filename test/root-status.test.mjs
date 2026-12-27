import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// `ecwctl status` shows the hardware root as each running launcher sees it (src/root-status.mjs):
// OK / CHECKING / HALT / absent, when the last heartbeat was answered, a short device id. Read from
// the launchers' status files only: no device is opened, here or in the command.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { after, before, test } from "node:test";
import { rootStatusDir, rootStatusLines, rootStatusWriter, rootStateWord } from "../src/root-status.mjs";
import { ROOT, sandbox } from "./helpers.mjs";

let sb;
before(() => {
  sb = sandbox();
});
after(() => sb.cleanup());

test("the launcher's writer and the status lines: OK, CHECKING, HALT, the heartbeat's age, a short device id; gone launchers skipped; none: absent", () => {
  const env = { ...sb.env };
  assert.deepEqual(rootStatusLines({ env }), ["hardware root: absent (no running Enclawed Code session holds one)"]);
  let t = 1_000_000;
  const w = rootStatusWriter({ env, nonce: "abcdef0123456789ff", pid: 4242, now: () => t });
  w.tick({ status: "CLEAN", serial: "EW0123456789ABCDEF", ok: true });
  t += 7000;
  const alive = (pid) => pid === 4242;
  assert.deepEqual(rootStatusLines({ env, alive, now: () => t }), ["hardware root: OK, device EW0123456789, last heartbeat answered 7 s ago (launch abcdef01, pid 4242)"]);
  w.tick({ status: "CHECKING", serial: "EW0123456789ABCDEF", ok: false });
  t += 3000;
  assert.match(rootStatusLines({ env, alive, now: () => t })[0], /^hardware root: CHECKING, device EW0123456789, last heartbeat answered 10 s ago/);
  w.tick({ status: "DIRTY", serial: "EW0123456789ABCDEF", ok: false });
  assert.match(rootStatusLines({ env, alive, now: () => t })[0], /^hardware root: HALT \(DIRTY\)/);
  assert.deepEqual(rootStatusLines({ env, alive: () => false }), ["hardware root: absent (no running Enclawed Code session holds one)"], "a launcher that is gone");
  assert.deepEqual([rootStateWord("CLEAN"), rootStateWord("CHECKING"), rootStateWord("UNAVAILABLE"), rootStateWord(null)], ["OK", "CHECKING", "HALT", "unknown"]);
  w.stop();
  assert.equal(fs.existsSync(w.file), false);
});

test("ecwctl status prints the line from a running launcher's status file (this process stands in for it)", () => {
  const env = { ...sb.env };
  const dir = rootStatusDir(env);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, `${process.pid}.json`), JSON.stringify({ v: 1, pid: process.pid, nonce: "0011223344556677", status: "CHECKING", device: "EWABCDEF0123", lastOkAt: Date.now() - 4000, at: Date.now() }));
  try {
    const r = spawnSync(process.execPath, [path.join(ROOT, "bin", "ecwctl.mjs"), "status"], { env, encoding: "utf8" });
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stdout, /^hardware root: CHECKING, device EWABCDEF0123, last heartbeat answered \d+ s ago \(launch 00112233, pid \d+\)$/m, r.stdout);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
