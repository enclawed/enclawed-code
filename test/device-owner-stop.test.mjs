import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// The hardware root's device owner is never SIGKILLed (that leaves the device latched as a lapsed
// session): when the launcher stops a session that holds the owner, the owner gets SIGTERM, is
// waited for, and closes the device session cleanly; the rest of the session is stopped as before.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, before, test } from "node:test";
import { killSession, socketOwnerPids } from "../src/containment.mjs";

const skip = process.platform !== "linux" && "Linux /proc";
let tmp;
before(() => {
  tmp = fs.realpathSync(fs.mkdtempSync(path.join(process.env.TMPDIR || os.tmpdir(), "ecw-owner-")));
});
after(() => fs.rmSync(tmp, { recursive: true, force: true }));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

test("a session holding the device owner: the owner gets SIGTERM, is waited for and reports a clean close; never SIGKILL; the other session processes are stopped", { skip, timeout: 30_000 }, async () => {
  const sock = path.join(tmp, "enclaweder.sock");
  const closed = path.join(tmp, "closed");
  // The stand-in owner serves the socket; on SIGTERM it "closes the device session" (300 ms), says so, and exits.
  const owner = `const net=require("net"),fs=require("fs");const s=net.createServer().listen(${JSON.stringify(sock)});process.on("SIGTERM",()=>setTimeout(()=>{fs.writeFileSync(${JSON.stringify(closed)},"clean close");s.close();process.exit(0)},300));setInterval(()=>{},1000)`;
  // A stand-in claude: it starts the owner and an ordinary job, then waits.
  const claude = spawn("/bin/sh", ["-c", `${JSON.stringify(process.execPath)} -e '${owner.replace(/'/g, "'\\''")}' & sleep 30 & wait`], { stdio: "ignore" });
  try {
    let owners = [];
    for (let i = 0; i < 100 && !owners.length; i++) {
      await sleep(50);
      owners = socketOwnerPids(sock);
    }
    assert.equal(owners.length, 1, "the stand-in owner serves the socket");
    const signals = [];
    const kill = (pid, s) => {
      signals.push([pid, s]);
      return process.kill(pid, s);
    };
    const r = await killSession(claude.pid, null, { graceMs: 200, kill, owners: () => socketOwnerPids(sock) });
    assert.equal(fs.readFileSync(closed, "utf8"), "clean close", "the owner closed the device session");
    assert.deepEqual(r.owners, [{ pid: owners[0], ended: true }]);
    assert.ok(signals.some(([p, s]) => p === owners[0] && s === "SIGTERM"));
    assert.ok(!signals.some(([p, s]) => p === owners[0] && (s === "SIGKILL" || s === "SIGSTOP")), JSON.stringify(signals.filter(([p]) => p === owners[0])));
    assert.equal(r.verified, true, JSON.stringify(r));
    assert.ok(r.killed >= 1, "the ordinary job was stopped");
  } finally {
    try {
      claude.kill("SIGKILL");
    } catch {
      /* gone */
    }
  }
});
