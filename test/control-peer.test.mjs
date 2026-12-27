import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// The hook's check that the control socket is served by this session's
// launcher (src/control.mjs openControl). A live session was blocked with
// "the control socket is not served by the Enclawed Code launcher (pid N)"
// under heavy host load: the kernel names the peer of a unix connection only
// once the server has accepted it, and a busy launcher accepts late. The
// check now looks again within a fixed window; a definite wrong peer, or no
// peer after the window, is still refused.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { after, before, test } from "node:test";
import { PEER_SETTLE_MS, openControl } from "../src/control.mjs";
import { peerCheckAvailable } from "../src/peer.mjs";

const skip = (!peerCheckAvailable() && "no ss (iproute2) or no /proc") || false;
let dir;
before(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), "ecw-peer-"));
});
after(() => fs.rmSync(dir, { recursive: true, force: true }));

/** A server in its own process that, right after it listens, blocks its event loop for `blockMs` (a busy launcher). */
function busyServer(sockPath, blockMs) {
  const code = `
    const net = require("node:net");
    const s = net.createServer((c) => { c.on("error", () => {}); });
    s.listen(${JSON.stringify(sockPath)}, () => {
      process.stdout.write("ready\\n");
      setTimeout(() => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ${blockMs}), 0);
    });
    setTimeout(() => process.exit(0), 20000);
  `;
  const child = spawn(process.execPath, ["-e", code], { stdio: ["ignore", "pipe", "inherit"] });
  return new Promise((resolve) => {
    child.stdout.once("data", () => resolve(child));
  });
}

test("a genuine but busy launcher (it accepts the connection 1.2 s late): the hook waits for it and connects, instead of blocking the call", { skip, timeout: 30_000 }, async () => {
  const sock = path.join(dir, "busy.sock");
  const child = await busyServer(sock, 1200);
  try {
    await new Promise((r) => setTimeout(r, 50)); // inside the blocked stretch
    const t0 = performance.now();
    const c = await openControl({ path: sock }, { launcherPid: child.pid, timeoutMs: 9000 });
    assert.equal(c.peerVerified, true);
    assert.ok(performance.now() - t0 < PEER_SETTLE_MS + 1000);
    c.close();
  } finally {
    child.kill("SIGKILL");
  }
});

test("a socket served by another process than the session's launcher is refused, after the window", { skip, timeout: 30_000 }, async () => {
  const sock = path.join(dir, "other.sock");
  const server = net.createServer((c) => c.on("error", () => {}));
  await new Promise((r) => server.listen(sock, r));
  try {
    const t0 = performance.now();
    await assert.rejects(openControl({ path: sock }, { launcherPid: 1, timeoutMs: 9000 }), /the control socket is not served by the Enclawed Code launcher \(pid 1\)/);
    assert.ok(performance.now() - t0 >= PEER_SETTLE_MS - 50, "looked again for the whole window before refusing");
  } finally {
    await new Promise((r) => server.close(r));
  }
});

test("no answer yet is looked at again; an answer naming the launcher is accepted, one naming another process is refused at once", async () => {
  const sock = path.join(dir, "inj.sock");
  const server = net.createServer((c) => c.on("error", () => {}));
  await new Promise((r) => server.listen(sock, r));
  try {
    let n = 0;
    const c = await openControl({ path: sock }, { launcherPid: 4242, peer: () => (++n < 4 ? { available: true, pid: null, reason: "not yet" } : { available: true, pid: 4242 }) });
    assert.equal(n, 4);
    c.close();
    const t0 = performance.now();
    await assert.rejects(openControl({ path: sock }, { launcherPid: 4242, peer: () => ({ available: true, pid: 999 }) }), /not served by the Enclawed Code launcher/);
    assert.ok(performance.now() - t0 < 1000, "a definite other peer is refused without waiting");
    // A peer check that throws counts as no answer, and is refused after the window.
    await assert.rejects(openControl({ path: sock }, { launcherPid: 4242, peer: () => { throw new Error("ss failed"); } }), /ss failed/);
  } finally {
    await new Promise((r) => server.close(r));
  }
});
