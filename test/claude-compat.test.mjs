import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// Enclawed Code's compatibility check (src/claude-compat.mjs): a Claude Code newer than the reviewed
// versions runs once it passes one scripted session here (the hooks, a hook's deny and a failing
// hook enforced, an allowed call run with no prompt); the result is recorded per binary.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { checkClaudeCompat, readCompat } from "../src/claude-compat.mjs";

const scratch = () => fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "enclawed-compat-test-")));

/** The newest real Claude Code installed here, or null. */
function realClaude() {
  const dir = path.join(process.env.ECWCODE_REAL_HOME ?? os.homedir(), ".local", "share", "claude", "versions");
  try {
    const v = fs.readdirSync(dir).filter((n) => /^\d+\.\d+\.\d+$/.test(n)).sort((a, b) => a.localeCompare(b, undefined, { numeric: true })).at(-1);
    return v ? { path: path.join(dir, v), version: v } : null;
  } catch {
    return null;
  }
}
const real = realClaude();

test("a real Claude Code passes the check, and the result is recorded for that binary", { skip: !real && "no real Claude Code installed", timeout: 180_000 }, async () => {
  const state = scratch();
  const env = { ENCLAWED_STATE_DIR: state, HOME: state };
  const r = await checkClaudeCompat({ claudePath: real.path, version: real.version, env });
  // The session's shell snapshot is one Enclawed Code reads (2.1.357 renamed it: the daily check now sees that).
  assert.deepEqual(r, { ok: true, version: real.version, snapshot: { ok: true } });
  assert.equal(readCompat(real.version, real.path, { env })?.ok, true);
  assert.equal(readCompat(real.version, real.path, { env, verifyHash: true })?.ok, true);
  fs.rmSync(state, { recursive: true, force: true });
});

test("a binary that only pretends (prints the session's end without running hooks) fails, saying why; a replaced binary is no longer the checked one", async () => {
  const dir = scratch();
  const env = { ENCLAWED_STATE_DIR: path.join(dir, "state"), HOME: dir };
  const fake = path.join(dir, "claude");
  fs.writeFileSync(fake, "#!/bin/sh\necho CHECK_DONE\nexit 0\n", { mode: 0o755 });
  const r = await checkClaudeCompat({ claudePath: fake, version: "9.9.9", env });
  assert.equal(r.ok, false);
  assert.match(r.reason, /SessionStart hook did not run/);
  assert.equal(readCompat("9.9.9", fake, { env })?.ok, false);
  // The record holds for this binary only: another one at the same path (another size) is unchecked.
  fs.writeFileSync(fake, "#!/bin/sh\necho CHECK_DONE; echo more\nexit 0\n", { mode: 0o755 });
  assert.equal(readCompat("9.9.9", fake, { env }), null);
  fs.rmSync(dir, { recursive: true, force: true });
});

test("a record whose SHA-256 does not match the binary is ignored where the launcher verifies it", async () => {
  const dir = scratch();
  const env = { ENCLAWED_STATE_DIR: path.join(dir, "state"), HOME: dir };
  const fake = path.join(dir, "claude");
  fs.writeFileSync(fake, "#!/bin/sh\nexit 1\n", { mode: 0o755 });
  await checkClaudeCompat({ claudePath: fake, version: "9.9.8", env });
  const recDir = fs.readdirSync(path.join(dir, "state"), { recursive: true }).find((f) => String(f).endsWith(".json"));
  const file = path.join(dir, "state", recDir);
  const rec = JSON.parse(fs.readFileSync(file, "utf8"));
  fs.writeFileSync(file, JSON.stringify({ ...rec, ok: true, sha256: "0".repeat(64) }));
  assert.equal(readCompat("9.9.8", fake, { env })?.ok, true, "the quick lookup reads the record");
  assert.equal(readCompat("9.9.8", fake, { env, verifyHash: true }), null, "the launcher's lookup compares the binary's SHA-256");
  fs.rmSync(dir, { recursive: true, force: true });
});
