import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// Enclawed Code updated while a session runs (update-check.mjs). On 2026-12-02 `npm i -g
// enclawed-code@1.0.13` under a running 1.0.12 session changed the shipped help skill; the
// launcher's skill watch took it for drift and stopped the session. Now an install of another
// version holds the session: the new hook blocks every tool call with the reason to restart, the
// launcher says so once, and nothing ends. A change that keeps the version (a skill or a file
// edited in place, a reinstall of the same version) stops the session as before.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { after, before, test } from "node:test";
import { kit } from "../src/kit.mjs";
import { updateSession } from "../src/session.mjs";
import { admissionBrokenAction, installedVersion, updateText, updatedSince } from "../src/update-check.mjs";
import { VERSION } from "../src/version.mjs";
import { ROOT, hookSession, pre, runHook, sandbox } from "./helpers.mjs";

let sb;
before(() => {
  sb = sandbox();
});
after(() => sb.cleanup());

const appAt = (version) => {
  const d = fs.mkdtempSync(path.join(sb.dir, "app-"));
  if (version !== null) {
    fs.writeFileSync(path.join(d, "package.json"), JSON.stringify({ name: "enclawed-code", version }));
  }
  return d;
};
const noSleep = async () => {};

test("the installed version, and what an update is", () => {
  assert.equal(installedVersion(appAt("1.0.14")), "1.0.14");
  assert.equal(installedVersion(appAt(null)), null, "npm replacing the files: unreadable");
  assert.equal(updatedSince("1.0.14", appAt("1.0.14")), null);
  assert.deepEqual(updatedSince("1.0.13", appAt("1.0.14")), { from: "1.0.13", to: "1.0.14" });
  assert.match(updateText({ from: "1.0.13", to: "1.0.14" }, "7b2243a5"), /updated \(1\.0\.13 to 1\.0\.14\).*blocked until the session restarts.*ecwcode --resume 7b2243a5/);
});

test("drift with another version installed holds; with the same version it stops, as before", async () => {
  assert.equal((await admissionBrokenAction("1.0.13", { root: appAt("1.0.14"), sleep: noSleep })).action, "hold");
  assert.equal((await admissionBrokenAction("1.0.13", { root: appAt("1.0.13"), sleep: noSleep })).action, "stop");
});

test("attack: while the version cannot be read it waits; a reinstall of the same version, or files that never settle, stop", async () => {
  const d = appAt(null);
  let slept = 0;
  const settleTo = (v) => async () => {
    slept += 1;
    if (slept === 3) {
      fs.writeFileSync(path.join(d, "package.json"), JSON.stringify({ version: v }));
    }
  };
  assert.equal((await admissionBrokenAction("1.0.13", { root: d, sleep: settleTo("1.0.13") })).action, "stop");
  fs.rmSync(path.join(d, "package.json"));
  slept = 0;
  assert.equal((await admissionBrokenAction("1.0.13", { root: d, sleep: settleTo("1.0.14") })).action, "hold");
  assert.equal((await admissionBrokenAction("1.0.13", { root: appAt(null), waitMs: 3000, stepMs: 1000, sleep: noSleep })).action, "stop");
});

test("the hook of another version blocks every tool call with the reason to restart; other events pass", () => {
  const s = updateSession(hookSession(sb), { appVersion: "0.0.1" });
  const s2 = { ...s, command: s.command.replace(/--digest [0-9a-f]{64}/, `--digest ${s.digest}`) };
  const r = runHook(sb, pre(sb, "Read", { file_path: path.join(sb.project, "x") }), {}, { session: s2 });
  assert.equal(r.status, 2);
  assert.equal(r.out?.hookSpecificOutput?.permissionDecision, "deny");
  assert.match(r.out.hookSpecificOutput.permissionDecisionReason, new RegExp(`updated \\(0\\.0\\.1 to ${VERSION.replace(/\./g, "\\.")}\\).*ecwcode --resume sess-1`));
  const post = runHook(sb, { ...pre(sb, "Read", { file_path: path.join(sb.project, "x") }), hook_event_name: "PostToolUse", tool_response: {} }, {}, { session: s2 });
  assert.equal(post.status, 0);
  // A session without the field (one an earlier version started) holds too.
  const { appVersion: _, ...old } = s2.session;
  const digest = kit.rewriteSessionFile(s2.file, old);
  const s3 = { ...s2, digest, command: s2.command.replace(/--digest [0-9a-f]{64}/, `--digest ${digest}`) };
  const r3 = runHook(sb, pre(sb, "Read", { file_path: path.join(sb.project, "x") }), {}, { session: s3 });
  assert.equal(r3.out?.hookSpecificOutput?.permissionDecision, "deny");
  assert.match(r3.out.hookSpecificOutput.permissionDecisionReason, /updated \(an earlier version to /);
});

test("the hook of the session's own version decides as always", () => {
  const s = hookSession(sb);
  assert.equal(s.session.appVersion, VERSION);
  fs.writeFileSync(path.join(sb.project, "x"), "x\n");
  const r = runHook(sb, pre(sb, "Read", { file_path: path.join(sb.project, "x") }), {}, { session: s });
  assert.equal(r.out?.hookSpecificOutput?.permissionDecision, "allow");
});

test("the launcher's skill and MCP watch ask the update check before stopping", () => {
  const src = fs.readFileSync(path.join(ROOT, "src", "launcher.mjs"), "utf8");
  const body = src.slice(src.indexOf("const onAdmissionBroken"), src.indexOf("await stop();", src.indexOf("const onAdmissionBroken")));
  assert.match(body, /await admissionBrokenAction\(VERSION\)/);
  assert.match(body, /verdict\.action === "hold"[\s\S]*return;/);
});
