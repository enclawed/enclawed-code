import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// 0.666.6: virtual-environment trust outlives the session (src/venv-trust-sync.mjs). The script
// container records trust into its per-session state; the engine reads and writes one file per
// user in Enclawed Code's protected state, which every hook call and the launcher merge the
// session's copy into. Trust stays by content: an environment changed since is not trusted.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { after, before, test } from "node:test";
import { kit } from "../src/kit.mjs";
import { persistentContainmentDir, syncVenvTrust } from "../src/venv-trust-sync.mjs";
import { hookSession, pre, runHook, sandbox } from "./helpers.mjs";

let sb;
let venv;
before(() => {
  sb = sandbox();
  venv = path.join(sb.project, ".venv");
  fs.mkdirSync(path.join(venv, "lib", "python3.12", "site-packages"), { recursive: true });
  fs.mkdirSync(path.join(venv, "bin"), { recursive: true });
  fs.writeFileSync(path.join(venv, "pyvenv.cfg"), "home = /usr/bin\nversion = 3.12.3\n");
  fs.writeFileSync(path.join(venv, "lib", "python3.12", "site-packages", "pkg.py"), "x = 1\n");
});
after(() => sb?.cleanup());

const userFile = () => kit.venvTrustFile(persistentContainmentDir(sb.env));
const sessionFile = (s) => kit.venvTrustFile(path.join(s.dir, "containment"));
// What the script container does after a decided install (contain-init recordVenvTrust): into its per-session state.
const containerTrusts = (s, dir, fp) => {
  const f = sessionFile(s);
  fs.mkdirSync(path.dirname(f), { recursive: true });
  const cur = fs.existsSync(f) ? JSON.parse(fs.readFileSync(f, "utf8")) : {};
  cur[dir] = fp;
  fs.writeFileSync(f, JSON.stringify(cur));
};
const anyCall = (s) => runHook(sb, pre(sb, "Bash", { command: "ls" }), {}, { session: s });
// The engine's store, as the hook builds it (hook.mjs venvTrust).
const engineStore = () => kit.fileVenvTrustStore(userFile());

test("trust a script container recorded in session A is honored in a new session B (fresh launch and resume), by content; a venv changed in between is not", () => {
  const real = fs.realpathSync(venv);
  const fp = kit.venvFingerprint(real);
  assert.ok(fp);
  const a = hookSession(sb);
  containerTrusts(a, real, fp);
  anyCall(a); // the hook call after the install merges it
  // Session B: a new launch (the launcher's first merge seeds its container's copy) or a resume (a new session dir too).
  for (const label of ["fresh launch", "resume"]) {
    const b = hookSession(sb);
    if (label === "fresh launch") {
      syncVenvTrust(sessionFile(b), userFile()); // launcher.mjs trustSync before claude starts
    } else {
      anyCall(b);
    }
    assert.equal(engineStore().trusted(real), fp, `${label}: the engine's store`);
    assert.equal(kit.fileVenvTrustStore(sessionFile(b)).trusted(real), fp, `${label}: the script container's copy (trustedBefore of a decided install)`);
  }
  // Changed since (a package edited outside a decided install): the recorded fingerprint no longer matches.
  fs.writeFileSync(path.join(venv, "lib", "python3.12", "site-packages", "pkg.py"), "x = 2  # changed\n");
  assert.notEqual(kit.venvFingerprint(real), engineStore().trusted(real), "a changed environment is untrusted again");
});

test("a run's revocation in one session reaches the user's file; an older session's copy never brings it back; a session that recorded trust before this release is migrated", () => {
  const dir = path.join(sb.dir, "env-x");
  const a = hookSession(sb);
  containerTrusts(a, dir, "a".repeat(64));
  anyCall(a);
  assert.equal(engineStore().trusted(dir), "a".repeat(64));
  const b = hookSession(sb);
  anyCall(b); // B's copy now holds it
  // A run in A revokes it (contain-init revokeVenvTrust).
  const f = sessionFile(a);
  const cur = JSON.parse(fs.readFileSync(f, "utf8"));
  delete cur[dir];
  fs.writeFileSync(f, JSON.stringify(cur));
  anyCall(a);
  assert.equal(engineStore().trusted(dir), null, "revoked for the user");
  anyCall(b);
  assert.equal(engineStore().trusted(dir), null, "B's older copy does not bring it back");
  assert.equal(kit.fileVenvTrustStore(sessionFile(b)).trusted(dir), null, "and B's copy follows");
  // Migration: a session dir with trust and no merge base yet.
  const m = hookSession(sb);
  fs.mkdirSync(path.dirname(sessionFile(m)), { recursive: true });
  fs.writeFileSync(sessionFile(m), JSON.stringify({ [path.join(sb.dir, "env-old")]: "b".repeat(64) }));
  anyCall(m);
  assert.equal(engineStore().trusted(path.join(sb.dir, "env-old")), "b".repeat(64));
});

test("the user's trust file is in Enclawed Code's protected state: the agent cannot write or read it", () => {
  const s = hookSession(sb);
  anyCall(s);
  const f = userFile();
  assert.ok(fs.existsSync(f));
  assert.equal(fs.statSync(f).mode & 0o077, 0);
  for (const [tool, input] of [
    ["Write", { file_path: f, content: "{}" }],
    ["Edit", { file_path: f, old_string: "{", new_string: "{ " }],
    ["Bash", { command: `echo '{}' > ${JSON.stringify(f)}` }],
    ["Bash", { command: `cat ${JSON.stringify(f)}` }],
  ]) {
    const o = runHook(sb, pre(sb, tool, input), {}, { session: s }).out?.hookSpecificOutput;
    assert.equal(o?.permissionDecision, "deny", `${tool}: ${o?.permissionDecision} ${o?.permissionDecisionReason}`);
  }
});
