import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// ecwctl auth enroll --tpm (enclawed's TPM key with a PIN): a TPM-only install counts as
// enrolled; enrolling needs a person at the terminal.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { after, before, test } from "node:test";
import { readAuthState } from "../src/auth.mjs";
import { runCtl, sandbox } from "./helpers.mjs";

let sb;
before(() => {
  sb = sandbox();
});
after(() => sb.cleanup());

test("enroll --tpm needs a person at the terminal, and names the choices", () => {
  const r = runCtl(sb, ["auth", "enroll", "--tpm"]);
  assert.notEqual(r.status, 0);
  assert.match(r.stderr + r.stdout, /enrolling a TPM key needs a person at the terminal/);
  assert.match(r.stderr + r.stdout, /--tpm/);
  const bad = runCtl(sb, ["auth", "enroll", "--tpm", "--totp"]);
  assert.match(bad.stderr + bad.stdout, /--tpm enrolls a TPM key; it takes neither/);
});

test("a TPM key alone is an enrolled second factor (no endless first-run enrollment)", () => {
  const dir = path.join(sb.dir, "tpm-only-state");
  const auth = path.join(dir, "claude-code", "auth");
  fs.mkdirSync(auth, { recursive: true, mode: 0o700 });
  fs.writeFileSync(path.join(auth, "tpm.json"), JSON.stringify({ v: 1, factors: [{ id: "0123abcd", label: "tpm", pub: "AA==", priv: "AA==", enrolledAt: 1, lastUsedAt: null }] }), { mode: 0o600 });
  const s = readAuthState({ ...sb.env, ENCLAWED_STATE_DIR: dir });
  assert.ok(s, "enrolled");
  assert.equal(s.tpms, 1);
  assert.match(s.method, /tpm/);
});
