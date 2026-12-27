import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// The first `ecwcode` at a terminal with nothing enrolled enrolls this
// computer's passkey right there (the framework's own enrollment, as
// `ecwctl auth enroll` does), so install to first session is one command.
// The page is the passkey test double (test/fixtures/passkey-double.mjs), so
// every check is still the framework's.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { after, before, beforeEach, test } from "node:test";
import { enrolledBefore, firstRunEnroll, readAuthState, verifyUser } from "../src/auth.mjs";
import { LockedAuditLog } from "../src/audit.mjs";
import { auditLogPath } from "../src/paths.mjs";
import { loadFramework } from "../src/framework.mjs";
import { setTestAuthority } from "../src/authority.mjs";
import { FLAGS, PasskeyDouble, TEST_PACKED_TRUST } from "./fixtures/passkey-double.mjs";
import { sandbox } from "./helpers.mjs";

let sb;
let fw;
let records;
let pk;
const audit = async (r) => {
  records.push(r);
};
const factorsDir = () => path.join(sb.home, ".enclawed", "claude-code", "auth");
const sink = () => {
  let text = "";
  return { write: (s) => ((text += s), true), get text() { return text; } };
};
const run = (extra = {}) => {
  const out = sink();
  return firstRunEnroll({ env: sb.env, audit, interactive: true, out, fw, passkey: pk.ceremony, ...extra }).then((enrolled) => ({ enrolled, out: out.text }));
};

before(async () => {
  sb = sandbox();
  setTestAuthority({ packedTrust: TEST_PACKED_TRUST });
  ({ fw } = await loadFramework());
});
after(() => {
  setTestAuthority(null);
  sb.cleanup();
});
beforeEach(() => {
  fs.rmSync(factorsDir(), { recursive: true, force: true });
  fs.rmSync(auditLogPath(sb.env), { force: true });
  records = [];
  pk = new PasskeyDouble();
});

test("nothing enrolled, at a terminal: the passkey is enrolled there, says so, and then passes the launch's own check", async () => {
  assert.equal(readAuthState(sb.env), null);
  const r = await run();
  assert.equal(r.enrolled, true);
  assert.match(r.out, /^ecwcode: first start\. Enclawed Code needs your passkey, once\./);
  assert.match(r.out, /ecwcode: enrolled passkey \(id [^)]+\)\. Confirm it once more to start\.\n$/);
  assert.equal(readAuthState(sb.env)?.passkeys, 1);
  assert.ok(records.some((x) => x.type === "claude-code.auth.enroll" && x.payload.outcome === "enrolled"));
  // The launch then verifies the new passkey like every launch.
  const v = await verifyUser({ purpose: "launch", env: sb.env, interactive: true, audit, allowTicket: false, passkey: pk.ceremony, say: () => {} });
  assert.ok(v);
});

test("already enrolled: nothing asked, nothing written (the launch verifies as before)", async () => {
  await run();
  const before = fs.readFileSync(path.join(factorsDir(), "factors.json"), "utf8");
  records = [];
  const r = await run();
  assert.equal(r.enrolled, false);
  assert.equal(r.out, "");
  assert.equal(fs.readFileSync(path.join(factorsDir(), "factors.json"), "utf8"), before);
  assert.equal(records.length, 0);
});

test("no person at the terminal (headless, -p): nothing is enrolled, the launch refuses as before", async () => {
  const r = await run({ interactive: false });
  assert.equal(r.enrolled, false);
  assert.equal(r.out, "");
  assert.equal(readAuthState(sb.env), null);
});

test("a passkey that does not verify the person is refused, and nothing is enrolled", async () => {
  pk.flags = FLAGS.UP; // user present, user NOT verified
  await assert.rejects(run(), (e) => e.code === "verification-failed");
  assert.equal(readAuthState(sb.env), null);
});

test("launch order: the first-start enrollment comes before the launch's activation, and not with an Enclaweder held", () => {
  const src = fs.readFileSync(new URL("../src/launcher.mjs", import.meta.url), "utf8");
  const body = src.slice(src.indexOf("export async function launchSession("));
  const first = body.indexOf("await firstRunEnroll(");
  const activation = body.indexOf('await activateLaunch(ctx, { fw, env, held: root?.mode === "held"');
  assert.ok(first > 0 && activation > first, "firstRunEnroll must run before the activation");
  assert.match(body.slice(Math.max(0, first - 300), first), /if \(root\?\.mode !== "held"\)/);
});

test("factors missing but the audit log records an earlier enrollment: nothing is enrolled (the launch refuses, so the loss is seen, not hidden)", async () => {
  // A real record in the real log format, as the launcher writes it.
  const log = new LockedAuditLog(fw, auditLogPath(sb.env));
  await log.append({ type: "claude-code.auth.enroll", actor: "enclawed-code", level: null, payload: { outcome: "enrolled", fmt: "packed" } });
  await log.close();
  assert.equal(enrolledBefore(sb.env), true);
  const r = await run();
  assert.equal(r.enrolled, false);
  assert.equal(r.out, "");
  assert.equal(readAuthState(sb.env), null);
});

test("a refused enrollment on record does not count as an earlier one", async () => {
  const log = new LockedAuditLog(fw, auditLogPath(sb.env));
  await log.append({ type: "claude-code.auth.enroll", actor: "enclawed-code", level: null, payload: { outcome: "refused", code: "verification-failed" } });
  await log.close();
  assert.equal(enrolledBefore(sb.env), false);
  assert.equal((await run()).enrolled, true);
});
