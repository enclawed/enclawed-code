import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// 0.666.6 (owner live): `ecwctl policy add-tool toolsearch` with an Enclaweder bound asked for the
// authenticator code twice (the change's second factor, then the device's approval of the new
// policy), and a code works once: the second was refused, the policy stayed saved but unapproved,
// and launches were refused. Now one code, checked by the device for the new policy's digest,
// covers both; and when the device does not approve, the file is put back, so the previous approved
// policy stays in effect. Against the simulated device (test/fixtures/totp-sim.mjs).
import assert from "node:assert/strict";
import fs from "node:fs";
import { after, before, test } from "node:test";
import { approvalsFile, currentEffectivePolicy } from "../src/commitments.mjs";
import { loadFramework } from "../src/framework.mjs";
import { policyCommand } from "../src/policy-cli.mjs";
import { userPolicyPath } from "../src/paths.mjs";
import { SimTotpDevice, totpFramework } from "./fixtures/totp-sim.mjs";
import { sandbox } from "./helpers.mjs";

let sb;
let realFw;
before(async () => {
  sb = sandbox();
  ({ fw: realFw } = await loadFramework());
});
after(() => sb.cleanup());

const io = () => {
  const o = { text: "", write: (s) => (o.text += s) };
  return o;
};

test("with a bound Enclaweder a policy change takes ONE code (the device's approval of the new policy); a refused code puts the file back and the previous approved policy stays in effect", async () => {
  const dev = new SimTotpDevice();
  const fw = { ...realFw, ...totpFramework(dev), bootHardwareRoot: async () => {}, closeHardwareRootSession: () => {} };
  const env = sb.env;
  const recs = [];
  const audit = async (r) => recs.push(r);
  let prompts = 0;
  const good = async () => (prompts++, dev.code());
  const run = (args, readCode) => policyCommand(args, { out: io(), err: io(), fw, env, audit, readCode });
  assert.equal(await run(["add-tool", "read", "bash"], good), 0);
  assert.equal(prompts, 1, "one code for the save and its approval");
  const approved = currentEffectivePolicy(fw, env).digest;
  assert.ok(recs.some((r) => r.type === "claude-code.policy.approved" && r.payload.digest === approved));
  assert.ok(!recs.some((r) => r.type === "auth.second-factor" || r.type === "claude-code.auth.second-factor"), "no separate second-factor prompt");
  const file = userPolicyPath(env);
  const saved = fs.readFileSync(file, "utf8");
  // The same code again (or any wrong one): not approved, so nothing changes.
  const used = dev.code();
  await assert.rejects(() => run(["add-tool", "toolsearch"], async () => used), /did not approve the new policy[^]*nothing was changed, the previous policy stays in effect/);
  assert.equal(fs.readFileSync(file, "utf8"), saved, "the file is put back");
  assert.equal(currentEffectivePolicy(fw, env).digest, approved, "the effective policy is still the approved one");
  assert.ok(recs.some((r) => r.type === "claude-code.policy.change-rolled-back"));
  assert.ok(fs.existsSync(approvalsFile(env)));
});

test("the Enclaweder's owner (the running session's launcher) goes away during the approval: nothing is saved, the approved policy stays in effect", async () => {
  const dev = new SimTotpDevice();
  const sim = totpFramework(dev);
  const env = { ...sb.env, ENCLAWED_STATE_DIR: `${sb.dir}/state-owner-gone` };
  const ok = { ...realFw, ...sim, bootHardwareRoot: async () => {}, closeHardwareRootSession: () => {} };
  const recs = [];
  const audit = async (r) => recs.push(r);
  const run = (fw, args, readCode) => policyCommand(args, { out: io(), err: io(), fw, env, audit, readCode });
  assert.equal(await run(ok, ["add-host", "docs.example.com"], async () => dev.code()), 0);
  const approved = currentEffectivePolicy(ok, env).digest;
  const file = userPolicyPath(env);
  const saved = fs.readFileSync(file, "utf8");
  // The device seam reports an owner that is gone at the verdict (framework broker client lost).
  const gone = { ...ok, deviceTotpVerdict: async () => { throw new Error("the hardware root's owner is gone"); } };
  await assert.rejects(() => run(gone, ["add-host", "arxiv.org", "dspace.mit.edu"], async () => "357964"), /owner is gone[^]*nothing was changed, the previous policy stays in effect/);
  assert.equal(fs.readFileSync(file, "utf8"), saved);
  assert.equal(currentEffectivePolicy(ok, env).digest, approved);
});

test("from the launcher's own prompt (an `add` at the tool offer) the save keeps the launcher's hardware-root session open", async () => {
  const dev = new SimTotpDevice();
  let closed = 0;
  const fw = { ...realFw, ...totpFramework(dev), bootHardwareRoot: async () => {}, closeHardwareRootSession: () => closed++ };
  const env = { ...sb.env, ENCLAWED_STATE_DIR: `${sb.dir}/state-keep` };
  assert.equal(await policyCommand(["add-tool", "toolsearch"], { out: io(), err: io(), fw, env, audit: async () => {}, readCode: async () => dev.code(), keepSession: true }), 0);
  assert.equal(closed, 0, "the owner's session is not closed");
  // (The same 30-second code again: refused, and rolled back; what matters here is the close.)
  await policyCommand(["add-tool", "lsp"], { out: io(), err: io(), fw, env, audit: async () => {}, readCode: async () => dev.code() }).catch(() => {});
  assert.ok(closed > 0, "an ecwctl process closes its own");
});
