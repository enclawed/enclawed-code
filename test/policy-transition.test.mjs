import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// enclawed 2.0.9 policy transitions (src/policy-transition.mjs, commitments.mjs): a policy change the
// person approved applies to the RUNNING session. The device signs the transition (purpose
// policy-change) bound to the chain's place, the log carries it before the next call, later calls
// commit to the new digest, and audit verify accepts the chain only with that signature checked.
// Against the simulated device (test/fixtures/totp-sim.mjs) and a stand-in call signature.
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { after, before, test } from "node:test";
import { CommitLedger, POLICY_TRANSITION_TYPE, effectivePolicy, transitionSignatureCheck, verifyLogCommitments } from "../src/commitments.mjs";
import { deviceTotpSeam } from "../src/device-activation.mjs";
import { applyPolicyTransition, refreshPolicySnapshot } from "../src/policy-transition.mjs";
import { SimTotpDevice, totpFramework } from "./fixtures/totp-sim.mjs";
import { sandbox } from "./helpers.mjs";

const KEY = Buffer.alloc(32, 5);
const sign = (c) => ({ sig: createHmac("sha256", KEY).update(c).digest("hex") });
const checkCall = (c, s) => (s?.sig === sign(c).sig ? null : "not signed by the device");
const NONCE = "cd".repeat(16);
const pol = (tools) => effectivePolicy({ policy: { enforceAllowlists: true, allowedTools: new Set(tools), preApprovedIrreversibleTools: new Set() }, options: null, kind: null, note: null });
const A = pol(["read"]);
const B = pol(["read", "toolsearch"]);
const call = (id, over = {}) => ({ callId: id, tool: "Read", inputDigest: "11".repeat(32), decision: "allow", answered: "allow", codes: [], reversible: true, policyIds: ["read"], approvalRoute: "person", approvedBy: null, ...over });

let sb;
before(() => {
  sb = sandbox();
});
after(() => sb.cleanup());

async function heldSession() {
  const dev = new SimTotpDevice();
  const fw = totpFramework(dev);
  const seam = deviceTotpSeam(fw);
  const access = seam.access();
  const devices = [{ pub: access.pubkeyRaw.toString("hex"), uid: access.uid.toString("hex") }];
  const l = new CommitLedger({ sessionNonce: NONCE, policyDigest: A.digest, measurementDigest: "ef".repeat(32), stamps: [], attest: async (c) => sign(c), measurementChanged: () => null });
  const recs = [{ type: "claude-code.launch", payload: { nonce: NONCE, commitments: { v: 1, sessionNonce: NONCE, required: true, policyDigest: A.digest, policy: A.canonical, measurementDigest: "ef".repeat(32), devices } } }];
  const audit = { append: async (r) => recs.push(r) };
  const commit = async (c, digest) => {
    const ev = await l.commit(c, digest);
    recs.push({ type: "claude-code.tool.pre", payload: { callId: c.callId, answered: c.answered, launcherNonce: NONCE, commitmentCall: c, commitment: ev } });
  };
  return { dev, fw, seam, l, recs, audit, commit };
}

test("a change approved on the device applies mid-session: later calls commit to the new policy, the old one is refused, and audit verify accepts the chain only with the transition's signature checked", async () => {
  const { dev, fw, seam, l, recs, audit, commit } = await heldSession();
  await commit(call("a"), A.digest);
  const session = { policyCandidates: [] };
  const r = await applyPolicyTransition({ ledger: l, seam, code: dev.code(), next: B, nonce: NONCE, audit, session });
  assert.equal(r.applied, true, r.why);
  assert.equal(l.policyDigest, B.digest);
  const t = recs.find((x) => x.type === POLICY_TRANSITION_TYPE);
  assert.ok(t, "the transition is in the log");
  assert.equal(t.payload.policyTransition.atSeq, 1);
  assert.equal(t.payload.policyTransition.purpose, "policy-change");
  // A tool the new policy allows, committed under it; a call still under the old digest is refused.
  await commit(call("b", { tool: "ToolSearch", policyIds: ["toolsearch"] }), B.digest);
  await assert.rejects(() => l.commit(call("c"), A.digest), /another policy/);
  recs.push({ type: "claude-code.launch.end", payload: { nonce: NONCE, commitments: l.end() } });
  const ok = verifyLogCommitments(recs, { checkSignature: checkCall, checkTransition: transitionSignatureCheck(fw) });
  assert.equal(ok.ok, true, JSON.stringify(ok.sessions[0]?.issues));
  // Without the transition check (an older verifier), or with a transition another device signed: refused.
  assert.equal(verifyLogCommitments(recs, { checkSignature: checkCall }).ok, false);
  // The same transition signed by another device (not the launch's): refused.
  const dev2 = new SimTotpDevice();
  const seam2 = deviceTotpSeam(totpFramework(dev2));
  const tr = t.payload.policyTransition;
  const v2 = await seam2.verdict(seam2.access(), { code: dev2.code(), purpose: "policy-change", nonce: Buffer.from(tr.commitment, "hex") });
  assert.equal(v2.ok, true);
  const forged = recs.map((x) => (x === t ? { ...x, payload: { ...x.payload, policyTransition: { ...tr, signature: v2.record } } } : x));
  assert.equal(verifyLogCommitments(forged, { checkSignature: checkCall, checkTransition: transitionSignatureCheck(fw) }).ok, false);
});

test("not applied without a good code, or when the policy did not change; the chain stays as it was", async () => {
  const { seam, l, recs, audit, commit } = await heldSession();
  await commit(call("a"), A.digest);
  for (const code of ["", "000000"]) {
    const r = await applyPolicyTransition({ ledger: l, seam, code, next: B, nonce: NONCE, audit, session: { policyCandidates: [] } });
    assert.equal(r.applied, false);
  }
  assert.equal((await applyPolicyTransition({ ledger: l, seam, code: "123456", next: A, nonce: NONCE, audit, session: { policyCandidates: [] } })).applied, false);
  assert.equal(l.policyDigest, A.digest);
  assert.ok(!recs.some((x) => x.type === POLICY_TRANSITION_TYPE));
  // A transition record for another place in the chain is refused by the ledger.
  const f = { ...l.transitionFields(B.digest), atSeq: 7 };
  await assert.rejects(() => l.applyTransition({ v: 1, purpose: "policy-change", ...f, commitment: "x", signature: null }), /not bound to this session's current place/);
});

test("the session's own policy copy follows the person's file once applied (software-only sessions apply at once)", async () => {
  const orig = path.join(sb.dir, "enclawed.json");
  const copy = path.join(sb.dir, "copy.json");
  fs.writeFileSync(orig, '{"v":2}');
  fs.writeFileSync(copy, '{"v":1}');
  const recs = [];
  const r = await applyPolicyTransition({ ledger: null, next: B, nonce: NONCE, audit: { append: async (x) => recs.push(x) }, session: { policyCandidates: [{ kind: "enclawed-code-user", path: copy, original: orig }, { kind: "managed", path: "/nonexistent" }] } });
  assert.equal(r.applied, true);
  assert.equal(fs.readFileSync(copy, "utf8"), '{"v":2}');
  fs.rmSync(orig);
  refreshPolicySnapshot({ policyCandidates: [{ kind: "enclawed-code-user", path: copy, original: orig }] });
  assert.equal(fs.existsSync(copy), false, "a file removed since is removed from the copy too");
});

test("add takes exactly one code: no device, the tool is usable in the same session; with a device, no second code is asked (it applies from the next session until one code can sign both)", async () => {
  const { applyAddedTool } = await import("../src/policy-transition.mjs");
  const { hookSession, pre, runHook, ROOT } = await import("./helpers.mjs");
  // A session started with an allowlist that lacks ToolSearch (asked), then the person's file gains it.
  sb.writePolicy({ enforceAllowlists: true, allowedTools: ["read", "bash"] });
  const s = hookSession(sb);
  const ask = () => runHook(sb, pre(sb, "ToolSearch", { query: "select:Monitor", max_results: 1 }), {}, { session: s }).out?.hookSpecificOutput?.permissionDecision;
  assert.equal(ask(), "ask");
  sb.writePolicy({ enforceAllowlists: true, allowedTools: ["read", "bash", "toolsearch"] });
  const recs = [];
  const r = await applyAddedTool({ ledger: null, next: B, nonce: NONCE, audit: { append: async (x) => recs.push(x) }, session: s.session });
  assert.equal(r.applied, true, r.why);
  assert.equal(ask(), "allow", "usable in the same session");
  // With a held device: nothing is asked, nothing applied, said why.
  const held = await applyAddedTool({ ledger: { policyDigest: A.digest }, next: B, nonce: NONCE, audit: { append: async () => {} }, session: s.session });
  assert.equal(held.applied, false);
  assert.match(held.why, /next ecwcode session/);
  // The launcher's add path asks for exactly one code: the policy save's.
  const src = fs.readFileSync(path.join(ROOT, "src", "launcher.mjs"), "utf8");
  const block = src.slice(src.indexOf("addTool: async"), src.indexOf("remember: rememberedApprovals"));
  assert.equal((block.match(/askLine\(|readHiddenCode\(/g) ?? []).length, 1, "one code prompt in the add path");
});
