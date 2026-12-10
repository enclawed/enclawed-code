// A device-approved policy change applied to the running session (enclawed 2.0.9 policy transitions).
//
// A session's decisions are committed by the Enclaweder under one policy digest (commitments.mjs
// CommitLedger). When the person adds a tool at Enclawed Code's prompt (the one-code save that has
// the Enclaweder approve the new policy), the launcher can also apply it to this session: the fields
// {sessionNonce, atSeq, previous, fromDigest, toDigest} bound to the chain's place right after the
// current call's commitment, signed by the device with the purpose policy-change (a code the person
// types: a verdict over kit.policyTransitionCommitment), written to the audit log as
// {policyTransition: kit.policyTransitionRecord(...)} before any later call, and every later call
// commits to toDigest. The session's own copy of the policy files (session.mjs snapshotCandidates) is
// then refreshed, so the hook decides under the new policy. Without a held device there is no chain:
// the copy is refreshed and the change applies from the next call. Any failure leaves the session on
// the policy it had (the change applies at the next launch).

import fs from "node:fs";
import { kit } from "./kit.mjs";
import { POLICY_TRANSITION_TYPE } from "./commitments.mjs";

/** Copy the person's policy files, as they are now, over the session's own copies (session.mjs snapshotCandidates). */
export function refreshPolicySnapshot(session) {
  for (const c of session?.policyCandidates ?? []) {
    if (c.kind === "managed" || typeof c.original !== "string") {
      continue;
    }
    let text = null;
    try {
      if (fs.statSync(c.original).isFile()) {
        text = fs.readFileSync(c.original);
      }
    } catch {
      text = null;
    }
    if (text === null) {
      fs.rmSync(c.path, { force: true });
    } else {
      const tmp = `${c.path}.${process.pid}.tmp`;
      fs.writeFileSync(tmp, text, { mode: 0o600 });
      fs.renameSync(tmp, c.path);
    }
  }
}

/**
 * Apply `next` (the new effective policy: { digest, canonical }) to the running session.
 * With a ledger: the device verdict for `code` over the transition's commitment, purpose
 * policy-change (`seam`: device-activation.mjs deviceTotpSeam), then the record, in the chain's
 * order, then the audit record, then the session's policy copy. Returns { applied, why, record? }.
 */
export async function applyPolicyTransition({ ledger, seam, code, next, nonce, audit, session }) {
  if (!ledger) {
    refreshPolicySnapshot(session);
    await audit.append({ type: "claude-code.policy.applied-in-session", actor: "enclawed-code", level: null, payload: { nonce, digest: next.digest } }).catch(() => {});
    return { applied: true, why: null };
  }
  if (next.digest === ledger.policyDigest) {
    return { applied: false, why: "the policy did not change" };
  }
  if (typeof code !== "string" || code.trim() === "") {
    return { applied: false, why: "no code was given: the new policy applies from the next session" };
  }
  const fields = ledger.transitionFields(next.digest);
  const commitment = kit.policyTransitionCommitment(fields);
  const access = seam?.access?.() ?? null;
  if (!access) {
    return { applied: false, why: "the Enclaweder cannot be asked now: the new policy applies from the next session" };
  }
  let v;
  try {
    v = await seam.verdict(access, { code: code.trim(), purpose: "policy-change", nonce: Buffer.from(commitment, "hex") });
  } catch (err) {
    return { applied: false, why: `the Enclaweder did not answer (${String(err?.message ?? err).slice(0, 200)})` };
  }
  if (!v?.ok) {
    return { applied: false, why: "the Enclaweder did not accept the code: the new policy applies from the next session" };
  }
  const record = kit.policyTransitionRecord(fields, v.record, next.canonical ?? null);
  try {
    await ledger.applyTransition(record, () => audit.append({ type: POLICY_TRANSITION_TYPE, actor: "enclawed-code", level: null, payload: { nonce, policyTransition: record } }));
  } catch (err) {
    return { applied: false, why: String(err?.message ?? err).slice(0, 300) };
  }
  refreshPolicySnapshot(session);
  return { applied: true, why: null, record };
}

/**
 * After a tool was added at the prompt with ONE code (the save and the device's approval of the new
 * policy): apply it to the running session where that needs no further code. Without a held device
 * (no chain of commitments) it applies at once. With one, the running session's chain would need the
 * device's signature over the transition too, and the engine has no single verdict that both approves
 * the policy and signs the transition yet, so it applies from the next session: never a second code.
 * Returns { applied, why }.
 */
export async function applyAddedTool({ ledger, next, nonce, audit, session }) {
  if (!next || !session) {
    return { applied: false, why: "it applies from your next ecwcode session" };
  }
  if (!ledger) {
    return applyPolicyTransition({ ledger: null, next, nonce, audit, session });
  }
  return { applied: false, why: "it applies from your next ecwcode session (with an Enclaweder, applying it in the running session needs the device to sign the change, which a single code cannot do yet)" };
}
