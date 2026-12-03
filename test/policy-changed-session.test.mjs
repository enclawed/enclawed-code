import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// 0.666.6 (owner live): a policy saved from another terminal during a held-root session made the
// device refuse to commit the next decision (another policy than the launch's); the hook told the
// launcher "allow" (the engine's outcome) while Claude Code got "deny", and the launcher read it as
// an unchecked call and stopped claude. Now the launcher learns "deny" for a decision the device did
// not commit, a denial without a commitment is no unchecked call, and the person is told why the
// calls are held and what to do. The session is never stopped for a policy change.
import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { POLICY_CHANGED_HOLD, POLICY_CHANGED_TEXT, decisionAgainstCommitment } from "../src/commitments.mjs";
import { loadFramework } from "../src/framework.mjs";
import { createHookContext, disposeHookContext, reportedDecision, runHook } from "../src/hook.mjs";
import { pre, sandbox } from "./helpers.mjs";

let sb;
let fw;
before(async () => {
  sb = sandbox();
  ({ fw } = await loadFramework());
});
after(() => sb.cleanup());

test("the launcher: a deny (or ask) with no device commitment is no unchecked call; an allow is", () => {
  const ledger = { committed: () => null };
  assert.equal(decisionAgainstCommitment(ledger, "t1", "deny"), null);
  assert.equal(decisionAgainstCommitment(ledger, "t1", "ask"), null);
  assert.match(decisionAgainstCommitment(ledger, "t1", "allow"), /without a device commitment/);
  // With a commitment, the reported decision must be the signed one.
  assert.match(decisionAgainstCommitment({ committed: () => ({ decision: "allow" }) }, "t1", "deny"), /the device signed allow/);
});

test("the hook: the device refuses to commit under a changed policy, so the call is blocked, the launcher learns deny, and the person is told the calls are held until restart or the previous policy is back", async () => {
  assert.equal(reportedDecision({ outcome: "allow", codes: ["device-commit-failed"] }), "deny");
  assert.equal(reportedDecision({ outcome: "allow", codes: [] }), "allow");
  const input = pre(sb, "Bash", { command: "ls" });
  const ctx = await createHookContext({
    env: sb.env,
    input,
    overrides: {
      fw,
      hardware: async () => ({ allowed: true }),
      auditPath: sb.auditFile,
      commit: async () => {
        throw new Error(POLICY_CHANGED_TEXT);
      },
    },
  });
  try {
    const r = await runHook(input, ctx);
    const o = r.stdout.hookSpecificOutput;
    assert.equal(o.permissionDecision, "deny");
    assert.ok(o.permissionDecisionReason.includes(POLICY_CHANGED_HOLD), o.permissionDecisionReason);
    assert.match(r.stdout.systemMessage ?? "", /tool calls are held[^]*restart ecwcode/);
  } finally {
    await disposeHookContext(ctx);
  }
});
