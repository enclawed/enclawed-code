import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// enclawed 2.0.9 tool offer: a tool not on the person's allowedTools is asked (when a person can be
// asked) with the offer to approve it once or add it (Decision.toolOffer). Enclawed Code's prompt
// renders both; "add" saves the policy with the one-code write (policy-cli.mjs) and the call runs.
// What an administrator or the enclaved flavor's base fixes (adminTools) is never offered.
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { after, before, test } from "node:test";
import { promptText } from "../src/approval.mjs";
import { setTestAuthority } from "../src/authority.mjs";
import { loadFramework } from "../src/framework.mjs";
import { toolOfferOf } from "../src/hook.mjs";
import { adminToolsOf } from "../src/policy.mjs";
import { ROOT, pre, runHook, sandbox } from "./helpers.mjs";

const haveScript = spawnSync("script", ["--version"]).status === 0;
let sb;
let fw;
before(async () => {
  sb = sandbox();
  ({ fw } = await loadFramework());
});
after(() => sb.cleanup());

test("the engine offers a tool the person's enforced allowlist lacks (asked, not refused); the hook maps the offer to the id `add` saves", () => {
  sb.writePolicy({ enforceAllowlists: true, allowedTools: ["read", "bash"] });
  const o = runHook(sb, pre(sb, "ToolSearch", { query: "select:Monitor", max_results: 1 })).out?.hookSpecificOutput ?? {};
  assert.equal(o.permissionDecision, "ask", JSON.stringify(o));
  assert.match(o.permissionDecisionReason, /not on your allowed tools: approve this call once, or allow the tool/);
  assert.deepEqual(toolOfferOf({ codes: ["tool-not-allowlisted"] }, { tool: "ToolSearch", policyIds: ["toolsearch"] }), { tool: "ToolSearch", policyId: "toolsearch" });
  assert.deepEqual(toolOfferOf({ toolOffer: { v: 1, tool: "ToolSearch", policyIds: ["toolsearch"], choices: ["once", "allow-tool"] } }, {}), { tool: "ToolSearch", policyId: "toolsearch" });
  assert.equal(toolOfferOf({ codes: [] }, { tool: "ToolSearch", policyIds: ["toolsearch"] }), null);
  assert.equal(toolOfferOf({ toolOffer: { v: 1, tool: "X", policyIds: ["x"], choices: ["once"] } }, {}), null, "no allow-tool choice: nothing to add");
});

test("an administrator's managed allowlist (or the enclaved base) is adminTools: never offered to the person", () => {
  const managed = path.join(sb.admin, "managed-policy.json");
  fs.writeFileSync(managed, JSON.stringify({ enclawed: { policy: { enforceAllowlists: true, allowedTools: ["read", "bash"] } } }), { mode: 0o644 });
  setTestAuthority(sb.authority);
  try {
    const a = adminToolsOf(fw, { candidates: [{ kind: "managed", path: managed }], flavor: "open" });
    assert.deepEqual([...a.allowedTools].sort(), ["bash", "read"]);
  } finally {
    fs.rmSync(managed);
  }
  assert.equal(adminToolsOf(fw, { candidates: [{ kind: "managed", path: managed }], flavor: "open" }), null, "open flavor, no managed policy: the person's own");
});

test("the prompt renders the offer: allow once, or add the tool", () => {
  const t = promptText({ tool: "ToolSearch", reason: "Enclawed: x", effect: { summary: "uses the tool ToolSearch" }, expected: "toolsear kqz", timeoutMs: 300000, color: false, toolOffer: { tool: "ToolSearch", policyId: "toolsearch" } }).replace(/\r\n {2,}/g, " ");
  assert.match(t, /Claude wants to use ToolSearch, which your policy's allowed tools do not list/);
  assert.match(t, /"toolsear kqz"/);
  assert.match(t, /add ToolSearch to your allowed tools[^"]*"toolsear kqz add"/);
});

/** The approver at a pty: the answer typed, and the addTool calls it made. */
function atPrompt(answer) {
  const prog = path.join(sb.dir, `offer-${Math.random().toString(36).slice(2)}.mjs`);
  fs.writeFileSync(
    prog,
    `import { createApprover } from ${JSON.stringify(path.join(ROOT, "src", "approval.mjs"))};
const calls = [];
const a = createApprover({ code: () => "kqz", timeoutMs: 8000, addTool: async (x) => (calls.push(x), { added: true, text: "approved once; ToolSearch is added to your allowed tools" }) });
const r = await a.ask({ id: "toolu_1", tool: "ToolSearch", reason: "Enclawed: not on your allowed tools", effect: { summary: "uses the tool ToolSearch", target: { kind: "tool", name: "ToolSearch" } }, toolOffer: { tool: "ToolSearch", policyId: "toolsearch" } });
console.log("RESULT" + JSON.stringify({ r, calls }));
process.exit(0);`,
  );
  return new Promise((resolve) => {
    const c = spawn("script", ["-qec", `${process.execPath} ${prog}`, "/dev/null"], { stdio: ["pipe", "pipe", "pipe"] });
    let out = "";
    c.stdout.on("data", (d) => (out += d));
    setTimeout(() => c.stdin.write(answer), 1200);
    c.on("exit", () => resolve(JSON.parse(out.split("RESULT")[1].trim().split("\n")[0])));
  });
}

test("at the prompt: the approval text approves once and adds nothing; the text plus `add` approves and adds the tool", { skip: !haveScript && "no script(1)", timeout: 60_000 }, async () => {
  const once = await atPrompt("toolsear kqz\r");
  assert.equal(once.r.approved, true);
  assert.deepEqual(once.calls, []);
  assert.equal(once.r.toolAdded, undefined);
  const add = await atPrompt("toolsear kqz add\r");
  assert.equal(add.r.approved, true);
  assert.equal(add.r.toolAdded, true);
  assert.deepEqual(add.calls, [{ id: "toolu_1", tool: "ToolSearch", policyId: "toolsearch" }]);
});

test("a running session decides under the policy it started with: a policy saved meanwhile (an `add`, or ecwctl from another terminal) applies from the next session", async () => {
  const { hookSession } = await import("./helpers.mjs");
  sb.writePolicy({ enforceAllowlists: true, allowedTools: ["read", "bash", "toolsearch"] });
  const s = hookSession(sb);
  const call = () => runHook(sb, pre(sb, "ToolSearch", { query: "select:Monitor", max_results: 1 }), {}, { session: s }).out?.hookSpecificOutput?.permissionDecision;
  assert.equal(call(), "allow");
  sb.writePolicy({ enforceAllowlists: true, allowedTools: ["read", "bash"] });
  assert.equal(call(), "allow", "the running session keeps its policy");
  const next = hookSession(sb);
  assert.equal(runHook(sb, pre(sb, "ToolSearch", { query: "select:Monitor", max_results: 1 }), {}, { session: next }).out?.hookSpecificOutput?.permissionDecision, "ask", "the next session reads the new one");
});
