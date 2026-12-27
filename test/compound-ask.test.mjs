import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// A compound line where only its third part needs approval: the prompt and the
// denial Claude gets name that part (and why), with the whole line below it,
// so `ls -la && ...` does not read as asking about ls.
import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { askingSegment, promptText } from "../src/approval.mjs";
import { denialText } from "../src/hook.mjs";
import { pre, runHookAsync, sandbox } from "./helpers.mjs";

let sb;
before(() => {
  sb = sandbox();
});
after(() => sb.cleanup());

// nvidia-smi -L is read-only from enclawed 2.0.3 on; setting persistence mode (-pm) asks in every version.
const LINE = "ls -la && which nvcc; nvidia-smi -pm 1 | head; nproc";

test("the gate's reason for the line names the third part; the prompt shows it above the full line", async () => {
  const r = await runHookAsync(sb, pre(sb, "Bash", { command: LINE }));
  const o = JSON.parse(r.stdout).hookSpecificOutput;
  assert.equal(o.permissionDecision, "ask");
  const seg = askingSegment(o.permissionDecisionReason);
  assert.equal(seg.segment, "nvidia-smi -pm 1");
  assert.equal(seg.command, LINE);
  const text = promptText({ tool: "Bash", reason: o.permissionDecisionReason, effect: { summary: `runs ${LINE}` }, expected: "nvidia-smi kqz", timeoutMs: 300000, color: false, cols: 120, command: LINE, askingParts: ["nvidia-smi -pm 1"] }).replace(/\r/g, "");
  // The hook decided each part alone: nvidia-smi -pm 1 is the one that needs approval.
  // The part that needs approval is the headline, listed once (never again under "Asking because of").
  assert.ok(text.includes("Claude wants to:   run nvidia-smi -pm 1"), text);
  assert.ok(!text.includes("Asking because of:"), text);
  // Not split by the hook: the reason's part is named, with the caveat that others may ask too.
  const unsplit = promptText({ tool: "Bash", reason: o.permissionDecisionReason, effect: { summary: `runs ${LINE}` }, expected: "nvidia-smi kqz", timeoutMs: 300000, color: false, cols: 120, command: LINE }).replace(/\r/g, "");
  assert.ok(unsplit.replace(/[│\s]+/g, " ").includes("other parts of the line may need approval too"), unsplit);
  assert.ok(text.includes(`Full command:      ${LINE}`), text);
  // Claude's denial after the person said no names the part too.
  const t = denialText({ asked: { effect: null }, deniedByPerson: true, decisionReason: o.permissionDecisionReason });
  assert.ok(t.model.includes(`the person denied this action at Enclawed Code's prompt (it was asked because of: nvidia-smi -pm 1, ${seg.why})`), t.model);
  const n = denialText({ asked: { effect: null, reason: "the person did not approve it" }, decisionReason: o.permissionDecisionReason });
  assert.ok(n.model.includes(`It was asked because of: nvidia-smi -pm 1 (${seg.why}).`), n.model);
});

test("a single command, or a reason with no named part, shows no extra line", () => {
  assert.equal(askingSegment('Enclawed: x. Detail (quoted from the command): "npm". Command (quoted as the agent gave it): "npm install"'), null);
  assert.equal(askingSegment("Enclawed: irreversible action."), null);
});

// Reproducer (website recording, 2026-12-09, Enclawed Code 1.0.22): the person approved `npm test` at Enclawed
// Code's prompt, and the engine then blocked it (a project script runs only contained, and containment was not
// available). Claude Code was told "not approved at Enclawed Code's prompt (approved at Enclawed Code's prompt)":
// the block read as a refusal the person never gave, and the real reason was lost.
test("regression: approved at the prompt, then blocked by the engine: the message says it was approved and gives the engine's reason", () => {
  const engineReason = "Enclawed: npm test runs only contained, and it could not be: this session has no containment for what the agent runs";
  const t = denialText({ asked: { effect: null, reason: "approved at Enclawed Code's prompt", approved: true }, decisionReason: "Enclawed: ask", answerReason: engineReason });
  assert.doesNotMatch(t.person, /not approved/);
  assert.doesNotMatch(t.model, /not approved/);
  assert.match(t.person, /^Blocked by Enclawed Code after you approved it: npm test runs only contained, and it could not be: this session has no containment/);
  assert.match(t.model, /the person approved this at Enclawed Code's prompt, but it could not run: npm test runs only contained/);
  // Not approved stays "not approved", with the prompt's reason.
  const n = denialText({ asked: { effect: null, reason: "no answer in time", approved: false }, decisionReason: "Enclawed: ask" });
  assert.match(n.person, /not approved at its prompt \(no answer in time\)/);
});

test("the hook records whether the person approved, for the message after a block", async () => {
  const fs = await import("node:fs");
  const src = fs.readFileSync(new URL("../src/hook.mjs", import.meta.url), "utf8");
  assert.match(src, /asked\.approved = r\.approved === true;/);
});
