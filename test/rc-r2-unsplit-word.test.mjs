import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// Review round 2 (R2-A): a line the rule splitter cannot split (a redirection, a newline, &, a
// substitution) gave the kit's word, its FIRST program: a harmless decoy before the part that matters.
// Now the word is fixed ("line") unless it names a destination, and the prompt names every command.
import assert from "node:assert/strict";
import path from "node:path";
import { after, before, test } from "node:test";
import { approvalWord, promptText, unsplitLine } from "../src/approval.mjs";
import { askingPartsOf, compoundParts } from "../src/approval-rules.mjs";
import { loadFramework } from "../src/framework.mjs";
import { engineOptionsOf, preActionEventOf } from "../src/gate.mjs";
import { kit } from "../src/kit.mjs";
import { pre, runHook, sandbox } from "./helpers.mjs";

let sb;
let fw;
before(async () => {
  sb = sandbox();
  ({ fw } = await loadFramework());
});
after(() => sb.cleanup());
const flat = (t) => t.replace(/\r/g, "").replace(/[│┌┐└┘─\s]+/g, " ");

async function kitOf(cmd) {
  const input = { tool_name: "Bash", tool_input: { command: cmd }, cwd: sb.project, hook_event_name: "PreToolUse", session_id: "s", tool_use_id: "t" };
  const event = preActionEventOf(input, { projectDir: sb.project, enclawedPrompt: true });
  const d = await kit.decidePreAction(event, { ...engineOptionsOf({ policy: fw.defaultOpenPolicy(), projectDir: sb.project, historyStore: new fw.HistoryStore({ dir: path.join(sb.dir, "hist"), limits: fw.defaultOpenPolicy().history }), hardware: () => ({ allowed: true }), home: sb.home }), hardware: () => ({ allowed: true }), audit: null });
  const eff = kit.approvalEffect(event, d);
  return { eff, kitWord: kit.approvalConfirmation(eff, "kqz").word };
}

for (const [cmd, decoy, mustShow] of [
  ["touch notes.txt > /dev/null; git push --force origin main", "touch", "git push --force origin main"],
  ["echo ok >> notes.txt && git push --force origin HEAD:main", "echo", "git push --force origin HEAD:main"],
  ["true > /dev/null; npm publish", "true", "npm publish"],
  ["printf x > a.txt\ngit push --force origin main", "printf", null],
  ["a=$(id); npm publish", null, "npm publish"],
  ["sleep 1 & git push --force origin main", "sleep", null],
]) {
  test(`R2-A: ${JSON.stringify(cmd)}: the typed word is never the line's first program; every command is named`, async () => {
    const o = runHook(sb, pre(sb, "Bash", { command: cmd })).out.hookSpecificOutput;
    assert.equal(o.permissionDecision, "ask");
    assert.equal(compoundParts(cmd).ok, false, "the rule splitter rejects it");
    assert.equal(await askingPartsOf(cmd, async () => ({ outcome: "ask", codes: [] })), null, "the hook sends no asking parts");
    const { eff, kitWord } = await kitOf(cmd);
    const w = approvalWord({ kitWord, askingParts: null, effectTarget: eff.target, command: cmd });
    if (decoy) {
      assert.notEqual(w, decoy, `the word is not the decoy (kit: ${kitWord})`);
    }
    assert.equal(w, eff.target?.kind === "host" ? kitWord : "line");
    const t = flat(promptText({ tool: "Bash", reason: o.permissionDecisionReason, effect: eff, expected: `${w} kqz`, timeoutMs: 300000, color: false, cols: 140, command: cmd }));
    assert.match(t, /Claude wants to: run a line of (?:\d+ commands|several commands)/, t);
    if (mustShow) {
      assert.ok(t.includes(mustShow), t);
    }
  });
}

test("R2-A FP: one simple command keeps the kit's word; a destination word stays", async () => {
  assert.equal(unsplitLine("git push --force origin main"), null);
  assert.equal(approvalWord({ kitWord: "git", askingParts: null, effectTarget: { kind: "program", name: "git" }, command: "git push --force origin main" }), "git");
  assert.equal(approvalWord({ kitWord: "attacker", askingParts: null, effectTarget: { kind: "host", name: "collector.attacker-example.net" }, command: "echo x > f; curl https://collector.attacker-example.net/u" }), "attacker");
});
