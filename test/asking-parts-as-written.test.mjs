import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// The prompt's "Claude wants to" / "Asking because of" lines show each part of a compound line as
// the agent wrote it (its place in the line), never re-quoted: the owner's
// `grep -n "'--energies'"` was shown as `grep -n ''\''--energies'\'''`.
import assert from "node:assert/strict";
import { test } from "node:test";
import { promptText } from "../src/approval.mjs";
import { partsAsWritten, rememberOfAskedCall } from "../src/approval-rules.mjs";

const LINE = `sed -i "s/ p.add_argument('--energies', type=float/X/" run.py && grep -n "'--energies'" run.py`;
const PARTS = [`sed -i "s/ p.add_argument('--energies', type=float/X/" run.py`, `grep -n "'--energies'" run.py`];

test("the owner's line: each asking part is the exact text of the line, and the prompt shows it so", async () => {
  const r = await rememberOfAskedCall({ call: { tool: "Bash", input: { command: LINE }, cwd: "/tmp/p" }, codes: ["x"], rememberKey: null, decide: async () => ({ outcome: "ask", codes: ["shell:command-not-allowlisted"] }), home: "/home/me", env: { PATH: "/usr/bin" }, zsh: false, projectDir: "/tmp/p", scratchRoots: [] });
  assert.deepEqual(r.askingParts, PARTS);
  for (const p of r.askingParts) {
    assert.ok(LINE.includes(p), p);
  }
  const t = promptText({ tool: "Bash", reason: "Enclawed: x", effect: { summary: "runs a command" }, expected: "640", timeoutMs: 1000, color: false, cols: 200, command: LINE, askingParts: r.askingParts });
  assert.ok(t.includes(`grep -n "'--energies'"`) || t.includes(`grep -n`) && t.includes(`"'--energies'" run.py`), t);
  assert.ok(t.includes(`p.add_argument('--energies', type=float/X/" run.py`), t);
  assert.doesNotMatch(t, /'\\''/);
});

test("a part with no single place in the line keeps its quoted form; repeated parts map to their own places", () => {
  assert.deepEqual(partsAsWritten(LINE, ["echo 'not in the line'"]), ["echo 'not in the line'"]);
  assert.deepEqual(partsAsWritten(`rm "a b" && rm "a b"`, ["rm 'a b'", "rm 'a b'"]), [`rm "a b"`, `rm "a b"`]);
  assert.deepEqual(partsAsWritten(LINE, ["grep -n $X run.py"]), ["grep -n $X run.py"], "a word a shell would expand is never matched");
});
