import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// The question fits the terminal (owner, 2026-12-02: a 12-part ./warmref sweep overflowed the
// screen, the top was lost and the alternate screen cannot scroll). Long sections are cut, each
// saying where the whole text is (`ecwctl question`); what to type always stays on screen; the
// parts that need approval are listed once, and many runs of one program are summarized.
import assert from "node:assert/strict";
import { test } from "node:test";
import { programRuns, promptText } from "../src/approval.mjs";

const SWEEP_ARGS = [
  "--mode emu --nosplit --symblk 1",
  "--mode emu --symblk 1",
  "--mode emu --symblk 2",
  "--mode emu --symblk 4",
  "--mode mixtf32 --symblk 2",
  "--mode mixbf16 --symblk 2",
];
const parts = SWEEP_ARGS.flatMap((a) =>
  ["spread", "degen --group 4"].map((sp) => `./warmref --n 16384 --eps 1e-6 --spec ${sp} ${a.replace("--mode", "--mode")} --iters 3 --quiet >> results/split_n16384.log 2>&1`),
);
const command =
  'for args in "--mode emu --nosplit --symblk 1" "--mode emu --symblk 1" "--mode emu --symblk 2" "--mode emu --symblk 4" "--mode mixtf32 --symblk 2" "--mode mixbf16 --symblk 2"; do for sp in "spread" "degen --group 4"; do\necho "=== $args spec $sp"; ./warmref --n 16384 --eps 1e-6 --spec $sp $args --iters 3 --quiet 2>&1 | grep -E "reference|^iter|refinement|error|CUDA|cuBLAS|cuSOLVER|usage|skipped"; done; done > results/split_n16384.log 2>&1; echo done';
const remember = parts
  .map((p, i) => `(${i + 1}) Bash with exactly these words: ${p.split(/\s+/).map((w) => `"${w}"`).join(" ")}, run in ~/eigenmpi/research/warmref`)
  .join("; ");
const base = {
  tool: "Bash",
  reason:
    "Enclawed: Approve only if intended: it runs code Enclawed can't check. Enclawed can't tell everything this command changes (files no history keeps, the network, settings that decide what runs). It cannot run contained without a person because \"the project could not be snapshotted first: libalmeigen.a is larger than Enclawed's history keeps\".",
  effect: null,
  expected: "for huv",
  timeoutMs: 300_000,
  color: false,
  command,
  askingParts: parts,
  remember,
  home: "/home/u",
};

for (const [cols, rows] of [
  [80, 24],
  [100, 30],
  [120, 30],
  [140, 50],
]) {
  test(`a 12-part sweep fits a ${cols}x${rows} terminal; the approval text and the deny line stay on screen`, () => {
    const lines = promptText({ ...base, cols, rows }).split("\r\n");
    assert.ok(lines.length <= rows - 1, `${lines.length} lines in ${rows} rows:\n${lines.join("\n")}`);
    const text = lines.join("\n");
    assert.match(text, /"for huv"/);
    assert.match(text, /To deny, type d and press Enter\./);
    assert.match(text, /Claude wants to:/);
  });
}

test("smaller than Claude Code needs (60x15): the screen's bottom still holds the approval text and how to deny", () => {
  const lines = promptText({ ...base, cols: 60, rows: 15 }).split("\r\n");
  const bottom = lines.slice(-14).join("\n");
  assert.match(bottom, /"for huv"/);
  assert.match(bottom, /To deny, type d and press Enter\./);
});

test("the parts are listed once, and twelve runs of one program read as one summary", () => {
  const text = promptText({ ...base, cols: 400 }).split("\r\n").join("\n");
  assert.doesNotMatch(text, /Asking because of:/);
  assert.match(text, /run \.\/warmref x12 \(arguments vary\) \(a line with 12 parts that need approval\)/);
  assert.equal(programRuns(["a x", "a y", "b z", "a w"]), "a x3 (arguments vary); b z");
});

test("unlimited (the text `ecwctl question` prints): nothing is cut", () => {
  const text = promptText({ ...base, cols: 100 });
  assert.doesNotMatch(text, /ecwctl question/);
  assert.match(text, /mixbf16 --symblk/);
});

test("a short question is unchanged by fitting", () => {
  const short = { ...base, askingParts: ["make deploy"], command: "make deploy", remember: null };
  assert.equal(promptText({ ...short, cols: 80, rows: 40 }), promptText({ ...short, cols: 80 }));
});
