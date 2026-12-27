import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// Golden prompts: the owner's two real approval prompts (Enclawed Code 0.666.2, enclawed 2.0.6),
// rendered now. What the person sees: the whole command (or a refusal), the part that asks as the
// headline and in the word to type, plain words (no internal codes, no "Detail (quoted ...)", no
// bare "cannot be undone"), advice that fits the tool, and why the shell was not known when it was not.
import assert from "node:assert/strict";
import { test } from "node:test";
import { partProgramWord, promptText } from "../src/approval.mjs";

const flat = (t) => t.replace(/\r/g, "").replace(/[│┌┐└┘─\s]+/g, " ");

test("golden 1: `ecwctl files; …; python3 -m venv ~/venvs/openmc-gpu && echo venv-created`", () => {
  const cmd = "ecwctl files; git branch --show-current; ls build-cpu/bin/openmc ~/nuclear_data; python3 -m venv ~/venvs/openmc-gpu && echo venv-created";
  const reason = `Enclawed: irreversible action, approve only if intended. This command is not on the read-only allowlist (argument-not-read-only), so it may not be undoable. Because of (quoted from the command): "python3 -m venv ~/venvs/openmc-gpu". Detail (quoted from the command): "python3: only --version". It cannot run contained without a person because "the contained command itself would go through the shell's definitions: the aliases and functions of the shell this command runs in are not known, so no command word can be taken for the program of its name". Command (quoted as the agent gave it): "${cmd}"`;
  const effect = { summary: "cannot be undone: runs ecwctl files; git branch --show-current; ls build-cpu/bin/openmc ~/nuclear_data; python3 -m venv …" };
  assert.equal(partProgramWord("python3 -m venv ~/venvs/openmc-gpu"), "python3");
  const t = flat(promptText({ tool: "Bash", reason, effect, expected: "python3 mgx", timeoutMs: 300000, color: false, cols: 120, command: cmd, home: "/home/u", shellWhy: "no shell snapshot of this session yet", askingParts: ["python3 -m venv ~/venvs/openmc-gpu"] }));
  assert.match(t, /Claude wants to: run python3 -m venv ~\/venvs\/openmc-gpu/, "the headline is the part that asks");
  assert.match(t, /Full command: ecwctl files; git branch --show-current; ls build-cpu\/bin\/openmc ~\/nuclear_data; python3 -m venv ~\/venvs\/openmc-gpu && echo venv-created/);
  assert.match(t, new RegExp(`\\(${cmd.length} characters, sha256 [0-9a-f]{12}\\)`));
  assert.doesNotMatch(t, /\((?:argument-not-read-only|command-not-allowlisted|program-unverified)\)/, "no internal codes");
  assert.doesNotMatch(t, /Detail \(quoted/);
  assert.doesNotMatch(t, /it cannot be undone\./i, "no bare 'cannot be undone'");
  assert.match(t, /Your shell: Enclawed could not read your shell's setup for this call: no shell snapshot of this session yet\./);
  assert.match(t, /"python3 mgx"/, "the word to type is the asking part's");
});

test("golden 2: `~/venvs/openmc-gpu/bin/pip install -q -e \".[test]\" > ~/openmc_gpu/pip-install.log 2>&1; echo …`", () => {
  const cmd = `~/venvs/openmc-gpu/bin/pip install -q -e ".[test]" > ~/openmc_gpu/pip-install.log 2>&1; echo "exit=$?"`;
  const reason = `Enclawed: irreversible action, approve only if intended. A package install runs its install scripts; add --ignore-scripts where the package manager supports it. Command (quoted as the agent gave it): "${cmd.slice(0, 60)}…"`;
  const effect = { summary: `cannot be undone: runs ${cmd.slice(0, 70)}…` };
  const t = flat(promptText({ tool: "Bash", reason, effect, expected: "pip xbe", timeoutMs: 300000, color: false, cols: 120, command: cmd, home: "/home/u" }));
  assert.match(t, /Full command: ~\/venvs\/openmc-gpu\/bin\/pip install -q -e "\.\[test\]" > ~\/openmc_gpu\/pip-install\.log 2>&1; echo "exit=\$\?"/, "the whole line is visible");
  assert.doesNotMatch(t, /--ignore-scripts/, "pip has no --ignore-scripts: no such advice");
  assert.doesNotMatch(t, /it cannot be undone\./i);
  assert.match(t, /"pip xbe"/);
  // npm keeps the advice (it has the option).
  const npm = flat(promptText({ tool: "Bash", reason: reason.replace(cmd.slice(0, 60), "npm install"), effect, expected: "npm xbe", timeoutMs: 300000, color: false, cols: 120, command: "npm install" }));
  assert.match(npm, /--ignore-scripts/);
});
