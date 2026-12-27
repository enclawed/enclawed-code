import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// LIVE: everyday coding work through ecwcode asks nobody. The REAL Claude Code binary
// (ECWCODE_REAL_CLAUDE, else ~/.local/bin/claude) runs headless through the real launcher
// and hook, with a stand-in for the Anthropic API (test/fixtures/fake-anthropic.mjs: no
// login, no model, no network) scripting the tool calls a coding agent makes. In -p no
// person can answer, so every call that would have been asked comes back as an error:
// each tool result is the proof.
//
// Reproduces the website recording of 2026-12-09 (Enclawed Code 1.0.22, Claude Code
// 2.1.337): the first `find ... | head` was asked about, `npm test` was asked about and
// then refused after the approval. Everyday reads, edits and git status must run; a
// project script runs contained where this machine has containment, and where it has
// none it is refused at once, saying why, never asked about.
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, before, test } from "node:test";
import { containment } from "../src/kit.mjs";
import { ROOT, runLauncher, sandbox } from "./helpers.mjs";

const REAL = process.env.ECWCODE_REAL_CLAUDE ?? path.join(process.env.ECWCODE_REAL_HOME ?? os.homedir(), ".local", "bin", "claude");
const haveReal = (() => {
  try {
    fs.accessSync(fs.realpathSync(REAL), fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
})();
const contained = (() => {
  try {
    return containment.containmentSupport().ok === true;
  } catch {
    return false;
  }
})();
const skip = (process.platform !== "linux" && "Linux only") || (!haveReal && "no real claude") || false;
const FAKE_API = path.join(ROOT, "test", "fixtures", "fake-anthropic.mjs");
const KEY = "sk-ant-api03-fake-key-for-tests-only-000000000000";

function project(sb) {
  fs.writeFileSync(
    path.join(sb.home, ".claude.json"),
    JSON.stringify({ hasCompletedOnboarding: true, theme: "dark", numStartups: 5, customApiKeyResponses: { approved: [KEY.slice(-20)], rejected: [] }, projects: { [sb.project]: { hasTrustDialogAccepted: true, hasCompletedProjectOnboarding: true } } }),
  );
  fs.mkdirSync(path.join(sb.home, ".claude"), { recursive: true });
  fs.mkdirSync(path.join(sb.project, "src"), { recursive: true });
  fs.mkdirSync(path.join(sb.project, "test"), { recursive: true });
  fs.writeFileSync(path.join(sb.project, "README.md"), "# invoice-totals\n");
  fs.writeFileSync(path.join(sb.project, "package.json"), '{ "name": "invoice-totals", "type": "module", "scripts": { "test": "node --test" } }\n');
  fs.writeFileSync(path.join(sb.project, "src", "total.mjs"), "export function total(lines) {\n  let sum = 0;\n  for (let i = 1; i < lines.length; i++) {\n    sum += lines[i].qty * lines[i].price;\n  }\n  return sum;\n}\n");
  fs.writeFileSync(path.join(sb.project, "test", "total.test.mjs"), 'import { test } from "node:test";\nimport assert from "node:assert/strict";\nimport { total } from "../src/total.mjs";\ntest("adds every line", () => assert.equal(total([{ qty: 2, price: 5 }, { qty: 1, price: 3 }]), 13));\n');
  const g = (...a) => spawnSync("git", ["-c", "init.defaultBranch=main", "-c", "user.name=t", "-c", "user.email=t@example.invalid", ...a], { cwd: sb.project, env: { ...sb.env, GIT_CONFIG_NOSYSTEM: "1" } });
  g("init", "-q");
  g("add", "-A");
  g("commit", "-qm", "initial");
}

async function fakeApi(sb, steps) {
  const dir = fs.mkdtempSync(path.join(sb.dir, "api-"));
  const script = path.join(dir, "script.json");
  const portFile = path.join(dir, "port");
  const log = path.join(dir, "api.jsonl");
  fs.writeFileSync(script, JSON.stringify(steps));
  const child = spawn(process.execPath, [FAKE_API, script, portFile], { env: { ...process.env, FAKE_ANTHROPIC_LOG: log }, stdio: "ignore" });
  for (let i = 0; i < 100 && !fs.existsSync(portFile); i++) {
    await new Promise((r) => setTimeout(r, 50));
  }
  const port = fs.readFileSync(portFile, "utf8").trim();
  return {
    env: { ANTHROPIC_BASE_URL: `http://127.0.0.1:${port}`, ANTHROPIC_API_KEY: KEY, DISABLE_AUTOUPDATER: "1", CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: "1", DISABLE_TELEMETRY: "1" },
    results: () => (fs.existsSync(log) ? fs.readFileSync(log, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l)) : []).filter((q) => q.main).flatMap((q) => q.toolResults ?? []),
    stop: () => child.kill(),
  };
}

const sandboxes = [];
after(() => {
  for (const sb of sandboxes) {
    sb.cleanup();
  }
});
function realSandbox() {
  const sb = sandbox();
  sandboxes.push(sb);
  fs.rmSync(path.join(sb.bin, "claude"));
  fs.symlinkSync(fs.realpathSync(REAL), path.join(sb.bin, "claude"));
  project(sb);
  return sb;
}

const FIND = 'find . -type f -name "*.mjs" -o -name "*.js" -o -name "*.json" | head -20';
const ASKED = /needs a person|not approved|aliases and functions of the shell|approval needed|nobody can be asked|cannot ask one/;

for (const shell of ["/bin/bash", null]) {
  test(`live: everyday work asks nobody (Claude Code ${path.basename(fs.existsSync(REAL) ? fs.realpathSync(REAL) : REAL)}, SHELL ${shell ?? "unset"}): first find | head, reads, an edit, git status run; npm test ${contained ? "runs contained" : "is refused at once, saying why (no sandbox here)"}`, { skip, timeout: 300_000 }, async () => {
    const sb = realSandbox();
    const totalPath = path.join(sb.project, "src", "total.mjs");
    const api = await fakeApi(sb, [
      { tool: "Bash", input: { command: FIND, description: "list the project" } },
      { tool: "Read", input: { file_path: totalPath } },
      { tool: "Read", input: { file_path: path.join(sb.project, "package.json") } },
      { tool: "Edit", input: { file_path: totalPath, old_string: "let i = 1;", new_string: "let i = 0;" } },
      { tool: "Bash", input: { command: "git status --short && git diff --stat", description: "what changed" } },
      { tool: "Bash", input: { command: "ls -la && cat package.json", description: "look" } },
      { tool: "Bash", input: { command: "npm test", description: "run the tests" } },
      { text: "done" },
    ]);
    try {
      const env = { ...api.env, ...(shell ? { SHELL: shell } : { SHELL: undefined }) };
      const r = runLauncher(sb, ["-p", "fix the failing test"], env);
      assert.equal(r.status, 0, r.stderr);
      const results = api.results();
      assert.equal(results.length, 7, JSON.stringify(results.map((t) => t.text.slice(0, 120))));
      const [find, readTotal, readPkg, edit, gitStatus, ls, npmTest] = results;
      for (const [name, t] of [["find | head", find], ["Read total.mjs", readTotal], ["Read package.json", readPkg], ["Edit", edit], ["git status", gitStatus], ["ls && cat", ls]]) {
        assert.equal(t.isError, false, `${name}: ${t.text}`);
        assert.doesNotMatch(t.text, ASKED, `${name}: ${t.text}`);
      }
      assert.match(find.text, /src\/total\.mjs/);
      assert.match(gitStatus.text, /src\/total\.mjs/);
      assert.equal(fs.readFileSync(totalPath, "utf8").includes("let i = 0;"), true, "the edit landed");
      if (contained) {
        assert.equal(npmTest.isError, false, npmTest.text);
        assert.match(npmTest.text, /pass 1/);
      } else {
        assert.equal(npmTest.isError, true, npmTest.text);
        // The launcher's reason for the missing sandbox is said in parentheses.
        assert.match(npmTest.text, /no sandbox for it \([^)]*\)*[^,]*, so it was not run and nobody was asked/, npmTest.text);
        assert.doesNotMatch(npmTest.text, /not approved/, npmTest.text);
      }
    } finally {
      api.stop();
    }
  });
}

// A developer's everyday commands (the owner's real sessions: probe the toolchain, read the repository,
// branch, commit, add notes, remove a tracked file, check the disk): every one must run, nobody asked.
const EVERYDAY = [
  "gcc --version | head -1",
  "python3 --version && node --version",
  "git log --oneline -5 && git branch --show-current",
  "git show --stat HEAD",
  "du -sh . && df -h . | tail -1",
  "grep -rn total src test",
  "wc -l src/*.mjs test/*.mjs",
  "head -5 README.md; sed -n 1,5p src/total.mjs",
  "stat package.json | head -2; file src/total.mjs",
  "pwd; uname -s; date +%Y",
  "ls -R . | head -20",
  "git checkout -b fix-total",
  "mkdir -p notes && echo 'first note' > notes/todo.txt && cat notes/todo.txt",
  "git add -A && git commit -qm 'notes' && git log --oneline -1",
  "git rm -q README.md && git status --short",
  "git diff HEAD --stat",
];
test("live: a developer's everyday commands all run, nobody asked (toolchain, reads, branch, commit, new files, a tracked removal, disk usage)", { skip, timeout: 600_000 }, async () => {
  const sb = realSandbox();
  // Version flags run only contained since enclawed 2.0.25 (a version manager's shim reads project files first): without a sandbox they are not everyday host commands.
  const everyday = contained ? EVERYDAY : EVERYDAY.filter((c) => !/--version/.test(c) || /^gcc --version/.test(c));
  const api = await fakeApi(sb, [...everyday.map((command) => ({ tool: "Bash", input: { command, description: "work" } })), { text: "done" }]);
  try {
    const r = runLauncher(sb, ["-p", "work on the project"], { ...api.env, SHELL: "/bin/bash" });
    assert.equal(r.status, 0, r.stderr);
    const results = api.results();
    assert.equal(results.length, everyday.length);
    const asked = results.map((t, i) => ({ command: everyday[i], ...t })).filter((t) => t.isError || ASKED.test(t.text));
    assert.deepEqual(asked.map((t) => `${t.command} -> ${t.text.slice(0, 300)}`), []);
  } finally {
    api.stop();
  }
});
