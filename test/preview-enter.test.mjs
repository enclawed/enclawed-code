import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// Preview builds only (owner decision 2026-11-29): at Enclawed Code's approval prompt a bare Enter
// approves once, "add" adds an offered tool, d denies; the typed approval text still works. A
// release build keeps the typed text. Gated on the package version being a prerelease, never a
// setting. A stray Enter typed before the prompt appeared (or in its first 0.5 s) never approves.
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { after, before, test } from "node:test";
import { PREVIEW_BUILD, promptText } from "../src/approval.mjs";
import { VERSION } from "../src/version.mjs";
import { ROOT, sandbox } from "./helpers.mjs";

const haveScript = spawnSync("script", ["--version"]).status === 0;
let sb;
before(() => {
  sb = sandbox();
});
after(() => sb.cleanup());

test("the mode follows the build: a prerelease version only", () => {
  assert.equal(PREVIEW_BUILD, /^\d+\.\d+\.\d+-/.test(VERSION));
  const t = promptText({ tool: "Bash", reason: "Enclawed: x", effect: { summary: "runs rm x" }, expected: "rm kqz", timeoutMs: 300000, color: false, quick: true });
  assert.match(t, /Enter = approve once · d = deny/);
  assert.doesNotMatch(t, /type or paste exactly/);
  assert.match(promptText({ tool: "Bash", reason: "Enclawed: x", effect: { summary: "runs rm x" }, expected: "rm kqz", timeoutMs: 300000, color: false }), /type or paste exactly/);
});

/** The approver at a pty in the given mode; `steps`: [delay ms, text]. */
function atPrompt(preview, steps, { toolOffer = null, timeoutMs = 4000 } = {}) {
  const prog = path.join(sb.dir, `p-${Math.random().toString(36).slice(2)}.mjs`);
  fs.writeFileSync(
    prog,
    `import { createApprover } from ${JSON.stringify(path.join(ROOT, "src", "approval.mjs"))};
const calls = [];
const a = createApprover({ code: () => "kqz", timeoutMs: ${timeoutMs}, preview: ${preview}, addTool: async (x) => (calls.push(x), { added: true, text: "added" }) });
const r = await a.ask({ id: "t1", tool: "Bash", reason: "Enclawed: irreversible action", effect: { summary: "cannot be undone: runs rm -rf deploy", irreversible: true, target: { kind: "program", name: "rm" } }${toolOffer ? `, toolOffer: ${JSON.stringify(toolOffer)}` : ""} });
console.log("RESULT" + JSON.stringify({ approved: r.approved, toolAdded: r.toolAdded ?? false, calls }));
process.exit(0);`,
  );
  return new Promise((resolve) => {
    const c = spawn("script", ["-qec", `${process.execPath} ${prog}`, "/dev/null"], { stdio: ["pipe", "pipe", "pipe"] });
    let out = "";
    c.stdout.on("data", (d) => (out += d));
    let at = 0;
    for (const [ms, text] of steps) {
      at += ms;
      setTimeout(() => c.stdin.write(text), at);
    }
    c.on("exit", () => resolve({ ...JSON.parse(out.split("RESULT")[1].trim().split("\n")[0]), screen: out.split("RESULT")[0] }));
  });
}

test("preview: a bare Enter approves once; the typed text still works; d denies; add adds an offered tool", { skip: !haveScript && "no script(1)", timeout: 90_000 }, async () => {
  assert.equal((await atPrompt(true, [[1500, "\r"]])).approved, true);
  assert.equal((await atPrompt(true, [[1500, "rm kqz\r"]])).approved, true);
  assert.equal((await atPrompt(true, [[1500, "d\r"]])).approved, false);
  const add = await atPrompt(true, [[1500, "add\r"]], { toolOffer: { tool: "ToolSearch", policyId: "toolsearch" } });
  assert.equal(add.approved, true);
  assert.equal(add.toolAdded, true);
  assert.match(add.screen, /Enter = approve once[^\n]*add = also add ToolSearch/);
});

test("preview: an Enter typed before the prompt appeared is flushed and never approves", { skip: !haveScript && "no script(1)", timeout: 60_000 }, async () => {
  const r = await atPrompt(true, [[0, "\r"]], { timeoutMs: 3000 });
  assert.equal(r.approved, false);
});

test("preview: an Enter in the prompt's first half second does not approve (the person has not read it yet)", { skip: !haveScript && "no script(1)", timeout: 60_000 }, async () => {
  const prog = path.join(sb.dir, "early.mjs");
  fs.writeFileSync(
    prog,
    `import { createApprover } from ${JSON.stringify(path.join(ROOT, "src", "approval.mjs"))};
const a = createApprover({ code: () => "kqz", timeoutMs: 6000, preview: true });
const r = await a.ask({ id: "t1", tool: "Bash", reason: "Enclawed: x", effect: { summary: "runs rm x", target: { kind: "program", name: "rm" } } });
console.log("RESULT" + JSON.stringify({ approved: r.approved, reason: r.reason }));
process.exit(0);`,
  );
  const r = await new Promise((resolve) => {
    const c = spawn("script", ["-qec", `${process.execPath} ${prog}`, "/dev/null"], { stdio: ["pipe", "pipe", "pipe"] });
    let out = "";
    let sent = false;
    c.stdout.on("data", (d) => {
      out += d;
      if (!sent && out.includes("Enter = approve once")) {
        sent = true;
        c.stdin.write("\r"); // at once, as the prompt appears
        setTimeout(() => c.stdin.write("d\r"), 1500);
      }
    });
    c.on("exit", () => resolve(JSON.parse(out.split("RESULT")[1].trim().split("\n")[0])));
  });
  assert.equal(r.approved, false, JSON.stringify(r));
  assert.match(r.reason, /denied by the person/);
});

test("a release build: a bare Enter approves nothing (the typed text is needed)", { skip: !haveScript && "no script(1)", timeout: 60_000 }, async () => {
  assert.equal((await atPrompt(false, [[1500, "\r"]], { timeoutMs: 3000 })).approved, false);
  assert.equal((await atPrompt(false, [[1500, "rm kqz\r"]])).approved, true);
});
