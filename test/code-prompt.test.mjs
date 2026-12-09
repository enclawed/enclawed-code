import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// 0.666.6: saving an "always" rule asks for the second factor's code right after the approval
// line's Enter. That prompt flushes type-ahead, waits for a real line (an empty one, or a terminal's
// focus or mouse report, is not an answer), and says what happened: "no code was given (cancelled)"
// when no code came, never "the device refused the code"; "already remembered, nothing to save" when
// every part is remembered (no second factor asked). The prompt's showing and answer are audited.
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { after, before, test } from "node:test";
import { ruleMatchOf } from "../src/approval-rules.mjs";
import { loadFramework } from "../src/framework.mjs";
import { LockedAuditLog } from "../src/audit.mjs";
import { rememberedApprovals } from "../src/launcher.mjs";
import { auditLogPath } from "../src/paths.mjs";
import { protectedPaths } from "../src/session.mjs";
import { ROOT, auditRecords, sandbox } from "./helpers.mjs";

const haveScript = spawnSync("script", ["--version"]).status === 0;
let sb;
let audit;
before(async () => {
  sb = sandbox();
  const { fw } = await loadFramework();
  audit = new LockedAuditLog(fw, auditLogPath(sb.env));
});
after(() => sb.cleanup());

/** askLine at a real pseudo-terminal (script(1)), fed `steps` ([delay ms, text]); its answer and why it ended. */
function atTerminal(codeEntry, steps) {
  const probe = path.join(sb.dir, "probe.mjs");
  fs.writeFileSync(probe, `import { askLine } from ${JSON.stringify(path.join(ROOT, "src", "tty-question.mjs"))};\nlet why = null;\nconst r = await askLine("code: ", { codeEntry: ${codeEntry}, onEnd: (w) => (why = w), timeoutMs: 8000 });\nconsole.error("RESULT " + JSON.stringify({ r, why }));\n`);
  return new Promise((resolve) => {
    const c = spawn("script", ["-qec", `${process.execPath} ${probe}`, "/dev/null"], { stdio: ["pipe", "pipe", "pipe"] });
    let out = "";
    c.stdout.on("data", (d) => (out += d));
    c.stderr.on("data", (d) => (out += d));
    (async () => {
      for (const [ms, text] of steps) {
        await new Promise((r) => setTimeout(r, ms));
        c.stdin.write(text);
      }
    })();
    c.on("exit", () => resolve(JSON.parse(/RESULT (\{.*\})/.exec(out)?.[1] ?? "null")));
  });
}

test("the code prompt flushes the approval line's leftover Enter, skips terminal reports and empty lines, and takes the code typed", { skip: !haveScript && "no script(1)" }, async () => {
  // The approval line's LF (type-ahead), then a focus report and a bare Enter, then the code.
  const steps = [
    [0, "\n"],
    [400, "\u001b[I"],
    [60, "\r"],
    [60, "123456\r"],
  ];
  assert.deepEqual(await atTerminal(true, steps), { r: "123456", why: null });
  // Without codeEntry (the plain line reader) the focus report reads as Escape: what cancelled the owner's prompt.
  assert.deepEqual(await atTerminal(false, steps), { r: null, why: "escape" });
  // Ctrl-C still cancels, and says so.
  assert.deepEqual(await atTerminal(true, [[400, "\u0003"]]), { r: null, why: "interrupted" });
});

const bash = (command) => ruleMatchOf({ tool: "Bash", input: { command }, cwd: sb.project });
const person = { via: "fido2", credential: { id: "ab12cd34", label: "work key", credentialId: "never-recorded" } };
const remember = (saveFactor) => rememberedApprovals({ env: sb.env, audit, projectDir: sb.project, protectedPaths: protectedPaths(sb.env), nonce: "n1", saveFactor });

test("saving a rule asks no code: the save goes straight through; every part already remembered: nothing to save", async () => {
  let asked = false;
  const factor = async () => {
    asked = true;
    return person;
  };
  const ok = await remember(factor).save({ id: "toolu_s", tool: "Bash", reason: "x", rule: bash("npm ci"), scope: "project" });
  assert.equal(ok.saved, true);
  const again = await remember(factor).save({ id: "toolu_a", tool: "Bash", reason: "x", rule: bash("npm ci"), scope: "project" });
  assert.deepEqual([again.saved, again.already, again.text, asked], [false, true, "approved once; already remembered, nothing to save", false]);
  const notSaved = auditRecords(sb).filter((r) => r.type === "claude-code.approval-rule.not-saved").map((r) => r.payload.reason);
  assert.ok(notSaved.includes("already remembered"), JSON.stringify(notSaved));
});

test("no authenticator code is asked to remember an approval (owner, 2026-12-01); policy changes elsewhere keep purpose policy-change", () => {
  const src = fs.readFileSync(path.join(ROOT, "src", "launcher.mjs"), "utf8");
  assert.doesNotMatch(src, /saveFactor/);
  assert.doesNotMatch(src, /approval-rule\.code-prompt/);
  assert.match(fs.readFileSync(path.join(ROOT, "src", "device-activation.mjs"), "utf8"), /purpose === "policy-change" \? \{ purpose, allowTicket: false \}/);
});

test("every authenticator-code prompt is hidden: the code typed is not shown (readHiddenCode), and no code reader echoes", { skip: !haveScript && "no script(1)" }, async () => {
  const probe = path.join(sb.dir, "hidden.mjs");
  fs.writeFileSync(probe, `import { readHiddenCode } from ${JSON.stringify(path.join(ROOT, "src", "tty-question.mjs"))};\nconst c = await readHiddenCode("Authenticator code (checked by the Enclaweder):");\nconsole.error("RESULT " + JSON.stringify(c));\n`);
  const out = await new Promise((resolve) => {
    const c = spawn("script", ["-qec", `${process.execPath} ${probe}`, "/dev/null"], { stdio: ["pipe", "pipe", "pipe"] });
    let o = "";
    c.stdout.on("data", (d) => (o += d));
    c.stderr.on("data", (d) => (o += d));
    setTimeout(() => c.stdin.write("\n"), 0); // the approval line's Enter, flushed
    setTimeout(() => c.stdin.write("388757\r"), 500);
    c.on("exit", () => resolve(o));
  });
  assert.match(out, /RESULT "388757"/);
  const shown = out.split("RESULT")[0];
  assert.match(shown, /Authenticator code \(checked by the Enclaweder\):/);
  assert.doesNotMatch(shown, /388757/, "the code is not echoed");
  // No code reader in Enclawed Code reads a code with the echoing line reader.
  for (const f of fs.readdirSync(path.join(ROOT, "src")).filter((n) => n.endsWith(".mjs"))) {
    const src = fs.readFileSync(path.join(ROOT, "src", f), "utf8");
    assert.doesNotMatch(src, /readCode: \(q\) => ask\(q\)/, f);
    for (const m of src.matchAll(/askLine\([^)]*codeEntry: true[^)]*\)/g)) {
      assert.match(m[0], /echo: false/, `${f}: ${m[0]}`);
    }
  }
});
