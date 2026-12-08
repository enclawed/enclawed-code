import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// enclawed 2.0.9 Decision.inlineShape: an "always" on inline Python (python -c, a here-document) or a
// Python script (with the project modules it imports) remembers its SHAPE, saved like any remembered
// approval (audit record, second factor) and shown by the engine's scope text; never answered at the
// prompt by an exact match; the active shapes go back to the engine as EngineOptions.pythonInlineShapes.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { after, before, test } from "node:test";
import { LockedAuditLog } from "../src/audit.mjs";
import { activePythonRunShapes, describeMatch, isPythonRunMatch, matchingRule, rememberable, removeRule, ruleStorePath, validMatch } from "../src/approval-rules.mjs";
import { loadFramework } from "../src/framework.mjs";
import { engineOptionsOf } from "../src/gate.mjs";
import { kit } from "../src/kit.mjs";
import { rememberedApprovals } from "../src/launcher.mjs";
import { auditLogPath } from "../src/paths.mjs";
import { protectedPaths } from "../src/session.mjs";
import { sandbox } from "./helpers.mjs";

const usable = typeof kit.validPythonInlineMatch === "function";
let sb;
let fw;
let audit;
before(async () => {
  sb = sandbox();
  ({ fw } = await loadFramework());
  audit = new LockedAuditLog(fw, auditLogPath(sb.env));
});
after(() => sb.cleanup());

const shapes = () => {
  const proj = fs.realpathSync(sb.project);
  const venv = path.join(sb.dir, "env");
  return {
    inline: { kind: "python-inline", tool: "Bash", interpreter: path.join(venv, "bin", "python3.12"), venv, code: "-c", projectDir: proj, writeDirs: [path.join(proj, "baseline-logs")] },
    script: { kind: "python-script", tool: "Bash", interpreter: path.join(venv, "bin", "python3.12"), venv, script: path.join(proj, "run.py"), digest: "a".repeat(64), projectDir: proj, writeDirs: [] },
  };
};
const person = { via: "fido2", credential: { id: "ab12cd34", label: "work key", credentialId: "never-recorded" } };

test("both shapes are rules: valid, rememberable, described by the engine's scope words", { skip: !usable && "the framework predates inline shapes" }, () => {
  const { inline, script } = shapes();
  for (const m of [inline, script]) {
    assert.ok(isPythonRunMatch(m) && validMatch(m));
    assert.ok(rememberable(m, protectedPaths(sb.env)));
    assert.equal(describeMatch(m), kit.describePythonInlineMatch(m));
  }
  assert.match(describeMatch(inline), /inline Python[^]*still asked/);
  assert.equal(isPythonRunMatch({ ...inline, writeDirs: ["relative"] }), false);
});

test("always saves the shape (audit, no second factor), the prompt never answers it by an exact match, and the hook's options carry the project's active shapes; a removed rule or another project's is not passed", { skip: !usable && "the framework predates inline shapes" }, async () => {
  const { inline, script } = shapes();
  let factors = 0;
  const rem = rememberedApprovals({ env: sb.env, audit, projectDir: sb.project, protectedPaths: protectedPaths(sb.env), nonce: "n", saveFactor: async () => (factors++, person) });
  assert.equal(rem.offer({ rule: inline }), kit.describePythonInlineMatch(inline), "the prompt shows the engine's scope");
  const saved = await rem.save({ id: "t1", tool: "Bash", reason: "x", rule: inline, scope: "project" });
  assert.equal(saved.saved, true, saved.text);
  assert.equal(factors, 0, "no second factor is asked");
  assert.equal((await rem.save({ id: "t2", tool: "Bash", reason: "x", rule: script, scope: "project" })).saved, true);
  // Never answered at the prompt (the engine runs such code contained instead).
  assert.equal(await rem.lookup({ id: "t3", tool: "Bash", reason: "x", rule: inline }), null);
  // Same shape again: nothing to save.
  assert.equal((await rem.save({ id: "t4", tool: "Bash", reason: "x", rule: inline, scope: "project" })).already, true);
  const auditFile = auditLogPath(sb.env);
  const active = await activePythonRunShapes({ env: sb.env, auditFile, projectDir: sb.project });
  assert.equal(active.length, 2);
  assert.ok(active.some((m) => kit.samePythonInlineMatch(m, inline)) && active.some((m) => kit.samePythonInlineMatch(m, script)));
  assert.deepEqual(await activePythonRunShapes({ env: sb.env, auditFile, projectDir: sb.dir }), [], "another project");
  // Into the engine's options.
  const o = engineOptionsOf({ policy: fw.defaultOpenPolicy(), projectDir: sb.project, historyStore: null, hardware: () => ({ allowed: true }), pythonInlineShapes: active });
  assert.equal(o.pythonInlineShapes.length, 2);
  // Removed: no longer passed.
  const hit = await matchingRule({ env: sb.env, auditFile, match: inline, projectDir: sb.project });
  await removeRule({ env: sb.env, audit, id: hit.id, by: { via: "test" } });
  const after = await activePythonRunShapes({ env: sb.env, auditFile, projectDir: sb.project });
  assert.equal(after.length, 1);
  assert.ok(kit.samePythonInlineMatch(after[0], script));
  // A rule edited in the store without its created record is not passed.
  const doc = JSON.parse(fs.readFileSync(ruleStorePath(sb.env), "utf8"));
  doc.rules.push({ ...doc.rules[0], id: "deadbeef", match: { ...inline, writeDirs: [] }, createdRecord: "f".repeat(64), removed: null });
  fs.writeFileSync(ruleStorePath(sb.env), JSON.stringify(doc));
  assert.equal((await activePythonRunShapes({ env: sb.env, auditFile, projectDir: sb.project })).length, 1);
  assert.ok(spawnSync("true").status === 0);
});

test("at the hook: inline Python of a remembered shape runs contained instead of asking; without the rule (or of another shape) it asks", { skip: !usable && "the framework predates inline shapes" }, async () => {
  const { hookSession, pre, runHook } = await import("./helpers.mjs");
  // A sandbox of its own (no rule from the tests above).
  const sb = sandbox();
  after(() => sb.cleanup());
  const audit = new LockedAuditLog(fw, auditLogPath(sb.env));
  const { persistentContainmentDir } = await import("../src/venv-trust-sync.mjs");
  // Outside the machine's temporary directories (an environment there is one a contained run would see as its own):
  // /run/user, which the test runner mounts as a private tmpfs.
  let envs;
  try {
    envs = fs.mkdtempSync("/run/user/ecw-pyshape-");
  } catch {
    return; // no such place here
  }
  after(() => fs.rmSync(envs, { recursive: true, force: true }));
  const venv0 = path.join(envs, "work");
  if (spawnSync("python3", ["-m", "venv", "--without-pip", venv0]).status !== 0) {
    return; // no python3 venv here
  }
  const venv = fs.realpathSync(venv0);
  const py = path.join(venv, "bin", "python");
  // The environment is trusted (as a person's approval or a decided install leaves it).
  kit.fileVenvTrustStore(kit.venvTrustFile(persistentContainmentDir(sb.env))).trust(venv, kit.venvFingerprint(venv));
  const proj = fs.realpathSync(sb.project);
  fs.mkdirSync(path.join(proj, "baseline-logs"), { recursive: true });
  spawnSync("git", ["init", "-q"], { cwd: proj });
  fs.writeFileSync(path.join(proj, "README"), "x\n");
  spawnSync("git", ["add", "-A"], { cwd: proj });
  spawnSync("git", ["-c", "user.name=t", "-c", "user.email=t@e.invalid", "commit", "-q", "-m", "i"], { cwd: proj });
  const line = (body) => `${py} -I -c "${body}" > baseline-logs/s.log 2>&1`;
  const s = hookSession(sb);
  const decide = (c) => runHook(sb, pre(sb, "Bash", { command: c }), {}, { session: s }).out?.hookSpecificOutput ?? {};
  // Code Enclawed cannot read: built from text at run time (eval). (Until enclawed 2.0.15 a standard-library
  // module Enclawed does not follow, multiprocessing, asked too; it now runs contained.)
  const before = decide(line("print(eval('1'))"));
  assert.equal(before.permissionDecision, "ask", `${before.permissionDecision} ${before.permissionDecisionReason}`);
  // "always" on it, as the prompt saves the engine's shape (rememberedApprovals.save).
  const shape = { kind: "python-inline", tool: "Bash", interpreter: fs.realpathSync(py), venv, code: "-c", projectDir: proj, writeDirs: [path.join(proj, "baseline-logs")] };
  const rem = rememberedApprovals({ env: sb.env, audit, projectDir: proj, protectedPaths: protectedPaths(sb.env), nonce: "n", saveFactor: async () => person });
  assert.equal((await rem.save({ id: "t9", tool: "Bash", reason: "x", rule: shape, scope: "project" })).saved, true);
  const later = decide(line("import shutil\nprint(eval('2'), shutil.which('ls'))"));
  assert.notEqual(later.permissionDecision, "ask", `${later.permissionDecision} ${later.permissionDecisionReason}`);
  assert.match(String(later.permissionDecisionReason), /contained/i, later.permissionDecisionReason);
  // Another shape (writing elsewhere): still asked.
  fs.mkdirSync(path.join(proj, "other"), { recursive: true });
  const other = decide(`${py} -I -c "print(eval('1'))" > other/s.log 2>&1`);
  assert.equal(other.permissionDecision, "ask", `${other.permissionDecision} ${other.permissionDecisionReason}`);
});

test("the prompt's always offers the engine's shape, not the line's words, when the engine offers one", { skip: !usable && "the framework predates inline shapes" }, async () => {
  const { offeredRule } = await import("../src/hook.mjs");
  const { inline } = shapes();
  const words = { kind: "shell", tool: "Bash", argv: ["python", "-c", "x"], cwd: "/p" };
  assert.deepEqual(offeredRule({ inlineShape: { match: inline, scope: "s" } }, words, null), { rule: inline, noRule: null });
  assert.deepEqual(offeredRule({}, words, null), { rule: words, noRule: null });
  assert.deepEqual(offeredRule({ inlineShape: { match: { kind: "python-inline" } } }, null, "complex"), { rule: null, noRule: "complex" }, "a malformed shape is not offered");
});
