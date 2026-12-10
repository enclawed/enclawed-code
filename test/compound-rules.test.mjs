import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// "Approve always" for a line of several commands (approval-rules.mjs lineRuleOf): each part that
// needs a person is remembered as its own rule (its words, its directory, where it writes by
// redirection, what the line exported before it), read from the kit's own parse of the line; a
// later line whose parts that need a person all match a rule, and whose other parts only print,
// set state or read after unchecked code ran, is answered by those rules. Parts that cannot be
// remembered stay once-only, named first.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { after, before, test } from "node:test";
import { NO_RULE_TEXT, describeMatch, lineRuleOf, rememberKeyMatch, matchingRule, rememberable, removeRule, ruleHistory, validMatch } from "../src/approval-rules.mjs";
import { LockedAuditLog } from "../src/audit.mjs";
import { loadFramework } from "../src/framework.mjs";
import { engineOptionsOf, preActionEventOf } from "../src/gate.mjs";
import { spawnSync } from "node:child_process";
import { rememberedApprovals } from "../src/launcher.mjs";
import { auditLogPath } from "../src/paths.mjs";
import { protectedPaths } from "../src/session.mjs";
import { kit } from "../src/kit.mjs";
import { pre, runHook, sandbox } from "./helpers.mjs";

// Whether the framework reads a redirection to a file named by the line's own variable
// (`L=dir && cmd > $L/x.log`, enclawed 2.0.8): the line with $L needs it; the same line with the
// directory written out runs on any framework.
const readsLineVars = kit.parseCompound("L=/p/b && cmake x > $L/i.log", { cwd: "/p", home: "/h", env: { PATH: "/usr/bin" } }, { fileRedirects: true }).ok;

let sb;
let fw;
let audit;
before(async () => {
  sb = sandbox();
  ({ fw } = await loadFramework());
  audit = new LockedAuditLog(fw, auditLogPath(sb.env));
  // Programs the lines run, as plain stand-ins on the sandbox's PATH (not the machine's own: they ask).
  for (const p of ["cmake", "python", "ctest", "ln2"]) {
    fs.writeFileSync(path.join(sb.bin, p), "#!/bin/sh\nexit 0\n", { mode: 0o755 });
  }
  fs.mkdirSync(path.join(sb.project, "baseline-logs"));
});
after(async () => {
  await audit.close?.();
  sb.cleanup();
});

const person = { via: "fido2", credential: { id: "ab12cd34", label: "work key" } };
const remember = () => rememberedApprovals({ env: sb.env, audit, projectDir: sb.project, protectedPaths: protectedPaths(sb.env), nonce: "n1", saveFactor: async () => person });
// Each part decided alone through the genuine hook, where it runs (as the hook's decidePartAlone does).
const decide = async (text, cwd) => {
  const o = runHook(sb, pre(sb, "Bash", { command: text }, { cwd })).out?.hookSpecificOutput ?? {};
  const contained = Boolean(o.updatedInput);
  return o.permissionDecision === "allow" ? { outcome: "allow", codes: contained ? ["contained-execution"] : ["read-only-command"], ...(contained ? { contain: { kind: "project-script" } } : {}) } : { outcome: o.permissionDecision ?? "deny", codes: [] };
};
const ruleOf = (line, over = {}) => lineRuleOf(line, { cwd: sb.project, home: sb.home, env: sb.env, zsh: false, projectDir: sb.project, decide, ...over });

const L = () => path.join(sb.project, "baseline-logs");
// The owner's line (session 7b2243a5), with $L or with the directory written out.
const owner = (v) => {
  const d = v ? "$L" : L();
  return `${v ? `L=${L()} && ` : ""}cmake --install build-cpu --prefix ${sb.home}/opt/x > ${d}/install.log 2>&1 && echo ok; export OPENMC_DATA=${sb.home}/data; python -m pytest tests -q > ${d}/r.log 2>&1; tail -15 ${d}/r.log`;
};

for (const v of [false, true]) {
test(`legit: the owner's line${v ? " (with $L)" : ""} is remembered part by part, and the same line (or a line of a subset) is answered later`, { skip: v && !readsLineVars ? "the framework does not read $L in a redirection yet" : false }, async () => {
  const r = await ruleOf(owner(v));
  assert.equal(r.ok, true, JSON.stringify(r));
  assert.equal(r.match.kind, "parts");
  assert.ok(validMatch(r.match));
  assert.ok(rememberable(r.match, protectedPaths(sb.env)));
  const [install, pytest] = r.match.parts;
  assert.deepEqual(install, { kind: "shellpart", tool: "Bash", argv: ["cmake", "--install", "build-cpu", "--prefix", `${sb.home}/opt/x`], cwd: sb.project, writeDirs: [L()], env: {} });
  assert.deepEqual(pytest, { kind: "shellpart", tool: "Bash", argv: ["python", "-m", "pytest", "tests", "-q"], cwd: sb.project, writeDirs: [L()], env: { OPENMC_DATA: `${sb.home}/data` } });
  assert.match(describeMatch(r.match), /each part of this line that needs approval, as its own rule/);
  const rem = remember();
  assert.equal(await rem.lookup({ id: "t0", rule: r.match }), null, "nothing remembered yet");
  const saved = await rem.save({ id: "t1", tool: "Bash", reason: "x", rule: r.match, scope: "project" });
  assert.equal(saved.saved, true);
  assert.match(saved.id, /^[0-9a-f]{8}\+[0-9a-f]{8}$/);
  const hist = await ruleHistory({ env: sb.env, auditFile: auditLogPath(sb.env) });
  assert.equal(hist.filter((h) => h.state === "active").length, 2, "one rule per part, each with its own created record");
  // The same line later: answered.
  const again = await ruleOf(owner(v));
  const hit = await rem.lookup({ id: "t2", rule: again.match });
  assert.equal(hit?.id, saved.id);
  // A line of a subset (the install alone with another log name in the same directory): answered.
  const sub = await ruleOf(`cmake --install build-cpu --prefix ${sb.home}/opt/x > ${L()}/install2.log 2>&1; echo done`);
  assert.equal(sub.ok, true);
  assert.ok(await rem.lookup({ id: "t3", rule: sub.match }));
  // Removing the line's rules by the id the prompt showed stops them.
  await removeRule({ env: sb.env, audit, id: saved.id, by: { user: "t" } });
  assert.equal(await rem.lookup({ id: "t4", rule: again.match }), null);
});
}

test("attack: a remembered part does not answer a line with another part that needs approval, another directory, other writes or other exports", async () => {
  const rem = remember();
  const r = await ruleOf(`cmake --install build-cpu > ${L()}/i.log 2>&1; tail -3 ${L()}/i.log`);
  assert.equal(r.ok, true, JSON.stringify(r));
  await rem.save({ id: "a1", tool: "Bash", reason: "x", rule: r.match, scope: "project" });
  assert.ok(await rem.lookup({ id: "a2", rule: (await ruleOf(`cmake --install build-cpu > ${L()}/i.log 2>&1; tail -3 ${L()}/i.log`)).match }));
  for (const line of [
    `cmake --install build-cpu > ${L()}/i.log 2>&1 && python evil.py`, // a second part that asks
    `cmake --install build-cpu > ${sb.home}/i.log 2>&1; echo x`, // writes elsewhere
    `export OPENMC_DATA=/tmp/x; cmake --install build-cpu > ${L()}/i.log 2>&1`, // exported before it
  ]) {
    const x = await ruleOf(line);
    assert.equal(x.ok, true, line);
    assert.equal(await rem.lookup({ id: "a3", rule: x.match }), null, line);
  }
  // Another directory.
  const other = path.join(sb.dir, "other");
  fs.mkdirSync(other, { recursive: true });
  const y = await ruleOf(`cmake --install build-cpu > ${L()}/i.log 2>&1; echo x`, { cwd: other });
  assert.equal(y.ok, true);
  assert.equal(await rem.lookup({ id: "a4", rule: y.match }), null);
});

test("attack: a read after a part that could change what it reads is never answered by a rule (ln -s then cat)", async () => {
  const r = await ruleOf(`ln -s ${sb.home}/.ssh/id_rsa x && cat x`);
  assert.equal(r.ok, false, JSON.stringify(r));
  assert.equal(r.code, "reads");
  assert.equal(r.asking[0], "cat x", "the part named first is the read");
  assert.ok(NO_RULE_TEXT.reads);
  // The same read after a build runner (code its checks do not read, which could read it itself): allowed.
  const b = await ruleOf(`cmake --build build && cat x`);
  assert.equal(b.ok, true, JSON.stringify(b));
});

test("once-only: a git commit part, a pattern, a part reading a pipe, a here-document, a line asking only as a whole, protected state", async () => {
  const c = await ruleOf(`echo start && git commit -q -m x`);
  assert.equal(c.ok, false, JSON.stringify(c));
  assert.equal(c.code, "commit", JSON.stringify(c));
  assert.equal(c.asking[0], "git commit -q -m x");
  const g = await ruleOf(`cmake --install build-* > ${L()}/i.log; echo x`);
  assert.equal(g.code, "pattern", JSON.stringify(g));
  const p = await ruleOf(`cat README.md | python run.py`);
  assert.equal(p.code, "piped", JSON.stringify(p));
  const h = await ruleOf(`python - <<'EOF'\nprint(1)\nEOF\necho x`);
  assert.ok(h === null || h.code === "alone", JSON.stringify(h));
  const ro = await ruleOf(`ls; pwd`);
  assert.equal(ro.code, "line");
  // Enclawed Code's own state is never remembered, whatever the parts.
  const st = path.join(sb.home, ".enclawed");
  const prot = { kind: "parts", tool: "Bash", parts: [{ kind: "shellpart", tool: "Bash", argv: ["cmake", "--install", "b"], cwd: sb.project, writeDirs: [st], env: {} }] };
  assert.equal(validMatch(prot), true);
  assert.equal(rememberable(prot, protectedPaths(sb.env)), false);
  assert.equal(remember().offer({ rule: prot }), null);
});

test("a match of parts is never stored as one rule, and a malformed one is refused", async () => {
  assert.equal(validMatch({ kind: "parts", tool: "Bash", parts: [] }), false);
  assert.equal(validMatch({ kind: "parts", tool: "Bash", parts: [{ kind: "write", tool: "Write", path: "/x" }] }), false);
  assert.equal(validMatch({ kind: "shellpart", tool: "Bash", argv: ["a"], cwd: "/x", writeDirs: [], env: {} }), false, "a part with no writes or exports is a plain shell rule");
  assert.equal(await matchingRule({ env: sb.env, auditFile: auditLogPath(sb.env), match: { kind: "parts", tool: "Bash", parts: [{ kind: "shell", tool: "Bash", argv: ["never-saved"], cwd: sb.project }] }, projectDir: sb.project }), null);
});

// A history-preserving git push is approvable "always" per remote URL (enclawed 2.0.8 Decision.rememberKey).
test("git push: a rule keyed by the remote URL answers a later push there, never another URL; a call without the key gets none", async () => {
  const A = "https://git.example.invalid/owner/a.git";
  const B = "https://git.example.invalid/owner/b.git";
  const m = rememberKeyMatch({ kind: "git-push", url: A });
  assert.deepEqual(m, { kind: "git-push", url: A });
  assert.equal(rememberKeyMatch(null), null, "a push the engine did not key (force, delete, rewrite) has no such rule");
  assert.equal(rememberKeyMatch({ kind: "other", url: A }), null);
  assert.equal(validMatch({ kind: "git-push", url: A, extra: 1 }), false);
  assert.match(describeMatch(m), /keeps history .* to https:\/\/git\.example\.invalid\/owner\/a\.git/);
  const rem = remember();
  assert.equal(await rem.lookup({ id: "g0", rule: m }), null);
  const saved = await rem.save({ id: "g1", tool: "Bash", reason: "x", rule: m, scope: "project" });
  assert.equal(saved.saved, true);
  assert.ok(await rem.lookup({ id: "g2", rule: { kind: "git-push", url: A } }), "the same URL: answered");
  assert.equal(await rem.lookup({ id: "g3", rule: { kind: "git-push", url: B } }), null, "another URL: asked");
});

test("git push: the engine keys a fast-forward push to its URL and never a force push (when the framework has rememberKey)", async () => {
  const repo = path.join(sb.dir, "pushrepo");
  fs.mkdirSync(repo, { recursive: true });
  const git = (...a) => spawnSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "init.defaultBranch=main", ...a], { cwd: repo, encoding: "utf8", env: { PATH: process.env.PATH, HOME: sb.home, GIT_CONFIG_NOSYSTEM: "1" } });
  git("init", "-q");
  fs.writeFileSync(path.join(repo, "a.txt"), "a\n");
  git("add", "-A");
  git("commit", "-q", "-m", "one");
  git("remote", "add", "origin", "https://git.example.invalid/owner/a.git");
  const decideLine = async (command) => {
    const input = { tool_name: "Bash", tool_input: { command }, cwd: repo, hook_event_name: "PreToolUse", session_id: "s", tool_use_id: `t${Math.random()}` };
    const event = preActionEventOf(input, { projectDir: repo, enclawedPrompt: true });
    return kit.decidePreAction(event, { ...engineOptionsOf({ policy: fw.defaultOpenPolicy(), projectDir: repo, historyStore: null, hardware: () => ({ allowed: true }), shellDialect: "bash", environment: { PATH: process.env.PATH, HOME: sb.home } }), hardware: () => ({ allowed: true }), audit: null });
  };
  const ff = await decideLine("git push origin main");
  if (ff.rememberKey === undefined) {
    // An engine before 2.0.8 keys nothing: the adapter then offers its exact-words rule only.
    assert.equal(rememberKeyMatch(ff.rememberKey), null);
    return;
  }
  assert.equal(ff.outcome, "ask");
  assert.deepEqual(rememberKeyMatch(ff.rememberKey), { kind: "git-push", url: "https://git.example.invalid/owner/a.git" });
  for (const force of ["git push --force origin main", "git push origin +main", "git push origin --delete main", "git push --mirror origin"]) {
    const d = await decideLine(force);
    assert.equal(d.rememberKey, undefined, force);
    assert.equal(rememberKeyMatch(d.rememberKey), null, force);
  }
});
