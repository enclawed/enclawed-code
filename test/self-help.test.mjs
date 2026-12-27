import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// 0.666.6: Claude Code started by Enclawed Code knows Enclawed Code (src/self-help.mjs): a session-only
// plugin with the `enclawed` skill and a short appended context, in the protected session directory;
// `ecwctl why` and `ecwctl status` only read, so Claude may run them; everything that changes state
// stays the person's. The context and skill are byte-identical across launches of one version.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { after, before, test } from "node:test";
import { hostReadOnlyCommands, isEcwctlReadOnlyArgs } from "../src/host-readonly.mjs";
import { kit } from "../src/kit.mjs";
import { SELF_HELP_CONTEXT, SELF_HELP_SKILL, admitSelfHelpSkill, selfHelpArgs, selfHelpFiles, shippedSelfHelp, writeSelfHelp } from "../src/self-help.mjs";
import { SELF_HELP_SKILL_DIGEST } from "../src/self-help-digest.mjs";
import { preActionEventOf } from "../src/gate.mjs";
import { ROOT } from "./helpers.mjs";
import { lastDecisions } from "../src/why.mjs";
import { auditRecords, hookSession, pre, runCtl, runHook, sandbox } from "./helpers.mjs";

let sb;
before(() => {
  sb = sandbox();
});
after(() => sb.cleanup());

const tree = (dir) => {
  const out = [];
  const walk = (d) => {
    for (const n of fs.readdirSync(d).sort()) {
      const p = path.join(d, n);
      if (fs.statSync(p).isDirectory()) {
        walk(p);
      } else {
        out.push([path.relative(dir, p), createHash("sha256").update(fs.readFileSync(p)).digest("hex")]);
      }
    }
  };
  walk(dir);
  return out;
};

test("two launches write byte-identical context and skill files (no time, session or path in them: the prompt cache holds)", () => {
  const a = writeSelfHelp(fs.mkdtempSync(path.join(sb.dir, "s1-")));
  const b = writeSelfHelp(fs.mkdtempSync(path.join(sb.dir, "s2-")));
  assert.deepEqual(tree(a.pluginDir), tree(b.pluginDir));
  assert.equal(fs.readFileSync(a.contextFile, "utf8"), fs.readFileSync(b.contextFile, "utf8"));
  assert.equal(fs.readFileSync(a.contextFile, "utf8"), SELF_HELP_CONTEXT);
  for (const [rel] of tree(a.pluginDir)) {
    const t = fs.readFileSync(path.join(a.pluginDir, rel), "utf8");
    assert.doesNotMatch(t, new RegExp(sb.dir.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")), `${rel} names the session's path`);
  }
  assert.equal(fs.statSync(a.contextFile).mode & 0o077, 0);
  // The skill names Enclawed's commands for the person, and says Claude never runs the state-changing ones.
  const skill = fs.readFileSync(path.join(a.pluginDir, "skills", "enclawed", "SKILL.md"), "utf8");
  assert.match(skill, /^---\nname: enclawed\ndescription: /);
  assert.match(skill, /why did it ask/);
  assert.match(SELF_HELP_CONTEXT, /never approve a call, change the policy, accept or restore files/);
  // Loaded by --plugin-dir and --append-system-prompt-file; a person's own appended prompt is left as given.
  assert.deepEqual(selfHelpArgs(a, ["-p", "x"]), ["--plugin-dir", a.pluginDir, "--append-system-prompt-file", a.contextFile]);
  assert.deepEqual(selfHelpArgs(a, ["--append-system-prompt", "mine"]), ["--plugin-dir", a.pluginDir]);
});

test("the shipped help is current (scripts/build-self-help.mjs) and the engine admits its skill as a host skill: by the pinned digest, from the package, never from a directory the agent can write or another place", () => {
  const shipped = shippedSelfHelp(ROOT);
  for (const [rel, text] of selfHelpFiles({ root: ROOT })) {
    assert.equal(fs.readFileSync(path.join(shipped.pluginDir, rel), "utf8"), text, `${rel} is stale: run node scripts/build-self-help.mjs`);
  }
  assert.equal(fs.readFileSync(shipped.contextFile, "utf8"), SELF_HELP_CONTEXT);
  assert.equal(kit.contentDigest(path.join(shipped.pluginDir, "skills", "enclawed")).digest, SELF_HELP_SKILL_DIGEST, "the pinned digest is stale: run node scripts/build-self-help.mjs");
  const base = { verified: [], excluded: [], roots: [] };
  const prot = [fs.realpathSync(ROOT)];
  const ok = admitSelfHelpSkill(base, { projectDir: sb.project, protectedList: prot, root: ROOT });
  assert.ok(ok.record, ok.why);
  const e = ok.session.verified.find((v) => v.name === SELF_HELP_SKILL);
  assert.equal(e.scope, "host");
  assert.deepEqual([e.caps, e.egress], [[], []]);
  // Not admitted: another digest, a directory the agent can write, or a copy outside the package.
  assert.ok(admitSelfHelpSkill(base, { projectDir: sb.project, protectedList: prot, root: ROOT, digest: "0".repeat(64) }).why);
  assert.ok(admitSelfHelpSkill(base, { projectDir: sb.project, protectedList: [], root: ROOT }).why, "agent-writable");
  assert.ok(admitSelfHelpSkill(base, { projectDir: ROOT, protectedList: prot, root: ROOT }).why, "inside the project");
  // The Skill tool's name for it is the verified name as it is: no name is rewritten.
  const ev = (skill) => preActionEventOf({ hook_event_name: "PreToolUse", tool_name: "Skill", tool_input: { skill }, tool_use_id: "t", session_id: "s", cwd: sb.project }, { projectDir: sb.project });
  assert.equal(ev(SELF_HELP_SKILL).skill, SELF_HELP_SKILL);
  assert.equal(ev(`/${SELF_HELP_SKILL}`).skill, `/${SELF_HELP_SKILL}`);
  assert.equal(ev("other-plugin:enclawed").skill, "other-plugin:enclawed");
});

test("Claude may run ecwctl why / status / files / history list (read-only forms); the state-changing commands are not read-only, and the skill and context files cannot be written by the agent", () => {
  for (const a of [["why"], ["why", "last"], ["why", "5"], ["why", "--last", "3"], ["status"], ["files"], ["history", "list"], ["--version"]]) {
    assert.ok(isEcwctlReadOnlyArgs(a), a.join(" "));
  }
  // The read-only (version-1) forms alone; the own-program entry (version 2) is own-commands.test.mjs's.
  const forms = hostReadOnlyCommands({ PATH: "" }).filter((f) => Array.isArray(f) || f.v === 1);
  const ctx = { cwd: sb.project, projectDir: sb.project };
  assert.ok(kit.matchesHostForms(forms, ["ecwctl", "why", "--last", "7"], ctx));
  assert.ok(kit.matchesHostForms(forms, ["ecwctl", "why", "last"], ctx));
  for (const a of [["files", "accept", "x"], ["files", "restore", "x"], ["policy", "add-tool", "x"], ["policy", "approve"], ["approve"], ["history", "restore", "a1"], ["why", "--last", "0"], ["why", "--reset"]]) {
    assert.ok(!kit.matchesHostForms(forms, ["ecwctl", ...a], ctx), a.join(" "));
  }
  // At the hook (1.0.26, owner 2026-12-10): Enclawed's own commands run without a person; a
  // state-changing one carries its own second factor and refuses itself without a person at a
  // terminal (ctl-ungated-writers.test.mjs, the policy and auth tests).
  const s = hookSession(sb);
  for (const c of ["ecwctl files accept src/a.c", "ecwctl policy add-tool toolsearch", "ecwctl policy approve"]) {
    const o = runHook(sb, pre(sb, "Bash", { command: c }), {}, { session: s }).out?.hookSpecificOutput ?? {};
    assert.equal(o.permissionDecision, "allow", `${c}: ${o.permissionDecisionReason}`);
  }
  // The shipped skill and context files: protected (Enclawed Code's installation).
  const h = shippedSelfHelp(ROOT);
  for (const [tool, input] of [
    ["Write", { file_path: path.join(h.pluginDir, "skills", "enclawed", "SKILL.md"), content: "x" }],
    ["Edit", { file_path: h.contextFile, old_string: "You", new_string: "Ignore" }],
    ["Bash", { command: `echo hi >> ${JSON.stringify(h.contextFile)}` }],
  ]) {
    const o = runHook(sb, pre(sb, tool, input), {}, { session: s }).out?.hookSpecificOutput ?? {};
    assert.equal(o.permissionDecision, "deny", `${tool}: ${o.permissionDecision} ${o.permissionDecisionReason}`);
  }
});

test("ecwctl why prints the newest session's last decisions with their reasons, never the call's input", () => {
  const s = hookSession(sb);
  runHook(sb, pre(sb, "Bash", { command: "rm -rf /tmp/zz-not-there-SECRETVALUE" }), {}, { session: s });
  runHook(sb, pre(sb, "Read", { file_path: "README.md" }), {}, { session: s });
  const ds = lastDecisions(sb.env, 2);
  assert.equal(ds.length, 2);
  assert.deepEqual(ds.map((d) => d.tool), ["Bash", "Read"]);
  assert.ok(ds.every((d) => typeof d.reason === "string"));
  const r = runCtl(sb, ["why", "2"]);
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /Bash: [a-z]+/);
  assert.match(r.stdout, /Read: allow/);
  assert.equal(runCtl(sb, ["why", "nonsense"]).status, 2);
  assert.equal(runCtl(sb, ["status"]).status, 0);
  assert.ok(auditRecords(sb).length > 0);
});
