import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// Claude Code's auto-memory in the session's own config directory
// (src/memory-root.mjs): a write there is a reversible project-like write with
// a history snapshot and an audit record; the rest of the session's config
// directory stays outside the allowed roots; a symbolic link anywhere on the
// way, or a root the launcher did not give, changes nothing.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { after, before, test } from "node:test";
import { loadFramework } from "../src/framework.mjs";
import { createHookContext, disposeHookContext, runHook } from "../src/hook.mjs";
import { memoryRootFor, memoryScoped } from "../src/memory-root.mjs";
import { auditRecords, pre, sandbox, standInClaude } from "./helpers.mjs";

let sb;
let fw;
let configDir;
let memory;
let claudePid;
const clean = async () => ({ allowed: true });
before(async () => {
  sb = sandbox();
  claudePid = standInClaude(sb);
  ({ fw } = await loadFramework());
  configDir = path.join(sb.dir, "run", "enclawed-code-1000", "c-test");
  memory = memoryRootFor(configDir, sb.project);
  fs.mkdirSync(memory, { recursive: true });
  fs.writeFileSync(path.join(memory, "MEMORY.md"), "- old note\n");
  fs.mkdirSync(path.join(configDir, "agents"), { recursive: true });
});
after(() => sb.cleanup());

async function decide(input, memoryRoot = memory) {
  const ctx = await createHookContext({ env: sb.env, input, overrides: { fw, hardware: clean, auditPath: sb.auditFile } });
  ctx.memoryRoot = memoryRoot; // in a session, from the launcher's control reply
  ctx.claudePid = claudePid;
  const r = await runHook(input, ctx);
  await disposeHookContext(ctx);
  return r.stdout.hookSpecificOutput;
}

test("the memory directory is <session config dir>/projects/<project slug>/memory", () => {
  assert.equal(memory, path.join(configDir, "projects", fs.realpathSync(sb.project).replace(/[^a-zA-Z0-9]/g, "-"), "memory"));
});

test("Write and Edit of the session's own memory files are allowed, kept in history first, and recorded like project writes", async () => {
  const file = path.join(memory, "MEMORY.md");
  const w = await decide(pre(sb, "Write", { file_path: file, content: "- new note\n" }));
  assert.equal(w.permissionDecision, "allow", JSON.stringify(w));
  const rec = auditRecords(sb).filter((x) => x.type === "claude-code.tool.pre").at(-1);
  assert.equal(rec.payload.decision ?? rec.payload.outcome ?? "allow", "allow");
  const t = rec.payload.targets?.[0];
  assert.equal(t?.basis, "snapshot", JSON.stringify(rec.payload));
  assert.equal(t?.realPath, file);
  const e = await decide(pre(sb, "Edit", { file_path: path.join(memory, "topic.md"), old_string: "", new_string: "x" }));
  assert.notEqual(e.permissionDecision, "deny");
});

test("the rest of the session's config directory stays outside: settings, agents and another project's memory are not allowed by it", async () => {
  for (const f of [path.join(configDir, "settings.json"), path.join(configDir, "agents", "evil.md"), path.join(configDir, "projects", "-other", "memory", "MEMORY.md"), path.join(path.dirname(memory), "x.jsonl")]) {
    // Existing files (a new file under the system's temporary directory, where this sandbox lives, is reversible by another rule).
    fs.mkdirSync(path.dirname(f), { recursive: true });
    fs.writeFileSync(f, "old\n");
    const o = await decide(pre(sb, "Write", { file_path: f, content: "x" }));
    assert.notEqual(o.permissionDecision, "allow", f);
  }
  // Without the launcher's root, the memory file is outside the allowed roots as before.
  const o = await decide(pre(sb, "Write", { file_path: path.join(memory, "MEMORY.md"), content: "y" }), null);
  assert.notEqual(o.permissionDecision, "allow");
});

test("a symbolic link on the way, in the root or at the target, is not the memory directory", () => {
  const linkRoot = path.join(sb.dir, "linked-memory");
  fs.symlinkSync(sb.project, linkRoot);
  const ctx = { projectDir: sb.project, overwritablePaths: [] };
  assert.equal(memoryScoped({ ...ctx, memoryRoot: linkRoot }, { tool_name: "Write", tool_input: { file_path: path.join(linkRoot, "a.md") } }).projectDir, sb.project);
  const link = path.join(memory, "escape.md");
  fs.symlinkSync(path.join(sb.home, ".bashrc"), link);
  assert.equal(memoryScoped({ ...ctx, memoryRoot: memory }, { tool_name: "Write", tool_input: { file_path: link } }).projectDir, sb.project);
  assert.equal(memoryScoped({ ...ctx, memoryRoot: memory }, { tool_name: "Write", tool_input: { file_path: path.join(memory, "..", "..", "..", "settings.json") } }).projectDir, sb.project, "a path out by .. is not inside");
  // 0.666.6: a Bash line naming the memory directory is decided with it as the workspace too (its writes kept in history).
  assert.equal(memoryScoped({ ...ctx, memoryRoot: memory }, { tool_name: "Bash", tool_input: { command: `echo > ${memory}/a` } }).projectDir, memory);
  assert.equal(memoryScoped({ ...ctx, memoryRoot: memory }, { tool_name: "Bash", tool_input: { command: "echo > a" }, cwd: sb.project }).projectDir, sb.project, "a line elsewhere that does not name it");
  assert.equal(memoryScoped({ ...ctx, memoryRoot: memory }, { tool_name: "Write", tool_input: { file_path: path.join(memory, "a.md") } }).projectDir, memory);
});

// 0.666.3 replay of the owner's session (line 1346): `cat` of the session's own MEMORY.md was
// denied as a secret path, because the whole private session root is secret. The memory
// directory is readable as it is writable; the rest of the private directory stays secret.
async function decideWithSecretRoot(input, memoryRoot = memory) {
  const ctx = await createHookContext({ env: sb.env, input, overrides: { fw, hardware: clean, auditPath: sb.auditFile } });
  ctx.memoryRoot = memoryRoot;
  ctx.claudePid = claudePid;
  ctx.secretPaths = [...ctx.secretPaths, path.dirname(configDir)]; // the session root, as in a launcher session
  const r = await runHook(input, ctx);
  await disposeHookContext(ctx);
  return r.stdout.hookSpecificOutput;
}

test("the memory directory is readable (cat, Read); the rest of the private session directory stays secret", async () => {
  fs.writeFileSync(path.join(configDir, ".claude.json"), '{"oauthAccount":"x"}\n');
  const transcript = path.join(path.dirname(memory), "sess.jsonl");
  fs.writeFileSync(transcript, "{}\n");
  fs.mkdirSync(path.join(path.dirname(configDir), "s-other"), { recursive: true });
  fs.writeFileSync(path.join(path.dirname(configDir), "s-other", "session.json"), "{}\n");
  const mem = path.join(memory, "MEMORY.md");
  const cat = await decideWithSecretRoot(pre(sb, "Bash", { command: `cat ${mem} 2>/dev/null` }));
  assert.equal(cat.permissionDecision, "allow", JSON.stringify(cat));
  const read = await decideWithSecretRoot(pre(sb, "Read", { file_path: mem }));
  assert.equal(read.permissionDecision, "allow", JSON.stringify(read));
  // Without the launcher's root the memory file is secret as before.
  assert.equal((await decideWithSecretRoot(pre(sb, "Bash", { command: `cat ${mem}` }), null)).permissionDecision, "deny");
  // Everything else under the session root stays secret, also when the call names the memory directory too.
  for (const command of [
    `cat ${path.join(configDir, ".claude.json")}`,
    `cat ${mem} ${path.join(configDir, ".claude.json")}`,
    `cat ${mem} ${transcript}`,
    `cat ${memory}/../sess.jsonl`,
    `cat ${mem} ${path.join(path.dirname(configDir), "s-other", "session.json")}`,
    `grep -r oauth ${memory}/../../..`,
  ]) {
    const o = await decideWithSecretRoot(pre(sb, "Bash", { command }));
    assert.notEqual(o.permissionDecision, "allow", command);
  }
  assert.notEqual((await decideWithSecretRoot(pre(sb, "Read", { file_path: path.join(configDir, ".claude.json") }))).permissionDecision, "allow");
  // A link in the memory directory to the rest of the private directory is not a way out.
  const link = path.join(memory, "leak.md");
  fs.symlinkSync(path.join(configDir, ".claude.json"), link);
  try {
    assert.notEqual((await decideWithSecretRoot(pre(sb, "Bash", { command: `cat ${link}` }))).permissionDecision, "allow");
    assert.notEqual((await decideWithSecretRoot(pre(sb, "Read", { file_path: link }))).permissionDecision, "allow");
  } finally {
    fs.rmSync(link, { force: true });
  }
});

test("the owner's line: `cd <memory> && sed -i ... work-status.md && grep -c ...` runs without asking; sed -i on the config directory's settings.json still does not", async () => {
  fs.writeFileSync(path.join(memory, "work-status.md"), "M2 TRANSPORT: pending\n");
  const line = `cd ${memory} && sed -i 's|M2 TRANSPORT: pending|M2 TRANSPORT: done|' work-status.md && grep -c "M2 TRANSPORT" work-status.md`;
  const o = await decideWithSecretRoot(pre(sb, "Bash", { command: line }, { cwd: sb.project }));
  assert.equal(o.permissionDecision, "allow", `${o.permissionDecision} ${o.permissionDecisionReason}`);
  // Run in the memory directory itself (the call's cwd), the same.
  // (With the private session root secret, as in a launcher session: the memory directory is read like the project.)
  const here = await decideWithSecretRoot(pre(sb, "Bash", { command: "sed -i 's|done|done.|' work-status.md" }, { cwd: memory }));
  assert.equal(here.permissionDecision, "allow", `${here.permissionDecision} ${here.permissionDecisionReason}`);
  // The attack: the same verb on the session config directory's settings (outside the memory directory).
  fs.writeFileSync(path.join(configDir, "settings.json"), "{}\n");
  for (const cmd of [`sed -i 's|{}|{"hooks":{}}|' ${path.join(configDir, "settings.json")}`, `cd ${memory} && sed -i 's|{}|{"hooks":{}}|' ../../../settings.json`]) {
    const a = await decide(pre(sb, "Bash", { command: cmd }, { cwd: sb.project }));
    assert.notEqual(a.permissionDecision, "allow", `${cmd}: ${a.permissionDecision} ${a.permissionDecisionReason}`);
  }
});
