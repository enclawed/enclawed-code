import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// 0.666.3: what the agent touched (the file-integrity record's trace), at the
// end of a session and in ecwctl files; the session's own temporary
// directory; Claude Code's per-user /tmp folder as host scratch; Enclawed
// Code's own programs pinned by content.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { after, before, test } from "node:test";
import { claudeScratchRoots, hostScratchRootsOf } from "../src/hook.mjs";
import { makePrivateTmp, sessionSummaryLines } from "../src/launcher.mjs";
import { preprocess } from "../src/preprocess.mjs";
import { programPinsFile, programPinsFor, readProgramPins, writeProgramPins } from "../src/program-pins.mjs";
import { hookSession, pre, runCtl, runHook, sandbox } from "./helpers.mjs";

let sb;
before(() => {
  sb = sandbox();
  fs.writeFileSync(path.join(sb.project, "README.md"), "# p\n");
});
after(() => sb.cleanup());

const decision = (r) => r.out?.hookSpecificOutput?.permissionDecision ?? null;

test("a session's end says what the agent touched, executables and build files first, with the call ids and the session in the trace; ecwctl files lists them first", () => {
  const s = hookSession(sb);
  const base = { session_id: "sess-trace", cwd: sb.project, transcript_path: path.join(sb.dir, "t.jsonl"), permission_mode: "default" };
  runHook(sb, { ...base, hook_event_name: "SessionStart", source: "startup" }, {}, { session: s });
  const files = [
    ["Makefile", "all:\n\techo hi\n"],
    ["notes.txt", "hello\n"],
    ["conftest.py", "import os\n"],
  ];
  for (const [name, content] of files) {
    const p = pre(sb, "Write", { file_path: path.join(sb.project, name), content }, base);
    const d = runHook(sb, p, {}, { session: s });
    assert.equal(decision(d), "allow", `${name}: ${d.out?.hookSpecificOutput?.permissionDecisionReason}`);
    fs.writeFileSync(path.join(sb.project, name), content);
    const post = runHook(sb, { ...base, hook_event_name: "PostToolUse", tool_name: "Write", tool_input: p.tool_input, tool_use_id: p.tool_use_id, tool_response: { filePath: path.join(sb.project, name), success: true } }, {}, { session: s });
    assert.equal(post.status, 0, post.stderr);
  }
  const end = runHook(sb, { ...base, hook_event_name: "SessionEnd", reason: "prompt_input_exit" }, {}, { session: s });
  assert.equal(end.status, 0, end.stderr);
  const doc = JSON.parse(fs.readFileSync(path.join(s.dir, "session-summary.json"), "utf8"));
  assert.equal(doc.sessionId, "sess-trace");
  assert.equal(doc.files, 3, JSON.stringify(doc));
  const hi = doc.highlighted.map((h) => h.path).sort();
  assert.deepEqual(hi, ["Makefile", "conftest.py"], JSON.stringify(doc));
  assert.equal((fs.statSync(path.join(s.dir, "session-summary.json")).mode & 0o077), 0);
  const lines = sessionSummaryLines(s.dir);
  assert.match(lines[0], /3 file\(s\) touched by the agent in this session/);
  assert.match(lines[1], /^Run when you test, build or load: review outside Enclawed's checks: (Makefile|conftest\.py), (Makefile|conftest\.py) \(list: ecwctl files\)$/);
  // ecwctl files: the touched section, executables first, with the call ids.
  const r = runCtl(sb, ["files"]);
  const out = `${r.stdout}${r.stderr}`;
  assert.match(out, /Touched by the agent:/, out);
  const first = out.indexOf("Executables, build files, test and tool configuration, package entries");
  const other = out.indexOf("Other files");
  assert.ok(first >= 0 && other > first, out);
  const mk = out.indexOf("Makefile: create", first);
  assert.ok(mk > first && mk < other, out);
  assert.ok(out.indexOf("notes.txt: create") > other, out);
  assert.match(out, /notes\.txt: create; last [^;]+; calls toolu_/);
  // Enclawed Code's own words never read as a planted Enclawed notice when the agent reads them
  // (the input cleaner's spoofed-notice: "Enclawed" then ":" or "]"; 0.666.6: a red warning after `ecwctl files`).
  for (const text of [out, ...lines]) {
    const found = preprocess(text).findings.filter((f) => f.type === "spoofed-notice");
    assert.deepEqual(found, [], text);
  }
  // No summary file: nothing is said.
  assert.deepEqual(sessionSummaryLines(path.join(sb.dir, "nope")), []);
});

test("Claude Code's per-user /tmp folder is host scratch only when it is this user's own 0700 directory, not a link", () => {
  const base = fs.mkdtempSync(path.join(sb.dir, "ctmp-"));
  const uid = process.getuid();
  const dir = path.join(base, `claude-${uid}`);
  assert.deepEqual(claudeScratchRoots({ CLAUDE_CODE_TMPDIR: base }), [], "absent");
  fs.mkdirSync(dir, { mode: 0o700 });
  fs.chmodSync(dir, 0o700);
  assert.deepEqual(claudeScratchRoots({ CLAUDE_CODE_TMPDIR: base }), [fs.realpathSync(dir)]);
  // Readable by others is fine (a Mac's 0755); writable by group or others is not (2026-12-11).
  fs.chmodSync(dir, 0o755);
  assert.deepEqual(claudeScratchRoots({ CLAUDE_CODE_TMPDIR: base }), [fs.realpathSync(dir)], "0755: nobody else writes");
  fs.chmodSync(dir, 0o775);
  assert.deepEqual(claudeScratchRoots({ CLAUDE_CODE_TMPDIR: base }), [], "group write");
  assert.equal(fs.statSync(dir).mode & 0o777, 0o775, "never changed here");
  fs.rmdirSync(dir);
  const real = fs.mkdtempSync(path.join(sb.dir, "elsewhere-"));
  fs.chmodSync(real, 0o700);
  fs.symlinkSync(real, dir);
  assert.deepEqual(claudeScratchRoots({ CLAUDE_CODE_TMPDIR: base }), [], "a link");
  assert.deepEqual(claudeScratchRoots({ CLAUDE_CODE_TMPDIR: "relative" }).every((p) => p.startsWith("/tmp/")), true);
});

test("the session's own temporary directory: mkdtemp 0700 under XDG_RUNTIME_DIR only when that is this user's own 0700 directory outside the project", () => {
  const run = fs.mkdtempSync(path.join(sb.dir, "run-"));
  fs.chmodSync(run, 0o700);
  const t = makePrivateTmp({ XDG_RUNTIME_DIR: run }, sb.project);
  assert.ok(t && t.startsWith(fs.realpathSync(run)), t);
  assert.equal(fs.statSync(t).mode & 0o777, 0o700);
  fs.chmodSync(run, 0o757);
  assert.equal(makePrivateTmp({ XDG_RUNTIME_DIR: run }, sb.project), null, "others may write there");
  assert.equal(makePrivateTmp({}, sb.project), null);
  fs.chmodSync(sb.project, 0o700);
  assert.equal(makePrivateTmp({ XDG_RUNTIME_DIR: sb.project }, sb.project), null, "never the project");
});

test("Enclawed Code's own programs pinned by their module graph: recorded 0600 at an install, read back, passed only for a line that names one", () => {
  const pkg = fs.mkdtempSync(path.join(sb.dir, "pkg-"));
  fs.mkdirSync(path.join(pkg, "bin"));
  fs.mkdirSync(path.join(pkg, "src"));
  fs.writeFileSync(path.join(pkg, "package.json"), JSON.stringify({ name: "enclawed-code", type: "module", bin: { ecwctl: "bin/ecwctl.mjs", ecwcode: "bin/ecwcode.mjs" } }));
  fs.writeFileSync(path.join(pkg, "bin", "ecwctl.mjs"), 'import { x } from "../src/a.mjs";\nconsole.log(x);\n', { mode: 0o755 });
  fs.writeFileSync(path.join(pkg, "src", "a.mjs"), "export const x = 1;\n");
  const r = writeProgramPins(sb.env, { root: pkg, node: null, framework: null, forms: [] });
  assert.equal(r.kind, "module-graph", r.kind);
  assert.deepEqual(r.bins.sort(), ["ecwcode", "ecwctl"]);
  assert.equal(fs.statSync(programPinsFile(sb.env)).mode & 0o077, 0);
  const p = readProgramPins(sb.env);
  assert.equal(p.root, fs.realpathSync(pkg));
  assert.equal(p.pins[0].kind, "module-graph");
  assert.ok(Object.keys(p.pins[0].files).some((f) => f.endsWith(`${path.sep}src${path.sep}a.mjs`)), JSON.stringify(Object.keys(p.pins[0].files)));
  const bash = (command) => ({ tool_name: "Bash", tool_input: { command } });
  assert.equal(programPinsFor(sb.env, bash("ls -la")), null, "a line that names none: the manifest is not even read");
  assert.equal(programPinsFor(sb.env, { tool_name: "Read", tool_input: { file_path: "x" } }), null);
  assert.equal(programPinsFor(sb.env, bash("ecwctl files; git status"))?.[0]?.kind, "module-graph");
  // Readable by others, or malformed: not used.
  fs.chmodSync(programPinsFile(sb.env), 0o644);
  assert.equal(readProgramPins(sb.env), null);
  fs.chmodSync(programPinsFile(sb.env), 0o600);
  fs.writeFileSync(programPinsFile(sb.env), "not json", { mode: 0o600 });
  assert.equal(readProgramPins(sb.env), null);
});

test("ecwctl guards itself as the agent's read-only form: a real run loads only pinned files; without a record it refuses; the person's own ecwctl always runs", () => {
  const ROOT = path.resolve(new URL("..", import.meta.url).pathname);
  const state = fs.mkdtempSync(path.join(sb.dir, "pinstate-"));
  const env = { ...sb.env, ENCLAWED_STATE_DIR: state };
  const run = (args, extra = {}) => spawnSync(process.execPath, [path.join(ROOT, "bin", "ecwctl.mjs"), ...args], { env: { ...env, CLAUDECODE: "1", ...extra }, cwd: sb.project, encoding: "utf8", timeout: 120_000 });
  // No record: the agent's read-only form refuses; the person's runs; another form runs.
  const refused = run(["--version"], { ECWCODE_SESSION: "1" });
  assert.equal(refused.status, 1, refused.stdout);
  assert.match(refused.stderr, /not running: no record of the installed files/);
  assert.equal(run(["--version"]).status, 0, "the person's own ecwctl (even started from a Claude Code session: CLAUDECODE=1)");
  // 1.0.26: the agent runs every ecwctl form on the host (own commands), so every form is guarded in a
  // session; only pin-install (which records the pins again, with the person's factor) is not.
  const other = run(["help", "not-a-command"], { ECWCODE_SESSION: "1" });
  assert.equal(other.status, 1, other.stdout);
  assert.match(other.stderr, /not running: no record of the installed files/);
  assert.doesNotMatch(run(["pin-install"], { ECWCODE_SESSION: "1" }).stderr, /not running: no record of the installed files/);
  // Recorded (as the install records it): the guarded real run works.
  const w = writeProgramPins(env, { root: ROOT });
  assert.equal(w.kind, "module-graph", w.kind);
  for (const args of [["--version"], ["files"], ["policy", "rules"]]) {
    const r = run(args, { ECWCODE_SESSION: "1" });
    assert.equal(r.status, 0, `${args.join(" ")}: ${r.stderr}`);
  }
  // The guard refuses a module outside the pin.
  const stray = path.join(sb.dir, "stray.mjs");
  fs.writeFileSync(stray, "export const y = 2;\n");
  const g = spawnSync(process.execPath, ["--input-type=module", "-e", `const { installGuard } = await import(${JSON.stringify(path.join(ROOT, "src", "module-guard.mjs"))}); await installGuard({ files: {}, trees: {} }); try { await import(${JSON.stringify(stray)}); console.log("LOADED"); } catch (e) { console.log(e.code); }`], { encoding: "utf8" });
  assert.match(g.stdout, /ERR_ENCLAWED_UNPINNED_MODULE/, g.stderr);
  assert.doesNotMatch(g.stdout, /LOADED/);
  // A record readable by others is not used: refused again.
  fs.chmodSync(programPinsFile(env), 0o644);
  assert.equal(run(["--version"], { ECWCODE_SESSION: "1" }).status, 1);
});

test("the session's scratchpad (under its private temporary directory) is host scratch for the engine, only as this user's own 0700 directory, not a link, inside the session's private tmp", () => {
  const priv = fs.realpathSync(fs.mkdtempSync(path.join(sb.dir, "priv-")));
  const pad = path.join(priv, `claude-${process.getuid()}`, "-slug", "sess-1", "scratchpad");
  fs.mkdirSync(pad, { recursive: true, mode: 0o700 });
  fs.chmodSync(pad, 0o700);
  const env = { CLAUDE_CODE_TMPDIR: path.join(sb.dir, "none") };
  const ctx = { session: { privateTmp: priv }, env };
  assert.ok(hostScratchRootsOf(ctx, { scratchpad_dir: pad }).includes(pad));
  // Not the session's: outside its private tmp, a link, open to others, or none reported.
  const elsewhere = fs.realpathSync(fs.mkdtempSync(path.join(sb.dir, "else-")));
  fs.chmodSync(elsewhere, 0o700);
  assert.ok(!hostScratchRootsOf(ctx, { scratchpad_dir: elsewhere }).includes(elsewhere));
  const link = path.join(priv, "link");
  fs.symlinkSync(pad, link);
  assert.ok(!hostScratchRootsOf(ctx, { scratchpad_dir: link }).includes(link));
  fs.chmodSync(pad, 0o775);
  assert.ok(!hostScratchRootsOf(ctx, { scratchpad_dir: pad }).includes(pad), "group may write there");
  assert.ok(!hostScratchRootsOf(ctx, {}).includes(pad));
  assert.deepEqual(hostScratchRootsOf({ session: null, env }, { scratchpad_dir: pad }), [], "no session: nothing");
});

test("Claude Code's per-user folder under the session's own private tmp is host scratch (the launcher's TMPDIR for claude), never one an agent's TMPDIR names; a commit whose message file is in the scratchpad runs without asking", async () => {
  const priv = fs.realpathSync(fs.mkdtempSync(path.join(sb.dir, "ptmp-")));
  fs.chmodSync(priv, 0o700);
  const user = path.join(priv, `claude-${process.getuid()}`);
  const pad = path.join(user, "-proj", "sess-1", "scratchpad");
  fs.mkdirSync(pad, { recursive: true, mode: 0o700 });
  fs.chmodSync(user, 0o700);
  const env = { CLAUDE_CODE_TMPDIR: path.join(sb.dir, "none") };
  assert.ok(hostScratchRootsOf({ session: { privateTmp: priv }, env }, {}).includes(user), "the session's own");
  assert.ok(!hostScratchRootsOf({ session: null, env: { ...env, TMPDIR: priv } }, {}).includes(user), "not from an environment's TMPDIR");
  // The row: a commit with its message in the scratchpad, then read-only git.
  const proj = fs.mkdtempSync(path.join(sb.dir, "gitp-"));
  const g = (...a) => spawnSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "init.defaultBranch=main", ...a], { cwd: proj });
  g("init", "-q");
  fs.writeFileSync(path.join(proj, "a.txt"), "a\n");
  g("add", "-A");
  g("commit", "-qm", "one");
  fs.writeFileSync(path.join(proj, "a.txt"), "b\n");
  g("add", "-A");
  fs.writeFileSync(path.join(pad, "msg.txt"), "two\n");
  const psb = { ...sb, project: proj };
  const s = hookSession(psb, {}, { patch: { privateTmp: priv } });
  const line = `git commit -q -F ${path.join(pad, "msg.txt")} && git log --oneline -1 && git status --short | head`;
  const o = runHook(psb, pre(psb, "Bash", { command: line }), {}, { session: s }).out?.hookSpecificOutput ?? {};
  assert.equal(o.permissionDecision, "allow", `${o.permissionDecision} ${o.permissionDecisionReason}`);
});
