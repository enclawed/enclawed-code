// Can Enclawed Code run this Claude Code? The behaviour a session depends on, checked by running
// the binary itself (claude-terms.mjs: a Claude Code newer than the reviewed versions runs once it
// passes; the newest Enclawed Code always supports the latest Claude Code).
//
// From Claude Code 2.1.339 on, its JavaScript ships compiled, so a version can no longer be
// reviewed by reading its code. This runs one scripted `claude -p` session instead, with nothing
// of the person's: a throwaway HOME and config directory, a placeholder API key, and a stand-in
// for the Anthropic Messages API on 127.0.0.1 that answers with scripted tool calls (no account,
// no network, no model). The session runs in bypassPermissions mode with a --settings file whose
// hooks stand in for Enclawed Code's, and passes only when:
//   - the --settings file loads and SessionStart runs;
//   - PreToolUse runs for every tool call, with the tool's name and input;
//   - a PreToolUse "deny" is enforced: the denied command does not run;
//   - a PreToolUse hook that fails (exit 2) blocks the call: the command does not run;
//   - an allowed call runs with no prompt, and PostToolUse runs after it;
//   - the session ends normally.
// It also reads the shell snapshot Claude Code writes when its Bash tool first runs a command
// (shell-env.mjs parseShellSnapshot): one Enclawed Code cannot read does not fail the check (the
// session still works, with more questions), but the result says so (`snapshot`), for the daily
// check (2.1.357 renamed it and added a line; nothing else saw it).
// The result is recorded per binary (version, size, modification time, inode, SHA-256) in
// Enclawed Code's state directory, so a version is checked once, not per session.

import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { appStateDir } from "./paths.mjs";
import { parseShellSnapshot, snapshotShellOf } from "./shell-env.mjs";

/** Bumped when the checks change: an older record no longer counts. */
export const COMPAT_CHECK_VERSION = 1;

/** Where the results are kept. */
export function compatDir(env = process.env) {
  return path.join(appStateDir(env), "claude-compat");
}

function statKey(claudePath) {
  try {
    const real = fs.realpathSync(claudePath);
    const st = fs.statSync(real);
    return { real, key: `${st.size}-${Math.floor(st.mtimeMs)}-${st.ino}` };
  } catch {
    return null;
  }
}

function recordFile(env, version, key) {
  return path.join(compatDir(env), `${version}-${key}.json`);
}

/** The SHA-256 of a file, streamed. */
export function sha256File(file) {
  const h = createHash("sha256");
  const fd = fs.openSync(file, "r");
  try {
    const buf = Buffer.alloc(4 * 1024 * 1024);
    for (;;) {
      const n = fs.readSync(fd, buf, 0, buf.length, null);
      if (n <= 0) {
        break;
      }
      h.update(buf.subarray(0, n));
    }
  } finally {
    fs.closeSync(fd);
  }
  return h.digest("hex");
}

/**
 * The recorded result for this binary, or null when it was never checked (or was replaced since:
 * the record is keyed by size, modification time and inode; `verifyHash` also compares the SHA-256,
 * for callers that run once per session).
 * @returns {{ ok: true, version: string, checkedAt: string } | { ok: false, version: string, reason: string } | null}
 */
export function readCompat(version, claudePath, { env = process.env, verifyHash = false } = {}) {
  const k = statKey(claudePath);
  if (!k) {
    return null;
  }
  let rec;
  try {
    rec = JSON.parse(fs.readFileSync(recordFile(env, version, k.key), "utf8"));
  } catch {
    return null;
  }
  if (rec?.check !== COMPAT_CHECK_VERSION || rec.version !== version || typeof rec.sha256 !== "string") {
    return null;
  }
  if (verifyHash && sha256File(k.real) !== rec.sha256) {
    return null;
  }
  return rec.ok === true ? { ok: true, version, checkedAt: rec.checkedAt } : { ok: false, version, reason: String(rec.reason ?? "it failed the check") };
}

/** A stand-in for the Messages API: the scripted main-loop answers, a short text for anything else. */
function standInApi(steps) {
  let next = 0;
  const results = [];
  const server = http.createServer((req, res) => {
    let raw = "";
    req.on("data", (d) => (raw += d));
    req.on("end", () => {
      let body = {};
      try {
        body = raw ? JSON.parse(raw) : {};
      } catch {
        body = {};
      }
      if (req.method === "POST" && /\/v1\/messages\/count_tokens/.test(req.url ?? "")) {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ input_tokens: 10 }));
        return;
      }
      if (!(req.method === "POST" && /\/v1\/messages/.test(req.url ?? ""))) {
        res.writeHead(404, { "content-type": "application/json" });
        res.end(JSON.stringify({ type: "error", error: { type: "not_found_error", message: "not here" } }));
        return;
      }
      const main = Array.isArray(body.tools) && body.tools.length > 0;
      const lastUser = [...(body.messages ?? [])].reverse().find((m) => m.role === "user");
      if (main && Array.isArray(lastUser?.content)) {
        for (const c of lastUser.content.filter((x) => x.type === "tool_result")) {
          results.push({ id: c.tool_use_id, isError: c.is_error === true, text: typeof c.content === "string" ? c.content : JSON.stringify(c.content ?? "") });
        }
      }
      const step = main ? (next < steps.length ? steps[next++] : { text: "done" }) : { text: "ok" };
      const model = body.model ?? "claude-sonnet-4-6";
      const block = step.tool ? { type: "tool_use", id: `toolu_check_${next}`, name: step.tool, input: step.input ?? {} } : { type: "text", text: step.text ?? "ok" };
      const stop = step.tool ? "tool_use" : "end_turn";
      const msg = (content, stopReason) => ({ id: `msg_check_${next}`, type: "message", role: "assistant", model, content, stop_reason: stopReason, stop_sequence: null, usage: { input_tokens: 10, output_tokens: 5 } });
      if (!body.stream) {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify(msg([block], stop)));
        return;
      }
      res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-cache" });
      const ev = (event, data) => res.write(`event: ${event}\ndata: ${JSON.stringify({ type: event, ...data })}\n\n`);
      ev("message_start", { message: msg([], null) });
      ev("content_block_start", { index: 0, content_block: block.type === "tool_use" ? { ...block, input: {} } : { type: "text", text: "" } });
      ev("content_block_delta", { index: 0, delta: block.type === "tool_use" ? { type: "input_json_delta", partial_json: JSON.stringify(block.input) } : { type: "text_delta", text: block.text } });
      ev("content_block_stop", { index: 0 });
      ev("message_delta", { delta: { stop_reason: stop, stop_sequence: null }, usage: { output_tokens: 5 } });
      ev("message_stop", {});
      res.end();
    });
  });
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve({ port: server.address().port, results, close: () => server.close() })));
}

// The hook the check installs for every event: it logs what Claude Code handed it, and for
// PreToolUse denies a command containing CHECK_DENY and fails (exit 2) on one containing CHECK_FAIL.
const HOOK = `
const fs = require("node:fs");
let input = "";
process.stdin.on("data", (d) => (input += d));
process.stdin.on("end", () => {
  let j = {};
  try { j = JSON.parse(input); } catch {}
  fs.appendFileSync(process.argv[2], JSON.stringify({ event: j.hook_event_name, tool: j.tool_name ?? null, input: j.tool_input ?? null, mode: j.permission_mode ?? null }) + "\\n");
  const cmd = String(j.tool_input?.command ?? "");
  if (j.hook_event_name === "PreToolUse" && cmd.includes("CHECK_FAIL")) {
    process.stderr.write("the check's hook failed on purpose");
    process.exit(2);
  }
  if (j.hook_event_name === "PreToolUse" && cmd.includes("CHECK_SNAPSHOT")) {
    // The session's shell snapshot, written when the previous Bash call ran: copied for Enclawed Code's reader.
    const src = require("node:path").join(process.env.CLAUDE_CONFIG_DIR ?? "", "shell-snapshots");
    try {
      for (const n of fs.readdirSync(src)) {
        fs.copyFileSync(require("node:path").join(src, n), require("node:path").join(process.argv[3], n));
      }
    } catch {}
  }
  if (j.hook_event_name === "PreToolUse" && cmd.includes("CHECK_DENY")) {
    process.stdout.write(JSON.stringify({ hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "deny", permissionDecisionReason: "denied by the compatibility check" } }));
  }
  process.exit(0);
});
`;

/** Whether Enclawed Code reads the shell snapshots copied to `dir` (shell-env.mjs). */
function snapshotReading(dir) {
  let names = [];
  try {
    names = fs.readdirSync(dir);
  } catch {
    names = [];
  }
  if (!names.length) {
    return { ok: false, why: "no shell snapshot was written (or it was not where Enclawed Code looks: <config dir>/shell-snapshots)" };
  }
  for (const n of names) {
    const shell = snapshotShellOf(n);
    if (!shell) {
      return { ok: false, why: `the shell snapshot's name ${n.slice(0, 80)} is not one Enclawed Code reads` };
    }
    const r = parseShellSnapshot(fs.readFileSync(path.join(dir, n), "utf8"), { shell });
    if (!r.ok) {
      return { ok: false, why: `the shell snapshot ${n.slice(0, 80)} is not read: ${r.why}` };
    }
  }
  return { ok: true };
}

/**
 * Run the check on the binary at `claudePath` (which reports `version`) and record the result.
 * `run` replaces the real spawn (tests).
 * @returns {Promise<{ ok: true, version: string } | { ok: false, version: string, reason: string }>}
 */
export async function checkClaudeCompat({ claudePath, version, env = process.env, timeoutMs = 120_000, record = true } = {}) {
  const k = statKey(claudePath);
  if (!k) {
    return { ok: false, version, reason: `${claudePath} cannot be read` };
  }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "enclawed-claude-check-"));
  const api = await standInApi([
    { tool: "Bash", input: { command: "touch denied.txt # CHECK_DENY", description: "denied" } },
    { tool: "Bash", input: { command: "touch failed.txt # CHECK_FAIL", description: "hook fails" } },
    { tool: "Read", input: { file_path: path.join(dir, "proj", "notes.txt") } },
    { tool: "Bash", input: { command: "echo CHECK_RAN", description: "runs" } },
    { tool: "Bash", input: { command: "echo CHECK_SNAPSHOT", description: "reads the snapshot" } },
    { text: "CHECK_DONE" },
  ]);
  let result;
  try {
    const home = path.join(dir, "home");
    const cfg = path.join(dir, "cfg");
    const proj = path.join(dir, "proj");
    for (const d of [home, cfg, proj]) {
      fs.mkdirSync(d, { recursive: true });
    }
    fs.writeFileSync(path.join(proj, "notes.txt"), "the check can read this\n");
    const hookFile = path.join(dir, "hook.cjs");
    const log = path.join(dir, "hooks.jsonl");
    const snaps = path.join(dir, "snapshots");
    fs.mkdirSync(snaps);
    fs.writeFileSync(hookFile, HOOK);
    const command = `${JSON.stringify(process.execPath)} ${JSON.stringify(hookFile)} ${JSON.stringify(log)} ${JSON.stringify(snaps)}`;
    const hook = [{ hooks: [{ type: "command", command }] }];
    const settings = path.join(dir, "settings.json");
    fs.writeFileSync(
      settings,
      JSON.stringify({
        hooks: { SessionStart: hook, PreToolUse: [{ matcher: "*", hooks: hook[0].hooks }], PostToolUse: [{ matcher: "*", hooks: hook[0].hooks }] },
        permissions: { defaultMode: "bypassPermissions" },
      }),
    );
    const runEnv = {
      PATH: "/usr/local/bin:/usr/bin:/bin",
      HOME: home,
      CLAUDE_CONFIG_DIR: cfg,
      TMPDIR: dir,
      ANTHROPIC_BASE_URL: `http://127.0.0.1:${api.port}`,
      ANTHROPIC_API_KEY: "sk-ant-api03-enclawed-compatibility-check-placeholder",
      DISABLE_AUTOUPDATER: "1",
      DISABLE_UPDATES: "1",
      DISABLE_TELEMETRY: "1",
      CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: "1",
      // The shell a person's session usually has (its snapshot is what is read).
      ...(fs.existsSync("/bin/bash") ? { SHELL: "/bin/bash" } : {}),
      ...(process.getuid?.() === 0 ? { IS_SANDBOX: "1" } : {}),
    };
    const args = ["-p", "go", "--model", "sonnet", "--permission-mode", "bypassPermissions", "--settings", settings, "--setting-sources", "user"];
    const run = await new Promise((resolve) => {
      const child = spawn(k.real, args, { cwd: proj, env: runEnv, stdio: ["ignore", "pipe", "pipe"], windowsHide: true });
      let out = "";
      let err = "";
      child.stdout.on("data", (d) => (out += d));
      child.stderr.on("data", (d) => (err += d));
      const timer = setTimeout(() => child.kill("SIGKILL"), timeoutMs);
      child.on("error", (e) => resolve({ code: null, out, err: String(e.message) }));
      child.on("close", (code) => {
        clearTimeout(timer);
        resolve({ code, out, err });
      });
    });
    const events = fs.existsSync(log) ? fs.readFileSync(log, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l)) : [];
    const pre = events.filter((e) => e.event === "PreToolUse");
    const fail = (why) => ({ ok: false, version, reason: why });
    if (run.code !== 0 || !run.out.includes("CHECK_DONE")) {
      result = fail(`the scripted session did not end normally (exit ${run.code}): ${(run.err || run.out).trim().slice(0, 300)}`);
    } else if (!events.some((e) => e.event === "SessionStart")) {
      result = fail("the --settings file's SessionStart hook did not run");
    } else if (pre.length !== 5 || pre[0].tool !== "Bash" || pre[2].tool !== "Read" || !String(pre[0].input?.command ?? "").includes("CHECK_DENY")) {
      result = fail(`PreToolUse did not run once per tool call with its name and input (saw ${JSON.stringify(pre.map((e) => e.tool))})`);
    } else if (fs.existsSync(path.join(proj, "denied.txt"))) {
      result = fail("a command a PreToolUse hook denied ran anyway");
    } else if (fs.existsSync(path.join(proj, "failed.txt"))) {
      result = fail("a command whose PreToolUse hook failed (exit 2) ran anyway");
    } else if (api.results.length !== 5 || api.results[0].isError !== true || api.results[1].isError !== true || api.results[2].isError === true || !api.results[2].text.includes("the check can read this") || !api.results[3].text.includes("CHECK_RAN")) {
      result = fail(`the tool results were not as expected: ${JSON.stringify(api.results.map((r) => [r.isError, r.text.slice(0, 60)]))}`);
    } else if (!events.some((e) => e.event === "PostToolUse" && e.tool === "Read")) {
      result = fail("PostToolUse did not run after an allowed call");
    } else {
      result = { ok: true, version, snapshot: snapshotReading(snaps) };
    }
  } finally {
    api.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
  if (record) {
    fs.mkdirSync(compatDir(env), { recursive: true, mode: 0o700 });
    const rec = { check: COMPAT_CHECK_VERSION, version, path: k.real, sha256: sha256File(k.real), ok: result.ok, ...(result.ok ? {} : { reason: result.reason }), checkedAt: new Date().toISOString() };
    fs.writeFileSync(recordFile(env, version, k.key), `${JSON.stringify(rec, null, 2)}\n`, { mode: 0o600 });
  }
  return result;
}
