// One Claude Code session for the web interface (web.mjs), as Claude's own GUIs run
// one: Claude Code started through ecwcode-wrap (wrap.mjs) in stream-json mode, the
// page answering its permission prompts (--permission-prompt-tool stdio).
//
// The session is an ecwcode session like any other: the launcher activates it with
// Enclawed's second factor, Enclawed's hooks decide every tool call, and a call
// Enclawed asks about reaches this host's permission prompt with Enclawed's reason
// (permission-mode.mjs: a host that answers prompts gets Claude Code's default
// mode). This module only carries messages: it decides nothing.
//
// Claude Code's stdio protocol, as 2.1.337 speaks it:
//   in:  {"type":"user","message":{"role":"user","content":[...]}}
//        {"type":"control_request","request_id","request":{"subtype":"interrupt"}}
//        {"type":"control_response","response":{"subtype":"success","request_id","response":{"behavior":"allow"|"deny",...}}}
//   out: system/init, assistant, user (tool results), result, and
//        {"type":"control_request","request_id","request":{"subtype":"can_use_tool","tool_name","input","tool_use_id",
//          "description","decision_reason","hook_ask_reason","blocked_path",...}}
//        {"type":"control_cancel_request","request_id"}

import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import path from "node:path";
import { APP_ROOT } from "./paths.mjs";

const WRAP = path.join(APP_ROOT, "bin", "ecwcode-wrap.mjs");
// What a page that reconnects gets back: the last events, not the whole session.
const KEEP_EVENTS = 2000;
// One line of Claude Code's output, at most (a whole file read is far below this).
const MAX_LINE = 16 * 1024 * 1024;

/** The arguments Claude Code is started with (after the host executable, when there is one). */
export function sessionArgs({ model = null, resume = null } = {}) {
  return [
    "--output-format", "stream-json",
    "--input-format", "stream-json",
    "--verbose",
    "--permission-prompt-tool", "stdio",
    ...(model ? ["--model", model] : []),
    ...(resume ? ["--resume", resume] : []),
  ];
}

/** A permission prompt, as the page shows it: what Claude Code wants to do and why it asks. */
export function promptView(req) {
  const reason = [req.hook_ask_reason, typeof req.decision_reason === "string" ? req.decision_reason : req.decision_reason?.reason]
    .filter((s) => typeof s === "string" && s.trim())
    .map((s) => s.trim());
  return {
    tool: String(req.tool_name ?? "tool"),
    title: String(req.display_name ?? req.tool_name ?? "tool"),
    description: typeof req.description === "string" ? req.description : null,
    input: req.input ?? {},
    reason: [...new Set(reason)].join("\n") || null,
    blockedPath: typeof req.blocked_path === "string" ? req.blocked_path : null,
    toolUseId: req.tool_use_id ?? null,
  };
}

/**
 * Start a session in `cwd`. `spawnFn` and `command` replace the real start (tests).
 * Events (onEvent) are { seq, kind, ... }: "message" (one of Claude Code's own messages),
 * "prompt" (a permission prompt waiting for an answer), "prompt-closed", "log" (the
 * launcher's own lines: Enclawed Code's notices and refusals), "exit".
 */
export function startSession({ id = randomBytes(6).toString("hex"), cwd, env = process.env, claudePath = null, model = null, resume = null, spawnFn = spawn, command = null, onEvent = () => {} } = {}) {
  const args = command ? command.args : [WRAP, ...(claudePath ? [claudePath] : []), ...sessionArgs({ model, resume })];
  const exe = command ? command.exe : process.execPath;
  const child = spawnFn(exe, args, { cwd, env: { ...env, ECWCODE_WEB: "1" }, stdio: ["pipe", "pipe", "pipe"], windowsHide: true });
  const events = [];
  const prompts = new Map();
  let seq = 0;
  let state = "starting";
  let claudeSession = null;
  let title = null;
  let exitInfo = null;

  const emit = (e) => {
    const ev = { seq: ++seq, ts: Date.now(), ...e };
    events.push(ev);
    if (events.length > KEEP_EVENTS) {
      events.splice(0, events.length - KEEP_EVENTS);
    }
    onEvent(ev);
    return ev;
  };
  const write = (obj) => {
    if (child.stdin.writable) {
      child.stdin.write(`${JSON.stringify(obj)}\n`);
      return true;
    }
    return false;
  };

  const onMessage = (m) => {
    if (m?.type === "control_request" && m.request?.subtype === "can_use_tool") {
      prompts.set(String(m.request_id), m.request);
      state = "waiting";
      emit({ kind: "prompt", rid: String(m.request_id), prompt: promptView(m.request) });
      return;
    }
    if (m?.type === "control_cancel_request") {
      if (prompts.delete(String(m.request_id))) {
        emit({ kind: "prompt-closed", rid: String(m.request_id), answer: "cancelled" });
      }
      return;
    }
    if (m?.type === "control_request") {
      // Nothing else is offered to this host (hooks, MCP, elicitation): an error answer, so Claude Code does not wait.
      write({ type: "control_response", response: { subtype: "error", request_id: m.request_id, error: `the web interface does not handle ${m.request?.subtype ?? "this request"}` } });
      return;
    }
    if (m?.type === "control_response" || m?.type === "keep_alive") {
      return;
    }
    if (m?.type === "system" && m.subtype === "init") {
      claudeSession = m.session_id ?? claudeSession;
      state = "ready";
    } else if (m?.type === "assistant") {
      state = "working";
    } else if (m?.type === "result") {
      state = "ready";
    }
    emit({ kind: "message", message: m });
  };

  lines(child.stdout, (line) => {
    let m;
    try {
      m = JSON.parse(line);
    } catch {
      emit({ kind: "log", stream: "stdout", text: line });
      return;
    }
    onMessage(m);
  });
  lines(child.stderr, (line) => emit({ kind: "log", stream: "stderr", text: line }));
  child.stdin.on("error", () => {});
  child.on("error", (err) => {
    exitInfo = { code: null, error: err.message };
    state = "ended";
    emit({ kind: "exit", ...exitInfo });
  });
  child.on("close", (code, signal) => {
    if (exitInfo) {
      return;
    }
    exitInfo = { code, signal };
    state = "ended";
    for (const rid of prompts.keys()) {
      emit({ kind: "prompt-closed", rid, answer: "ended" });
    }
    prompts.clear();
    emit({ kind: "exit", code, signal });
  });

  return {
    id,
    cwd,
    get state() {
      return state;
    },
    get claudeSession() {
      return claudeSession;
    },
    get title() {
      return title;
    },
    get exit() {
      return exitInfo;
    },
    events: (after = 0) => events.filter((e) => e.seq > after),
    get seq() {
      return seq;
    },
    send(text) {
      const t = String(text ?? "").trim();
      if (!t || state === "ended") {
        return false;
      }
      title ??= t.replace(/\s+/g, " ").slice(0, 80);
      const message = { type: "user", message: { role: "user", content: [{ type: "text", text: t }] }, parent_tool_use_id: null, session_id: claudeSession ?? "" };
      if (!write(message)) {
        return false;
      }
      state = "working";
      emit({ kind: "message", message, own: true });
      return true;
    },
    /** Answer a permission prompt: allow (the input as asked) or deny (with the person's words, if any). */
    answer(rid, allow, note = "") {
      const req = prompts.get(String(rid));
      if (!req) {
        return false;
      }
      prompts.delete(String(rid));
      const response = allow
        ? { behavior: "allow", updatedInput: req.input ?? {} }
        : { behavior: "deny", message: String(note || "The person denied this in Enclawed Code's web interface.").slice(0, 2000) };
      write({ type: "control_response", response: { subtype: "success", request_id: String(rid), response } });
      state = prompts.size ? "waiting" : "working";
      emit({ kind: "prompt-closed", rid: String(rid), answer: allow ? "allowed" : "denied" });
      return true;
    },
    interrupt() {
      return write({ type: "control_request", request_id: `web-${randomBytes(6).toString("hex")}`, request: { subtype: "interrupt" } });
    },
    stop() {
      if (state === "ended") {
        return;
      }
      child.stdin.end();
      const t = setTimeout(() => child.kill("SIGTERM"), 3000);
      t.unref();
    },
    summary() {
      return { id, cwd, state, title, claudeSession, pending: prompts.size, seq, exit: exitInfo };
    },
  };
}

/** Call `fn` for each line of a stream (lines longer than MAX_LINE are dropped). */
function lines(stream, fn) {
  let buf = "";
  stream.setEncoding("utf8");
  stream.on("data", (chunk) => {
    buf += chunk;
    let i;
    while ((i = buf.indexOf("\n")) >= 0) {
      const line = buf.slice(0, i).replace(/\r$/, "");
      buf = buf.slice(i + 1);
      if (line.trim()) {
        fn(line);
      }
    }
    if (buf.length > MAX_LINE) {
      buf = "";
    }
  });
  stream.on("end", () => {
    if (buf.trim()) {
      fn(buf);
    }
    buf = "";
  });
}
