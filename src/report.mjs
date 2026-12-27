// `ecwctl report`: a bug report or feedback for Enclawed, Inc. (security@enclawed.com).
//
// Privacy first. Nothing leaves the machine without the person seeing it, and
// Enclawed Code itself makes no network request: the command writes a report
// folder the person owns and opens a mail draft (mailto:) and the folder; the
// person attaches the files and sends the mail, or does not.
//
// The report is built in sections. Versions and platform are always included
// (and shown); every other section is shown in full first and included only on
// a "y" (the default is no). Never included, under any option: credentials,
// tokens, API keys, transcripts, prompts, file contents, environment
// variables, the audit log itself. Every text line goes through the
// framework's credential redaction (kit.redactCredentials) and its DLP scanner
// (fw.dlpScan); a line that still matches any pattern is withheld, whole.
// Images (a screenshot from the clipboard or --screenshot FILE) cannot be
// scanned: they are never included without a "y", after the offer to open
// them first.
//
// Every program the command starts (clipboard readers, openers, tmux) is
// started with an argument vector, never through a shell string, and no
// outside value is ever placed inside a script.

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import { segmentFiles } from "./audit.mjs";
import { claudeVersion, locateClaude } from "./claude.mjs";
import { UsageError, parseFlags } from "./cli-util.mjs";
import { FRAMEWORK_ENTRY, FRAMEWORK_SOURCE, loadFramework } from "./framework.mjs";
import { kit } from "./kit.mjs";
import { APP_ROOT, appStateDir, auditLogPath, homeDir } from "./paths.mjs";
import { REPORT_POINTER } from "./program.mjs";
import { VERSION } from "./version.mjs";

export const REPORT_ADDRESS = "security@enclawed.com";
export { REPORT_POINTER } from "./program.mjs";
/** A mailto: URL longer than this (after encoding) carries no report text: the person attaches the file. */
export const MAILTO_MAX = 1800;
/** A screenshot larger than this is refused (from the clipboard or --screenshot). */
export const SCREENSHOT_MAX_BYTES = 10 * 1024 * 1024;
/** At most this many decisions from the audit log (the most recent). */
export const MAX_DECISIONS = 40;
/** tmux capture: the last this many lines of the current pane. */
export const TMUX_LINES = 200;

export const REPORT_HELP = `usage: ecwctl report [--bug | --feedback] [--screenshot FILE]... [--session ID]

Something wrong or could be better? Report it to ${REPORT_ADDRESS}.

  1. Take a screenshot with your usual shortcut (Windows: Win+Shift+S; macOS: Cmd+Ctrl+Shift+4;
     Linux: your screenshot key), then run: ecwctl report
  2. Describe the bug or the improvement (end with an empty line or Ctrl-D).
  3. Each section is shown in full before you include it (the default is no): the doctor summary,
     the recent decisions of your last session (shape only), the screenshot, the tmux pane.
  4. The report folder and a mail draft to ${REPORT_ADDRESS} open; attach the folder's files and send.

  --bug | --feedback     what kind of report (asked when neither is given)
  --screenshot FILE      attach an image you already have (PNG or JPEG, at most 10 MB; repeatable)
  --session ID           the decisions of this session instead of the last one

Versions and platform are always included. Never included: credentials, tokens, API keys,
transcripts, prompts, file contents, environment variables or the audit log; a text line that
matches a secret pattern is withheld. Enclawed Code sends nothing itself: you send the mail.
Without the command: email ${REPORT_ADDRESS}. A security vulnerability: email ${REPORT_ADDRESS}
directly and never put exploit details in a public issue.
Guide: docs/usage.md#report-a-bug-or-give-feedback
`;

/** What `ecwctl report` prints where nobody can be asked (no terminal). */
export const NON_INTERACTIVE_TEXT = `ecwctl report asks questions, so it needs a terminal. To report a bug or give feedback, run ecwctl report in a terminal, or email ${REPORT_ADDRESS}.
For a security vulnerability, email ${REPORT_ADDRESS} directly; do not put exploit details in a public issue.
`;

// ---------------------------------------------------------------------------
// Scrubbing

/**
 * Make one text line safe to include: the home directory becomes ~, the user
 * and host names a placeholder, credentials are redacted by the framework,
 * and a line that still matches any of the framework's DLP patterns is
 * withheld whole. Returns { text, withheld, kinds }.
 */
export function scrubLine(line, { home = null, user = null, host = null, fw = null } = {}) {
  let t = String(line ?? "").replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g, "");
  if (home && home !== "/") {
    t = t.split(home).join("~");
  }
  for (const [name, ph] of [[user, "[user]"], [host, "[host]"]]) {
    if (name && name.length >= 2) {
      t = t.replace(new RegExp(`(?<![A-Za-z0-9_])${name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?![A-Za-z0-9_])`, "g"), ph);
    }
  }
  const red = kit.redactCredentials(t);
  const scan = fw?.dlpScan ? fw.dlpScan(red.text) : [];
  const kinds = [...new Set([...red.kinds, ...scan.map((f) => f.id)])].sort();
  if (red.removed > 0 || scan.length > 0) {
    return { text: `[line withheld: it matches a secret pattern (${kinds.join(", ")})]`, withheld: true, kinds };
  }
  return { text: t, withheld: false, kinds: [] };
}

/** scrubLine over every line of a text block. */
export function scrubLines(lines, ctx) {
  let withheld = 0;
  const out = lines.map((l) => {
    const r = scrubLine(l, ctx);
    withheld += r.withheld ? 1 : 0;
    return r.text;
  });
  return { lines: out, withheld };
}

// ---------------------------------------------------------------------------
// Decision shapes

const OPERATORS = ["&&", "||", ";;", ">>", "<<", "&>", ">&", ";", "|", "&", "\n", ">", "<"];
const SEPARATORS = new Set(["&&", "||", ";;", ";", "|", "&", "\n"]);

/** Words and operators of a shell command (quotes kept as a flag; substitutions opaque). */
function shellTokens(command) {
  const tokens = [];
  let cur = null;
  const push = () => {
    if (cur) {
      tokens.push(cur);
      cur = null;
    }
  };
  const word = () => (cur ??= { t: "w", v: "", quoted: false, subst: false });
  const s = String(command);
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === "'" || c === '"') {
      const end = s.indexOf(c, i + 1);
      const w = word();
      w.quoted = true;
      w.v += end < 0 ? s.slice(i + 1) : s.slice(i + 1, end);
      if (c === '"' && /\$\(|`/.test(w.v)) {
        w.subst = true;
      }
      i = end < 0 ? s.length : end;
      continue;
    }
    if ((c === "$" && s[i + 1] === "(") || c === "`") {
      const w = word();
      w.subst = true;
      if (c === "`") {
        const end = s.indexOf("`", i + 1);
        i = end < 0 ? s.length : end;
      } else {
        let depth = 0;
        let j = i + 1;
        for (; j < s.length; j++) {
          if (s[j] === "(") {
            depth++;
          } else if (s[j] === ")" && --depth === 0) {
            break;
          }
        }
        i = j;
      }
      continue;
    }
    if (c === " " || c === "\t") {
      push();
      continue;
    }
    const op = OPERATORS.find((o) => s.startsWith(o, i));
    if (op) {
      // A file-descriptor number directly before a redirect belongs to it (2>).
      if (cur && /^\d$/.test(cur.v) && !cur.quoted && (op[0] === ">" || op[0] === "<" || op === ">&")) {
        cur = null;
      }
      push();
      tokens.push({ t: "op", v: op });
      i += op.length - 1;
      continue;
    }
    word().v += c;
  }
  push();
  return tokens;
}

/** One argument of a command, as its shape: option letters kept, every value a placeholder. */
function argShape(w) {
  if (w.quoted || w.subst) {
    return w.subst ? "<subst>" : "<arg>";
  }
  const v = w.v;
  if (/^-[A-Za-z]{1,12}$/.test(v)) {
    return v;
  }
  const short = /^(-[A-Za-z])./.exec(v);
  if (short && !v.startsWith("--")) {
    return `${short[1]}<v>`;
  }
  const long = /^(--[A-Za-z][A-Za-z0-9-]{0,40})(=.*)?$/.exec(v);
  if (long) {
    return long[2] !== undefined ? `${long[1]}=<v>` : long[1];
  }
  if (v === "--" || v === "-") {
    return v;
  }
  return "<arg>";
}

/** A program word as its shape: the basename when it is a plain name, else a placeholder. */
function programShape(w) {
  if (w.quoted || w.subst) {
    return "<program>";
  }
  const base = w.v.split("/").pop();
  return /^[A-Za-z0-9._+-]{1,40}$/.test(base) ? base : "<program>";
}

/**
 * The shape of a shell command: each simple command's program name and
 * option letters, every argument, path, URL and value a placeholder.
 * `git -C /home/me/x log -n 5 | grep -v foo > out.txt` is
 * `git -C <arg> <arg> -n <arg> | grep -v <arg> > <file>`.
 */
export function commandShape(command, max = 300) {
  const out = [];
  let atStart = true;
  let redirect = false;
  for (const tok of shellTokens(command)) {
    if (tok.t === "op") {
      if (SEPARATORS.has(tok.v)) {
        out.push(tok.v === "\n" ? ";" : tok.v);
        atStart = true;
      } else {
        out.push(tok.v);
        redirect = true;
      }
      continue;
    }
    if (redirect) {
      out.push(tok.v === "&1" || tok.v === "&2" || /^\d$/.test(tok.v) ? tok.v : "<file>");
      redirect = false;
      continue;
    }
    if (atStart && !tok.quoted && /^[A-Za-z_][A-Za-z0-9_]*=/.test(tok.v)) {
      out.push("<var>=<v>");
      continue;
    }
    if (atStart) {
      out.push(programShape(tok));
      atStart = false;
      continue;
    }
    out.push(argShape(tok));
  }
  const s = out.join(" ");
  return s.length > max ? `${s.slice(0, max - 3)}...` : s;
}

/** A path as the report may name it: project-relative, or a placeholder. */
function projectPath(p, projectDir) {
  if (typeof p !== "string" || !p) {
    return "<none>";
  }
  if (projectDir && (p === projectDir || p.startsWith(`${projectDir}/`))) {
    return path.relative(projectDir, p) || ".";
  }
  if (!path.isAbsolute(p) && !p.startsWith("~") && !p.split("/").includes("..")) {
    return p;
  }
  return "<path outside the project>";
}

/** The shape of one decided call's input (never content, never a URL's path or query). */
export function callShape(tool, input, projectDir) {
  const i = input && typeof input === "object" ? input : {};
  switch (tool) {
    case "Bash":
    case "Monitor":
    case "PowerShell":
      return typeof i.command === "string" ? commandShape(i.command) : "<command not recorded>";
    case "Read":
    case "Write":
    case "Edit":
    case "MultiEdit":
    case "NotebookEdit":
      return projectPath(i.filePath, projectDir);
    case "Glob":
    case "Grep":
      return `<pattern>${i.path ? ` in ${projectPath(i.path, projectDir)}` : ""}`;
    case "WebFetch": {
      try {
        return `host ${new URL(String(i.url)).hostname}`;
      } catch {
        return "<url>";
      }
    }
    case "WebSearch":
      return "<query>";
    case "Agent":
    case "Task":
      return `subagent ${typeof i.subagentType === "string" && /^[A-Za-z0-9._:-]{1,60}$/.test(i.subagentType) ? i.subagentType : "<type>"}`;
    default:
      if (String(tool).startsWith("mcp__")) {
        return "<arguments not shown>";
      }
      return Array.isArray(i.keys) ? `keys: ${i.keys.filter((k) => /^[A-Za-z0-9_-]{1,40}$/.test(k)).join(", ")}` : "";
  }
}

function readJsonl(file) {
  let text;
  try {
    text = fs.readFileSync(file, "utf8");
  } catch {
    return [];
  }
  const out = [];
  for (const l of text.split("\n")) {
    if (l.trim()) {
      try {
        out.push(JSON.parse(l));
      } catch {
        /* a torn line: audit verify reports it */
      }
    }
  }
  return out;
}

/**
 * The asks and denials of one session (the last one, or the one named by an
 * id or an id prefix of at least 8 characters), as shapes, most recent last.
 */
export function recentDecisions(env = process.env, { session = null, max = MAX_DECISIONS } = {}) {
  const file = auditLogPath(env);
  const records = [];
  for (const f of [...segmentFiles(file).map((s) => s.file), file]) {
    records.push(...readJsonl(f));
  }
  const sessionOf = (r) => (typeof r?.payload?.sessionId === "string" ? r.payload.sessionId : null);
  let id = null;
  if (session) {
    const ids = [...new Set(records.map(sessionOf).filter(Boolean))].filter((s) => s === session || (session.length >= 8 && s.startsWith(session)));
    if (ids.length !== 1) {
      return { ok: false, message: ids.length ? `more than one session starts with ${session}` : `no session ${session} in the audit log` };
    }
    id = ids[0];
  } else {
    for (const r of records) {
      if ((r?.type === "claude-code.session.start" || r?.type === "claude-code.tool.pre") && sessionOf(r)) {
        id = sessionOf(r);
      }
    }
  }
  if (!id) {
    return { ok: true, session: null, lines: [] };
  }
  const decided = records.filter((r) => r?.type === "claude-code.tool.pre" && sessionOf(r) === id && (r.payload.decision === "ask" || r.payload.decision === "deny"));
  const lines = decided.slice(-max).map((r) => {
    const p = r.payload;
    const tool = typeof p.tool === "string" && /^[A-Za-z0-9_.:-]{1,120}$/.test(p.tool) ? p.tool : "<tool>";
    const codes = Array.isArray(p.codes) ? p.codes.filter((c) => typeof c === "string" && /^[a-z0-9-]{1,60}$/.test(c)) : [];
    return `${p.decision.padEnd(4)} ${tool}  codes: ${codes.join(", ") || "none"}  shape: ${callShape(p.tool, p.input, typeof p.projectDir === "string" ? p.projectDir : null)}`;
  });
  return { ok: true, session: id, total: decided.length, lines };
}

// ---------------------------------------------------------------------------
// Programs (all with argument vectors; none through a shell string)

/** A program on PATH (no shell), or null. */
export function which(name, env = process.env) {
  for (const dir of String(env.PATH ?? "").split(path.delimiter).filter(Boolean)) {
    const p = path.join(dir, name);
    try {
      fs.accessSync(p, fs.constants.X_OK);
      if (fs.statSync(p).isFile()) {
        return p;
      }
    } catch {
      /* not here */
    }
  }
  return null;
}

/** Run a program with an argument vector: never a shell, a bounded time and output. */
function runProgram(cmd, argv, { encoding = "buffer", timeout = 20_000 } = {}) {
  const r = spawnSync(cmd, argv, { shell: false, encoding, timeout, maxBuffer: 64 * 1024 * 1024, stdio: ["ignore", "pipe", "ignore"], windowsHide: true });
  return { status: r.status, stdout: r.stdout, error: r.error ?? null };
}

export function isWsl(env) {
  if (process.platform !== "linux") {
    return false;
  }
  if (env.WSL_DISTRO_NAME) {
    return true;
  }
  try {
    return /microsoft/i.test(fs.readFileSync("/proc/sys/kernel/osrelease", "utf8"));
  } catch {
    return false;
  }
}

// PowerShell (Windows, or WSL through interop): a fixed script, no input of
// any kind placed in it; the image comes back as base64 on standard output.
export const POWERSHELL_CLIPBOARD_SCRIPT =
  "$ErrorActionPreference='SilentlyContinue';Add-Type -AssemblyName System.Windows.Forms,System.Drawing;$i=[System.Windows.Forms.Clipboard]::GetImage();if($i){$m=New-Object System.IO.MemoryStream;$i.Save($m,[System.Drawing.Imaging.ImageFormat]::Png);[Convert]::ToBase64String($m.ToArray())}";
// macOS without pngpaste: a fixed AppleScript that prints the clipboard's PNG as «data PNGf<hex>».
export const OSASCRIPT_CLIPBOARD_SCRIPT = "the clipboard as «class PNGf»";

/** How to read an image from the clipboard here: the candidate commands, in order. */
export function clipboardReaders({ platform, wsl, env, has }) {
  if (platform === "win32" || wsl) {
    return [{ cmd: "powershell.exe", argv: ["-NoProfile", "-NonInteractive", "-STA", "-Command", POWERSHELL_CLIPBOARD_SCRIPT], decode: "base64" }];
  }
  if (platform === "darwin") {
    return [...(has("pngpaste") ? [{ cmd: "pngpaste", argv: ["-"], decode: "raw" }] : []), { cmd: "osascript", argv: ["-e", OSASCRIPT_CLIPBOARD_SCRIPT], decode: "applescript-hex" }];
  }
  const out = [];
  if (env.WAYLAND_DISPLAY && has("wl-paste")) {
    out.push({ cmd: "wl-paste", argv: ["--no-newline", "--type", "image/png"], decode: "raw" });
  }
  if (env.DISPLAY && has("xclip")) {
    out.push({ cmd: "xclip", argv: ["-selection", "clipboard", "-t", "image/png", "-o"], decode: "raw" });
  }
  return out;
}

const PNG_MAGIC = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const JPEG_MAGIC = Buffer.from([0xff, 0xd8, 0xff]);

/** "png", "jpeg" or null, from the first bytes. */
export function imageType(buf) {
  if (!Buffer.isBuffer(buf)) {
    return null;
  }
  if (buf.length > PNG_MAGIC.length && buf.subarray(0, 8).equals(PNG_MAGIC)) {
    return "png";
  }
  if (buf.length > 3 && buf.subarray(0, 3).equals(JPEG_MAGIC)) {
    return "jpeg";
  }
  return null;
}

function decodeClipboard(stdout, decode) {
  const buf = Buffer.isBuffer(stdout) ? stdout : Buffer.from(String(stdout ?? ""), "utf8");
  if (decode === "raw") {
    return buf;
  }
  const text = buf.toString("utf8").trim();
  if (decode === "base64") {
    return /^[A-Za-z0-9+/=\s]+$/.test(text) ? Buffer.from(text.replace(/\s+/g, ""), "base64") : null;
  }
  const m = /«data PNGf([0-9A-Fa-f]+)»/.exec(text);
  return m ? Buffer.from(m[1], "hex") : null;
}

/** The clipboard's image ({ image, type } ), or { image: null, tried } when there is none or no reader. */
export function readClipboardImage({ platform, wsl, env, has, run }) {
  const readers = clipboardReaders({ platform, wsl, env, has });
  for (const r of readers) {
    const res = run(r.cmd, r.argv, { encoding: "buffer", timeout: 20_000 });
    if (res.error || res.status !== 0 || !res.stdout || res.stdout.length === 0) {
      continue;
    }
    const image = decodeClipboard(res.stdout, r.decode);
    const type = imageType(image);
    if (type && image.length <= SCREENSHOT_MAX_BYTES) {
      return { image, type, tried: readers.length };
    }
    if (type) {
      return { image: null, tooLarge: image.length, tried: readers.length };
    }
  }
  return { image: null, tried: readers.length };
}

/** The opener for a URL or a file or folder: [cmd, argv] candidates, each with the target as one argument. */
export function openers({ platform, wsl, has, kind, target, toWindowsPath = null }) {
  if (platform === "darwin") {
    return [["open", [target]]];
  }
  if (platform === "win32") {
    return kind === "url" ? [["rundll32.exe", ["url.dll,FileProtocolHandler", target]]] : [["explorer.exe", [target]]];
  }
  if (wsl) {
    if (kind === "url") {
      // wslview, then Windows' own protocol handler: never cmd.exe, which would read & in the URL as a command separator.
      return [...(has("wslview") ? [["wslview", [target]]] : []), ["rundll32.exe", ["url.dll,FileProtocolHandler", target]]];
    }
    const win = toWindowsPath?.(target);
    return [...(win ? [["explorer.exe", [win]]] : []), ...(has("xdg-open") ? [["xdg-open", [target]]] : [])];
  }
  return has("xdg-open") ? [["xdg-open", [target]]] : [];
}

/** Open a URL, file or folder with the first opener that starts. */
export function openTarget(ctx, kind, target) {
  const toWindowsPath = (p) => {
    const r = ctx.run("wslpath", ["-w", p], { encoding: "utf8", timeout: 10_000 });
    return r.status === 0 && typeof r.stdout === "string" && r.stdout.trim() ? r.stdout.trim() : null;
  };
  for (const [cmd, argv] of openers({ platform: ctx.platform, wsl: ctx.wsl, has: ctx.has, kind, target, toWindowsPath })) {
    const r = ctx.run(cmd, argv, { encoding: "utf8", timeout: 15_000 });
    // explorer.exe exits 1 even when it opened the folder: a start without an error counts.
    if (!r.error && (r.status === 0 || cmd === "explorer.exe")) {
      return { ok: true, cmd };
    }
  }
  return { ok: false };
}

// ---------------------------------------------------------------------------
// The mail draft

/** mailto: URL: the subject, and the body only when the whole URL stays within MAILTO_MAX. */
export function mailtoUrl({ subject, body, fallbackBody }) {
  const enc = (s) => encodeURIComponent(String(s).replace(/\r?\n/g, "\r\n"));
  const full = `mailto:${REPORT_ADDRESS}?subject=${enc(subject)}&body=${enc(body)}`;
  if (full.length <= MAILTO_MAX) {
    return { url: full, bodyIncluded: true };
  }
  return { url: `mailto:${REPORT_ADDRESS}?subject=${enc(subject)}&body=${enc(fallbackBody)}`, bodyIncluded: false };
}

// ---------------------------------------------------------------------------
// The sections

function frameworkVersion() {
  // The build in use (framework.mjs): a development build, or the one the npm package ships; both
  // record the enclawed-oss commit they were built from.
  const kind = FRAMEWORK_SOURCE === "shipped" ? "shipped build" : "development build";
  try {
    const src = JSON.parse(fs.readFileSync(path.join(path.dirname(FRAMEWORK_ENTRY), "source.json"), "utf8"));
    return `${kind} of enclawed-oss ${typeof src.commit === "string" ? src.commit.slice(0, 12) : "unknown commit"}${src.dirty ? " (dirty tree)" : ""}`;
  } catch {
    return `${kind} (no source record)`;
  }
}

/** Versions and platform; the hardware root's serial separately (included only when the person says so). */
export async function collectVersions(env = process.env, { wsl = isWsl(env) } = {}) {
  const claude = locateClaude(env);
  const cv = claude ? claudeVersion(claude, env, { cached: false }) : null;
  let hw = { status: "unknown", serial: null };
  try {
    const { fw } = await loadFramework();
    const orig = console.error;
    console.error = () => {};
    try {
      await fw.bootHardwareRoot();
      const info = fw.hardwareRootInfo();
      hw = { status: info.status ?? "unknown", serial: info.serial ?? null };
    } catch (e) {
      hw = { status: `refused to boot (${String(e?.message ?? e).slice(0, 120)})`, serial: null };
    } finally {
      console.error = orig;
      fw.closeHardwareRootSession();
    }
  } catch (e) {
    hw = { status: `framework not loaded (${String(e?.message ?? e).slice(0, 120)})`, serial: null };
  }
  return {
    lines: [
      `Enclawed Code: ${VERSION}`,
      `framework: ${frameworkVersion()}`,
      `Claude Code: ${cv ?? (claude ? "version unreadable" : "not found on PATH")}`,
      `Node.js: ${process.version}`,
      `OS: ${os.type()} ${os.release()} (${process.platform}, ${process.arch})`,
      `WSL: ${wsl ? "yes" : "no"}`,
      `hardware root: ${hw.status === "software-only" ? "software-only (no Enclaweder)" : hw.status}`,
    ],
    serial: hw.serial,
  };
}

/** tmux's current pane, when running inside tmux (the last TMUX_LINES lines), else null. */
export function captureTmux(ctx) {
  if (!ctx.env.TMUX || !ctx.has("tmux")) {
    return null;
  }
  const argv = ["capture-pane", "-p", "-J", "-S", `-${TMUX_LINES}`, ...(ctx.env.TMUX_PANE && /^%\d+$/.test(ctx.env.TMUX_PANE) ? ["-t", ctx.env.TMUX_PANE] : [])];
  const r = ctx.run("tmux", argv, { encoding: "utf8", timeout: 10_000 });
  if (r.error || r.status !== 0 || typeof r.stdout !== "string") {
    return null;
  }
  const lines = r.stdout.replace(/\s+$/, "").split("\n");
  return lines.length && lines.some((l) => l.trim()) ? lines : null;
}

/** Validate --screenshot files: a regular file, PNG or JPEG by content, at most SCREENSHOT_MAX_BYTES. */
export function readScreenshotFile(file) {
  let st;
  try {
    st = fs.statSync(file);
  } catch (e) {
    throw new UsageError(`--screenshot ${file}: cannot read it (${e.code ?? e.message})`);
  }
  if (!st.isFile()) {
    throw new UsageError(`--screenshot ${file}: not a file`);
  }
  if (st.size > SCREENSHOT_MAX_BYTES) {
    throw new UsageError(`--screenshot ${file}: ${st.size} bytes, more than the ${SCREENSHOT_MAX_BYTES / 1024 / 1024} MB a screenshot may have`);
  }
  const image = fs.readFileSync(file);
  const type = imageType(image);
  if (!type) {
    throw new UsageError(`--screenshot ${file}: not a PNG or JPEG image`);
  }
  return { image, type, source: path.basename(file) };
}

// ---------------------------------------------------------------------------
// The terminal

/** One reader for the whole conversation: lines in order, null at Ctrl-D, "interrupt" on Ctrl-C. */
export function terminalReader(input = process.stdin, output = process.stdout) {
  const rl = readline.createInterface({ input, output, terminal: Boolean(input.isTTY && output.isTTY) });
  const queue = [];
  const waiters = [];
  let closed = false;
  const settle = (v) => (waiters.length ? waiters.shift()(v) : queue.push(v));
  rl.on("line", (l) => settle(l));
  rl.on("SIGINT", () => {
    settle({ interrupt: true });
    rl.close();
  });
  rl.on("close", () => {
    closed = true;
    while (waiters.length) {
      waiters.shift()(null);
    }
  });
  return {
    read(prompt = "") {
      if (prompt) {
        output.write(prompt);
      }
      if (queue.length) {
        return Promise.resolve(queue.shift());
      }
      return closed ? Promise.resolve(null) : new Promise((r) => waiters.push(r));
    },
    close() {
      rl.close();
    },
  };
}

class Interrupted extends Error {}

function sha256(data) {
  return createHash("sha256").update(data).digest("hex");
}

function stamp(now) {
  return new Date(now).toISOString().replace(/:/g, "-");
}

function section(title, lines) {
  return [`== ${title} ==`, ...(lines.length ? lines : ["(none)"]), ""];
}

/**
 * ecwctl report.
 * deps (all optional, for tests): interactive, reader ({ read(prompt) }), platform, wsl, has(name),
 * run(cmd, argv, opts), now, versions(), doctorText(), user, host, fw.
 */
export async function reportCommand(args, { out, err, env = process.env, audit = null, deps = {} }) {
  const { flags } = parseFlags(args, { bool: ["--bug", "--feedback", "--help"], multi: ["--screenshot"], value: ["--session"], maxPositionals: 0 });
  if (flags["--help"]) {
    out.write(REPORT_HELP);
    return 0;
  }
  if (flags["--bug"] && flags["--feedback"]) {
    throw new UsageError("--bug and --feedback cannot both be given");
  }
  const interactive = deps.interactive ?? Boolean(process.stdin.isTTY && process.stdout.isTTY);
  if (!interactive) {
    out.write(NON_INTERACTIVE_TEXT);
    return 0;
  }
  // Files the person named are checked before any question.
  const named = (flags["--screenshot"] ?? []).map(readScreenshotFile);

  const ctx = {
    env,
    platform: deps.platform ?? process.platform,
    wsl: deps.wsl ?? isWsl(env),
    has: deps.has ?? ((n) => Boolean(which(n, env))),
    run: deps.run ?? runProgram,
  };
  const fw = deps.fw ?? (await loadFramework()).fw;
  const home = homeDir(env);
  const scrubCtx = { home, user: deps.user ?? safeUser(), host: deps.host ?? os.hostname(), fw };
  const reader = deps.reader ?? terminalReader();
  const read = async (prompt) => {
    const a = await reader.read(prompt);
    if (a && typeof a === "object" && a.interrupt) {
      throw new Interrupted();
    }
    return a;
  };
  const yes = async (q) => /^(y|yes)$/i.test(((await read(`${q} (y/N) `)) ?? "").trim());
  try {
    out.write(`Enclawed Code report for ${REPORT_ADDRESS}. Nothing is sent by Enclawed Code: you see every part, then you send the mail yourself.\n\n`);
    let kind = flags["--bug"] ? "bug" : flags["--feedback"] ? "feedback" : null;
    if (!kind) {
      const a = ((await read("Is this a bug report (b) or feedback (f)? [b] ")) ?? "").trim().toLowerCase();
      kind = a === "f" || a === "feedback" ? "feedback" : "bug";
    }
    out.write(`\nDescribe ${kind === "bug" ? "what went wrong, and what you expected instead" : "what could be better"}. End with an empty line or Ctrl-D.\n`);
    const desc = [];
    for (;;) {
      const l = await read("> ");
      if (l === null || (l.trim() === "" && desc.length > 0)) {
        break;
      }
      if (l.trim() !== "" || desc.length > 0) {
        desc.push(l);
      }
    }
    if (desc.length === 0) {
      out.write("\nNo description: nothing written.\n");
      return 1;
    }
    const included = ["description", "versions"];
    let withheld = 0;
    const description = scrubLines(desc, scrubCtx);
    withheld += description.withheld;
    if (description.withheld) {
      out.write(`\n${description.withheld} line(s) of your description matched a secret pattern and are withheld; reword them without the secret if they matter.\n`);
    }

    // Versions and platform: always included, shown.
    const v = await (deps.versions ?? (() => collectVersions(env, { wsl: ctx.wsl })))();
    const versions = scrubLines(v.lines, scrubCtx);
    withheld += versions.withheld;
    out.write(`\nAlways included (versions and platform):\n${versions.lines.map((l) => `  ${l}`).join("\n")}\n`);
    if (v.serial) {
      out.write(`\nThe Enclaweder's serial number: ${v.serial}\n`);
      if (await yes("Include the Enclaweder's serial number?")) {
        versions.lines.push(`Enclaweder serial: ${v.serial}`);
        included.push("serial");
      }
    }

    // The doctor summary.
    let doctor = null;
    if (deps.doctorText) {
      const raw = (await deps.doctorText()).split("\n").filter((l) => l.trim() && l.trim() !== REPORT_POINTER);
      const d = scrubLines(raw, scrubCtx);
      out.write(`\nThe ecwctl doctor summary (home directory as ~, your user name removed):\n${d.lines.map((l) => `  ${l}`).join("\n")}\n`);
      if (await yes("Include the doctor summary?")) {
        doctor = d.lines;
        withheld += d.withheld;
        included.push("doctor");
      }
    }

    // Recent decisions (shape only).
    let decisions = null;
    const rd = recentDecisions(env, { session: flags["--session"] ?? null });
    if (!rd.ok) {
      out.write(`\nRecent decisions: ${rd.message}; not included.\n`);
    } else if (rd.lines.length === 0) {
      out.write("\nRecent decisions: no asked or denied call in the last session; nothing to include.\n");
    } else {
      const d = scrubLines(rd.lines, scrubCtx);
      out.write(
        `\nThe asked and denied calls of session ${rd.session.slice(0, 8)} (${rd.lines.length}${rd.total > rd.lines.length ? ` most recent of ${rd.total}` : ""}): tool, decision, reason codes and the command's shape only (arguments, paths and URLs replaced):\n${d.lines.map((l) => `  ${l}`).join("\n")}\n`,
      );
      if (await yes("Include these decisions?")) {
        decisions = { session: rd.session.slice(0, 8), lines: d.lines };
        withheld += d.withheld;
        included.push("decisions");
      }
    }

    // The tmux pane, when inside tmux.
    let terminal = null;
    const pane = captureTmux(ctx);
    if (pane) {
      const d = scrubLines(pane, scrubCtx);
      out.write(`\nThe text of your current tmux pane (last ${TMUX_LINES} lines; lines matching a secret pattern withheld):\n${d.lines.map((l) => `  | ${l}`).join("\n")}\n`);
      if (await yes("Include this terminal text?")) {
        terminal = d.lines;
        withheld += d.withheld;
        included.push("terminal");
      }
    }

    // Screenshots: the clipboard's, then the named files. Images are not scanned for secrets.
    const images = [];
    const offerImage = async (img, where, what) => {
      const tmp = path.join(os.tmpdir(), `ecwctl-report-preview-${process.pid}-${images.length}-${Date.now()}.${img.type === "jpeg" ? "jpg" : "png"}`);
      out.write(`\n${where}: ${img.type.toUpperCase()}, ${Math.max(1, Math.round(img.image.length / 1024))} KB.\n`);
      try {
        if (await yes("Open it to look at it first?")) {
          fs.writeFileSync(tmp, img.image, { mode: 0o600 });
          const o = openTarget(ctx, "file", tmp);
          out.write(o.ok ? `Opened ${tmp}.\n` : `Could not open a viewer; the image is at ${tmp}.\n`);
          await read("Press Enter when you have looked at it. ");
        }
        if (await yes(`Include ${what}? (it shows whatever was on your screen and is not scanned for secrets; check it)`)) {
          images.push(img);
          return true;
        }
        return false;
      } finally {
        fs.rmSync(tmp, { force: true });
      }
    };
    const clip = readClipboardImage(ctx);
    if (clip.image) {
      await offerImage(clip, "The screenshot in your clipboard", "the screenshot from your clipboard");
    } else if (clip.tooLarge) {
      out.write(`\nThe image in your clipboard is ${Math.round(clip.tooLarge / 1024 / 1024)} MB, more than 10 MB; save a smaller screenshot and pass it with --screenshot FILE.\n`);
    } else if (named.length === 0) {
      out.write(
        clip.tried
          ? "\nNo image in your clipboard. To include a screenshot, take one first (Windows: Win+Shift+S; macOS: Cmd+Ctrl+Shift+4; Linux: your screenshot key) and run ecwctl report again, or pass a saved one with --screenshot FILE.\n"
          : "\nNo clipboard reader here (Linux needs wl-paste on Wayland or xclip on X11; macOS has osascript). To include a screenshot, save it as a file and pass it with --screenshot FILE.\n",
      );
    }
    for (const n of named) {
      await offerImage(n, `The image ${n.source}`, "this image");
    }
    if (images.length) {
      included.push("screenshots");
    }

    // The report.
    const subjectKind = kind === "bug" ? "bug report" : "feedback";
    const subject = `[Enclawed Code ${VERSION}] ${subjectKind}`;
    const imageNames = images.map((img, i) => `screenshot-${i + 1}.${img.type === "jpeg" ? "jpg" : "png"}`);
    const text = [
      `${subject}`,
      `created: ${new Date(deps.now?.() ?? Date.now()).toISOString()}`,
      "",
      ...section(kind === "bug" ? "What went wrong" : "Feedback", description.lines),
      ...section("Versions and platform", versions.lines),
      ...(doctor ? section("ecwctl doctor", doctor) : []),
      ...(decisions ? section(`Asked and denied calls, session ${decisions.session} (shape only)`, decisions.lines) : []),
      ...(terminal ? section("Terminal (tmux pane)", terminal) : []),
      ...(imageNames.length ? section("Screenshots (attached files)", imageNames) : []),
    ].join("\n");

    const base = path.join(appStateDir(env), "reports", stamp(deps.now?.() ?? Date.now()));
    fs.mkdirSync(path.dirname(base), { recursive: true, mode: 0o700 });
    let dir = base;
    for (let n = 2; ; n++) {
      try {
        fs.mkdirSync(dir, { mode: 0o700 });
        break;
      } catch (e) {
        if (e.code !== "EEXIST" || n > 100) {
          throw e;
        }
        dir = `${base}-${n}`;
      }
    }
    fs.chmodSync(dir, 0o700);
    const files = [];
    const write = (name, data) => {
      const f = path.join(dir, name);
      fs.writeFileSync(f, data, { mode: 0o600, flag: "wx" });
      fs.chmodSync(f, 0o600);
      files.push({ name, sha256: sha256(data), bytes: Buffer.byteLength(data) });
    };
    write("report.txt", `${text}\n`);
    images.forEach((img, i) => write(imageNames[i], img.image));

    out.write(`\n---- ${path.join(dir, "report.txt")} ----\n${text}\n---- end of report ----\n`);
    const names = files.map((f) => f.name).join(", ");
    const mail = mailtoUrl({ subject, body: `${text}\n${imageNames.length ? `\nAttached: ${imageNames.join(", ")}\n` : ""}`, fallbackBody: `Report attached: ${names}.\n` });
    // mailto: cannot carry files: the folder opens too, and the person attaches its files.
    const opened = openTarget(ctx, "url", mail.url);
    const folder = openTarget(ctx, "folder", dir);
    if (opened.ok) {
      out.write(`\nA mail draft to ${REPORT_ADDRESS} is open in your mail program${mail.bodyIncluded ? ", with the report as its text" : ""}.\n`);
    } else {
      out.write(`\nNo mail program could be opened. Send a mail yourself:\n  to: ${REPORT_ADDRESS}\n  subject: ${subject}\n`);
    }
    out.write(`Attach the files in this folder to the email: ${dir}${folder.ok ? " (it is open)" : ""}\n  ${names}\n`);
    out.write("Nothing has been sent: you send the mail.\n");
    try {
      await audit?.({
        type: "claude-code.report.created",
        actor: "enclawed-code",
        level: null,
        payload: { kind, sections: included, files, withheldLines: withheld, mailDraft: opened.ok ? "opened" : "not-opened", bodyInMail: mail.bodyIncluded },
      });
    } catch (e) {
      err.write(`ecwctl: the report was written, but its audit record was not: ${e.message}\n`);
    }
    return 0;
  } catch (e) {
    if (e instanceof Interrupted) {
      out.write("\nStopped: nothing written.\n");
      return 130;
    }
    throw e;
  } finally {
    reader.close?.();
  }
}

function safeUser() {
  try {
    return os.userInfo().username;
  } catch {
    return null;
  }
}
