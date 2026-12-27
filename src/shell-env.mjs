// The environment Claude Code's Bash tool runs a command with, for the kit's
// EngineOptions.environment (the complete environment of the agent's shell
// commands, or null when it is not known exactly).
//
// Read from Claude Code 2.1.326's own code (the Bash tool's spawn environment
// $Oo, its command line buildExecCommand, its shell snapshot DZn/Gws, its
// session environment Djs) on Linux, for a command of the Bash tool:
//
//   - the process is spawned with Claude Code's own environment (what
//     Enclawed Code launched it with, plus what Claude Code itself sets at
//     start), every settings file's `env` over it (user, --settings, managed;
//     later sources win), and per command CLAUDECODE, CLAUDE_CODE_SESSION_ID,
//     CLAUDE_CODE_CHILD_SESSION, GIT_EDITOR=true, SHELL, CLAUDE_PID, AI_AGENT,
//     CLAUDE_CODE_SESSION_ATTENDED, CLAUDE_CODE_EXECPATH and a few optional
//     names of Claude Code's own (never a credential);
//   - the shell then sources the session's shell snapshot,
//     <config dir>/shell-snapshots/snapshot-bash-<ms>-<random>.sh (from 2.1.357
//     snapshot-bash-<random>.sh, twelve lowercase letters), written
//     once at start by a login shell that sourced ~/.bashrc. The snapshot
//     carries the login shell's functions, shell options and aliases and one
//     `export PATH=...` (the PATH Claude Code computed: settings PATH, else its
//     own, plus plugin bin directories). The login shell's other exports are
//     NOT in it: Claude Code takes them (hM().reportShellExports) only when it
//     was started by Claude Desktop (CLAUDE_CODE_ENTRYPOINT claude-desktop or
//     claude-desktop-3p, not a child session);
//   - Claude Code writes the session's snapshot when its Bash tool first
//     runs a command, after the PreToolUse hook has decided it (observed on
//     2.1.331 and 2.1.332: no shell-snapshots entry exists at the session's first hook
//     call); when the snapshot file is missing at run time, the command runs
//     in a login shell instead (every startup file's exports apply);
//     for that first call the hook reads the definitions itself, from a
//     login shell it runs as Claude Code does (first-shell.mjs; the
//     environment stays unknown there);
//   - CLAUDE_ENV_FILE, and the files hooks write to
//     <config dir>/session-env/<session id>/, are sourced before the command;
//   - with sandboxing, a remote session, the subprocess credential scrub or a
//     shell prefix the command line differs again;
//   - bash itself sources /etc/bash.bashrc and ~/.bashrc for `bash -c` when
//     its stdin is a socket and its shell level is 1 (SHLVL unset or 0).
//
// So the environment is given to the kit only when all of this is known: a
// launcher session on Linux, exactly one bash snapshot of this session in the
// config directory that parses as Claude Code writes it, no
// session-environment script, a CLI entrypoint, no sandbox, remote, scrub,
// shell prefix, BASH_ENV or ENV, and a SHLVL of 1 to 998. The snapshot is
// told apart from other sessions' (the person's own config directory holds
// every session's) by the launcher's marker: an empty directory of the
// session, the last entry of the PATH claude starts with, which Claude Code
// writes into the snapshot's PATH. For one call, a
// function or alias of the person's login shell that the command may invoke
// (it can set any variable) withholds it too. Anything else: null, and the
// kit asks where it would have needed the environment. Values Claude Code
// makes per command (CLAUDE_PID, SHELL, AI_AGENT ...) are left out, so the
// kit treats them as unknown, never as empty; none is a credential.
//
// The same snapshot gives the kit the shell's aliases and functions
// (EngineOptions.shellDefinitions; shellDefinitionsOf): the person's, from the
// snapshot, the functions the environment exports as BASH_FUNC_NAME%%, and
// Claude Code's own rg/find/grep/pkill/pgrep/pidwait shadows when a person's
// name could run inside them (an alias or function named after a builtin or
// reserved word: their bodies call command, local, printf, exec ...). The kit
// then never decides a command word the shell defines as the program of its
// name. They are known once this session's snapshot is read (independent of
// the command); in managed mode (no launcher) from every bash snapshot in the
// config directory, claude's environment and command line (/proc) and every
// settings scope (managedShellDefinitions). Otherwise "unknown", and the kit
// decides no command word as the program of its name.
//
// hostShell (EngineOptions.hostShell): "bash" when the shell is bash
// (CLAUDE_CODE_SHELL, else SHELL) and everything above but the snapshot is
// known to run nothing before the command (no session-environment script,
// CLAUDE_ENV_FILE, BASH_ENV, ENV, prefix, sandbox, a SHLVL of 1 to 998), and
// the session's snapshot either parsed or is not written yet. The kit's
// contained launch line then reaches its containment whatever aliases and
// functions the shell has (POSIX mode finds the special builtin exec before
// any function, and \exec is never an alias), so the first command of a
// session, whose definitions cannot be known yet, can still run contained.
// The login-shell fallback (no snapshot at run time) sources the person's
// startup files, which Claude Code also runs to write the snapshot.
//
// This module reads files only (node:fs, node:path): the replay of the
// ground-truth benchmark imports it to decide exactly as a session does.

import fs from "node:fs";
import path from "node:path";

// A shell snapshot's file name: snapshot-<shell>-<ms>-<random>.sh up to Claude Code 2.1.356,
// snapshot-<shell>-<random>.sh (12 lowercase letters) from 2.1.357 on.
const SNAPSHOT_NAME = /^snapshot-(bash|zsh)-(?:\d+-[a-z0-9]{1,8}|[a-z0-9]{6,32})\.sh$/;
/** The shell a snapshot's file name says wrote it ("bash" or "zsh"), or null for a name Enclawed Code does not read. */
export function snapshotShellOf(name) {
  return SNAPSHOT_NAME.exec(String(name))?.[1] ?? null;
}
// The core-dump filter line Claude Code writes from 2.1.357 (parseShellSnapshot).
const COREDUMP_FILTER_LINE = "{ { \\builtin echo 0x33 >| /proc/self/coredump_filter; } 2>/dev/null || :; }";

/** The record of claude's environment, in the session directory. */
export const CLAUDE_ENV_RECORD = "claude-env.json";
const RECORD_VERSION = 1;

/** The Claude Code version this map was read from. */
export const SHELL_ENV_CLAUDE_VERSION = "2.1.326";

// Claude Code's own shadows in the snapshot (rg, the embedded bfs/ugrep, pkill, pgrep, pidwait; git on macOS).
const CLAUDE_FUNCTIONS = new Set(["rg", "find", "grep", "pkill", "pgrep", "pidwait", "git"]);
// `set -o` options that export what a command assigns.
const EXPORTING_OPTIONS = new Set(["allexport", "keyword"]);
// Entrypoints whose shell takes no login-shell exports (unset: Claude Code sets cli or sdk-cli itself).
const CLI_ENTRYPOINTS = new Set(["cli", "sdk-cli"]);
// Names Claude Code sets per command or at start with values the hook cannot know: left out (unknown).
const PER_COMMAND_UNKNOWN = Object.freeze([
  "SHELL",
  "CLAUDE_PID",
  "AI_AGENT",
  "CLAUDE_CODE_SESSION_ATTENDED",
  "CLAUDE_CODE_EXECPATH",
  "CLAUDE_EFFORT",
  "CLAUDE_CODE_CHILD_NOTES_DIR",
  "TRACEPARENT",
  "BUN_OPTIONS",
  "CLAUDE_CODE_ENTRYPOINT",
  "DEBUG",
  "__CLAUDE_CC_BUN_OPTIONS",
  "__CLAUDE_CC_COMMAND_TEXT",
  // bash's own
  "PWD",
  "OLDPWD",
  "SHLVL",
  "_",
]);
// Claude Code's own namespaces: names it sets, changes or removes at start or per command, in ways
// that depend on how it runs (its relaunch, desktop, bridge, proxy, model and login paths). A
// credential-shaped one stays (present: never treated as absent); any other is left out (unknown).
const CLAUDE_MANAGED = /^(?:CLAUDE_|ANTHROPIC_|CCR_|AGENT_PROXY_|SELF_HOSTED_RUNNER_|OTEL_)|^(?:BROWSER)$/;
const CREDENTIAL_SHAPED = /TOKEN|KEY|SECRET|PASSW|AUTH|CREDENTIAL|COOKIE|HEADER/;
// Names Claude Code sets with fixed values (CLAUDE_CODE_SESSION_ID is the hook input's session_id).
const FIXED = Object.freeze({
  CLAUDECODE: "1",
  CLAUDE_CODE_CHILD_SESSION: "1",
  GIT_EDITOR: "true",
  COREPACK_ENABLE_AUTO_PIN: "0",
  NoDefaultCurrentDirectoryInExePath: "1",
});
// Words that run text the lexer cannot see as words (a function named only inside them).
const INDIRECT = new Set(["eval", "source", ".", "trap"]);

const isPlainObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const nonEmpty = (v) => typeof v === "string" && v !== "";

/**
 * An environment as the shell's map compares and passes it: without the names Claude Code sets per
 * command or that depend on how it runs (PER_COMMAND_UNKNOWN, its own namespaces but credentials),
 * the ones it fixes (FIXED), and PS4 (the first command's capture sets it, first-shell.mjs).
 */
export function comparableEnvironment(env) {
  const out = { ...env };
  for (const k of [...PER_COMMAND_UNKNOWN, ...Object.keys(FIXED), "PS4"]) {
    delete out[k];
  }
  for (const k of Object.keys(out)) {
    if (CLAUDE_MANAGED.test(k) && !CREDENTIAL_SHAPED.test(k)) {
      delete out[k];
    }
  }
  return out;
}

/**
 * Launcher side, right before claude starts: the environment claude is spawned
 * with, the generated settings file and the setting sources it was given, and
 * the session's PATH marker (null when there is none).
 */
export function recordClaudeEnvironment({ sessionDir, nonce, env, settingsFile, settingSources, pathMarker }) {
  const file = path.join(sessionDir, CLAUDE_ENV_RECORD);
  const clean = {};
  for (const [k, v] of Object.entries(env ?? {})) {
    if (typeof v === "string") {
      clean[k] = v;
    }
  }
  const doc = {
    v: RECORD_VERSION,
    nonce,
    platform: process.platform,
    env: clean,
    settingsFile: settingsFile ?? null,
    settingSources: Array.isArray(settingSources) ? settingSources : null,
    pathMarker: pathMarker ?? null,
  };
  fs.writeFileSync(file, JSON.stringify(doc), { mode: 0o600, flag: "wx" });
  return file;
}

/** The setting sources an argument list gives Claude Code (--setting-sources), or null when it gives none. */
export function settingSourcesOf(args) {
  const vals = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--") {
      break;
    }
    if (a === "--setting-sources" && i + 1 < args.length) {
      vals.push(args[++i]);
    } else if (typeof a === "string" && a.startsWith("--setting-sources=")) {
      vals.push(a.slice("--setting-sources=".length));
    }
  }
  return vals.length ? vals.join(",").split(",").map((x) => x.trim()).filter(Boolean) : null;
}

/** Hook side: the record, only as the launcher wrote it for this session (own regular file, 0600, the session's nonce). */
export function readClaudeEnvironment(session) {
  if (!session?.sessionDir || !nonEmpty(session.nonce)) {
    return null;
  }
  let fd;
  try {
    fd = fs.openSync(path.join(session.sessionDir, CLAUDE_ENV_RECORD), fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0));
  } catch {
    return null;
  }
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile() || (process.getuid && st.uid !== process.getuid()) || (st.mode & 0o077) !== 0) {
      return null;
    }
    const doc = JSON.parse(fs.readFileSync(fd, "utf8"));
    if (doc?.v !== RECORD_VERSION || doc.nonce !== session.nonce || !isPlainObject(doc.env) || Object.values(doc.env).some((v) => typeof v !== "string")) {
      return null;
    }
    return doc;
  } catch {
    return null;
  } finally {
    fs.closeSync(fd);
  }
}

// ------------------------------------------------------------------ bash words

const SAFE_WORD = /^[A-Za-z0-9_@%+=:,./-]+$/;

/** Decode bash's $'...' body (ANSI-C quoting). Null on an escape bash would not read the same way here. */
function ansiC(body) {
  let out = "";
  for (let i = 0; i < body.length; i++) {
    const c = body[i];
    if (c !== "\\") {
      out += c;
      continue;
    }
    const n = body[++i];
    const simple = { a: "\x07", b: "\b", e: "\x1b", E: "\x1b", f: "\f", n: "\n", r: "\r", t: "\t", v: "\v", "\\": "\\", "'": "'", '"': '"', "?": "?" };
    if (n === undefined) {
      return null;
    }
    if (Object.hasOwn(simple, n)) {
      out += simple[n];
    } else if (/[0-7]/.test(n)) {
      const m = /^[0-7]{1,3}/.exec(body.slice(i));
      out += String.fromCharCode(parseInt(m[0], 8) & 0xff);
      i += m[0].length - 1;
    } else if (n === "x") {
      const m = /^[0-9A-Fa-f]{1,2}/.exec(body.slice(i + 1));
      if (!m) {
        return null;
      }
      out += String.fromCharCode(parseInt(m[0], 16));
      i += m[0].length;
    } else {
      // \u, \U, \c and others: not in what bash's %q writes for a function or a path.
      return null;
    }
  }
  return out;
}

/**
 * One shell word as bash reads it with no expansion: '...', $'...', "..."
 * (no $ or ` inside), backslash escapes and plain characters. Null for
 * anything else (an expansion, several words).
 */
export function unquoteWord(w, { zsh = false } = {}) {
  let out = "";
  let i = 0;
  while (i < w.length) {
    const c = w[i];
    if (c === "'") {
      const j = w.indexOf("'", i + 1);
      if (j < 0) {
        return null;
      }
      out += w.slice(i + 1, j);
      i = j + 1;
    } else if (c === "$" && w[i + 1] === "'") {
      let j = i + 2;
      while (j < w.length && w[j] !== "'") {
        j += w[j] === "\\" ? 2 : 1;
      }
      if (j >= w.length) {
        return null;
      }
      const d = ansiC(w.slice(i + 2, j));
      if (d === null) {
        return null;
      }
      out += d;
      i = j + 1;
    } else if (c === '"') {
      let j = i + 1;
      let s = "";
      while (j < w.length && w[j] !== '"') {
        if (w[j] === "$" || w[j] === "`") {
          return null;
        }
        if (w[j] === "\\" && /["\\$`]/.test(w[j + 1] ?? "")) {
          s += w[j + 1];
          j += 2;
        } else {
          s += w[j++];
        }
      }
      if (j >= w.length) {
        return null;
      }
      out += s;
      i = j + 1;
    } else if (c === "\\") {
      if (i + 1 >= w.length || w[i + 1] === "\n") {
        return null;
      }
      out += w[i + 1];
      i += 2;
    } else if (SAFE_WORD.test(c) || (zsh && (c === "!" || c.codePointAt(0) > 0x9f))) {
      // zsh's own quoting (its `alias` output) leaves ! and characters past ASCII bare.
      out += c;
      i++;
    } else {
      return null;
    }
  }
  return out;
}

/**
 * Where the here-document whose `<<` is at `i` ends (the index of the last
 * character of its delimiter line), or -1 when it is not one read exactly:
 * `<<WORD`, `<<-WORD`, `<<'WORD'` or `<<"WORD"` (a plain word), the body from
 * the next line on, ended by a line that is the word (tabs before it with `-`).
 * Several here-documents on one line, or a delimiter with anything else, are not read.
 */
function hereDocEnd(text, i) {
  let j = i + 2;
  const strip = text[j] === "-";
  if (strip) {
    j++;
  }
  while (text[j] === " " || text[j] === "\t") {
    j++;
  }
  const m = /^(?:'([A-Za-z0-9_.-]+)'|"([A-Za-z0-9_.-]+)"|\\?([A-Za-z0-9_.-]+))/.exec(text.slice(j, j + 200));
  if (!m) {
    return -1;
  }
  const word = m[1] ?? m[2] ?? m[3];
  const nl = text.indexOf("\n", j + m[0].length);
  if (nl < 0) {
    return -1;
  }
  // The rest of the redirection's line: no second here-document on it.
  if (/<<(?!<)/.test(text.slice(j + m[0].length, nl))) {
    return -1;
  }
  let at = nl + 1;
  while (at <= text.length) {
    const e = text.indexOf("\n", at);
    const line = text.slice(at, e < 0 ? text.length : e);
    if ((strip ? line.replace(/^\t+/, "") : line) === word) {
      return (e < 0 ? text.length : e) - 1;
    }
    if (e < 0) {
      return -1;
    }
    at = e + 1;
  }
  return -1;
}

/**
 * Do the braces of a function's text close exactly at its end (bash words `{`
 * and `}` outside quotes, substitutions and comments)? Here-documents are not
 * read (null: not known).
 */
function bracesCloseAtEnd(text, start) {
  let depth = 0;
  const stack = ["top"];
  let wordStart = true;
  let closedAt = -1;
  for (let i = start; i < text.length; i++) {
    const c = text[i];
    const ctx = stack.at(-1);
    if (ctx === "sq") {
      if (c === "'") {
        stack.pop();
      }
      continue;
    }
    if (c === "\\") {
      i++;
      wordStart = false;
      continue;
    }
    if (ctx === "dq") {
      if (c === '"') {
        stack.pop();
      } else if (c === "$" && text[i + 1] === "(") {
        stack.push("sub");
        i++;
      } else if (c === "`") {
        stack.push("bq");
      }
      continue;
    }
    if (ctx === "bq" && c === "`") {
      stack.pop();
      wordStart = false;
      continue;
    }
    if (c === "<" && text[i + 1] === "<" && text[i + 2] !== "<") {
      // A here-document (as `declare -f` prints one: the body on the lines after the
      // redirection, up to a line that is the delimiter): skipped whole, never read as braces.
      const end = hereDocEnd(text, i);
      if (end < 0) {
        return false;
      }
      i = end;
      wordStart = true;
      continue;
    }
    if (c === "#" && wordStart) {
      const nl = text.indexOf("\n", i);
      i = nl < 0 ? text.length : nl - 1;
      continue;
    }
    if (c === "'") {
      if (text[i - 1] === "$") {
        // $'...': backslash escapes inside.
        let j = i + 1;
        while (j < text.length && text[j] !== "'") {
          j += text[j] === "\\" ? 2 : 1;
        }
        i = j;
      } else {
        stack.push("sq");
      }
      wordStart = false;
      continue;
    }
    if (c === '"') {
      stack.push("dq");
      wordStart = false;
      continue;
    }
    if (c === "`") {
      stack.push("bq");
      wordStart = false;
      continue;
    }
    if (c === "$" && text[i + 1] === "(") {
      stack.push("sub");
      i++;
      wordStart = true;
      continue;
    }
    // A parameter expansion (`${x#*: }`, `${a:-{}}`): its braces and blanks are not the shell's words.
    if (c === "$" && text[i + 1] === "{") {
      stack.push("param");
      i++;
      wordStart = false;
      continue;
    }
    if (ctx === "param") {
      if (c === "{") {
        stack.push("param");
      } else if (c === "}") {
        stack.pop();
      }
      continue;
    }
    if (ctx === "sub" && c === "(") {
      stack.push("sub");
      wordStart = true;
      continue;
    }
    if (ctx === "sub" && c === ")") {
      stack.pop();
      wordStart = false;
      continue;
    }
    // `{` is the reserved word only before a blank (`{)` is a case pattern, `{x` a word);
    // `}` only before a blank, an operator or the end.
    const boundary = (ch) => ch === undefined || (c === "{" ? /\s/.test(ch) : /[\s;&|)]/.test(ch));
    if (ctx === "top" && (c === "{" || c === "}") && wordStart && boundary(text[i + 1])) {
      if (closedAt >= 0) {
        return false;
      }
      depth += c === "{" ? 1 : -1;
      if (depth < 0) {
        return false;
      }
      if (depth === 0) {
        closedAt = i;
      }
      wordStart = false;
      continue;
    }
    if (closedAt >= 0 && !/\s/.test(c)) {
      return false;
    }
    wordStart = /[\s;&|()]/.test(c);
  }
  return stack.length === 1 && closedAt >= 0;
}

/** A function's text as `declare -f` prints it (`NAME () \n{ \n...\n}`): its name, or null. */
function declaredFunctionName(text) {
  const m = /^([^\s'"\\$`(){}<>|&;]+) \(\) \n\{ \n/.exec(text);
  if (!m || !text.endsWith("\n}")) {
    return null;
  }
  return bracesCloseAtEnd(text, m[0].length - 3) ? m[1] : null;
}

// What a Claude Code shadow function's body may not hold: anything that sets or exports a variable for later commands.
const SHADOW_BODY_REFUSED = /(?:^|[\s;&|(`])(?:export|declare|typeset|readonly|eval|source|\.|enable|set\s+-[A-Za-z]*[ak]|set\s+-o\s+(?:allexport|keyword))(?=\s|$)/m;

/**
 * Parse a Claude Code 2.1.326 bash shell snapshot. `userNames`: the functions
 * and aliases of the person's login shell it defines (any of them may set
 * variables when invoked); `path`: its PATH. Null fields and `ok: false` for
 * a line Claude Code does not write.
 * `expandsNext`: an alias's value ends in a blank (the word after it is
 * read as an alias too). `aliases` (name -> text) and `functions`: the
 * person's, apart (Claude Code's own shadows are in neither).
 * @returns {{ ok: true, path: string, userNames: string[], expandsNext: boolean, aliases: Record<string, string>, functions: string[] } | { ok: false, why: string }}
 */
/**
 * The line of the `}` that ends the zsh function whose `NAME () {` is at `start` (as zsh's
 * `typeset -f` prints it), or -1. Here-documents (`<<WORD`, `<<-WORD`, quoted words) are skipped to
 * their terminator line; a line that names one that never ends, or a body line not indented by a
 * tab (outside a here-document), makes it -1.
 */
export function zshFunctionEnd(lines, start) {
  const pending = [];
  for (let k = start + 1; k < lines.length; k++) {
    const l = lines[k];
    if (pending.length) {
      const d = pending[0];
      if (l === d.word || (d.tabs && l.replace(/^\t+/, "") === d.word)) {
        pending.shift();
      }
      continue;
    }
    if (l === "}") {
      return k;
    }
    if (!l.startsWith("\t")) {
      return -1;
    }
    // Here-documents this line opens (not here-strings, <<<): their words, in order.
    for (const m of l.matchAll(/(?<!<)<<(-?)[ \t]*(?:'([^'\n]*)'|"([^"\n]*)"|\\?([A-Za-z0-9_.+-]+))/g)) {
      const word = m[2] ?? m[3] ?? m[4];
      if (word === undefined || word === "") {
        return -1;
      }
      pending.push({ word, tabs: m[1] === "-" });
    }
  }
  return -1;
}

export function parseShellSnapshot(text, { shell = "bash" } = {}) {
  if (typeof text !== "string") {
    return { ok: false, why: "no snapshot" };
  }
  const lines = text.split("\n");
  const userNames = new Set();
  const aliases = Object.create(null);
  const functions = new Set();
  let pathValue = null;
  let expandsNext = false;
  const bad = (i, why) => ({ ok: false, why: `line ${i + 1}: ${why}` });
  // A `function NAME {` block of Claude Code's own: its lines up to `}` at `indent`.
  const shadow = (i, name, indent) => {
    if (!CLAUDE_FUNCTIONS.has(name)) {
      return { err: bad(i, `a function ${name} Claude Code does not write`) };
    }
    const end = lines.findIndex((l, k) => k > i && l === `${indent}}`);
    if (end < 0) {
      return { err: bad(i, `the function ${name} does not end`) };
    }
    const body = lines.slice(i, end + 1).join("\n");
    const open = body.indexOf("{");
    if (!bracesCloseAtEnd(body, open) || SHADOW_BODY_REFUSED.test(lines.slice(i + 1, end).join("\n"))) {
      return { err: bad(i, `the function ${name} is not Claude Code's shadow`) };
    }
    return { next: end + 1 };
  };
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    let m;
    // Claude Code 2.1.357 writes the shell's core-dump filter (which memory a core dump holds) as its
    // fourth line: exactly this text, the shell's and its children's own setting, nothing defined or
    // exported. A shopt line may set several options at once (2.1.357: `shopt -s expand_aliases extglob`).
    if (line === "" || /^\s*#/.test(line) || line === "unalias -a 2>/dev/null || true" || line === COREDUMP_FILTER_LINE || /^shopt -[su](?: [A-Za-z0-9_]+)+$/.test(line)) {
      i++;
    } else if ((m = /^unalias (\S+) 2>\/dev\/null \|\| true$/.exec(line)) && CLAUDE_FUNCTIONS.has(m[1])) {
      i++;
    } else if (shell === "zsh" && (m = /^setopt ([A-Za-z_]+)$/.exec(line))) {
      // zsh's options as `setopt NAME` (case and underscores do not matter to zsh).
      if (/^allexport$/.test(m[1].toLowerCase().replaceAll("_", ""))) {
        return bad(i, `setopt ${m[1]} exports what a command assigns`);
      }
      i++;
    } else if (shell === "zsh" && (m = /^([^\s'"\\$`(){}<>|&;=]+) \(\) \{$/.exec(line))) {
      // A function as zsh's `typeset -f` prints it: `NAME () {`, every body line indented by a tab,
      // and its own `}` alone at the start of a line. Only a here-document's lines are printed as they
      // are (from the column 0, its terminator too), so the function ends at the first `}` line outside
      // one. A body that does not read so (a here-document that does not end) is not read (fail closed).
      // Matching braces over the body instead let one zsh expansion it misread ($(( #c )), ${#x})
      // run the function past its end and over the lines after it (aliases, other functions).
      const end = zshFunctionEnd(lines, i);
      if (end < 0) {
        return bad(i, `the function ${m[1]} is not one function as zsh prints it`);
      }
      userNames.add(m[1]);
      functions.add(m[1]);
      i = end + 1;
    } else if ((m = /^set -o ([a-z-]+)$/.exec(line))) {
      if (EXPORTING_OPTIONS.has(m[1])) {
        return bad(i, `set -o ${m[1]} exports what a command assigns`);
      }
      i++;
    } else if ((m = /^eval (?:-- )?(.+) > \/dev\/null 2>&1$/.exec(line))) {
      const textOf = unquoteWord(m[1]);
      const name = textOf === null ? null : declaredFunctionName(textOf);
      if (!name) {
        return bad(i, "an eval that is not one function definition");
      }
      userNames.add(name);
      functions.add(name);
      i++;
    } else if ((m = /^alias -- ([^=\s'"\\$`]+)=(.*)$/.exec(line))) {
      // The value: one quoted word, maybe over several lines (a multi-line alias).
      let value = m[2];
      let k = i;
      const zq = { zsh: shell === "zsh" };
      while (unquoteWord(value, zq) === null && k + 1 < lines.length && (value.split("'").length - 1) % 2 === 1) {
        value += `\n${lines[++k]}`;
      }
      const unq = unquoteWord(value, zq);
      if (unq === null) {
        return bad(i, "an alias whose value is not one quoted word");
      }
      userNames.add(m[1]);
      aliases[m[1]] = unq;
      expandsNext ||= /[ \t]$/.test(unq);
      i = k + 1;
    } else if (line === "if ! hash rg 2>/dev/null && ! typeset -f rg >/dev/null 2>&1; then" || line === "if ! 'hash' rg 2>/dev/null && ! 'typeset' -f rg >/dev/null 2>&1; then") {
      // Claude Code 2.1.337 quotes hash and typeset (no alias can expand there); the meaning is the same.
      const a = /^ {2}alias rg=(.*)$/.exec(lines[i + 1] ?? "");
      let next;
      if (a && unquoteWord(a[1]) !== null) {
        next = i + 2;
      } else if (lines[i + 1] === "  function rg {") {
        const r = shadow(i + 1, "rg", "");
        if (r.err) {
          return r.err;
        }
        next = r.next;
      } else {
        return bad(i + 1, "Claude Code's rg check holds something else");
      }
      if (lines[next] !== "fi") {
        return bad(next, "Claude Code's rg check does not end");
      }
      i = next + 1;
    } else if ((m = /^if command -v (pgrep|pidwait) >\/dev\/null 2>&1; then$/.exec(line))) {
      if (lines[i + 1] !== `  function ${m[1]} {`) {
        return bad(i + 1, `Claude Code's ${m[1]} shadow holds something else`);
      }
      const r = shadow(i + 1, m[1], "  ");
      if (r.err) {
        return r.err;
      }
      if (lines[r.next] !== "fi") {
        return bad(r.next, `Claude Code's ${m[1]} shadow does not end`);
      }
      i = r.next + 1;
    } else if ((m = /^function (\S+) \{$/.exec(line))) {
      const r = shadow(i, m[1], "");
      if (r.err) {
        return r.err;
      }
      i = r.next;
    } else if ((m = /^export PATH=(.+)$/.exec(line))) {
      const v = unquoteWord(m[1]);
      if (v === null || pathValue !== null) {
        return bad(i, pathValue !== null ? "PATH is exported twice" : "a PATH that is not one word");
      }
      pathValue = v;
      i++;
    } else {
      return bad(i, "a line Claude Code does not write");
    }
  }
  if (pathValue === null) {
    return { ok: false, why: "the snapshot exports no PATH" };
  }
  return { ok: true, path: pathValue, userNames: [...userNames].sort(), expandsNext, aliases: { ...aliases }, functions: [...functions].sort() };
}

// Bash's builtins and reserved words (bash 5: compgen -b, compgen -k). Claude
// Code's own shadows (rg, find, grep, pkill, pgrep, pidwait) call command,
// local, printf, exec, case, [[ ...: a person's alias or function of one of
// them runs inside those shadows, which are then the person's code too.
const BASH_BUILTINS = new Set(
  ". : [ alias bg bind break builtin caller cd command compgen complete compopt continue declare dirs disown echo enable eval exec exit export false fc fg getopts hash help history jobs kill let local logout mapfile popd printf pushd pwd read readarray readonly return set shift shopt source suspend test times trap true type typeset ulimit umask unalias unset wait if then else elif fi case esac for select while until do done in function time { } ! [[ ]] coproc".split(" "),
);

/**
 * The aliases and functions of the shell a Bash command runs in, for the
 * kit's EngineOptions.shellDefinitions: the person's from the parsed
 * snapshot(s), the functions `env` exports (BASH_FUNC_NAME%%), and Claude
 * Code's own shadows when a person's name could run inside them. An alias
 * two snapshots give different texts keeps both (so no shape the kit accepts).
 */
export function shellDefinitionsOf(snaps, env) {
  const aliases = Object.create(null);
  const functions = new Set();
  for (const snap of snaps) {
    for (const [k, v] of Object.entries(snap.aliases)) {
      aliases[k] = k in aliases && aliases[k] !== v ? `${aliases[k]}\n${v}` : v;
    }
    for (const f of snap.functions) {
      functions.add(f);
    }
  }
  for (const k of Object.keys(env ?? {})) {
    const m = /^BASH_FUNC_(.+?)(?:%%|\(\))$/.exec(k);
    if (m) {
      functions.add(m[1]);
    }
  }
  if ([...Object.keys(aliases), ...functions].some((n) => BASH_BUILTINS.has(n))) {
    for (const f of CLAUDE_FUNCTIONS) {
      functions.add(f);
    }
  }
  return { aliases: { ...aliases }, functions: [...functions].sort() };
}

// ------------------------------------------------------------------ one call

// Reserved words after which bash reads a command again.
const RESERVED = new Set(["if", "then", "else", "elif", "fi", "do", "done", "while", "until", "for", "select", "case", "esac", "in", "function", "time", "!", "{", "}", "coproc"]);

/** The text up to the `close` that ends what starts at `i` (nested parentheses, quotes); -1 when it does not end. */
function closingParen(text, i) {
  let depth = 1;
  for (let j = i; j < text.length; j++) {
    const c = text[j];
    if (c === "\\") {
      j++;
    } else if (c === "'") {
      const k = text.indexOf("'", j + 1);
      if (k < 0) {
        return -1;
      }
      j = k;
    } else if (c === '"') {
      let k = j + 1;
      while (k < text.length && text[k] !== '"') {
        k += text[k] === "\\" ? 2 : 1;
      }
      j = k;
    } else if (c === "(") {
      depth++;
    } else if (c === ")" && --depth === 0) {
      return j;
    }
  }
  return -1;
}

/**
 * The words bash may run as a command in `command` (the first word of each
 * simple command, after assignments, redirections and reserved words, and in
 * every command substitution), and whether such a word is made by an
 * expansion (parameter, substitution, brace, glob), which could be any name.
 * @returns {{ words: Set<string>, unsafe: boolean }}
 */
export function commandWords(command, depth = 0) {
  const words = new Set();
  let unsafe = depth > 8;
  let cmdPos = true;
  let redirectTarget = false;
  const sub = (inner) => {
    const r = commandWords(inner, depth + 1);
    r.words.forEach((w) => words.add(w));
    unsafe ||= r.unsafe;
  };
  const n = command.length;
  let i = 0;
  while (i < n && !unsafe) {
    const c = command[i];
    if (c === " " || c === "\t") {
      i++;
      continue;
    }
    if (c === "#") {
      const nl = command.indexOf("\n", i);
      i = nl < 0 ? n : nl;
      continue;
    }
    if (c === "\n" || c === ";" || c === "|" || c === "(" || c === ")" || (c === "&" && command[i + 1] !== ">")) {
      cmdPos = true;
      redirectTarget = false;
      i++;
      continue;
    }
    if (c === "<" || c === ">" || (c === "&" && command[i + 1] === ">")) {
      if ((c === "<" || c === ">") && command[i + 1] === "(") {
        // Process substitution: its commands run.
        const end = closingParen(command, i + 2);
        if (end < 0) {
          unsafe = true;
          break;
        }
        sub(command.slice(i + 2, end));
        i = end + 1;
        continue;
      }
      if (c === "<" && command[i + 1] === "<" && command[i + 2] !== "<") {
        // A here-document: its body is text, but with an unquoted delimiter its substitutions run.
        let j = i + 2 + (command[i + 2] === "-" ? 1 : 0);
        while (command[j] === " " || command[j] === "\t") {
          j++;
        }
        let k = j;
        while (k < n && !/[\s;&|()<>]/.test(command[k])) {
          k++;
        }
        const raw = command.slice(j, k);
        const delim = raw.replace(/['"\\]/g, "");
        const quoted = delim !== raw;
        const nl = command.indexOf("\n", k);
        if (!delim || nl < 0) {
          // The rest of the line: the body follows on later lines; none here.
          i = k;
          continue;
        }
        const lines = command.slice(nl + 1).split("\n");
        const endLine = lines.findIndex((l) => l.replace(/^\t+/, "") === delim);
        const body = (endLine < 0 ? lines : lines.slice(0, endLine)).join("\n");
        if (!quoted && /\$\(|`/.test(body)) {
          unsafe = true;
          break;
        }
        // Continue after the delimiter word on its own line; the body lines are skipped.
        const rest = command.slice(k, nl);
        sub(rest);
        i = endLine < 0 ? n : nl + 1 + lines.slice(0, endLine + 1).join("\n").length;
        continue;
      }
      while (i < n && /[<>&|-]/.test(command[i])) {
        i++;
      }
      // `2>&1`: the descriptor is part of the operator.
      while (i < n && /[0-9]/.test(command[i]) && (command[i + 1] === undefined || /[\s;&|()]/.test(command[i + 1]))) {
        i++;
      }
      redirectTarget = true;
      continue;
    }
    // A word.
    let text = "";
    let dynamic = false;
    const start = i;
    while (i < n && !/[\s;&|()<>]/.test(command[i])) {
      const d = command[i];
      if (d === "'") {
        const k = command.indexOf("'", i + 1);
        if (k < 0) {
          unsafe = true;
          break;
        }
        text += command.slice(i + 1, k);
        i = k + 1;
      } else if (d === "$" && command[i + 1] === "'") {
        let k = i + 2;
        while (k < n && command[k] !== "'") {
          k += command[k] === "\\" ? 2 : 1;
        }
        const dec = ansiC(command.slice(i + 2, k));
        if (dec === null) {
          dynamic = true;
        }
        text += dec ?? "";
        i = k + 1;
      } else if (d === '"' || (d === "$" && command[i + 1] === '"')) {
        let k = i + (d === "$" ? 2 : 1);
        while (k < n && command[k] !== '"') {
          if (command[k] === "\\") {
            text += command[k + 1] ?? "";
            k += 2;
          } else if (command[k] === "$" && command[k + 1] === "(") {
            const end = closingParen(command, k + 2);
            if (end < 0) {
              unsafe = true;
              break;
            }
            sub(command.slice(k + 2, end));
            dynamic = true;
            k = end + 1;
          } else if (command[k] === "`") {
            const end = command.indexOf("`", k + 1);
            if (end < 0) {
              unsafe = true;
              break;
            }
            sub(command.slice(k + 1, end));
            dynamic = true;
            k = end + 1;
          } else {
            if (command[k] === "$") {
              dynamic = true;
            }
            text += command[k++];
          }
        }
        i = k + 1;
      } else if (d === "\\") {
        if (command[i + 1] !== "\n") {
          text += command[i + 1] ?? "";
        }
        i += 2;
      } else if (d === "$" && command[i + 1] === "(") {
        const end = closingParen(command, i + 2);
        if (end < 0) {
          unsafe = true;
          break;
        }
        sub(command.slice(i + 2, end));
        dynamic = true;
        i = end + 1;
      } else if (d === "`") {
        const end = command.indexOf("`", i + 1);
        if (end < 0) {
          unsafe = true;
          break;
        }
        sub(command.slice(i + 1, end));
        dynamic = true;
        i = end + 1;
      } else {
        // `[` globs only with a `]` after it in the word (`[ "$x" = 1 ]` runs the test program).
        const bracket = d === "[" && /^[^\s;&|()<>]*\]/.test(command.slice(i + 1));
        if (d === "$" || d === "*" || d === "?" || bracket || ((d === "{" || d === "}") && i > start) || (d === "{" && i + 1 < n && !/[\s]/.test(command[i + 1]))) {
          dynamic = true;
        }
        text += d;
        i++;
      }
    }
    if (redirectTarget) {
      redirectTarget = false;
      continue;
    }
    if (!cmdPos) {
      continue;
    }
    // A descriptor number right before a redirection (`2>x cmd`).
    if (/^[0-9]+$/.test(text) && (command[i] === "<" || command[i] === ">")) {
      continue;
    }
    const raw = command.slice(start, i);
    if (/^[A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]*\])?\+?=/.test(raw)) {
      // An assignment: the command word comes after it.
      continue;
    }
    words.add(text);
    if (dynamic) {
      unsafe = true;
    }
    cmdPos = RESERVED.has(text) && raw === text;
  }
  return { words, unsafe };
}

/**
 * May this Bash command invoke one of `names` (functions and aliases of the
 * snapshot)? `everyWord`: an alias whose value ends in a blank makes the next
 * word an alias too: then every word counts.
 */
export function mayInvoke(command, names, { everyWord = false } = {}) {
  if (names.length === 0) {
    return false;
  }
  if (names.includes("command_not_found_handle") || names.some((x) => x.includes("/"))) {
    return true;
  }
  const text = typeof command === "string" ? command : "";
  const { words, unsafe } = commandWords(text);
  if (unsafe || [...INDIRECT].some((w) => words.has(w)) || names.some((x) => words.has(x))) {
    return true;
  }
  if (everyWord) {
    // Any word anywhere (quotes and escapes removed) naming one of them.
    const loose = new Set(text.replace(/['"\\]/g, "").split(/[\s;&|()<>=]+/));
    return names.some((x) => loose.has(x)) || /[$`{*?[]/.test(text);
  }
  return false;
}

function readJsonFile(file) {
  let text;
  try {
    text = fs.readFileSync(file, "utf8");
  } catch (err) {
    return err.code === "ENOENT" ? { absent: true } : { error: `${file}: ${err.code ?? err.message}` };
  }
  try {
    return { doc: JSON.parse(text) };
  } catch {
    return { error: `${file} is not JSON` };
  }
}

/** A settings document's `env`, or an error when Claude Code could read it otherwise. */
function settingsEnvOf(doc, where) {
  if (!isPlainObject(doc)) {
    return { error: `${where} is not a settings object` };
  }
  if (doc.env === undefined) {
    return { env: {} };
  }
  if (!isPlainObject(doc.env) || Object.values(doc.env).some((v) => typeof v !== "string")) {
    return { error: `${where} has an env that is not names to strings` };
  }
  return { env: doc.env };
}

// Server-managed settings (<config dir>/remote-settings.json, which Claude Code
// 2.1.331 writes at each launch for an API key's organization, often `{}`):
// these keys change nothing about how the Bash tool's shell runs (display,
// model, permission rules, MCP server lists). Any other key (env, sandbox,
// hooks, a default shell, a helper command, one not known here) may: the
// shell is then not known.
const SERVER_SETTINGS_INERT = new Set([
  "$schema",
  "alwaysThinkingEnabled",
  "cleanupPeriodDays",
  "includeCoAuthoredBy",
  "language",
  "model",
  "outputStyle",
  "permissions",
  "respectGitignore",
  "spinnerTipsEnabled",
  "theme",
  "forceLoginMethod",
  "enabledMcpjsonServers",
  "disabledMcpjsonServers",
  "enableAllProjectMcpServers",
]);
// <config dir>/policy-limits.json (the organization's policy limits) is not
// read here at all: in Claude Code 2.1.331 and 2.1.332 it is parsed by its own schema
// (restrictions: feature -> { allowed }, compliance_taints: regime names,
// monitoring_notice and artifact_create_notice: texts, defaults: feature ->
// boolean, core_skills, computer_use_apps, upcoming_minimum_version) and read
// only by feature gates and notices (isAllowed, the feature-default reader,
// the served skill list, the notices); none of it is merged into settings,
// env, hooks, the sandbox, the shell or the Bash tool's environment. So it
// cannot change how the shell runs, whatever it holds or whether it parses.
// test/policy-limits.test.mjs reads the installed Claude Code's schema and
// fails when a reviewed version's top-level keys differ from
// test/fixtures/claude-policy-limits-<version>.json (the review re-checks them).

/**
 * Why the server-managed settings in `configDir` (remote-settings.json) may
 * change how the Bash tool's shell runs, or null when they cannot (absent,
 * `{}`, or only inert keys). A file that cannot be read or is not a JSON
 * object: not known (fail closed). policy-limits.json: see above.
 */
export function serverSettingsEffect(configDir) {
  const r = readJsonFile(path.join(configDir, "remote-settings.json"));
  if (r.absent) {
    return null;
  }
  if (r.error) {
    return "server-managed settings (remote-settings.json) cannot be read as Claude Code reads them";
  }
  if (!isPlainObject(r.doc)) {
    return "server-managed settings (remote-settings.json) are not a settings object";
  }
  const key = Object.keys(r.doc).find((k) => !SERVER_SETTINGS_INERT.has(k));
  return key === undefined ? null : `server-managed settings set ${JSON.stringify(key.slice(0, 60))}, which may change how the shell runs`;
}

/**
 * The complete environment Claude Code's Bash tool runs `input`'s command
 * with in this session, or null and why it is not known exactly.
 *
 * `record`: claude-env.json (readClaudeEnvironment); `managedDocs`: the managed
 * settings documents (managed.mjs readManagedSettings), read now.
 * `definitions`: the shell's aliases and functions (EngineOptions.shellDefinitions),
 * known once this session's snapshot is read, else "unknown".
 * `hostShell`: "bash" when the shell is bash and nothing but the snapshot's
 * definitions runs before the command (the session's snapshot parsed, or none
 * written yet); else null (the kit's EngineOptions.hostShell).
 * `firstShell`: when no snapshot of the session exists yet, called with
 * `{ shellPath, dialect, env }` (Claude Code's shell and environment) for the
 * definitions of the shell the first command runs in (first-shell.mjs
 * firstShellDefinitions): `{ definitions }` or `{ why }`. Absent: "unknown".
 * @returns {{ environment: Record<string, string> | null, definitions: { aliases: Record<string, string>, functions: string[] } | "unknown", hostShell: "bash" | null, why: string | null }}
 */
export function shellEnvironment({ record, input, managedDocs = [], platform = process.platform, firstShell = null }) {
  // definitions: the shell's aliases and functions (shellDefinitionsOf), "unknown" until the snapshot is read.
  let definitions = "unknown";
  // hostShell: "bash" once nothing but the snapshot's definitions can run before the command (hostShellOf).
  let hostShell = null;
  // hostPath: the PATH the line runs with when the kit runs it with none of the shell's definitions (EngineOptions.hostPath).
  let hostPath = null;
  // shellDialect: the language the line is read in (EngineOptions.shellDialect): the snapshot's
  // shell, else the shell Claude Code runs; null when not known (the kit reads it the stricter way).
  let shellDialect = null;
  // snapshotTexts: the snapshot(s) the definitions were read from (their glob options: the hook, kit.shellGlobOptionsOf).
  let snapshotTexts = [];
  const no = (why) => ({ environment: null, definitions, hostShell, hostPath, shellDialect, snapshotTexts, why });
  if (!record) {
    return no("the launcher's record of claude's environment is not there");
  }
  if (platform !== "linux" || record.platform !== "linux") {
    return no("only Claude Code's Linux shell is mapped");
  }
  const tool = input?.tool_name;
  if (tool !== undefined && tool !== "Bash" && typeof input?.tool_input?.command === "string") {
    return no(`the ${tool} tool's shell is not mapped`);
  }
  const sessionId = input?.session_id;
  if (!nonEmpty(sessionId) || !/^[A-Za-z0-9_-]{1,128}$/.test(sessionId)) {
    return no("no session id");
  }
  const base = record.env;
  // Claude Code's config directory: CLAUDE_CONFIG_DIR, else ~/.claude.
  const configDir = nonEmpty(base.CLAUDE_CONFIG_DIR) ? base.CLAUDE_CONFIG_DIR : nonEmpty(base.HOME) ? path.join(base.HOME, ".claude") : null;
  const marker = record.pathMarker;
  // Enclawed Code always passes --setting-sources: the project's and the local settings are admitted copies inside its own settings file.
  if (!Array.isArray(record.settingSources) || record.settingSources.some((x) => x !== "user")) {
    return no("the setting sources Claude Code loads live are not known");
  }
  if (!configDir || !path.isAbsolute(configDir)) {
    return no("claude's config directory is not known");
  }
  if (!nonEmpty(marker) || !path.isAbsolute(marker) || !(base.PATH ?? "").split(":").includes(marker)) {
    return no("claude's PATH carries no session marker: this session's shell snapshot cannot be told apart");
  }
  // Settings `env`, in Claude Code's order (later wins): user (when loaded), --settings, managed.
  const layers = [];
  if (record.settingSources.includes("user")) {
    const u = readJsonFile(path.join(configDir, "settings.json"));
    if (u.error) {
      return no(u.error);
    }
    if (!u.absent) {
      layers.push({ where: "the user settings", doc: u.doc });
    }
  }
  if (nonEmpty(record.settingsFile)) {
    const f = readJsonFile(record.settingsFile);
    if (f.error || f.absent) {
      return no(f.error ?? "Enclawed Code's settings file is gone");
    }
    layers.push({ where: "Enclawed Code's settings", doc: f.doc });
  }
  const managedSeen = new Map();
  for (const m of managedDocs) {
    if (m.invalid || !isPlainObject(m.doc)) {
      return no(`the managed settings ${m.file} cannot be read as Claude Code reads them`);
    }
    for (const [k, v] of Object.entries(isPlainObject(m.doc.env) ? m.doc.env : {})) {
      if (managedSeen.has(k) && managedSeen.get(k) !== v) {
        return no(`two managed settings files set ${k}`);
      }
      managedSeen.set(k, v);
    }
    layers.push({ where: `the managed settings ${m.file}`, doc: m.doc });
  }
  const server = serverSettingsEffect(configDir);
  if (server) {
    return no(server);
  }
  const env = { ...base };
  for (const l of layers) {
    const e = settingsEnvOf(l.doc, l.where);
    if (e.error) {
      return no(e.error);
    }
    if (l.doc.sandbox?.enabled === true) {
      return no(`${l.where} turns the sandbox on`);
    }
    Object.assign(env, e.env);
  }
  const entry = env.CLAUDE_CODE_ENTRYPOINT;
  if (entry !== undefined && !CLI_ENTRYPOINTS.has(entry)) {
    return no(`CLAUDE_CODE_ENTRYPOINT=${entry}: the shell may take the login shell's exports`);
  }
  for (const name of ["CLAUDE_CODE_REMOTE", "CLAUDE_ENV_FILE", "CLAUDE_CODE_SUBPROCESS_ENV_SCRUB", "CLAUDE_CODE_SHELL_PREFIX", "BASH_ENV", "ENV"]) {
    if (nonEmpty(env[name])) {
      return no(`${name} is set`);
    }
  }
  // bash started with a socket for stdin (isnetconn: it reads as "run by rshd") and at shell level 1
  // (SHLVL unset, 0 or not a number; 1000 or more resets to 1) sources /etc/bash.bashrc and ~/.bashrc
  // first, with every export in them: only a SHLVL of 1 to 998 keeps it from doing that.
  if (!/^[0-9]{1,3}$/.test(env.SHLVL ?? "") || Number(env.SHLVL) < 1 || Number(env.SHLVL) > 998) {
    return no("SHLVL is not 1 to 998: bash may source the startup files for every command");
  }
  // Hooks' session environment files: sourced before every command. Only variables there
  // (`export NAME=VALUE`) change nothing but the environment, which then holds them; anything
  // else (a function, an alias, a trap, a source) may change what a command word runs.
  const sessionEnvDir = path.join(configDir, "session-env", sessionId);
  let sessionVars = {};
  try {
    const r = sessionEnvOf(sessionEnvDir);
    if (!r.ok) {
      return no(r.why);
    }
    sessionVars = r.vars;
  } catch (err) {
    if (err.code !== "ENOENT") {
      return no(`the session environment directory cannot be read (${err.code ?? err.message})`);
    }
  }
  // This session's snapshot: the one whose PATH holds the marker; exactly one, bash's, as Claude Code writes it.
  const snapDir = path.join(configDir, "shell-snapshots");
  let names;
  try {
    names = fs.readdirSync(snapDir).filter((n) => n.startsWith("snapshot-"));
  } catch {
    names = [];
  }
  const bash = hostShellOf(env);
  shellDialect = shellDialectOf(env);
  const ours = [];
  for (const n of names) {
    let text;
    try {
      text = fs.readFileSync(path.join(snapDir, n), "utf8");
    } catch {
      continue;
    }
    if (text.includes(marker)) {
      ours.push({ n, text });
    }
  }
  if (ours.length === 0) {
    // Claude Code writes the session's snapshot when its Bash tool first runs a command, after this
    // hook: the definitions are not known yet, but what runs before the command is only what a
    // snapshot (or, failing one, a login shell) defines.
    hostShell = bash;
    // Claude Code's PATH as settings leave it: what the kit pins for a definitions-free run.
    const pathNow = sessionVars.PATH ?? env.PATH;
    hostPath = bash && nonEmpty(pathNow) ? pathNow : null;
    const why = "no shell snapshot of this session yet (Claude Code writes it when its Bash tool first runs a command; without one a command would run in a login shell)";
    // The host's capture of that first command's shell (first-shell.mjs): the definitions the
    // snapshot it is about to write, or the login shell it falls back to, gives. The environment
    // stays unknown (the login fallback takes every startup file's exports).
    const chosen = claudeCodeShellPath(env);
    if (typeof firstShell === "function" && shellDialect && nonEmpty(chosen) && path.isAbsolute(chosen)) {
      const f = firstShell({ shellPath: chosen, dialect: shellDialect, env });
      if (f?.definitions && typeof f.definitions === "object") {
        definitions = f.definitions;
        // Its environment too, when both shells the first command may run in export exactly Claude Code's
        // (first-shell.mjs firstShellEnvironment): then it is the environment a snapshot would give.
        if (f.environment === true) {
          const known = comparableEnvironment(env);
          return { environment: { ...known, ...FIXED, CLAUDE_CODE_SESSION_ID: sessionId, ...sessionVars }, definitions, hostShell, hostPath, shellDialect, snapshotTexts, why: null };
        }
        return no(`${why}; its definitions are those of the shell the first command runs in, read by Enclawed Code`);
      }
      return no(`${why}; ${f?.why ?? "the first command's shell was not read"}`);
    }
    return no(why);
  }
  if (ours.length !== 1) {
    return no("more than one shell snapshot names this session");
  }
  const kindOf = SNAPSHOT_NAME.exec(ours[0].n)?.[1] ?? null;
  if (!kindOf) {
    return no("this session's shell snapshot is not bash's or zsh's");
  }
  // The snapshot names the shell that wrote it, the one that runs the line.
  shellDialect = kindOf;
  const snap = parseShellSnapshot(ours[0].text, { shell: kindOf });
  if (!snap.ok) {
    return no(`the shell snapshot is not as Claude Code writes it (${snap.why})`);
  }
  if (!snap.path.split(":").includes(marker)) {
    return no("this session's shell snapshot does not export its marked PATH");
  }
  definitions = shellDefinitionsOf([snap], env);
  // The snapshot's text, for the glob options the hook reads with the kit (ShellDefinitions.options).
  snapshotTexts = [ours[0].text];
  // zsh: the shell this map knows the contained launch line for is bash only (hostShellOf).
  hostShell = kindOf === "bash" ? bash : null;
  // zsh: no global alias survives into the Bash tool's shell. The snapshot starts with `unalias -a`
  // (it removes regular and global aliases) and defines every alias again as a regular one
  // (`alias -- NAME=VALUE`, its -g lost), so an alias expands only where bash's would
  // (test/zsh-session.test.mjs checks this with a real zsh).
  // Functions the environment exports (BASH_FUNC_name%%) are the shell's too.
  const fnNames = [...snap.userNames];
  for (const k of Object.keys(env)) {
    const m = /^BASH_FUNC_(.+)(?:%%|\(\))$/.exec(k);
    if (m) {
      fnNames.push(m[1]);
    }
  }
  if (typeof input?.tool_input?.command === "string" && mayInvoke(input.tool_input.command, fnNames, { everyWord: snap.expandsNext })) {
    return no("the command may invoke a function or alias of the login shell");
  }
  for (const k of PER_COMMAND_UNKNOWN) {
    delete env[k];
  }
  for (const k of Object.keys(env)) {
    if (CLAUDE_MANAGED.test(k) && !CREDENTIAL_SHAPED.test(k)) {
      delete env[k];
    }
  }
  Object.assign(env, FIXED, { CLAUDE_CODE_SESSION_ID: sessionId, PATH: snap.path }, sessionVars);
  return { environment: env, definitions, hostShell, hostPath: null, shellDialect, snapshotTexts, why: null };
}

/**
 * "bash" when Claude Code's Bash tool runs commands in bash: CLAUDE_CODE_SHELL,
 * else SHELL (Claude Code uses it when it is bash or zsh), names a program
 * called bash. Otherwise null (zsh, or not known). Called only once the
 * settings, the session-environment files, CLAUDE_ENV_FILE, BASH_ENV, ENV and
 * the shell level are known to run nothing before the command: what then runs
 * first is only the snapshot's definitions, which set no trap (the kit's
 * EngineOptions.hostShell).
 */
/** The shell Claude Code runs the line in, by its name (CLAUDE_CODE_SHELL, else SHELL): "bash", "zsh" or null. */
export function shellDialectOf(env) {
  const chosen = claudeCodeShellPath(env);
  const base = nonEmpty(chosen) && path.isAbsolute(chosen) ? path.basename(chosen) : null;
  return base === "bash" || base === "zsh" ? base : null;
}

function hostShellOf(env) {
  const chosen = claudeCodeShellPath(env);
  return nonEmpty(chosen) && path.isAbsolute(chosen) && path.basename(chosen) === "bash" ? "bash" : null;
}

const isExecutableFile = (p) => {
  try {
    fs.accessSync(p, fs.constants.X_OK);
    return fs.statSync(p).isFile();
  } catch {
    return false;
  }
};

/**
 * The shell Claude Code's Bash tool runs in. CLAUDE_CODE_SHELL, else SHELL, as named, when either
 * names bash or zsh. When neither does (SHELL unset, as in containers, cron jobs, CI and
 * sandboxes, or a shell that is not bash or zsh), Claude Code searches, and so does this, in
 * Claude Code 2.1.337's own order (read in its binary): the PATH's zsh, then /bin, /usr/bin,
 * /usr/local/bin and /opt/homebrew/bin for zsh and then bash, then the PATH's bash; bash and zsh
 * trade places when SHELL's own name is bash. The first executable one. Null when none is found,
 * or when a shell is named by a relative name (Claude Code would then try running it).
 */
export function claudeCodeShellPath(env, { executable = isExecutableFile } = {}) {
  const named = [env?.CLAUDE_CODE_SHELL, env?.SHELL].filter((v) => nonEmpty(v) && (v.includes("bash") || v.includes("zsh")));
  if (named.length > 0) {
    // As before: the shell named first; the hook reads what that names.
    return nonEmpty(env?.CLAUDE_CODE_SHELL) ? env.CLAUDE_CODE_SHELL : env.SHELL;
  }
  const order = path.basename(String(env?.SHELL ?? "")) === "bash" ? ["bash", "zsh"] : ["zsh", "bash"];
  const onPath = (name) => {
    for (const d of String(env?.PATH ?? "").split(":")) {
      if (d && path.isAbsolute(d) && executable(path.join(d, name))) {
        return path.join(d, name);
      }
    }
    return null;
  };
  const candidates = [onPath(order[0]), ...order.flatMap((n) => ["/bin", "/usr/bin", "/usr/local/bin", "/opt/homebrew/bin"].map((d) => `${d}/${n}`)), onPath(order[1])];
  return candidates.find((c) => c !== null && executable(c)) ?? null;
}

// Variables a session environment file may not set and leave the shell as mapped.
// (How bash reads and runs every later command: the shell's own configuration, not data; HOME:
// what `~` is, which the kit's path rules take as the person's home; GIT_*: git's configuration,
// programs and repository, which the kit's git rules read from git's own files.)
const SESSION_ENV_REFUSED = /^(?:BASH_ENV|ENV|SHELL|SHELLOPTS|BASHOPTS|PROMPT_COMMAND|BASH_FUNC_.*|PS[0-4]|IFS|CDPATH|GLOBIGNORE|BASH_XTRACEFD|EXECIGNORE|FUNCNEST|BASH_COMPAT|POSIXLY_CORRECT|INPUTRC|HISTCONTROL|HISTIGNORE|HOME|GIT_.*)$/;
// A locale changes how bash splits bytes into characters (a multibyte charset can hide a backslash):
// only C, POSIX and UTF-8 locales.
const SAFE_LOCALE = /^(?:C|POSIX|C\.UTF-?8|[A-Za-z]{2,3}(?:_[A-Za-z]{2})?\.(?:UTF-?8|utf-?8))$/;

// Claude Code 2.1.326, 2.1.331 and 2.1.332 source the session-env files whose names match this, ordered by
// the event (setup, sessionstart, cwdchanged, filechanged), then by the hook's index as a number;
// it never sources another file there (test/session-env-order.test.mjs checks each reviewed binary).
export const SESSION_ENV_FILE = /^(setup|sessionstart|cwdchanged|filechanged)-hook-(\d+)\.sh$/;
const SESSION_ENV_RANK = { setup: 0, sessionstart: 1, cwdchanged: 2, filechanged: 3 };

/** The session-env files Claude Code sources, in its order. */
export function sessionEnvFilesInOrder(names) {
  return names
    .filter((n) => SESSION_ENV_FILE.test(n))
    .sort((a, b) => {
      const [, ea, ia] = SESSION_ENV_FILE.exec(a);
      const [, eb, ib] = SESSION_ENV_FILE.exec(b);
      return ea !== eb ? SESSION_ENV_RANK[ea] - SESSION_ENV_RANK[eb] : Number.parseInt(ia, 10) - Number.parseInt(ib, 10);
    });
}

/**
 * The variables the session-env directory sets, as Claude Code sources it (its files, its order),
 * or why it is not known: a file that is more than variables, or a variable two files set to
 * different values (defense in depth: the last one wins in bash, but which is last is the one
 * thing this map must not get wrong). A missing directory throws ENOENT (no session env).
 */
function sessionEnvOf(dir) {
  const vars = {};
  const from = {};
  for (const f of sessionEnvFilesInOrder(fs.readdirSync(dir))) {
    const r = sessionEnvVariables(fs.readFileSync(path.join(dir, f), "utf8"));
    if (!r.ok) {
      return { ok: false, why: `a hook wrote the session environment file ${f}, which ${r.why}` };
    }
    for (const [k, v] of Object.entries(r.vars)) {
      if (k in vars && from[k] !== f && vars[k] !== v) {
        return { ok: false, why: `two session environment files (${from[k]}, ${f}) set ${k} to different values` };
      }
      vars[k] = v;
      from[k] = f;
    }
  }
  return { ok: true, vars };
}

/**
 * A session environment file as only variables: { ok, vars } when every line is blank, a
 * comment, or `export NAME=VALUE` / `NAME=VALUE` with one word as value (read as bash reads it,
 * no expansion); else { ok: false, why }.
 */
export function sessionEnvVariables(text) {
  const vars = {};
  for (const raw of String(text).split("\n")) {
    const line = raw.trim();
    if (line === "" || line.startsWith("#")) {
      continue;
    }
    const m = /^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$/.exec(line);
    if (!m) {
      return { ok: false, why: "holds more than variables (a command, a function or an alias)" };
    }
    if (SESSION_ENV_REFUSED.test(m[1])) {
      return { ok: false, why: `sets ${m[1]}, which changes how the shell runs commands` };
    }
    const v = m[2] === "" ? "" : unquoteWord(m[2]);
    if (v === null) {
      return { ok: false, why: `sets ${m[1]} to a value with an expansion` };
    }
    if (/^(?:LANG|LANGUAGE|LC_[A-Z_]+)$/.test(m[1]) && v !== "" && !SAFE_LOCALE.test(v)) {
      return { ok: false, why: `sets ${m[1]} to a locale other than C, POSIX or UTF-8` };
    }
    vars[m[1]] = v;
  }
  return { ok: true, vars };
}


/**
 * Managed mode (no launcher, so no record of claude's environment and no
 * marker in its PATH): the aliases and functions of the shell Claude Code's
 * Bash tool runs commands in, from what the hook reads itself. `claudeEnv`:
 * the environment claude started with (/proc/<pid>/environ), `claudeArgs` its
 * command line. Every bash snapshot in the config directory counts (this
 * session's is one of them; the union is a superset), each must parse as
 * Claude Code writes it, and settings `env` of every scope is read
 * (user, project, local, managed). "unknown" unless all of that is known, as
 * for shellEnvironment: Linux, a CLI entrypoint, no --settings, sandbox,
 * remote, session-environment script, shell prefix, BASH_ENV or ENV, a
 * SHLVL of 1 to 998, and at least one snapshot. `hostShell` (the kit's
 * EngineOptions.hostShell): "bash" when all of that but the snapshot is known
 * and the snapshots there all parse (or there is none yet) and the shell is bash.
 * @returns {{ definitions: { aliases: Record<string, string>, functions: string[] } | "unknown", hostShell?: "bash" | null, why: string | null }}
 */
export function managedShellDefinitions({ claudeEnv, claudeArgs = [], projectDir, sessionId, managedDocs = [], platform = process.platform, command = null }) {
  const unknown = (why) => ({ definitions: "unknown", why });
  if (platform !== "linux") {
    return unknown("only Claude Code's Linux shell is mapped");
  }
  if (!isPlainObject(claudeEnv)) {
    return unknown("claude's environment cannot be read");
  }
  if (!Array.isArray(claudeArgs) || claudeArgs.some((a) => typeof a !== "string" || /^--settings?(?:=|$)|^--setting-sources/.test(a))) {
    return unknown("claude was started with settings the hook does not see");
  }
  if (!nonEmpty(sessionId) || !/^[A-Za-z0-9_-]{1,128}$/.test(sessionId)) {
    return unknown("no session id");
  }
  const configDir = nonEmpty(claudeEnv.CLAUDE_CONFIG_DIR) ? claudeEnv.CLAUDE_CONFIG_DIR : nonEmpty(claudeEnv.HOME) ? path.join(claudeEnv.HOME, ".claude") : null;
  if (!configDir || !path.isAbsolute(configDir) || typeof projectDir !== "string" || !path.isAbsolute(projectDir)) {
    return unknown("claude's config directory or the project is not known");
  }
  const env = { ...claudeEnv };
  const docs = [];
  for (const f of [path.join(configDir, "settings.json"), path.join(projectDir, ".claude", "settings.json"), path.join(projectDir, ".claude", "settings.local.json")]) {
    const r = readJsonFile(f);
    if (r.error) {
      return unknown(r.error);
    }
    if (!r.absent) {
      docs.push({ where: f, doc: r.doc });
    }
  }
  for (const m of managedDocs) {
    if (m.invalid || !isPlainObject(m.doc)) {
      return unknown(`the managed settings ${m.file} cannot be read as Claude Code reads them`);
    }
    docs.push({ where: `the managed settings ${m.file}`, doc: m.doc });
  }
  const server = serverSettingsEffect(configDir);
  if (server) {
    return unknown(server);
  }
  for (const d of docs) {
    const e = settingsEnvOf(d.doc, d.where);
    if (e.error) {
      return unknown(e.error);
    }
    if (d.doc.sandbox?.enabled === true) {
      return unknown(`${d.where} turns the sandbox on`);
    }
    Object.assign(env, e.env);
  }
  const entry = env.CLAUDE_CODE_ENTRYPOINT;
  if (entry !== undefined && !CLI_ENTRYPOINTS.has(entry)) {
    return unknown(`CLAUDE_CODE_ENTRYPOINT=${entry}: the shell may take the login shell's exports`);
  }
  for (const name of ["CLAUDE_CODE_REMOTE", "CLAUDE_ENV_FILE", "CLAUDE_CODE_SHELL_PREFIX", "BASH_ENV", "ENV"]) {
    if (nonEmpty(env[name])) {
      return unknown(`${name} is set`);
    }
  }
  if (!/^[0-9]{1,3}$/.test(env.SHLVL ?? "") || Number(env.SHLVL) < 1 || Number(env.SHLVL) > 998) {
    return unknown("SHLVL is not 1 to 998: bash may source the startup files for every command");
  }
  const sessionEnvDir = path.join(configDir, "session-env", sessionId);
  try {
    const r = sessionEnvOf(sessionEnvDir);
    if (!r.ok) {
      return unknown(r.why);
    }
  } catch (err) {
    if (err.code !== "ENOENT") {
      return unknown(`the session environment directory cannot be read (${err.code ?? err.message})`);
    }
  }
  const snapDir = path.join(configDir, "shell-snapshots");
  let names;
  try {
    names = fs.readdirSync(snapDir).filter((n) => n.startsWith("snapshot-"));
  } catch {
    names = [];
  }
  if (names.length === 0) {
    // None yet: Claude Code writes one when its Bash tool first runs a command (after this hook).
    return { definitions: "unknown", hostShell: hostShellOf(env), hostPath: hostShellOf(env) && nonEmpty(env.PATH) ? env.PATH : null, shellDialect: shellDialectOf(env), why: "no shell snapshot yet (Claude Code writes it when its Bash tool first runs a command)" };
  }
  const snaps = [];
  for (const n of names) {
    const kindOf = SNAPSHOT_NAME.exec(n)?.[1] ?? null;
    if (!kindOf) {
      return unknown(`the shell snapshot ${n} is not bash's or zsh's`);
    }
    let text;
    try {
      text = fs.readFileSync(path.join(snapDir, n), "utf8");
    } catch {
      return unknown(`the shell snapshot ${n} cannot be read`);
    }
    const snap = parseShellSnapshot(text, { shell: kindOf });
    if (!snap.ok) {
      return unknown(`the shell snapshot ${n} is not as Claude Code writes it (${snap.why})`);
    }
    snaps.push({ ...snap, text });
  }
  // Every snapshot of one shell: that shell's language; snapshots of both: not known (the stricter reading).
  const kinds = new Set(names.map((n) => /^snapshot-(bash|zsh)-/.exec(n)?.[1]));
  return { definitions: shellDefinitionsOf(snaps, env), hostShell: hostShellOf(env), shellDialect: kinds.size === 1 ? [...kinds][0] : null, snapshotTexts: snaps.map((x) => x.text), why: null };
}
