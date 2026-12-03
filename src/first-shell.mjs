// The shell of a session's first Bash command, before Claude Code has written
// its shell snapshot (shell-env.mjs: it writes the snapshot when its Bash tool
// first runs a command, after the PreToolUse hook decided it).
//
// Read from Claude Code 2.1.332's own code (its snapshot creation and the Bash
// tool's buildExecCommand/getSpawnArgs) on Linux. The first command runs in one
// of two shells:
//
//   - the snapshot it writes right then: the person's shell run as
//     `SHELL -c -l SCRIPT` (every login startup file), with Claude Code's
//     environment plus SHELL, GIT_EDITOR=true and CLAUDECODE=1, in Claude
//     Code's working directory; SCRIPT sources ~/.bashrc (~/.zshrc for zsh;
//     ~/.profile for another shell) when it exists, with stdin from /dev/null,
//     and writes the functions (not those named _x), the shell options and the
//     aliases it then has. The command's shell (`SHELL -c`, no login) sources
//     that snapshot, which turns expand_aliases on (bash);
//   - when that snapshot is missing at run time, a login shell:
//     `SHELL -c -l COMMAND`, whose definitions are the login startup files'
//     only, and whose aliases bash expands only when they turned
//     expand_aliases on.
//
// So Enclawed Code runs that shell itself once per session, at the first hook
// call that finds no snapshot (never with the agent's input: the capture runs
// no word of it), in one spawn: the login shell, a dump of what it defines,
// then ~/.bashrc (or ~/.zshrc) sourced as Claude Code sources it, and a dump
// again. The definitions given to the engine cover both shells: every function
// either defines (by name, completion helpers too), an alias only where both
// define it with the same text and both expand it, and any other alias as a
// function (the word may run the alias or the program: never the program of its
// name). The dumps are parsed by parseShellSnapshot, the parser of Claude
// Code's own snapshots, so the result has the shape the engine already takes.
//
// The startup files read are recorded (the login files and rc file by name,
// every file the traced shell sourced or tested, and files named on a source
// line of one of those, present or absent) with their content digest; a later
// call before Claude Code's snapshot exists reuses the capture only while none
// of them changed, else the shell is unknown again. Any failure (the spawn,
// its timeout, a dump that does not parse, a startup file that turns tracing
// off or replaces the shell) leaves the shell unknown, as before. The record
// lives in the session's private directory (0600, the session's nonce).

import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { kit } from "./kit.mjs";
import { comparableEnvironment, parseShellSnapshot, shellDefinitionsOf } from "./shell-env.mjs";

/** The record of the capture, in the session directory. */
export const FIRST_SHELL_RECORD = "first-shell.json";
const RECORD_VERSION = 1;
// Claude Code waits this long for its own snapshot shell (TX, 2.1.332).
const CAPTURE_TIMEOUT_MS = 10_000;
// Bounds: the trace read, the files recorded, the size of a file hashed (larger ones: by stat only).
const TRACE_MAX = 32 * 1024 * 1024;
const FILES_MAX = 4096;
const HASH_MAX = 1024 * 1024;

const nonEmpty = (v) => typeof v === "string" && v !== "";

// A POSIX single-quoted word.
const sq = (s) => `'${String(s).replaceAll("'", "'\\''")}'`;

// The dump of one shell's definitions, in the lines Claude Code 2.1.332 writes
// to its snapshot (kji), without its 1000-line alias cap (more names, never
// fewer), with every function name apart, and a placeholder PATH (the parser
// needs one; the PATH is not taken from here).
function bashDump(file, names, envFile = null) {
  return `(
      SNAPSHOT_FILE=${sq(file)}
      echo "# Snapshot file" >| "$SNAPSHOT_FILE"
      echo "unalias -a 2>/dev/null || true" >> "$SNAPSHOT_FILE"
      shopt -p >> "$SNAPSHOT_FILE"
      declare -f > /dev/null 2>&1
      declare -F | while read func; do
        func=\${func##* }
        if [[ "$func" == [-+]* ]]; then
          printf 'eval -- %q > /dev/null 2>&1\\n' "$(declare -f -- "$func")" >> "$SNAPSHOT_FILE"
        else
          [[ "$func" == _[!_]* ]] ||
            printf 'eval %q > /dev/null 2>&1\\n' "$(declare -f "$func")" >> "$SNAPSHOT_FILE"
        fi
      done
      set -o | command awk '$2 == "on" || $1 == "monitor" {print "set -o " $1}' >> "$SNAPSHOT_FILE"
      \\alias -p | command sed -e 's/^alias -- /alias /' -e 's/^alias /alias -- /' >> "$SNAPSHOT_FILE"
      echo "export PATH=''" >> "$SNAPSHOT_FILE"
      declare -F >| ${sq(names)}
      ${envFile ? `command env -0 >| ${sq(envFile)}` : ""}
    )`;
}

function zshDump(file, names, envFile = null) {
  return `(
      SNAPSHOT_FILE=${sq(file)}
      echo "# Snapshot file" >| "$SNAPSHOT_FILE"
      echo "unalias -a 2>/dev/null || true" >> "$SNAPSHOT_FILE"
      typeset -f > /dev/null 2>&1
      typeset +f | command grep -vE '^_[^_]' | while read func; do
        typeset -f "$func" >> "$SNAPSHOT_FILE"
      done
      setopt | command awk 'NF == 1 || $2 == "on" { print "setopt " $1 }' >> "$SNAPSHOT_FILE"
      alias | command sed -e 's/^alias //g' -e 's/^/alias -- /' >> "$SNAPSHOT_FILE"
      echo "export PATH=''" >> "$SNAPSHOT_FILE"
      typeset +f >| ${sq(names)}
      ${envFile ? `command env -0 >| ${sq(envFile)}` : ""}
    )`;
}

/** The file Claude Code sources in its snapshot shell: ~/.bashrc, ~/.zshrc (2.1.332 pqt). */
function rcFileOf(dialect, home) {
  return path.join(home, dialect === "zsh" ? ".zshrc" : ".bashrc");
}

/** The startup files each shell reads by name (present or absent: recorded either way). */
function startupFilesOf(dialect, home, env) {
  if (dialect === "zsh") {
    const z = nonEmpty(env.ZDOTDIR) && path.isAbsolute(env.ZDOTDIR) ? env.ZDOTDIR : home;
    return [
      ...["zshenv", "zprofile", "zshrc", "zlogin"].flatMap((n) => [`/etc/${n}`, `/etc/zsh/${n}`]),
      ...[".zshenv", ".zprofile", ".zlogin"].map((n) => path.join(z, n)),
      path.join(home, ".zshrc"),
    ];
  }
  return ["/etc/profile", "/etc/bash.bashrc", "/etc/bashrc", ...[".bash_profile", ".bash_login", ".profile", ".bashrc"].map((n) => path.join(home, n))];
}

/** A file's state now: absent, a regular file (stat and, up to HASH_MAX, its content's digest), or something else. */
export function fileState(p) {
  let st;
  try {
    st = fs.statSync(p, { bigint: true });
  } catch (err) {
    return err.code === "ENOENT" || err.code === "ENOTDIR" ? { p, kind: "absent" } : { p, kind: "unreadable" };
  }
  if (!st.isFile()) {
    return { p, kind: st.isDirectory() ? "dir" : "other" };
  }
  const out = { p, kind: "file", dev: String(st.dev), ino: String(st.ino), size: String(st.size), mtime: String(st.mtimeNs), ctime: String(st.ctimeNs) };
  if (st.size <= BigInt(HASH_MAX)) {
    try {
      out.sha256 = createHash("sha256").update(fs.readFileSync(p)).digest("hex");
    } catch {
      return { p, kind: "unreadable" };
    }
  }
  return out;
}

const sameState = (a, b) => JSON.stringify(a) === JSON.stringify(b);

// Words of a trace line (bash and zsh print quoted words as '...').
function traceWords(line) {
  const words = [];
  for (const m of line.matchAll(/'((?:[^']|'\\'')*)'|(\S+)/g)) {
    words.push(m[1] !== undefined ? m[1].replaceAll("'\\''", "'") : m[2]);
  }
  return words;
}

// A traced command that turns the trace off or replaces the shell or its stderr: what it then
// sources is not seen, so the capture is not used.
const TRACE_BLIND = /^(?:set\s+(?:\S*\+\S*x|\+o(?:\s+xtrace)?\b|\+\S*v)|setopt\s+(?:no_?xtrace|noxtrace)\b|unsetopt\s+xtrace\b|exec(?:\s|$)|BASH_XTRACEFD=|builtin\s+exec\b|command\s+exec\b)/i;

/**
 * What a trace shows as read or tested: the operands of `.`/`source` and of
 * file tests (`[ -f X ]`, `[[ -r X ]]`, `test -e X`). Null when the trace was
 * blinded (TRACE_BLIND).
 */
export function tracedPaths(trace, cwd) {
  const out = new Set();
  for (const raw of trace.split("\n")) {
    if (!raw.startsWith("+")) {
      continue;
    }
    // bash: `+ ` repeated by depth; zsh's own PS4: `+FILE:LINE> `.
    let line = raw.replace(/^\++/, "");
    const z = /^\S*:\d+> /.exec(line);
    line = z ? line.slice(z[0].length) : line.replace(/^ /, "");
    if (TRACE_BLIND.test(line)) {
      return null;
    }
    const w = traceWords(line);
    while (w[0] === "builtin" || w[0] === "command") {
      w.shift();
    }
    const add = (p) => {
      if (nonEmpty(p) && p.includes("/") && !/[*?[$]/.test(p)) {
        out.add(path.resolve(cwd, p));
      }
    };
    if (w[0] === "." || w[0] === "source") {
      add(w[1]);
    }
    for (let i = 0; i + 1 < w.length; i++) {
      if (/^-[efrshLx]$/.test(w[i]) && (w[0] === "[" || w[0] === "[[" || w[0] === "test")) {
        add(w[i + 1]);
      }
    }
  }
  return out;
}

/** Files a startup file names literally on a `.`/`source` line ($HOME, ${HOME} and ~ expanded; anything else with $ skipped). */
export function sourcedByText(text, home) {
  const out = [];
  for (const m of text.matchAll(/(?:^|[;&|{(]|\bthen|\bdo|\belse)[ \t]*(?:\.|source)[ \t]+("[^"\n]*"|'[^'\n]*'|[^\s;&|)]+)/gm)) {
    let p = m[1].replace(/^["']|["']$/g, "");
    p = p.replace(/^~(?=\/)/, home).replaceAll("${HOME}", home).replace(/\$HOME(?![A-Za-z0-9_])/g, home);
    if (p.includes("$") || /[*?[]/.test(p) || !path.isAbsolute(p)) {
      continue;
    }
    out.push(p);
  }
  return out;
}

/** The startup files to record: by name, traced, and named by those (a few levels). Null when too many. */
function startupFiles({ dialect, home, env, traced }) {
  const all = new Set([...startupFilesOf(dialect, home, env), ...traced]);
  let frontier = [...all];
  for (let depth = 0; depth < 4 && frontier.length; depth++) {
    const next = [];
    for (const p of frontier) {
      let text;
      try {
        const st = fs.statSync(p);
        if (!st.isFile() || st.size > HASH_MAX) {
          continue;
        }
        text = fs.readFileSync(p, "utf8");
      } catch {
        continue;
      }
      for (const q of sourcedByText(text, home)) {
        if (!all.has(q)) {
          all.add(q);
          next.push(q);
        }
      }
    }
    frontier = next;
    if (all.size > FILES_MAX) {
      return null;
    }
  }
  return [...all].sort();
}

/** A function-name list as `declare -F` (bash) or `typeset +f` (zsh) prints it: the last word of each line. */
function namesOf(text) {
  return String(text)
    .split("\n")
    .map((l) => l.trim().split(/\s+/).at(-1))
    .filter((n) => nonEmpty(n));
}

/**
 * The glob options of the shell(s) a command may run in (ShellDefinitions.options), from their
 * snapshot texts with the kit's reader (shellGlobOptionsOf): dotglob / GLOB_DOTS when any of them
 * sets it; zsh's EXTENDED_GLOB (^ and # as pattern operators) set when any sets it, off only when
 * every text was read and none does (left out otherwise: the engine reads an unknown as set).
 */
export function snapshotGlobOptions(texts, prior = {}) {
  if (typeof kit.shellGlobOptionsOf !== "function" || !Array.isArray(texts) || !texts.length) {
    return { ...prior };
  }
  const g = texts.map((t) => kit.shellGlobOptionsOf(String(t ?? "")));
  const dotGlob = g.some((o) => o.dotGlob === true) || prior.dotGlob === true;
  const extendedGlob = g.some((o) => o.extendedGlob === true) || prior.extendedGlob === true;
  const extendedKnown = g.every((o) => typeof o.extendedGlob === "boolean");
  return { ...prior, ...(dotGlob ? { dotGlob: true } : {}), ...(extendedGlob || extendedKnown ? { extendedGlob } : {}) };
}

/**
 * The definitions both possible shells of the first command give (the header
 * explains the merge), from the two dumps and name lists. `{ ok: false, why }`
 * when a dump does not parse.
 */
export function mergeFirstShell({ dialect, login, snapshot, loginNames, snapshotNames, env }) {
  const l = parseShellSnapshot(login, { shell: dialect });
  if (!l.ok) {
    return { ok: false, why: `the login shell's definitions do not read as a snapshot (${l.why})` };
  }
  const s = parseShellSnapshot(snapshot, { shell: dialect });
  if (!s.ok) {
    return { ok: false, why: `the snapshot shell's definitions do not read as a snapshot (${s.why})` };
  }
  // The login fallback expands aliases only when its startup files turned that on (bash's
  // expand_aliases; zsh's aliases option, on unless set off). The snapshot always does.
  const loginExpands = dialect === "zsh" ? !/^setopt no_?aliases$/im.test(login) : /^shopt -s expand_aliases$/m.test(login);
  const la = loginExpands ? l.aliases : {};
  const aliases = {};
  const functions = new Set([...l.functions, ...s.functions, ...namesOf(loginNames), ...namesOf(snapshotNames)]);
  for (const name of new Set([...Object.keys(la), ...Object.keys(s.aliases)])) {
    if (Object.hasOwn(la, name) && Object.hasOwn(s.aliases, name) && la[name] === s.aliases[name]) {
      aliases[name] = s.aliases[name];
    } else {
      // An alias in one of the two shells only (or with two texts): the word may run either.
      functions.add(name);
    }
  }
  // Glob options (ShellDefinitions.options): set when either shell sets them (a pattern then matches more, never less).
  const options = snapshotGlobOptions([login, snapshot]);
  return { ok: true, definitions: { ...shellDefinitionsOf([{ aliases, functions: [...functions] }], env), ...(Object.keys(options).length ? { options } : {}) } };
}

/**
 * Run the person's shell as Claude Code runs it for the first command (both
 * shells: header) and read its definitions and the startup files it read.
 * `env`: Claude Code's environment for its shell (the record's, with every
 * settings `env` over it); `cwd`: Claude Code's working directory; `workDir`:
 * a private directory for the dumps.
 */
export function captureFirstShell({ shellPath, dialect, env, cwd, workDir, timeoutMs = CAPTURE_TIMEOUT_MS }) {
  const fail = (why) => ({ ok: false, why });
  if (!nonEmpty(shellPath) || !path.isAbsolute(shellPath) || (dialect !== "bash" && dialect !== "zsh")) {
    return fail("the shell Claude Code runs is not bash or zsh by an absolute path");
  }
  const home = env.HOME;
  if (!nonEmpty(home) || !path.isAbsolute(home)) {
    return fail("HOME is not an absolute path");
  }
  const rc = rcFileOf(dialect, home);
  const f = (n) => path.join(workDir, n);
  const dump = dialect === "zsh" ? zshDump : bashDump;
  // Claude Code sources the rc file only when it exists when the snapshot is made.
  const hasRc = fs.existsSync(rc);
  const script = [
    // The trace of the startup files ends here (this line is not traced itself).
    "{ set +x; } 2>/dev/null",
    dump(f("login.sh"), f("login.names"), f("login.env")),
    ...(hasRc ? ["set -x", `source ${sq(rc)} < /dev/null`, "{ set +x; } 2>/dev/null"] : []),
    dump(f("snapshot.sh"), f("snapshot.names"), f("snapshot.env")),
  ].join("\n");
  const traceFile = f("trace");
  const fd = fs.openSync(traceFile, "wx", 0o600);
  let r;
  try {
    r = spawnSync(shellPath, ["-x", "-c", "-l", script], {
      cwd,
      env: { ...env, SHELL: shellPath, GIT_EDITOR: "true", CLAUDECODE: "1", PS4: "+ " },
      stdio: ["ignore", "ignore", fd],
      timeout: timeoutMs,
      killSignal: "SIGKILL",
    });
  } finally {
    fs.closeSync(fd);
  }
  if (r.error) {
    return fail(r.error.code === "ETIMEDOUT" ? `the login shell did not finish within ${timeoutMs} ms` : `the login shell could not run (${r.error.code ?? r.error.message})`);
  }
  if (r.status !== 0) {
    return fail(`the login shell exited with ${r.status ?? r.signal}`);
  }
  let trace;
  let read;
  try {
    if (fs.statSync(traceFile).size > TRACE_MAX) {
      return fail("the startup files' trace is too long");
    }
    trace = fs.readFileSync(traceFile, "utf8");
    read = (n) => fs.readFileSync(f(n), "utf8");
    read("snapshot.names");
  } catch {
    return fail("the login shell did not write its definitions");
  }
  const traced = tracedPaths(trace, cwd);
  if (!traced) {
    return fail("a startup file turns the shell's trace off or replaces the shell, so what it reads is not known");
  }
  const merged = mergeFirstShell({ dialect, login: read("login.sh"), snapshot: read("snapshot.sh"), loginNames: read("login.names"), snapshotNames: read("snapshot.names"), env });
  if (!merged.ok) {
    return merged;
  }
  const files = startupFiles({ dialect, home, env, traced: [...traced, rc] });
  if (!files) {
    return fail("the startup files name too many files");
  }
  const environmentKnown = firstShellEnvironmentKnown({ env, shellPath, login: readEnv(f("login.env")), snapshot: readEnv(f("snapshot.env")) });
  return { ok: true, definitions: merged.definitions, environmentKnown, files: files.map(fileState) };
}

/** An `env -0` dump as a map, or null when it cannot be read. */
function readEnv(file) {
  try {
    const out = {};
    for (const kv of fs.readFileSync(file, "utf8").split("\0")) {
      const i = kv.indexOf("=");
      if (i > 0) {
        out[kv.slice(0, i)] = kv.slice(i + 1);
      }
    }
    return out;
  } catch {
    return null;
  }
}

/**
 * Is the first command's environment Claude Code's own, whichever shell runs it? Both the login shell
 * (the fallback, all startup files' exports) and the shell after the rc file (a snapshot that took the
 * shell's PATH) must export exactly Claude Code's environment (comparableEnvironment, the capture's own
 * SHELL, GIT_EDITOR, CLAUDECODE and PS4 aside), PATH included. Otherwise it is not known (null, as before).
 */
export function firstShellEnvironmentKnown({ env, login, snapshot }) {
  if (!login || !snapshot) {
    return false;
  }
  const want = comparableEnvironment(env);
  const same = (got) => {
    const g = comparableEnvironment(got);
    const keys = new Set([...Object.keys(want), ...Object.keys(g)]);
    return [...keys].every((k) => want[k] === g[k]);
  };
  return same(login) && same(snapshot);
}

/** A digest of what the capture depends on besides the files: the shell and its environment and directory. */
function inputsDigest({ shellPath, dialect, env, cwd }) {
  const keys = Object.keys(env).sort();
  return createHash("sha256")
    .update(JSON.stringify([shellPath, dialect, cwd, keys.map((k) => [k, env[k]])]))
    .digest("hex");
}

function readRecord(file, nonce) {
  let fd;
  try {
    fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0));
  } catch {
    return null;
  }
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile() || (process.getuid && st.uid !== process.getuid()) || (st.mode & 0o077) !== 0) {
      return { bad: true };
    }
    const doc = JSON.parse(fs.readFileSync(fd, "utf8"));
    return doc?.v === RECORD_VERSION && doc.nonce === nonce ? doc : { bad: true };
  } catch {
    return { bad: true };
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * Hook side: the definitions of the first command's shell, from this
 * session's capture (made now when there is none). `{ definitions }` or `{ why }`.
 */
export function firstShellDefinitions({ sessionDir, nonce, shellPath, dialect, env, cwd, timeoutMs }) {
  if (!nonEmpty(sessionDir) || !nonEmpty(nonce)) {
    return { why: "no session directory" };
  }
  if (!nonEmpty(cwd) || !path.isAbsolute(cwd)) {
    return { why: "Claude Code's working directory is not known" };
  }
  const file = path.join(sessionDir, FIRST_SHELL_RECORD);
  const inputs = inputsDigest({ shellPath, dialect, env, cwd });
  let doc = readRecord(file, nonce);
  if (doc === null) {
    let workDir = null;
    let result;
    try {
      workDir = fs.mkdtempSync(path.join(sessionDir, "first-shell-"));
      fs.chmodSync(workDir, 0o700);
      result = captureFirstShell({ shellPath, dialect, env, cwd, workDir, timeoutMs });
    } catch (err) {
      result = { ok: false, why: `the capture failed (${err.code ?? err.message})` };
    } finally {
      if (workDir) {
        fs.rmSync(workDir, { recursive: true, force: true });
      }
    }
    const rec = { v: RECORD_VERSION, nonce, inputs, ...(result.ok ? { definitions: result.definitions, environmentKnown: result.environmentKnown === true, files: result.files } : { failed: result.why }) };
    // One capture per session: a concurrent call's record wins (link fails on an existing name).
    const tmp = `${file}.${process.pid}.${Date.now()}.tmp`;
    try {
      fs.writeFileSync(tmp, JSON.stringify(rec), { mode: 0o600, flag: "wx" });
      fs.linkSync(tmp, file);
    } catch {
      // Another call wrote it first (or the directory refused): read what is there.
    } finally {
      fs.rmSync(tmp, { force: true });
    }
    doc = readRecord(file, nonce);
    if (doc === null) {
      doc = rec;
    }
  }
  if (doc.bad) {
    return { why: "the record of the first command's shell is not as Enclawed Code writes it" };
  }
  if (nonEmpty(doc.failed)) {
    return { why: `the first command's shell could not be read (${doc.failed})` };
  }
  if (doc.inputs !== inputs) {
    return { why: "the shell, its environment or its directory changed since the first command's shell was read" };
  }
  if (!Array.isArray(doc.files) || !doc.files.every((s) => s && sameState(s, fileState(s.p)))) {
    return { why: "a startup file changed since the first command's shell was read" };
  }
  return { definitions: doc.definitions, ...(doc.environmentKnown === true ? { environment: true } : {}) };
}
