// Files changed outside the agent (Claude Code mapping only).
//
// Enclawed's kit (enclawed-oss adapter/file-integrity.ts) keeps the record of
// the project's files at the last audited state and decides every use of a
// file changed by anyone but the gated agent. This module only maps Claude
// Code onto it:
//
//   - where the record lives: Enclawed Code's state directory, one file per
//     project (out of the agent's reach: the state directory is protected);
//   - launch (launcher.mjs): snapshot the project, compare it with the record
//     the previous session left, put the findings in the audit log and on
//     stderr, start the watcher (its events go to the record);
//   - PreToolUse (hook.mjs): the record is the engine's `fileIntegrity`
//     option; an allowed call whose file effects are not known by path
//     (Bash, MCP tools, skills, unknown tools) opens a checked action;
//   - PostToolUse / PostToolUseFailure (hook.mjs): a Write/Edit/MultiEdit/
//     NotebookEdit is a gated write (the file's new digest is recorded); a
//     checked action closes (what it changed is the agent's); a call that ran
//     after an "ask" spends the person's approval. An ordinary `git commit` is
//     decided by the engine like any other line: it runs, accepts nothing and
//     deletes no kept history;
//   - session end (launcher.mjs): the watcher stops and the record keeps the
//     state for the next session's comparison;
//   - `ecwctl files`: a person, outside the agent, lists the changes made
//     outside it, sees them (diff), puts them back (restore) or accepts them
//     (accept), the last two with the second factor.
//
// Changes outside the agent are not blocked (the owner's rule, 2026-11-27):
// they are recorded and kept reversible until the person accepts them with
// `ecwctl files accept` (the only acceptance); code from a changed file runs
// without asking only contained (the kit decides it).
//
// The kit functions are injected (deps.kit) so tests can use the kit source
// directly; by default they come from the framework bundle (kit.mjs). A
// bundle without them cannot keep the record: startFileIntegrity throws, and
// the launcher refuses to start (fail closed).

import { createHash } from "node:crypto";
import fs from "node:fs";
import fsp from "node:fs/promises";
import path from "node:path";
import { boundedPayload } from "./audit.mjs";
import { dependencyChangesFor, keptBefore } from "./dependency-changes.mjs";
import { linkOnTheWay, verifiedEntries, writeAnchored } from "./history.mjs";
import { appStateDir, auditLogPath, realpathNearest } from "./paths.mjs";
import { program, say } from "./program.mjs";

const WRITE_TOOLS = new Map([
  ["Write", "write"],
  ["Edit", "edit"],
  ["MultiEdit", "edit"],
  ["NotebookEdit", "edit"],
]);

// How long watcher events gather before they are recorded (an internal constant).
const WATCH_COALESCE_MS = 100;

const REQUIRED = ["fileIntegrityLedger", "bracketsAuditedAction", "watchProject"];

async function kitOf(deps) {
  const k = deps?.kit ?? (await import("./kit.mjs")).kit;
  const missing = REQUIRED.filter((n) => typeof k?.[n] !== "function");
  if (missing.length) {
    throw new Error(`the Enclawed framework in use has no file-integrity record (${missing.join(", ")} missing); rebuild it (npm run build:framework)`);
  }
  return k;
}

/** The record's file for a project: Enclawed Code's state directory, keyed by the project's real path. */
export function ledgerFileFor(env, projectDir) {
  const real = realpathNearest(path.resolve(projectDir));
  const id = createHash("sha256").update(real).digest("hex").slice(0, 32);
  return path.join(appStateDir(env), "file-integrity", `${id}.json`);
}

/** The kit's audit callback: each record event as an Enclawed Code audit record (no content, only digests and counts). */
function auditOf(audit, actor = "enclawed-code") {
  if (!audit) {
    return null;
  }
  // Bounded (audit.mjs boundedPayload): an event about thousands of files (a build directory approved at
  // its digests) names the first ones, the count and the digest of the whole list; its detail keeps its
  // start, length and digest. The full set is the record itself (ecwctl files).
  return (e) =>
    audit.append({
      type: `claude-code.file-integrity.${e.type}`,
      actor,
      level: null,
      payload: { paths: e.paths.slice(0, 50), pathCount: e.paths.length, ...(e.paths.length > 50 ? { pathsSha256: createHash("sha256").update(JSON.stringify(e.paths)).digest("hex") } : {}), detail: boundedPayload(e.detail), at: e.at },
    });
}

/** The project's record (the engine's `fileIntegrity` option, and what the hooks note into). */
export async function openFileIntegrity({ env = process.env, projectDir, audit = null, actor, deps } = {}) {
  const k = await kitOf(deps);
  const root = realpathNearest(path.resolve(projectDir));
  const file = deps?.file ?? ledgerFileFor(env, root);
  const ledger = k.fileIntegrityLedger(file, root, { audit: auditOf(audit, actor) });
  ledgerFiles.set(ledger, file);
  return ledger;
}

// ------------------------------------------------------------------ write-tool brackets
//
// Claude Code applies a Write or Edit between its PreToolUse and PostToolUse,
// and the engine does not bracket write tools (bracketsAuditedAction). With
// parallel forks, another call's end (its scan), a rescan or the watcher could
// see the Edit's bytes before the Edit's PostToolUse noted them, and record
// them as a change outside the agent that never cleared (every later Edit,
// sed or grep of that file was then denied: owner session 2026-11-28).
//
// So an allowed write tool opens a checked action whose write scope is
// exactly its target, from PreToolUse to PostToolUse or PostToolUseFailure:
// a change to that file while it runs is decided when it ends (the engine's
// duringAction), and nothing else is credited to it. It is never ended with
// a scan: after the gated write is noted (the file's bytes as the agent's,
// as before) it is dropped, so a change during a write that failed is found
// by the next use, rescan or the watcher as outside the agent (fail closed).
// A marker per open bracket (beside the record) lets a later hook drop one
// whose PostToolUse never came. The content the write was decided against is
// kept with the marker, so PostToolUse can name the expected result
// (kit.gatedWriteResult) and a scan's flag of exactly that result clears.

const ledgerFiles = new WeakMap();
// A bracket older than this is dropped by the next hook (an internal constant, never a setting).
const WRITE_BRACKET_MAX_MS = 5 * 60 * 1000;
// Pre-content kept for the expected result only up to this size (larger: no expected digest, fail closed).
const WRITE_BEFORE_MAX_BYTES = 16 * 1024 * 1024;

function bracketDirOf(ledger) {
  const file = ledgerFiles.get(ledger);
  return file ? `${file}.writes` : null;
}

function bracketName(id) {
  return createHash("sha256").update(id).digest("hex").slice(0, 40);
}

function dropBracket(ledger, dir, name, id) {
  try {
    ledger.dropAuditedAction(id);
  } finally {
    fs.rmSync(path.join(dir, `${name}.json`), { force: true });
    fs.rmSync(path.join(dir, `${name}.before`), { force: true });
  }
}

/** Drop the write brackets whose PostToolUse never came (older than WRITE_BRACKET_MAX_MS). */
export function sweepWriteBrackets(ledger, now = Date.now()) {
  const dir = ledger ? bracketDirOf(ledger) : null;
  if (!dir || typeof ledger.dropAuditedAction !== "function") {
    return 0;
  }
  let names = [];
  try {
    names = fs.readdirSync(dir).filter((n) => n.endsWith(".json"));
  } catch {
    return 0;
  }
  let dropped = 0;
  for (const n of names) {
    const name = n.slice(0, -5);
    let m = null;
    try {
      m = JSON.parse(fs.readFileSync(path.join(dir, n), "utf8"));
    } catch {
      m = null;
    }
    if (!m || typeof m.id !== "string" || !Number.isFinite(m.at) || now - m.at > WRITE_BRACKET_MAX_MS) {
      try {
        if (m && typeof m.id === "string") {
          dropBracket(ledger, dir, name, m.id);
        } else {
          fs.rmSync(path.join(dir, n), { force: true });
          fs.rmSync(path.join(dir, `${name}.before`), { force: true });
        }
        dropped++;
      } catch {
        /* the next hook tries again */
      }
    }
  }
  return dropped;
}

/** The absolute target of a write tool call, or null. */
function writeTargetOf(input) {
  if (!WRITE_TOOLS.has(input?.tool_name)) {
    return null;
  }
  const ti = input.tool_input ?? {};
  const t = typeof ti.file_path === "string" ? ti.file_path : typeof ti.notebook_path === "string" ? ti.notebook_path : null;
  if (!t || t.includes("\0")) {
    return null;
  }
  return path.resolve(typeof input.cwd === "string" ? input.cwd : "/", t);
}

/**
 * PreToolUse, once a write tool call is allowed: its checked action opens with
 * its target as the whole write scope (and no reads), and the content it was
 * decided against is kept for PostToolUse. A record that cannot open it throws
 * (the caller blocks the call).
 */
export function fileIntegrityWritePre({ ledger, input, answer, now = Date.now() }) {
  if (!ledger || typeof ledger.beginAuditedAction !== "function" || typeof ledger.dropAuditedAction !== "function") {
    return false;
  }
  sweepWriteBrackets(ledger, now);
  const id = typeof input?.tool_use_id === "string" ? input.tool_use_id : null;
  const target = writeTargetOf(input);
  const dir = bracketDirOf(ledger);
  if (answer !== "allow" || !id || !target || !dir) {
    return false;
  }
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const name = bracketName(id);
  let before = null;
  try {
    const st = fs.statSync(target);
    if (st.isFile() && st.size <= WRITE_BEFORE_MAX_BYTES) {
      before = fs.readFileSync(target);
    }
  } catch {
    before = null; // a new file: the expected result of a Write is its content
  }
  if (before) {
    fs.writeFileSync(path.join(dir, `${name}.before`), before, { mode: 0o600 });
  }
  fs.writeFileSync(path.join(dir, `${name}.json`), JSON.stringify({ id, at: now, target, before: before ? "kept" : "none" }), { mode: 0o600 });
  ledger.beginAuditedAction(id, { writes: [target], reads: [] }, { session: typeof input?.session_id === "string" ? input.session_id : null, contained: false });
  return true;
}

/** The expected sha256 of a write tool's result, from the content it was decided against, or null. */
function expectedWriteDigest(k, dir, name, input) {
  if (typeof k.gatedWriteResult !== "function" || input?.tool_name === "NotebookEdit") {
    return null;
  }
  let before = null;
  try {
    before = fs.readFileSync(path.join(dir, `${name}.before`), "utf8");
  } catch {
    before = null;
  }
  const result = k.gatedWriteResult(before, input?.tool_input ?? {});
  return typeof result === "string" ? createHash("sha256").update(result, "utf8").digest("hex") : null;
}

function noticeOf(comparison) {
  const list = (cs) => cs.slice(0, 8).map((c) => c.path).join(", ") + (cs.length > 8 ? `, and ${cs.length - 8} more` : "");
  const lines = [];
  // A first session in a project is routine: recorded in the audit log, not said at every launch.
  if (comparison.found.length) {
    lines.push(`${program()}: ${comparison.found.length} file(s) changed since the last session, by no action Enclawed checked: ${list(comparison.found)}`);
  }
  const older = comparison.outstanding.filter((c) => !comparison.found.includes(c));
  if (older.length) {
    lines.push(`${program()}: still changed outside the agent from earlier: ${list(older)}`);
  }
  if (comparison.found.length || older.length) {
    lines.push(`${program()}: the agent may read and edit them; code from them runs only contained until you accept them (ecwctl files accept); see or put back a change: ecwctl files`);
  }
  if (comparison.incomplete) {
    lines.push(`${program()}: the project is too large to record completely (${comparison.incomplete}): files it could not cover are treated as changed`);
  }
  return lines;
}

/**
 * Launch: snapshot the project, compare with the previous session's record,
 * audit and show the findings, start the watcher. Returns the record and a
 * stop() for session end.
 */
export async function startFileIntegrity({ env = process.env, projectDir, audit = null, stderr = null, deps } = {}) {
  const k = await kitOf(deps);
  const ledger = await openFileIntegrity({ env, projectDir, audit, deps: { ...deps, kit: k } });
  const comparison = ledger.compareAtLaunch(ledger.snapshot(ledger.state().files));
  if (audit) {
    await audit
      .append({
        type: "claude-code.file-integrity.launch",
        actor: "enclawed-code",
        level: null,
        payload: {
          firstRun: comparison.firstRun,
          incomplete: comparison.incomplete,
          found: comparison.found.slice(0, 50).map((c) => ({ path: c.path, summary: k.changeSummary ? k.changeSummary(c) : null })),
          outstanding: comparison.outstanding.length,
        },
      })
      .catch(() => {});
  }
  for (const line of noticeOf(comparison)) {
    say(stderr, line.slice(`${program()}: `.length));
  }
  let lost = null;
  // Watcher events are coalesced and recorded one path per turn of the event loop: a build or a
  // checkout fires thousands, and each one reads and writes the record, which kept the launcher's
  // event loop busy enough that hooks waited on its control socket and the device heartbeat ran
  // late. Promptness only: every use verifies the files it touches again.
  const pending = new Set();
  let draining = false;
  let stopped = false;
  const drain = () => {
    if (stopped || pending.size === 0) {
      draining = false;
      return;
    }
    const [rel] = pending;
    pending.delete(rel);
    try {
      // Never wait on the record from the launcher's event loop: a hook holding it means try
      // again shortly (an older framework ignores the option and waits as before).
      ledger.noteOutsideChange(rel, { wait: false });
    } catch (err) {
      if (err?.code === "ledger-busy") {
        pending.add(rel);
        setTimeout(drain, 5);
        return;
      }
      lost ??= err; // every use verifies again: a missed event is caught there
    }
    setImmediate(drain);
  };
  const watcher = k.watchProject(
    ledger.root,
    (rel) => {
      pending.add(rel);
      if (!draining) {
        draining = true;
        setTimeout(drain, WATCH_COALESCE_MS);
      }
    },
    { onError: (err) => (lost ??= err) },
  );
  return {
    ledger,
    kit: k,
    comparison,
    watchError: () => lost,
    /** Record every watcher event still queued (tests; session end). */
    flushWatch() {
      for (const rel of [...pending]) {
        pending.delete(rel);
        try {
          ledger.noteOutsideChange(rel);
        } catch (err) {
          lost ??= err;
        }
      }
    },
    stop() {
      stopped = true;
      watcher.stop();
      try {
        ledger.endSession();
      } catch {
        /* the next launch compares against the record as it is */
      }
    },
  };
}

/** PreToolUse, once the call is allowed: a call whose file effects are not known by path opens a checked action. */
export async function fileIntegrityPre({ ledger, input, kind, answer, engineBegan = false, deps }) {
  if (!ledger || answer !== "allow" || typeof input?.tool_use_id !== "string" || engineBegan) {
    // The engine opened it already, with the decision's scope: opening it again would only
    // read and write the whole record once more (hundreds of ms in a large project).
    return;
  }
  const k = await kitOf(deps);
  if (k.bracketsAuditedAction(kind)) {
    ledger.beginAuditedAction(input.tool_use_id);
  }
}

/** History records per audit record when an acceptance prunes it (internal bound). */
// Paths per pruned record: every path is recorded (the records are what hide pruned versions from
// `ecwctl history`), in records of a few KB each.
const PRUNED_PER_RECORD = 64;

/**
 * The person accepted these files as they are (`ecwctl files accept`): their kept history
 * versions up to now are deleted (the content is accepted as it is), and a `claude-code.history.pruned` record per chunk of paths says so; `ecwctl history`
 * no longer lists those versions. A store without pruneFor (an older framework) prunes nothing
 * and records nothing.
 */
export async function pruneHistoryFor({ root, rels, history, audit, reason, upTo = Date.now() }) {
  const paths = [...new Set(rels)].map((r) => path.join(root, r));
  if (!paths.length) {
    return null;
  }
  let result = null;
  if (history && typeof history.pruneFor === "function") {
    try {
      result = await history.pruneFor(paths, upTo);
    } catch (err) {
      result = { error: String(err?.message ?? err).slice(0, 300) };
    }
  }
  // Recorded only when the versions were pruned: the record is what hides them from `ecwctl history`.
  if (audit && result && !result.error) {
    for (let i = 0; i < paths.length; i += PRUNED_PER_RECORD) {
      await audit
        .append({
          type: "claude-code.history.pruned",
          actor: "enclawed-code",
          level: null,
          payload: { projectDir: root, paths: paths.slice(i, i + PRUNED_PER_RECORD), count: paths.length, upTo, ...reason, ...(i === 0 ? { result } : {}) },
        })
        .catch(() => {});
    }
  }
  return result;
}

/** PostToolUse or PostToolUseFailure: the gated write's digest, the checked action's changes, the approval spent. */
export async function fileIntegrityPost({ ledger, input, kind, held = false, history = null, audit = null, deps }) {
  if (!ledger) {
    return;
  }
  const k = await kitOf(deps);
  const id = typeof input?.tool_use_id === "string" ? input.tool_use_id : null;
  const op = WRITE_TOOLS.get(input?.tool_name);
  const ti = input?.tool_input ?? {};
  const target = ti.file_path ?? ti.notebook_path;
  const dir = op ? bracketDirOf(ledger) : null;
  const name = dir && id ? bracketName(id) : null;
  const bracketed = Boolean(name && fs.existsSync(path.join(dir, `${name}.json`)));
  try {
    if (op && typeof target === "string") {
      const cwd = typeof input.cwd === "string" ? input.cwd : ledger.root;
      const failed = input?.hook_event_name === "PostToolUseFailure";
      // What the write was decided to produce: a scan's flag of exactly that clears (the engine compares).
      const expected = bracketed && !failed ? expectedWriteDigest(k, dir, name, input) : null;
      // The call id goes into the record's trace of what the agent touched (ecwctl files).
      ledger.noteGatedWrite(path.resolve(cwd, target), op, id, typeof input?.session_id === "string" ? input.session_id : null, expected);
      // The bytes the agent's write produced, recorded when the file holds exactly them: agent undo
      // reverses only a change the file still holds byte for byte (an approved command's change, a
      // person's save while the write ran, or an edit whose result is not known never matches).
      if (expected && audit) {
        const real = realpathNearest(path.resolve(cwd, target));
        try {
          const st = fs.lstatSync(real);
          if (st.isFile() && st.size <= WRITE_BEFORE_MAX_BYTES && createHash("sha256").update(fs.readFileSync(real)).digest("hex") === expected) {
            await audit.append({ type: "claude-code.history.agent-wrote", actor: "enclawed-code", level: null, payload: { realPath: real, sha256: expected, toolUseId: id, sessionId: typeof input?.session_id === "string" ? input.session_id : null } }).catch(() => {});
          }
        } catch {
          /* gone or unreadable: nothing recorded, nothing to undo by the agent */
        }
      }
    }
  } finally {
    // The write's bracket: dropped, never ended by a scan (see fileIntegrityWritePre).
    if (bracketed) {
      dropBracket(ledger, dir, name, id);
    }
  }
  // Held: processes the call started still run, and the launcher ends the action when they are gone.
  if (id && k.bracketsAuditedAction(kind) && !held) {
    ledger.endAuditedAction(id);
  }
  if (id && input?.hook_event_name !== "PostToolUseFailure") {
    ledger.noteCallRan(id);
  }
}

const FILES_HELP = `usage:
  ecwctl files [list] [--json]          files changed outside the agent, and where their earlier version is kept
  ecwctl files diff [PATH...]           what changed: the recorded content against the file now
  ecwctl files restore PATH... | --all  put the recorded content back; what it replaces is kept in history
  ecwctl files accept PATH... | --all   accept the changes (a directory: every changed file under it); deletes their kept history
                                        (--all: also of every file the agent changed since its last acceptance)

Changes made outside the agent are not blocked: the agent may read and edit them, and code from
them runs only contained until accepted. Accepting is only this command: an ordinary git commit
accepts nothing and deletes no kept history. Restore and accept need your security key or
passkey (two-factor), never a ticket.
`;

const cmpPath = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

/** Where the earlier version of a change is, in words. */
function keptText(b) {
  if (!b) {
    return "unknown";
  }
  switch (b.kept) {
    case "git":
      return "earlier version in git";
    case "copy":
      return "earlier version kept";
    case "link":
      return `earlier: a link to ${JSON.stringify(b.before?.target ?? "")}`;
    case "absent":
      return "did not exist before (restore deletes it)";
    default:
      return "earlier version not kept (restore unavailable)";
  }
}

const isBinary = (b) => b.includes(0);

/**
 * A unified diff of two texts (3 lines of context), or null when either is too large to compare
 * here (the line counts are shown instead).
 */
export function unifiedDiff(aText, bText, aName, bName) {
  const a = aText.split("\n");
  const b = bText.split("\n");
  if (a.length * b.length > 4_000_000) {
    return null;
  }
  // Longest common subsequence, then the edit script.
  const n = a.length;
  const m = b.length;
  const lcs = Array.from({ length: n + 1 }, () => new Uint32Array(m + 1));
  for (let i = n - 1; i >= 0; i--) {
    for (let j = m - 1; j >= 0; j--) {
      lcs[i][j] = a[i] === b[j] ? lcs[i + 1][j + 1] + 1 : Math.max(lcs[i + 1][j], lcs[i][j + 1]);
    }
  }
  const ops = [];
  let i = 0;
  let j = 0;
  while (i < n || j < m) {
    if (i < n && j < m && a[i] === b[j]) {
      ops.push([" ", a[i], i, j]);
      i++;
      j++;
    } else if (i < n && (j >= m || lcs[i + 1][j] >= lcs[i][j + 1])) {
      ops.push(["-", a[i], i, j]);
      i++;
    } else {
      ops.push(["+", b[j], i, j]);
      j++;
    }
  }
  const out = [`--- ${aName}`, `+++ ${bName}`];
  const C = 3;
  const changes = [];
  ops.forEach((o, idx) => {
    if (o[0] !== " ") {
      changes.push(idx);
    }
  });
  for (let g = 0; g < changes.length; g++) {
    const start = Math.max(0, changes[g] - C);
    let last = changes[g];
    // Changes closer than twice the context share one hunk.
    while (g + 1 < changes.length && changes[g + 1] - last <= 2 * C) {
      g++;
      last = changes[g];
    }
    const h = ops.slice(start, Math.min(ops.length, last + C + 1));
    const aLen = h.filter((o) => o[0] !== "+").length;
    const bLen = h.filter((o) => o[0] !== "-").length;
    out.push(`@@ -${h[0][2] + (aLen ? 1 : 0)},${aLen} +${h[0][3] + (bLen ? 1 : 0)},${bLen} @@`);
    for (const o of h) {
      out.push(`${o[0]}${o[1]}`);
    }
  }
  return `${out.join("\n")}\n`;
}

/** The recorded content of one change against the file now, in words a person reads. */
function diffText(ledger, c) {
  const b = typeof ledger.baselineOf === "function" ? ledger.baselineOf(c.path) : null;
  const abs = path.join(ledger.root, c.path);
  let now = null;
  try {
    const st = fs.lstatSync(abs);
    now = st.isSymbolicLink() ? { link: fs.readlinkSync(abs) } : st.isFile() ? { data: fs.readFileSync(abs) } : { other: true };
  } catch {
    now = null;
  }
  const head = `${c.path}: ${keptText(b)}\n`;
  if (b?.kept === "link" || now?.link !== undefined) {
    return `${head}  link: ${b?.before?.kind === "link" ? JSON.stringify(b.before.target) : "none"} -> ${now?.link !== undefined ? JSON.stringify(now.link) : "none"}\n`;
  }
  const before = b?.content ?? (b?.kept === "absent" ? Buffer.alloc(0) : null);
  if (!before) {
    return `${head}  (the earlier version is not kept; the change is ${c.after ? "" : "a deletion, "}recorded only by its digests)\n`;
  }
  const after = now?.data ?? Buffer.alloc(0);
  if (isBinary(before) || isBinary(after)) {
    return `${head}  binary content differs (${before.length} -> ${after.length} bytes)\n`;
  }
  const d = unifiedDiff(before.toString("utf8"), after.toString("utf8"), `a/${c.path} (recorded)`, `b/${c.path} (now)`);
  return d ? `${head}${d}` : `${head}  too large to compare here (${before.length} -> ${after.length} bytes)\n`;
}

/** Put one change back: the recorded content (or link, or no file) replaces what is there; what it replaces is kept in history. */
function isLinkSync(p) {
  try {
    return fs.lstatSync(p).isSymbolicLink();
  } catch {
    return false;
  }
}

async function restoreOne({ ledger, rel, history, audit }) {
  const b = ledger.baselineOf(rel);
  const abs = path.join(ledger.root, rel);
  if (!b || b.kept === "none") {
    throw new Error(`${rel}: the earlier version is not kept, so it cannot be put back (accept it, or put it back yourself)`);
  }
  // Never through a folder that is now a link (it wrote outside the project: round 11).
  const linked = await linkOnTheWay(abs);
  if (linked) {
    throw new Error(`${rel}: ${linked} is now a link; nothing was put back through it`);
  }
  // What is there now goes to history first (a restore is reversible too).
  let replacedSnapshot = null;
  let replacedMode = null;
  try {
    const st = fs.lstatSync(abs);
    if (st.isFile()) {
      replacedMode = st.mode & 0o7777;
      const cur = fs.readFileSync(abs);
      const put = history ? await history.put(cur) : { ok: false };
      if (!put.ok) {
        throw new Error(`${rel}: what it would replace could not be kept in history (${put.code ?? "no history store"}), so nothing was changed`);
      }
      replacedSnapshot = put.hash;
      await history.record({ path: abs, realPath: abs, op: "restore", hash: put.hash, size: cur.length, tool: "files.restore", toolCallId: null, agentId: null });
    }
  } catch (err) {
    if (err?.code !== "ENOENT") {
      throw err;
    }
  }
  if (b.kept === "absent") {
    fs.rmSync(abs, { force: true });
  } else if (b.kept === "link") {
    fs.rmSync(abs, { force: true });
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.symlinkSync(b.before.target, abs);
  } else {
    // A link there now is not replaced unkept (round 11): the person removes it, or accepts it.
    if (fs.existsSync(abs) || isLinkSync(abs)) {
      if (fs.lstatSync(abs).isSymbolicLink()) {
        throw new Error(`${rel} is now a link (to ${fs.readlinkSync(abs)}); nothing was changed: remove the link, then put the file back`);
      }
    }
    // Permission bits only, never set-ID or sticky (round 11).
    const base = (replacedMode ?? 0o644) & 0o777;
    const mode = b.before.exec ? base | ((base & 0o444) >> 2) : base & ~0o111;
    await writeAnchored(abs, b.content, mode);
  }
  ledger.check([rel]);
  if (audit) {
    await audit
      .append({ type: "claude-code.history.restore", actor: "enclawed-code", level: null, payload: { id: `files:${rel}`, hash: b.before?.kind === "file" ? b.before.sha256 : null, outcome: "restored", to: abs, replacedSnapshot, replacedMode, mode: null, verifiedEntry: true, from: `file-integrity (${b.kept})` } })
      .catch(() => {});
  }
  return { rel, replacedSnapshot };
}

/**
 * `ecwctl files`: a person, outside the agent, reviews the changes made
 * outside it, sees them, puts them back or accepts them into the record (the
 * kit's acceptByPerson). Restoring and accepting need the person's second
 * factor (a security key touch, FIDO2, or a device-bound passkey's
 * verification), which no tool call of the agent can give. Accepting deletes
 * the accepted files' kept history versions (the only path that does).
 */
/** A traced file's state now, as `ecwctl files` says it. */
function nowText(now) {
  if (!now) {
    return "deleted";
  }
  if (now.kind === "link") {
    return `a link to ${now.target}`;
  }
  if (now.kind === "special") {
    return "not a regular file";
  }
  return `${now.size} bytes${now.exec ? ", executable" : ""}, sha256 ${String(now.sha256).slice(0, 12)}`;
}

export async function filesCommand(args, { out, err, env = process.env, cwd = process.cwd(), audit: auditIn, history = null, verify = null, deps } = {}) {
  // The audit sink as a log (append) for the record and history, and as a function for the second factor.
  const audit = typeof auditIn === "function" ? { append: auditIn } : (auditIn ?? null);
  const auditFn = audit ? (r) => audit.append(r) : undefined;
  const sub = args[0] ?? "list";
  if (sub === "help" || sub === "--help") {
    out.write(FILES_HELP);
    return 0;
  }
  const k = await kitOf(deps);
  const ledger = await openFileIntegrity({ env, projectDir: cwd, audit, deps: { ...deps, kit: k } });
  const changed = Object.values(ledger.state().changed).sort((a, b) => cmpPath(a.path, b.path));
  const classOf = (c) => (typeof k.execClassOf === "function" ? k.execClassOf(path.join(ledger.root, c.path), c.path, c.after, { projectDir: ledger.root }) : null);
  const baseline = (c) => (typeof ledger.baselineOf === "function" ? ledger.baselineOf(c.path) : null);
  if (sub === "list") {
    // Installed dependency code contained runs changed (dependency-changes.mjs), with the kept version of each file.
    const depRecs = dependencyChangesFor(env, ledger.root);
    // Every file the agent touched (the record's trace), executables and build files first.
    const touched = typeof k.touchedFiles === "function" && ledger.trace ? k.touchedFiles(ledger.trace.read()) : [];
    const entries = depRecs.length || touched.length ? await Promise.resolve((deps?.historyEntries ?? (() => verifiedEntries(auditLogPath(env))))()).catch(() => []) : [];
    const depRows = depRecs.map((r) => ({ ...r, kept: r.files.map((f) => ({ file: f, entry: keptBefore(entries, f, r.ts)?.id ?? null })) }));
    const versionsOf = (rel) => {
      const abs = path.join(ledger.root, rel);
      return entries.filter((e) => e.realPath === abs || e.path === abs).length;
    };
    const touchedRows = touched.map((t) => ({ ...t, review: Boolean(t.executable || t.buildFile), versions: versionsOf(t.path) }));
    if (args.includes("--json")) {
      // One array: the changes outside the agent (kind "outside"), then the build files the agent changed,
      // then the dependency code contained runs changed, then every file the agent touched.
      const builds = typeof ledger.agentBuildFiles === "function" ? ledger.agentBuildFiles() : [];
      const json = [
        ...changed.map((c) => ({ kind: "outside", path: c.path, summary: k.changeSummary(c), code: classOf(c), earlier: baseline(c)?.kept ?? null })),
        ...builds.map((p) => ({ kind: "agent-build-file", path: p })),
        ...depRows.map((r) => ({ kind: "dependency-code-changed", ts: r.ts, callId: r.callId, session: r.nonce, files: r.kept, more: r.more })),
        ...touchedRows.map((t) => ({ kind: "touched", path: t.path, ops: t.ops, first: t.first, last: t.last, callIds: t.callIds, now: t.now, executable: t.executable, buildFile: t.buildFile, review: t.review, versions: t.versions })),
      ];
      out.write(`${JSON.stringify(json, null, 2)}\n`);
      return 0;
    }
    // Build files the agent changed: reviewed before a build outside Enclawed's checks.
    const builds = typeof ledger.agentBuildFiles === "function" ? ledger.agentBuildFiles() : [];
    if (builds.length) {
      out.write(`build files the agent changed (review before building outside Enclawed's checks): ${builds.join(", ")}\n`);
    }
    if (touchedRows.length) {
      out.write("Touched by the agent:\n");
      const groups = [
        ["Executables, build files, test and tool configuration, package entries: history always kept; review before you build, test or run outside Enclawed's checks", touchedRows.filter((t) => t.review)],
        ["Other files", touchedRows.filter((t) => !t.review)],
      ];
      for (const [title, rows] of groups) {
        if (!rows.length) {
          continue;
        }
        out.write(`  ${title}:\n`);
        for (const t of rows) {
          out.write(`    ${t.path}: ${t.ops.join(", ")}; last ${new Date(t.last).toISOString()}; calls ${t.callIds.length ? t.callIds.join(", ") : "none recorded"}; now ${nowText(t.now)}; ${t.versions} history version${t.versions === 1 ? "" : "s"}\n`);
        }
      }
    }
    if (depRows.length) {
      out.write("dependency code changed by contained runs (editors and tools may load it):\n");
      for (const r of depRows) {
        out.write(`  ${new Date(r.ts).toISOString()}${r.callId ? ` (after call ${r.callId})` : ""}: ${r.files.length + (r.more ?? 0)} file(s)\n`);
        for (const x of r.kept) {
          out.write(`    ${path.relative(ledger.root, x.file) || x.file}: ${x.entry ? `restore with: ecwctl history restore ${x.entry}` : "no kept version (it was new, or not kept)"}\n`);
        }
        if (r.more) {
          out.write(`    and ${r.more} more\n`);
        }
      }
    }
    if (!changed.length) {
      out.write("no file of this project is changed outside the agent\n");
      return 0;
    }
    for (const c of changed) {
      const cls = classOf(c);
      out.write(`${c.path}: ${k.changeSummary(c)} [${cls ? `${cls}: runs only contained until accepted` : "plain"}; ${keptText(baseline(c))}]\n`);
    }
    out.write("see a change: ecwctl files diff <path>; put it back: ecwctl files restore <path>; accept it: ecwctl files accept <path>\n");
    return 0;
  }
  if (!["diff", "restore", "accept"].includes(sub)) {
    err.write(FILES_HELP);
    return 2;
  }
  const all = args.includes("--all");
  const named = args.slice(1).filter((a) => a !== "--all");
  if (sub !== "diff" && (all === named.length > 0 || (!all && !named.length))) {
    err.write(`${program()}: name the files to ${sub}, or --all (not both)\n`);
    return 2;
  }
  // A named path is a file, or a directory: every flagged file under it (listed below before anything is done).
  const under = (rel) => changed.filter((c) => rel !== null && rel !== undefined && (c.path === rel || rel === "" || c.path.startsWith(`${rel}/`)));
  const namedRels = named.map((p) => ledger.relOf(path.resolve(cwd, p)));
  const rels = all || (sub === "diff" && !named.length) ? changed.map((c) => c.path) : [...new Set(namedRels.flatMap((r) => under(r).map((c) => c.path)))];
  const unknown = named.filter((_p, i) => under(namedRels[i]).length === 0);
  if (unknown.length && !(sub === "accept" && all) && rels.length) {
    // Several paths, some with nothing flagged under them: the others are done (one list, one second
    // factor); the ones that matched nothing are named.
    err.write(`${program()}: nothing changed outside the agent there (skipped): ${unknown.join(", ")}\n`);
  } else if (unknown.length && !(sub === "accept" && all)) {
    const flagged = changed.map((c) => c.path);
    err.write(`${program()}: nothing changed outside the agent there (nothing to ${sub}): ${unknown.join(", ")}${flagged.length ? `; the files changed outside the agent are: ${flagged.slice(0, 20).join(", ")}${flagged.length > 20 ? `, and ${flagged.length - 20} more` : ""} (list: ecwctl files)` : "; no file of this project is changed outside the agent"}\n`);
    return 1;
  }
  const picked = changed.filter((x) => rels.includes(x.path));
  if (sub === "diff") {
    if (!picked.length) {
      out.write("no file of this project is changed outside the agent\n");
      return 0;
    }
    for (const c of picked) {
      out.write(diffText(ledger, c));
    }
    return 0;
  }
  const agentRels = sub === "accept" && all && typeof ledger.agentChanged === "function" ? ledger.agentChanged() : [];
  if (!picked.length && !agentRels.length) {
    out.write(`nothing to ${sub}\n`);
    return 0;
  }
  for (const c of picked) {
    out.write(`${sub === "restore" ? "putting back" : "accepting"} ${c.path}: ${k.changeSummary(c)} (${keptText(baseline(c))})\n`);
  }
  if (agentRels.length) {
    out.write(`accepting ${agentRels.length} file(s) the agent changed, as they are: their kept history is deleted\n`);
  }
  try {
    if (verify) {
      await verify();
    } else {
      const { verifyUser } = await import("./auth.mjs");
      const { isInteractive } = await import("./cli-util.mjs");
      await verifyUser({ purpose: sub === "restore" ? "history-restore" : "policy-change", env, interactive: isInteractive(), audit: auditFn, allowTicket: false });
    }
  } catch (e) {
    err.write(`${program()}: not ${sub === "restore" ? "restored" : "accepted"}: ${e?.message ?? e}\n`);
    return 1;
  }
  if (sub === "restore") {
    let failed = 0;
    for (const c of picked) {
      try {
        const r = await restoreOne({ ledger, rel: c.path, history, audit });
        out.write(`restored ${r.rel}${r.replacedSnapshot ? ` (what it replaced is kept as ${r.replacedSnapshot.slice(0, 12)}: ecwctl history list)` : ""}\n`);
      } catch (e) {
        failed++;
        err.write(`${program()}: ${e?.message ?? e}\n`);
      }
    }
    return failed ? 1 : 0;
  }
  const done = picked.length ? ledger.acceptByPerson(picked.map((c) => c.path), "accepted by a person with a second factor (Enclawed Code files accept)") : [];
  const pruned = [...new Set([...done, ...agentRels])];
  if (typeof ledger.forgetAgentChanges === "function") {
    ledger.forgetAgentChanges(pruned);
  }
  const r = await pruneHistoryFor({ root: ledger.root, rels: pruned, history, audit, reason: { acceptedBy: "files accept" } });
  out.write(`accepted ${done.length} file(s) into the recorded state${pruned.length ? `; kept history of ${pruned.length} file(s) deleted${r?.freedBytes ? ` (${r.freedBytes} bytes freed)` : ""}` : ""}\n`);
  return 0;
}
