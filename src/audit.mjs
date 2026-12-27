// Appends to the hash-chained audit log from many short-lived processes.
//
// Claude Code runs one hook process per event, and runs matching hooks in
// parallel. The framework's AuditLogger chains each record to the previous
// one it knows about, so two processes appending at once would both chain to
// the same predecessor and break the chain. Every append therefore takes an
// exclusive lock file beside the log, opens a fresh AuditLogger (which reads
// the current head from the file), appends, and closes.
//
// Continuity: the AuditLogger chains onto whatever the file's last record
// is, so truncating the log and letting the next append re-anchor the head
// would heal the damage silently (red-team I5); deleting the log would start a
// fresh chain (I6). Before every append, under the lock, the file's tail is
// compared with the head anchor `audit.jsonl.head`. When they disagree a
// `claude-code.audit.gap` record is written first, naming both hashes, and
// `ecwctl audit verify` fails for as long as the log holds a gap record.
// This detects removal; it cannot stop someone who can write both the log
// and its anchor from fabricating a whole new history (see docs/commands.md
// on the audit log's limits): the Enclaweder anchoring is the remedy for that.

import { createHash } from "node:crypto";
import fsSync from "node:fs";
import os from "node:os";
import fs from "node:fs/promises";
import path from "node:path";

// Well inside the 10 s PreToolUse hook timeout.
const LOCK_WAIT_MS = 4000;
export const GAP_TYPE = "claude-code.audit.gap";
// The head anchor was one record behind a log that continues it (a writer stopped between the two writes).
export const HEAD_BEHIND_TYPE = "claude-code.audit.head-behind";
// A gap record the person reviewed and accepted as known (ecwctl audit review-gap); the gap record itself stays.
export const GAP_REVIEWED_TYPE = "claude-code.audit.gap-reviewed";

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// Who holds the lock: pid, the process's start time (clock ticks since boot,
// /proc/<pid>/stat) and the boot id. A holder is dead when its pid is gone,
// or the pid now names another process (another start time or boot). No wall
// clock is used: this host's clock steps by seconds (WSL), so a lock's mtime
// says nothing about its age.
function holderId(pid = process.pid) {
  return { pid, start: procStart(pid), boot: bootId(), ns: pidNamespace() };
}

/** This process's pid namespace (a pid means something only within one). */
function pidNamespace() {
  try {
    return fsSync.readlinkSync("/proc/self/ns/pid");
  } catch {
    return null;
  }
}

function procStart(pid) {
  try {
    const stat = fsSync.readFileSync(`/proc/${pid}/stat`, "latin1");
    return Number(stat.slice(stat.lastIndexOf(")") + 2).split(" ")[19]);
  } catch {
    return null;
  }
}

let boot;
function bootId() {
  if (boot === undefined) {
    try {
      boot = fsSync.readFileSync("/proc/sys/kernel/random/boot_id", "utf8").trim();
    } catch {
      boot = null;
    }
  }
  return boot;
}

/** The holder a lock file names: { pid, start, boot }, a legacy "pid\n", or null (empty: being written, or unreadable). */
export function parseHolder(text) {
  const t = String(text ?? "").trim();
  if (/^\d+$/.test(t)) {
    return { pid: Number(t), start: null, boot: null };
  }
  try {
    const h = JSON.parse(t);
    return Number.isInteger(h?.pid) && h.pid > 0 ? { pid: h.pid, start: Number.isFinite(h.start) ? h.start : null, boot: typeof h.boot === "string" ? h.boot : null, ns: typeof h.ns === "string" ? h.ns : null } : null;
  } catch {
    return null;
  }
}

/** Is the process a lock names gone (so its lock is abandoned)? Unknown counts as alive. */
export function holderDead(h, { alive = (pid) => {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err.code === "EPERM";
  }
}, startOf = procStart, bootNow = bootId, nsNow = pidNamespace } = {}) {
  if (!h) {
    return false;
  }
  if (h.ns && nsNow() && h.ns !== nsNow()) {
    // Another pid namespace: its pid cannot be looked up here, so it is never taken for dead.
    return false;
  }
  if (h.boot && bootNow() && h.boot !== bootNow()) {
    return true;
  }
  if (!alive(h.pid)) {
    return true;
  }
  const now = h.start !== null ? startOf(h.pid) : null;
  return h.start !== null && now !== null && now !== h.start;
}

// A lock file that stays empty or unreadable this long (monotonic, as seen by
// one waiter) was left by a process that died between creating and writing it.
const LOCK_EMPTY_STALE_MS = 2000;

/**
 * Break an abandoned lock. Only a process holding the breaker lock
 * (`<lock>.break`, exclusive) removes a lock, and only after reading it again
 * under that lock and finding the same abandoned content, so two waiters
 * cannot remove a lock a third has just taken (a fresh lock is created only
 * where none exists, and only breakers remove someone else's).
 */
async function breakLock(lockPath, judged) {
  const breaker = `${lockPath}.break`;
  try {
    const fh = await fs.open(breaker, "wx", 0o600);
    await fh.writeFile(JSON.stringify(holderId()));
    await fh.close();
  } catch (err) {
    if (err.code !== "EEXIST") {
      throw err;
    }
    // Another breaker is at it; a breaker that died leaves this file: break it the same way.
    const b = parseHolder(await fs.readFile(breaker, "utf8").catch(() => ""));
    if (holderDead(b)) {
      await fs.rm(breaker, { force: true });
    }
    return;
  }
  try {
    const now = await fs.readFile(lockPath, "utf8").catch(() => null);
    if (now !== null && now === judged) {
      await fs.rm(lockPath, { force: true });
    }
  } finally {
    await fs.rm(breaker, { force: true });
  }
}

/**
 * Take the lock or throw by the deadline (monotonic). Contention waits with a
 * short backoff; a lock whose holder is dead is broken (breakLock) at once; a
 * live holder is waited for, never robbed. Only a lock that cannot be had by
 * the deadline fails (closed).
 */
export async function acquireLock(lockPath, waitMs = LOCK_WAIT_MS) {
  // The deadline is on the monotonic clock: a wall clock that steps (WSL2
  // steps it by seconds) must not stretch a stalled hook past its budget.
  const deadline = performance.now() + waitMs;
  const me = JSON.stringify(holderId());
  let emptySince = null;
  for (let attempt = 0; ; attempt++) {
    try {
      const fh = await fs.open(lockPath, "wx", 0o600);
      await fh.writeFile(me);
      await fh.close();
      return;
    } catch (err) {
      if (err.code !== "EEXIST") {
        throw err;
      }
    }
    let st = null;
    try {
      st = await fs.lstat(lockPath);
    } catch {
      /* released meanwhile: retry after the pause below */
    }
    if (st && !st.isFile()) {
      // Only Enclawed Code creates this lock, always as a regular file.
      throw new Error(`audit lock ${lockPath} is not a regular file; refusing to proceed unaudited`);
    }
    if (st) {
      const text = await fs.readFile(lockPath, "utf8").catch(() => null);
      const h = text === null ? null : parseHolder(text);
      if (h) {
        emptySince = null;
        if (holderDead(h) && performance.now() <= deadline) {
          await breakLock(lockPath, text);
          await sleep(1);
          continue;
        }
      } else if (text !== null) {
        emptySince ??= performance.now();
        if (performance.now() - emptySince > LOCK_EMPTY_STALE_MS && performance.now() <= deadline) {
          await breakLock(lockPath, text);
          emptySince = null;
          await sleep(1);
          continue;
        }
      }
    }
    if (performance.now() > deadline) {
      throw new Error(`audit log is locked (${lockPath}) by a live process for longer than ${waitMs} ms; refusing to proceed unaudited`);
    }
    await sleep(Math.min(50, 5 + attempt * 2));
  }
}

/**
 * The file's last record: its recordHash and prevHash, and the recordHash of the record before it
 * (null when there is none in this file). hash is null for an empty or missing file, "unparseable"
 * for a last line that is not a record. The last line is read whole however long it is: a record
 * longer than one read (a launch's file-integrity record, a large payload) is not a torn line.
 */
export async function tailRecord(file) {
  let fh;
  try {
    fh = await fs.open(file, "r");
  } catch {
    return { exists: false, hash: null, prevHash: null, previousHash: null };
  }
  try {
    const { size } = await fh.stat();
    if (size === 0) {
      return { exists: true, hash: null, prevHash: null, previousHash: null };
    }
    // Read backwards from the end until the text holds two newlines before the last line's end
    // (the start of the last line and of the one before it), or the start of the file.
    const CHUNK = 65536;
    let text = "";
    let pos = size;
    for (;;) {
      const n = Math.min(CHUNK, pos);
      pos -= n;
      const buf = Buffer.alloc(n);
      await fh.read(buf, 0, n, pos);
      text = buf.toString("latin1") + text;
      const body = text.endsWith("\n") ? text.slice(0, -1) : text;
      const nl = body.lastIndexOf("\n");
      if (pos === 0 || (nl >= 0 && body.lastIndexOf("\n", nl - 1) >= 0)) {
        break;
      }
    }
    const lines = Buffer.from(text, "latin1").toString("utf8").split("\n").filter(Boolean);
    const parse = (line) => {
      try {
        const r = JSON.parse(line);
        return typeof r?.recordHash === "string" ? r : null;
      } catch {
        return null;
      }
    };
    const last = parse(lines[lines.length - 1]);
    // The line before the last is whole only when a newline (or the file's start) precedes it.
    const before = lines.length >= 2 && (pos === 0 || lines.length >= 3) ? parse(lines[lines.length - 2]) : null;
    return {
      exists: true,
      hash: last ? last.recordHash : "unparseable",
      prevHash: last && typeof last.prevHash === "string" ? last.prevHash : null,
      previousHash: before ? before.recordHash : null,
    };
  } finally {
    await fh.close();
  }
}

/** recordHash of the file's last record, null for an empty or missing file (tailRecord). */
export async function tailHash(file) {
  const t = await tailRecord(file);
  return { exists: t.exists, hash: t.hash };
}

export async function readHeadAnchor(logFile) {
  try {
    const raw = (await fs.readFile(`${logFile}.head`, "utf8")).trim();
    return { exists: true, hash: /^[0-9a-f]{64}$/.test(raw) ? raw : null };
  } catch {
    return { exists: false, hash: null };
  }
}

/**
 * The head anchor written whole or not at all: a temporary file beside it, then a rename, so a
 * writer stopped mid-write never leaves an empty anchor (which reads as "head-anchor-cleared").
 */
export function atomicHeadAnchor(logFile) {
  const file = `${logFile}.head`;
  return {
    id: "file",
    async write(hash) {
      const tmp = `${file}.${process.pid}.tmp`;
      const fh = await fs.open(tmp, "w", 0o600);
      try {
        await fh.writeFile(`${hash}\n`, "utf8");
        await fh.sync();
      } finally {
        await fh.close();
      }
      await fs.rename(tmp, file);
    },
    async read() {
      return (await readHeadAnchor(logFile)).hash;
    },
  };
}

const DEFERRED = ["SIGTERM", "SIGINT", "SIGHUP"];
// How long another handler of a held signal (the framework's device close: 1.5 s) gets before the process ends.
const SIGNAL_HANDOFF_MS = 2000;
let deferDepth = 0;
const deferredSignals = [];
// Set once a signal is taking effect: from then on nothing holds signals, so a re-raised one
// (delivered asynchronously) ends the process even if it was about to take the lock again.
let terminating = false;
// Handlers with which the program itself decides how a signal ends it (the launcher forwards
// signals to claude, the MCP proxy to its server): with one of them present, a signal is theirs.
const appHandlers = new WeakSet();

/** Mark `fn` as the program's own handler of the signals it is added for (see onSignal). */
export function appSignalHandler(fn) {
  appHandlers.add(fn);
  return fn;
}

/** End the process by `sig` as its default action would, after any other handler had its time. */
function takeEffect(sig, { handOff }) {
  terminating = true;
  for (const s of DEFERRED) {
    process.removeListener(s, onSignal);
  }
  if (process.listenerCount(sig) === 0) {
    process.kill(process.pid, sig);
    return;
  }
  // Someone else handles it too (the framework's clean close of the device session, which ends the
  // process itself only when it is the signal's sole handler, and it was not while this one listened).
  if (handOff) {
    process.emit(sig, sig);
  }
  setTimeout(() => process.exit(128 + (os.constants.signals[sig] ?? 15)), SIGNAL_HANDOFF_MS);
}

// Installed at the first append and never removed until a signal takes effect. Node drops a
// signal that arrived while a listener was attached but is dispatched after the last listener
// was removed, so a listener added and removed around each write lost a signal that came at the
// end of one (a hook Claude Code stopped kept running); one that stays has no such window.
function onSignal(sig) {
  if (terminating || process.listeners(sig).some((l) => appHandlers.has(l))) {
    return;
  }
  if (deferDepth > 0) {
    deferredSignals.push(sig);
    return;
  }
  takeEffect(sig, { handOff: false });
}
let listening = false;

/**
 * Stop listening for signals, for a program about to end itself by one (the launcher re-raising the
 * signal that ended claude): with no listener left, the signal it raises has its default action at
 * once. Called when no record is being written.
 */
export function releaseSignals() {
  terminating = true;
  for (const s of DEFERRED) {
    process.removeListener(s, onSignal);
  }
}

/**
 * Hold termination signals while the lock is held; the returned function releases them and
 * re-raises the first one that arrived (with the default action, as if it came now).
 */
function deferSignals() {
  if (terminating) {
    return () => {};
  }
  if (!listening) {
    listening = true;
    for (const s of DEFERRED) {
      process.on(s, onSignal);
    }
  }
  deferDepth++;
  return () => {
    if (--deferDepth > 0) {
      return;
    }
    const sig = deferredSignals.shift();
    deferredSignals.length = 0;
    if (sig && !terminating) {
      takeEffect(sig, { handOff: true });
    }
  };
}

// What one per-call record may embed: a text longer than this keeps its start, its length and the
// sha256 of the whole; a list of more names than this keeps the first ones, the count and the digest
// of the whole list. A call's record stays a few KB whatever the project holds (a build directory
// of thousands of changed files is listed in full by ecwctl files, never per call).
export const RECORD_TEXT_MAX = 4096;
export const RECORD_LIST_MAX = 64;

const digestOf = (v) => createHash("sha256").update(typeof v === "string" ? v : JSON.stringify(v)).digest("hex");

/** A record payload with every long text and long list of names bounded (RECORD_TEXT_MAX, RECORD_LIST_MAX). */
export function boundedPayload(v, depth = 0) {
  if (typeof v === "string") {
    return v.length > RECORD_TEXT_MAX ? `${v.slice(0, RECORD_TEXT_MAX)}… [cut: ${v.length} characters in all, sha256 ${digestOf(v)}; files changed outside the agent: ecwctl files]` : v;
  }
  if (Array.isArray(v)) {
    if (v.length > RECORD_LIST_MAX && v.every((x) => typeof x === "string")) {
      return [...v.slice(0, RECORD_LIST_MAX).map((x) => boundedPayload(x, depth + 1)), `… [cut: ${v.length} entries in all, sha256 ${digestOf(v)}]`];
    }
    return depth > 12 ? v : v.map((x) => boundedPayload(x, depth + 1));
  }
  if (v && typeof v === "object" && depth <= 12) {
    return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, boundedPayload(x, depth + 1)]));
  }
  return v;
}

/** Sealed rotation segments beside the log (audit.1.jsonl, ...). */
export function segmentFiles(logFile) {
  const dir = path.dirname(logFile);
  const base = path.basename(logFile);
  const ext = path.extname(base);
  const prefix = `${base.slice(0, base.length - ext.length)}.`;
  let names = [];
  try {
    names = fsSync.readdirSync(dir);
  } catch {
    return [];
  }
  return names
    .filter((n) => n.startsWith(prefix) && n.endsWith(ext) && /^\d+$/.test(n.slice(prefix.length, n.length - ext.length)))
    .map((n) => ({ seq: Number(n.slice(prefix.length, n.length - ext.length)), file: path.join(dir, n) }))
    .sort((a, b) => a.seq - b.seq);
}

/**
 * Does the log continue where the anchor says it ended? Returns null when it
 * does, or the gap to record.
 */
export async function continuityGap(logFile) {
  const head = await readHeadAnchor(logFile);
  let tail = await tailRecord(logFile);
  if (tail.hash === null) {
    // An empty current file continues from the newest sealed segment.
    const segs = segmentFiles(logFile);
    if (segs.length > 0) {
      tail = { ...(await tailRecord(segs.at(-1).file)), exists: true };
    }
  }
  if (head.hash !== null && tail.hash !== head.hash && tail.prevHash === head.hash && tail.previousHash === head.hash) {
    // The log's last record chains to the head anchor, and the record the anchor names is the one
    // before it: a writer stopped between appending a record and writing the anchor (the
    // framework writes the anchor after the record, so a crash leaves it one record behind).
    // Nothing is missing; the next append brings the anchor up to date (headBehind).
    return { headBehind: true, anchor: head.hash, tail: tail.hash };
  }
  if (head.hash !== null && tail.hash !== head.hash) {
    return {
      reason: tail.hash === null ? (tail.exists ? "log-emptied" : "log-deleted") : "tail-does-not-match-head",
      expectedHead: head.hash,
      foundTail: tail.hash,
    };
  }
  if (head.hash === null && tail.hash !== null) {
    return { reason: head.exists ? "head-anchor-cleared" : "head-anchor-deleted", expectedHead: null, foundTail: tail.hash };
  }
  return null;
}

export class LockedAuditLog {
  /**
   * @param {{ AuditLogger: new (opts: { filePath: string }) => any }} fw
   * @param {string} filePath
   */
  constructor(fw, filePath) {
    this.fw = fw;
    this.filePath = filePath;
    this.pending = new Set();
    this.queue = Promise.resolve();
    /** Gaps found (and recorded) by this process. */
    this.gaps = [];
  }

  /** Same signature as AuditLogger.append, so it can serve as the runtime's audit. */
  append(record, { waitMs } = {}) {
    const run = this.queue.then(() => this.appendLocked(record, waitMs));
    this.queue = run.catch(() => undefined);
    this.pending.add(run);
    run.then(
      () => this.pending.delete(run),
      () => this.pending.delete(run),
    );
    return run;
  }

  async appendLocked(record, waitMs) {
    await fs.mkdir(path.dirname(this.filePath), { recursive: true, mode: 0o700 });
    const lockPath = `${this.filePath}.lock`;
    await acquireLock(lockPath, waitMs);
    // A termination signal (Claude Code stopping a hook, Ctrl-C) waits until the record and its head
    // anchor are both written and the lock is released, then takes effect (deferSignals).
    const release = deferSignals();
    try {
      const gap = await continuityGap(this.filePath);
      // Create the log (and its head anchor) private before the logger opens them.
      for (const f of [this.filePath, `${this.filePath}.head`]) {
        await (await fs.open(f, "a", 0o600)).close();
      }
      const logger = new this.fw.AuditLogger({ filePath: this.filePath, headAnchor: atomicHeadAnchor(this.filePath) });
      try {
        if (gap?.headBehind) {
          await logger.append({ type: HEAD_BEHIND_TYPE, actor: "enclawed-code", level: null, payload: { anchor: gap.anchor, tail: gap.tail, detectedBy: process.pid } });
        } else if (gap) {
          this.gaps.push(gap);
          await logger.append({ type: GAP_TYPE, actor: "enclawed-code", level: null, payload: { ...gap, detectedBy: process.pid } });
        }
        return await logger.append(record);
      } finally {
        await logger.close();
      }
    } finally {
      await fs.rm(lockPath, { force: true });
      release();
    }
  }

  /** Wait for every append started so far, including fire-and-forget ones. */
  async flush() {
    while (this.pending.size > 0) {
      await Promise.allSettled([...this.pending]);
    }
  }

  async close() {
    await this.flush();
  }
}

/**
 * Register a framework runtime whose audit log is this app's log, so the
 * framework functions that audit through the runtime (hardware halts,
 * restores) write to it.
 */
export function installRuntime(fw, { audit, policy, flavor }) {
  fw.setRuntime(
    Object.freeze({
      flavor,
      policy,
      audit,
      restoreFetch: () => {},
      fipsRequired: false,
      moduleDecisions: null,
    }),
  );
}

/**
 * Verify the log: the framework's chain and anchor check, plus Enclawed Code's
 * own rules: a head anchor or sealed segment with no log is a failure (I6),
 * and so is any recorded gap (I5).
 *
 * @returns {Promise<object>} the framework's result, with `ok` possibly turned false
 */
export async function verifyAuditLog(fw, file) {
  const exists = fsSync.existsSync(file);
  if (!exists) {
    const head = await readHeadAnchor(file);
    const segs = segmentFiles(file);
    if (head.hash !== null || segs.length > 0) {
      return {
        ok: false,
        file,
        count: 0,
        brokenAt: null,
        reason: `the log is missing but ${head.hash !== null ? "its head anchor" : "sealed segments"} prove records existed`,
        gaps: [],
      };
    }
    return { ok: true, empty: true, file, count: 0, gaps: [] };
  }
  const r = await fw.verifyHistory(file);
  if (!r.ok) {
    return { ...r, gaps: [] };
  }
  const all = [];
  const reviewed = new Map();
  for (const f of [...segmentFiles(file).map((s) => s.file), file]) {
    const text = fsSync.readFileSync(f, "utf8");
    for (const line of text.split("\n")) {
      if (line.includes(GAP_TYPE) || line.includes(GAP_REVIEWED_TYPE)) {
        try {
          const rec = JSON.parse(line);
          if (rec.type === GAP_TYPE) {
            all.push({ ts: rec.ts, recordHash: rec.recordHash, ...rec.payload });
          } else if (rec.type === GAP_REVIEWED_TYPE && typeof rec.payload?.gapRecordHash === "string") {
            reviewed.set(rec.payload.gapRecordHash, rec.ts);
          }
        } catch {
          /* chain verification already parsed every line */
        }
      }
    }
  }
  // A gap the person reviewed (ecwctl audit review-gap: their second factor, recorded) is listed, not failed.
  const gaps = all.filter((g) => !reviewed.has(g.recordHash));
  const reviewedGaps = all.filter((g) => reviewed.has(g.recordHash)).map((g) => ({ ...g, reviewedAt: reviewed.get(g.recordHash) }));
  if (gaps.length > 0) {
    return {
      ...r,
      ok: false,
      gaps,
      reviewedGaps,
      reason: `${gaps.length} gap record(s): records were removed, or the log or its head anchor was replaced, outside Enclawed Code`,
    };
  }
  return { ...r, gaps, reviewedGaps };
}
