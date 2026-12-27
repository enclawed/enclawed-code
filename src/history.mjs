// `ecwctl history`: the file versions kept before writes, authenticated by
// the hash-chained audit log.
//
// The history store's index (history/index.jsonl) is a plain file with no
// integrity of its own, so anyone who can write it could plant an entry that
// makes `history restore` write chosen content anywhere (red-team I12). The
// entries Enclawed Code lists and restores therefore come from the audit log: each
// PreToolUse record names its target's real path, its snapshot hash, the
// project directory and the file's mode, and the record's own hash is the
// entry's id. A restore takes an id (or a hash that names exactly one path,
// I13), checks the audit chain, restores only to the recorded path inside the
// recorded project unless `--to` says otherwise, keeps what it replaces, puts
// the original file mode back, and records itself in the audit log.
//
// Versions a person accepted (`ecwctl files accept`, the only acceptance; an
// ordinary git commit prunes nothing) are pruned from the store, and the
// `claude-code.history.pruned` record that says so drops them from the list:
// the accepted file itself holds that content now.
//
// Index entries with no audit record (the Enclawed gateway's own snapshots,
// which share the store, including its sandbox snapshots) are listed only
// with --all, marked unverified, and restorable only with --unverified --to.

import { randomBytes } from "node:crypto";
import fs from "node:fs";
import fsp from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import { segmentFiles } from "./audit.mjs";
import { isInside } from "./paths.mjs";

const HASH = /^[0-9a-f]{64}$/;

async function* auditRecords(file) {
  for (const f of [...segmentFiles(file).map((s) => s.file), file]) {
    if (!fs.existsSync(f)) {
      continue;
    }
    const rl = readline.createInterface({ input: fs.createReadStream(f, "utf8"), crlfDelay: Infinity });
    for await (const line of rl) {
      if (!line.trim()) {
        continue;
      }
      try {
        yield JSON.parse(line);
      } catch {
        /* chain verification reports bad lines */
      }
    }
  }
}

/** History entries confirmed by audit records, oldest first (versions pruned at an acceptance left out). */
/**
 * The newest record of the bytes an agent's write produced at `realPath` (file-integrity.mjs
 * fileIntegrityPost: only when the file then held exactly what the write was decided to produce),
 * or null.
 */
export async function latestAgentWrite(auditFile, realPath) {
  let last = null;
  for await (const r of auditRecords(auditFile)) {
    if (r.type === "claude-code.history.agent-wrote" && r.payload?.realPath === realPath && typeof r.payload.sha256 === "string") {
      if (!last || r.ts >= last.ts) {
        last = { ts: r.ts, sha256: r.payload.sha256 };
      }
    }
  }
  return last;
}

export async function verifiedEntries(auditFile) {
  const out = [];
  // Real path -> the latest moment up to which its versions were pruned.
  const pruned = new Map();
  for await (const r of auditRecords(auditFile)) {
    const p = r.payload ?? {};
    if (r.type === "claude-code.history.pruned" && Array.isArray(p.paths) && typeof p.upTo === "number") {
      for (const x of p.paths) {
        if (typeof x === "string") {
          pruned.set(x, Math.max(pruned.get(x) ?? 0, p.upTo));
        }
      }
      continue;
    }
    // A probe's decision (ecwctl probe, agent undo's check) ran nothing: not a kept version (round 13).
    if (r.type === "claude-code.tool.pre" && p.sessionId !== "probe" && Array.isArray(p.targets)) {
      p.targets.forEach((t, i) => {
        // Kept before a write that needed a person too (a home-folder file that decides what runs: kept).
        if (t && (t.basis === "snapshot" || typeof t.kept === "string")) {
          out.push({
            id: p.targets.length > 1 ? `${r.recordHash.slice(0, 12)}.${i}` : r.recordHash.slice(0, 12),
            ts: r.ts,
            hash: t.basis === "snapshot" ? (t.snapshot ?? null) : t.kept,
            // A home-folder settings file is bound to the home folder (its recorded place), not the project.
            ...(homeSettingsTarget(t.realPath, p.projectDir ?? p.cwd ?? null) ? { home: true } : {}),
            // Kept for a write a person had to approve (it decides what runs), or whose call was
            // asked or denied at all: restored by a person only (an agent undo put a .claude/settings.json
            // hook back over the person's approved cleanup: round 11).
            ...(t.basis === "snapshot" && p.decision === "allow" ? {} : { askedFirst: true }),
            realPath: t.realPath,
            path: t.path,
            mode: typeof t.mode === "number" ? t.mode : null,
            projectDir: p.projectDir ?? p.cwd ?? null,
            tool: p.tool,
            toolUseId: p.toolUseId ?? null,
            sessionId: p.sessionId ?? null,
            op: t.op,
            verified: true,
          });
        }
      });
    } else if ((r.type === "claude-code.context.kept" && p.kept === true) || (r.type === "claude-code.session.end" && p.context?.kept === true)) {
      // The whole conversation, kept before a compaction or at the session's end (hook.mjs keepContext).
      const c = r.type === "claude-code.context.kept" ? p : p.context;
      if (typeof c.sha256 === "string" && typeof c.transcript === "string") {
        // The whole conversation as it then was (sha256), reassembled from its kept parts at a restore.
        out.push({ id: r.recordHash.slice(0, 12), ts: r.ts, hash: c.sha256, contextSha256: c.sha256, realPath: c.transcript, path: c.transcript, mode: 0o600, projectDir: null, tool: r.type === "claude-code.context.kept" ? "context (before compaction)" : "context (session end)", toolUseId: null, sessionId: p.sessionId ?? null, op: "context", verified: true });
      }
    } else if (r.type === "claude-code.history.restore" && p.outcome === "restored" && p.replacedSnapshot) {
      out.push({
        id: r.recordHash.slice(0, 12),
        ts: r.ts,
        hash: p.replacedSnapshot,
        realPath: p.to,
        path: p.to,
        mode: p.replacedMode ?? null,
        projectDir: null,
        tool: "history.restore",
        toolUseId: null,
        sessionId: null,
        op: "restore",
        verified: true,
      });
    }
  }
  return pruned.size ? out.filter((e) => !(e.ts <= (pruned.get(e.realPath) ?? -1))) : out;
}

/** Index entries that no audit record confirms. */
export async function unverifiedEntries(store, verified) {
  const known = new Set(verified.map((e) => `${e.hash}|${e.realPath}`));
  return (await store.list())
    .filter((e) => !known.has(`${e.hash}|${e.realPath}`))
    .map((e, i) => ({ ...e, id: `u${String(i).padStart(4, "0")}`, verified: false }));
}

export class HistoryError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
    this.name = "HistoryError";
  }
}

/** Resolve a restore argument (id, id prefix, or snapshot hash) to one entry. */
export function resolveEntry(entries, ref) {
  if (typeof ref !== "string" || ref === "") {
    throw new HistoryError("usage", "name a history entry id (see: ecwctl history list)");
  }
  const r = ref.toLowerCase();
  if (HASH.test(r)) {
    const byHash = entries.filter((e) => e.hash === r);
    if (byHash.length === 0) {
      throw new HistoryError("unknown", `no recorded version has hash ${r.slice(0, 12)}…`);
    }
    const paths = new Set(byHash.map((e) => e.realPath));
    if (paths.size > 1) {
      throw new HistoryError(
        "ambiguous",
        `hash ${r.slice(0, 12)}… was kept for ${paths.size} different files; restore by id instead: ${byHash.map((e) => `${e.id} (${e.realPath})`).join(", ")}`,
      );
    }
    return byHash.at(-1);
  }
  if (!/^[0-9a-fu][0-9a-f.]{5,}$/.test(r)) {
    throw new HistoryError("usage", `${ref} is not a history entry id or snapshot hash`);
  }
  const hits = entries.filter((e) => e.id === r || e.id.startsWith(r));
  if (hits.length === 0) {
    throw new HistoryError("unknown", `no history entry ${ref} (see: ecwctl history list)`);
  }
  if (hits.length > 1) {
    throw new HistoryError("ambiguous", `${ref} matches ${hits.length} entries; give more of the id`);
  }
  return hits[0];
}

/**
 * Restore one entry.
 * @returns {Promise<{ id: string, hash: string, to: string, replacedSnapshot: string|null, mode: number|null }>}
 */
/** A path under a hidden entry directly in this user's home folder, outside `projectDir` (home settings). */
export function homeSettingsTarget(p, projectDir) {
  const home = process.env.HOME || os.homedir();
  if (typeof p !== "string" || !home || (projectDir && isInside(projectDir, p))) {
    return false;
  }
  const rel = path.relative(home, p);
  return rel !== "" && !rel.startsWith("..") && !path.isAbsolute(rel) && rel.split(path.sep)[0].startsWith(".");
}

/**
 * Write `content` to `target` whole (a temporary file renamed into place), anchored to its folder:
 * on Linux the folder is opened once, checked to be the real one (no link on the way), and the
 * temporary file is written and renamed through /proc/self/fd/<that folder>, so a folder swapped
 * for a link meanwhile changes nothing (a racing swap sent the temporary copy outside the
 * project: round 11). The temporary file is removed on any failure. Elsewhere: checked, then
 * checked again just before the rename.
 */
export async function writeAnchored(target, content, mode) {
  const dir = path.dirname(target);
  const name = `.${path.basename(target)}.${randomBytes(6).toString("hex")}.restore.tmp`;
  const onWay = async () => {
    const linked = await linkOnTheWay(target);
    if (linked) {
      throw Object.assign(new Error(`${linked} is now a link; nothing was written through it`), { code: "link-on-the-way" });
    }
  };
  // Checked before any folder is made (made first, a swapped link took them outside: round 12).
  await onWay();
  await fsp.mkdir(dir, { recursive: true });
  await onWay();
  if (process.platform === "linux") {
    const dh = await fsp.open(dir, fs.constants.O_RDONLY | fs.constants.O_DIRECTORY | fs.constants.O_NOFOLLOW);
    try {
      const at = `/proc/self/fd/${dh.fd}`;
      if ((await fsp.readlink(at)) !== dir) {
        throw Object.assign(new Error(`${dir} is not the folder it was (a link on the way); nothing was written`), { code: "link-on-the-way" });
      }
      const tmp = path.join(at, name);
      try {
        await fsp.writeFile(tmp, content, { flag: "wx", ...(mode !== null ? { mode } : {}) });
        if (mode !== null) {
          await fsp.chmod(tmp, mode);
        }
        await fsp.rename(tmp, path.join(at, path.basename(target)));
      } catch (err) {
        await fsp.rm(tmp, { force: true });
        throw err;
      }
    } finally {
      await dh.close();
    }
    return;
  }
  const tmp = path.join(dir, name);
  try {
    await fsp.writeFile(tmp, content, { flag: "wx", ...(mode !== null ? { mode } : {}) });
    if (mode !== null) {
      await fsp.chmod(tmp, mode);
    }
    await onWay();
    await fsp.rename(tmp, target);
  } catch (err) {
    await fsp.rm(tmp, { force: true }).catch(() => undefined);
    throw err;
  }
}

/** `p` with every link resolved: itself when it is a link (its target), else its nearest existing folder's real path plus the rest. */
async function realPlace(p) {
  try {
    return await fsp.realpath(p);
  } catch {
    const parent = path.dirname(p);
    return parent === p ? p : path.join(await realPlace(parent), path.basename(p));
  }
}

/** The first folder on the way to `target` (the nearest that exists, upward) that does not resolve to itself, or null. */
export async function linkOnTheWay(target) {
  let dir = path.dirname(target);
  for (;;) {
    try {
      const st = await fsp.lstat(dir);
      if (st.isSymbolicLink()) {
        return dir;
      }
      const real = await fsp.realpath(dir);
      return real === dir ? null : dir;
    } catch {
      const up = path.dirname(dir);
      if (up === dir) {
        return null;
      }
      dir = up;
    }
  }
}

export async function restoreEntry({ entry, to, store, audit }) {
  const fail = async (code, message) => {
    await audit({ type: "claude-code.history.restore", actor: "enclawed-code", level: null, payload: { id: entry?.id ?? null, hash: entry?.hash ?? null, outcome: "refused", code, to: to ?? null } });
    throw new HistoryError(code, message);
  };
  if (!entry.hash) {
    return fail("no-content", `entry ${entry.id} records that ${entry.realPath} did not exist yet; there is no content to restore (delete the file to undo its creation)`);
  }
  if (entry.sandbox) {
    return fail(
      "sandbox",
      `entry ${entry.id} came from an Enclawed gateway sandbox (${entry.sandbox.backendId ?? "sandbox"}), which Enclawed Code cannot open; restore it on this machine with: ecwctl history restore ${entry.hash} --unverified --to <path>`,
    );
  }
  if (!entry.verified && !to) {
    return fail("unverified", `entry ${entry.id} has no audit record, so its recorded path is not trusted; pass --to <path> to choose where it goes`);
  }
  let target;
  if (to) {
    // The person's own choice: the place it names, links on the way resolved (a home reached
    // through a link, /tmp on macOS, a dotfile kept as a link were refused: round 12).
    const asked = path.resolve(to);
    target = path.join(await realPlace(path.dirname(asked)), path.basename(asked));
  } else {
    target = entry.realPath;
    if (entry.projectDir && !isInside(entry.projectDir, target) && !(entry.home && homeSettingsTarget(target, entry.projectDir))) {
      return fail("path-binding", `entry ${entry.id} names ${target}, outside its recorded project ${entry.projectDir}; pass --to <path> to restore it deliberately`);
    }
  }
  let content;
  try {
    content = entry.op === "context" ? await store.context(entry.realPath, entry.contextSha256) : await store.readVerified(entry.hash);
  } catch (err) {
    if (err?.code === "key-missing") {
      return fail("key-missing", err.message);
    }
    return fail(err?.code === "tampered" ? "tampered" : "missing", err?.code === "tampered" ? err.message : `the kept version ${entry.hash.slice(0, 12)}… is no longer in ${store.dir}`);
  }
  let replacedSnapshot = null;
  let replacedMode = null;
  const st = await fsp.lstat(target).catch(() => null);
  if (st?.isFile()) {
    // What it replaces is kept, or nothing is restored (a full history let a restore erase the
    // current content unkept: round 11).
    replacedMode = st.mode & 0o7777;
    try {
      const fh = await fsp.open(target, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
      let current;
      try {
        current = await fh.readFile();
      } finally {
        await fh.close();
      }
      const put = await store.put(current);
      if (!put.ok) {
        return fail("write-failed", `what ${target} holds now could not be kept in history (${put.code}): nothing was restored`);
      }
      replacedSnapshot = put.hash;
      await store.record({ path: target, realPath: target, op: "restore", hash: put.hash, size: current.length, tool: "history.restore", toolCallId: null, agentId: null });
    } catch (err) {
      return fail("write-failed", `what ${target} holds now could not be kept in history (${err?.code ?? err?.message}): nothing was restored`);
    }
  } else if (st && !st.isSymbolicLink()) {
    return fail("write-failed", `${target} is now ${st.isDirectory() ? "a folder" : "not a regular file"}: not restored`);
  }
  // Permission bits only: never set-user-ID, set-group-ID or sticky (round 10).
  const recordedMode = entry.mode ?? replacedMode ?? null;
  const mode = recordedMode === null ? null : recordedMode & 0o777;
  // No link on the way: the nearest folder that exists must resolve to itself (a folder of the
  // recorded path replaced by a link since sent the restore outside the project: round 9).
  const finalLink = await fsp.lstat(target).then((st) => st.isSymbolicLink(), () => false);
  if (finalLink) {
    return fail("path-binding", `${target} is a link (to ${await fsp.readlink(target).catch(() => "?")}); not followed and not replaced: not restored. To restore there, pass --to with the place the link names`);
  }
  const linked = await linkOnTheWay(target);
  if (linked) {
    return fail("path-binding", `${linked} is now a link (to ${await fsp.realpath(linked).catch(() => "?")}); the restore would write through it: not restored. Pass --to with the real place to restore it there`);
  }
  try {
    await writeAnchored(target, content, mode);
  } catch (err) {
    return fail(err?.code === "link-on-the-way" ? "path-binding" : "write-failed", `could not write ${target}: ${err.message}`);
  }
  await audit({
    type: "claude-code.history.restore",
    actor: "enclawed-code",
    level: null,
    payload: { id: entry.id, hash: entry.hash, outcome: "restored", to: target, replacedSnapshot, replacedMode, mode, verifiedEntry: entry.verified },
  });
  return { id: entry.id, hash: entry.hash, to: target, replacedSnapshot, mode };
}
