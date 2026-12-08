// Virtual-environment trust that outlives the session (0.666.6).
//
// The kit keeps trust by content (adapter/venv-trust.ts: an environment's real
// path -> its fingerprint; a changed environment no longer matches, so it is
// untrusted again). Two writers record it: the engine (a person's approval at
// Enclawed's prompt, EngineOptions.venvTrust) and the script container after a
// decided install or a venv the venv tool alone made (containment/contain-init,
// into venvTrustFile(<its stateDir>)). The script container's state directory
// is per session (<session dir>/containment: placeholders, quarantine, launch
// configurations), and the kit derives the trust file from it, so on its own
// the trust was forgotten at every restart or resume.
//
// So the trust lives in one file per user, in Enclawed Code's protected state:
// <app state dir>/containment/venv-trust.json (the agent cannot write there:
// session.mjs protectedPaths). The engine reads and writes that file directly;
// the session's own copy (the file the script container writes) is merged
// into it at every hook call and at session end, and refreshed from it, so a
// contained run sees every trust recorded before it:
//
//   - an entry the session's copy added or changed since the last merge is
//     set in the user's file;
//   - an entry the session's copy removed since then (a run revoked it) is
//     removed from the user's file when it still holds the same fingerprint;
//   - the session's copy and its base (what the last merge left) become the
//     user's file.
//
// The first merge has no base: every entry of the session's copy is new (the
// migration of a session that recorded trust before this release). A lost
// race never widens trust: an entry is a fingerprint, which a changed
// environment does not match.

import fs from "node:fs";
import path from "node:path";
import { appStateDir } from "./paths.mjs";

const BASE = "venv-trust.base.json";
const LOCK_WAIT_MS = 2000;
const LOCK_STALE_MS = 10_000;

/** The directory of the user's trust file (the kit's venvTrustFile(dir) names the file in it). */
export function persistentContainmentDir(env) {
  return path.join(appStateDir(env), "containment");
}

function readMap(file) {
  try {
    const v = JSON.parse(fs.readFileSync(file, "utf8"));
    if (v && typeof v === "object" && !Array.isArray(v)) {
      return Object.fromEntries(Object.entries(v).filter(([, x]) => typeof x === "string"));
    }
  } catch {
    /* none yet */
  }
  return null;
}

function writeMap(file, map) {
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const tmp = `${file}.${process.pid}.${Date.now()}.${Math.random().toString(36).slice(2)}.tmp`;
  fs.writeFileSync(tmp, `${JSON.stringify(map, null, 1)}\n`, { mode: 0o600 });
  fs.renameSync(tmp, file);
}

function sleep(ms) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

/** Run `fn` holding the user's trust lock (a directory), or not at all (false) when it cannot be had in time. */
function withLock(file, fn) {
  const lock = `${file}.lock`;
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const until = Date.now() + LOCK_WAIT_MS;
  for (;;) {
    try {
      fs.mkdirSync(lock, { mode: 0o700 });
      break;
    } catch (err) {
      if (err.code !== "EEXIST") {
        return false;
      }
      try {
        if (Date.now() - fs.statSync(lock).mtimeMs > LOCK_STALE_MS) {
          fs.rmSync(lock, { recursive: true, force: true });
          continue;
        }
      } catch {
        continue;
      }
      if (Date.now() > until) {
        return false;
      }
      sleep(20);
    }
  }
  try {
    fn();
    return true;
  } finally {
    fs.rmSync(lock, { recursive: true, force: true });
  }
}

/**
 * Merge the session's trust copy (`sessionFile`, the script container's) into
 * the user's file (`userFile`) and refresh the copy from it (header). Nothing
 * when the two are the same file (managed mode keeps its state per user
 * already). Returns false when the lock could not be had (the next call merges).
 */
export function syncVenvTrust(sessionFile, userFile) {
  if (path.resolve(sessionFile) === path.resolve(userFile)) {
    return true;
  }
  const baseFile = path.join(path.dirname(sessionFile), BASE);
  return withLock(userFile, () => {
    const user = readMap(userFile) ?? {};
    const copy = readMap(sessionFile);
    const base = readMap(baseFile) ?? {};
    let changed = false;
    if (copy) {
      for (const [k, v] of Object.entries(copy)) {
        if (base[k] !== v && user[k] !== v) {
          user[k] = v;
          changed = true;
        }
      }
      for (const [k, v] of Object.entries(base)) {
        if (!(k in copy) && user[k] === v) {
          delete user[k];
          changed = true;
        }
      }
    }
    if (changed || !fs.existsSync(userFile)) {
      writeMap(userFile, user);
    }
    writeMap(sessionFile, user);
    writeMap(baseFile, user);
  });
}
