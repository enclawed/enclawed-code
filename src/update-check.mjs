// Enclawed Code updated under a running session (`npm i -g enclawed-code` while ecwcode runs).
// npm replaces the installed files: the shipped help skill changes (the launcher's skill watch
// saw "drift" and stopped the session, 2026-12-02), the measured code changes, and for a moment
// the hook's own files are missing. None of that is tampering, and none of it should end the
// session: the session holds instead. Every tool call is blocked, with the reason saying to
// restart, so nothing runs under a mix of the old and the new code; the person restarts with
// `ecwcode --resume <id>`, which checks the new install as every launch does.
//
// A change that keeps the installed version (a file edited in place) is not an update: it is
// handled as before (the session stops).
import fs from "node:fs";
import path from "node:path";
import { APP_ROOT } from "./paths.mjs";

/** The installed Enclawed Code's version, or null while it cannot be read (npm replacing it). */
export function installedVersion(root = APP_ROOT) {
  try {
    const v = JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8")).version;
    return typeof v === "string" && v ? v : null;
  } catch {
    return null;
  }
}

/**
 * The update since `startVersion` (the version this session started with): { from, to } (to is
 * null while npm is still replacing the files), or null when the same version is installed.
 */
export function updatedSince(startVersion, root = APP_ROOT) {
  const now = installedVersion(root);
  return now !== null && now === startVersion ? null : { from: startVersion ?? "an earlier version", to: now };
}

/** What the person and Claude are told while the session holds. */
export function updateText(u, sessionId = null) {
  const resume = sessionId ? `ecwcode --resume ${sessionId}` : "ecwcode --resume <this session's id>";
  return `Enclawed Code was updated (${u.from} to ${u.to ?? "a new version, still being installed"}) while this session ran, so its tool calls are blocked until the session restarts: quit Claude Code and run ${resume}`;
}

/**
 * What the launcher does when an admitted skill or MCP server breaks its admission: hold when
 * another version of Enclawed Code is installed, else stop. While npm is still replacing the files
 * (the version unreadable) it waits, up to `waitMs`, for the version to read: only an install of a
 * different version holds; a reinstall of the same one (its hook still runs this session's checks)
 * or files that never settle stop the session as before.
 */
export async function admissionBrokenAction(startVersion, { root = APP_ROOT, waitMs = 60_000, stepMs = 1000, sleep = (ms) => new Promise((r) => setTimeout(r, ms)) } = {}) {
  for (let waited = 0; ; waited += stepMs) {
    const now = installedVersion(root);
    if (now !== null) {
      return now === startVersion ? { action: "stop", update: null } : { action: "hold", update: { from: startVersion ?? "an earlier version", to: now } };
    }
    if (waited >= waitMs) {
      return { action: "stop", update: null };
    }
    await sleep(stepMs);
  }
}
