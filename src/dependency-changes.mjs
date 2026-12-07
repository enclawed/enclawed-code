// Installed dependency code a contained run changed (the containment's
// "dependency-code-changed" notice: node_modules, a virtual environment's
// packages, and similar), kept per session in Enclawed Code's own state so
// `ecwctl files` can list them with the kept version to restore. The
// launcher records each notice; `ecwctl files` only reads.

import fs from "node:fs";
import path from "node:path";
import { appStateDir, realpathNearest } from "./paths.mjs";

const MAX_FILES = 200;

/** The record file: one JSON line per notice. */
export function dependencyChangesFile(env = process.env) {
  return path.join(appStateDir(env), "dependency-changes.jsonl");
}

/** Launcher: record one notice of the session `nonce` in `projectDir`, after the contained call `callId` (null: not known). */
export function recordDependencyChange(env, { nonce = null, projectDir, callId = null, files, more = 0, ts = Date.now() }) {
  const list = (Array.isArray(files) ? files : []).filter((f) => typeof f === "string" && path.isAbsolute(f));
  if (!list.length || typeof projectDir !== "string") {
    return false;
  }
  const extra = Math.max(0, list.length - MAX_FILES) + (Number.isInteger(more) && more > 0 ? more : 0);
  const doc = { v: 1, ts, nonce: typeof nonce === "string" ? nonce : null, projectDir: realpathNearest(projectDir), callId: typeof callId === "string" ? callId : null, files: list.slice(0, MAX_FILES), more: extra };
  const file = dependencyChangesFile(env);
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  fs.appendFileSync(file, `${JSON.stringify(doc)}\n`, { mode: 0o600 });
  return true;
}

/** The notices recorded for `projectDir`, oldest first (a line that is not a record is skipped). */
export function dependencyChangesFor(env, projectDir) {
  let text = "";
  try {
    text = fs.readFileSync(dependencyChangesFile(env), "utf8");
  } catch {
    return [];
  }
  const want = realpathNearest(projectDir);
  const out = [];
  for (const l of text.split("\n")) {
    if (!l) {
      continue;
    }
    try {
      const r = JSON.parse(l);
      if (r?.v === 1 && r.projectDir === want && Array.isArray(r.files) && Number.isFinite(r.ts)) {
        out.push(r);
      }
    } catch {
      /* not a record */
    }
  }
  return out.sort((a, b) => a.ts - b.ts);
}

/**
 * The kept version to restore for `file` as a notice at `ts` found it: the
 * latest verified history entry of that path no later than the notice (the
 * project snapshot taken before the contained run), or null.
 */
export function keptBefore(entries, file, ts) {
  const real = realpathNearest(file);
  let best = null;
  for (const e of entries) {
    if ((e.realPath === real || e.path === file) && e.ts <= ts && (!best || e.ts >= best.ts)) {
      best = e;
    }
  }
  return best;
}
