// A session of Enclawed Code is resumed only under Enclawed Code (owner, 2026-12-02: "a user that
// is able to open the same work session from claude code directly is a total vulnerability").
// With the person's own login, claude keeps its session files in the person's Claude Code
// directory, where plain `claude --resume <id>` (or `claude -c`) would continue the session outside
// Enclawed. So at the end of a session its own files (named by its id: the transcript, its
// subagents' transcripts, todos, file history, debug log) are moved into
// Enclawed Code's state (sessions/<id>, owner-only; the engine keeps the agent out of that tree),
// and `ecwcode --resume <id>` / `ecwcode -c` put them back just before claude starts. Nothing
// else of the person's directory is touched (logins, settings, memory, other sessions).
// With an Enclaweder-sealed login the whole context is already private and sealed
// (session-state.mjs); this is the path without one.

import fs from "node:fs";
import path from "node:path";
import { appStateDir } from "./paths.mjs";

const ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
// Claude Code's directories that hold files named by a session id (one level below, or one level
// below a project's directory for transcripts). Not session-env/<id>: that is the environment one
// launch's hooks wrote (Enclawed Code's own handshake among it); a resumed launch writes its own,
// and an old one put back would be read as the new launch's. It holds no conversation.
const BY_ID = ["todos", "file-history", "debug"];

export function stashRoot(env = process.env) {
  return path.join(appStateDir(env), "sessions");
}

/** The session's own files in `configDir` (relative paths), by its id; [] for anything else. */
export function sessionFilesOf(configDir, id) {
  if (!ID.test(String(id))) {
    return [];
  }
  const out = [];
  const list = (d) => {
    try {
      return fs.readdirSync(path.join(configDir, d));
    } catch {
      return [];
    }
  };
  for (const proj of list("projects")) {
    for (const n of list(path.join("projects", proj))) {
      if (n === `${id}.jsonl` || n === id) {
        out.push(path.join("projects", proj, n));
      }
    }
  }
  for (const d of BY_ID) {
    for (const n of list(d)) {
      if (n === id || n.startsWith(`${id}-`) || n.startsWith(`${id}.`)) {
        out.push(path.join(d, n));
      }
    }
  }
  return out;
}

function move(from, to) {
  fs.mkdirSync(path.dirname(to), { recursive: true, mode: 0o700 });
  try {
    fs.renameSync(from, to);
  } catch (err) {
    if (err?.code !== "EXDEV") {
      throw err;
    }
    fs.cpSync(from, to, { recursive: true, preserveTimestamps: true, verbatimSymlinks: true });
    fs.rmSync(from, { recursive: true, force: true });
  }
}

/**
 * Move a finished session's own files out of claude's directory into Enclawed Code's store.
 * Returns the relative paths moved.
 */
export function stashSession({ configDir, id, project = null, env = process.env }) {
  const files = sessionFilesOf(configDir, id);
  if (!files.length) {
    return [];
  }
  const dir = path.join(stashRoot(env), id);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  fs.chmodSync(stashRoot(env), 0o700);
  const moved = [];
  for (const rel of files) {
    const to = path.join(dir, "files", rel);
    fs.rmSync(to, { recursive: true, force: true }); // an earlier stash of the same session: this one is newer
    move(path.join(configDir, rel), to);
    moved.push(rel);
  }
  fs.writeFileSync(path.join(dir, "session.json"), `${JSON.stringify({ v: 1, id, project, at: Date.now() })}\n`, { mode: 0o600 });
  return moved;
}

/** Put a stashed session back into claude's directory (nothing there is overwritten). Returns the paths restored. */
export function restoreSession({ configDir, id, env = process.env }) {
  if (!ID.test(String(id))) {
    return [];
  }
  const dir = path.join(stashRoot(env), id);
  const base = path.join(dir, "files");
  const restored = [];
  const walk = (rel, depth) => {
    for (const n of fs.readdirSync(path.join(base, rel))) {
      const r = path.join(rel, n);
      // Stored as projects/<p>/<file>, <dir>/<file>: restore at that depth.
      if ((r.startsWith(`projects${path.sep}`) ? depth >= 2 : depth >= 1) || !fs.statSync(path.join(base, r)).isDirectory()) {
        const to = path.join(configDir, r);
        if (!fs.existsSync(to)) {
          move(path.join(base, r), to);
          restored.push(r);
        }
        continue;
      }
      walk(r, depth + 1);
    }
  };
  try {
    walk("", 0);
  } catch {
    return restored;
  }
  fs.rmSync(dir, { recursive: true, force: true });
  return restored;
}

/** Stashed sessions (newest first): [{ id, project, at }]. */
export function stashedSessions(env = process.env) {
  let names = [];
  try {
    names = fs.readdirSync(stashRoot(env));
  } catch {
    return [];
  }
  const out = [];
  for (const n of names) {
    try {
      const m = JSON.parse(fs.readFileSync(path.join(stashRoot(env), n, "session.json"), "utf8"));
      if (m?.id === n && ID.test(n)) {
        out.push({ id: n, project: typeof m.project === "string" ? m.project : null, at: Number(m.at) || 0 });
      }
    } catch {
      /* not a stash */
    }
  }
  return out.toSorted((a, b) => b.at - a.at);
}

/**
 * What a launch resumes, from claude's arguments: `--resume <id>` / `-r <id>` / `--resume=<id>`
 * (that session), `--resume` / `-r` alone (the picker: this project's sessions), `--continue` /
 * `-c` (this project's newest). Returns the ids to restore before claude starts.
 */
export function idsToRestore(args, { project, env = process.env }) {
  const a = Array.isArray(args) ? args : [];
  const mine = () => stashedSessions(env).filter((s) => s.project === project);
  for (let i = 0; i < a.length; i++) {
    const w = String(a[i]);
    const eq = /^--resume=(.+)$/.exec(w);
    if (eq) {
      return ID.test(eq[1]) ? [eq[1]] : [];
    }
    if (w === "--resume" || w === "-r") {
      const next = String(a[i + 1] ?? "");
      return ID.test(next) ? [next] : mine().map((s) => s.id);
    }
    if (w === "--continue" || w === "-c") {
      return mine().slice(0, 1).map((s) => s.id);
    }
  }
  return [];
}

/**
 * Once per installation: the sessions Enclawed Code ran before sessions were kept apart (their ids
 * from its audit log) are kept apart now, so plain claude cannot resume those either. A session
 * whose files changed in the last 10 minutes may still be running and is left for its own end.
 * Returns the ids kept apart.
 */
export function stashPastSessions({ configDir, auditFile, env = process.env, now = Date.now() }) {
  const marker = path.join(stashRoot(env), ".past-sessions-kept-apart");
  if (fs.existsSync(marker)) {
    return [];
  }
  const ids = new Map();
  let text = "";
  try {
    text = fs.readFileSync(auditFile, "utf8");
  } catch {
    return [];
  }
  for (const m of text.matchAll(/"sessionId":"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})"[^\n]*?"(?:projectDir|cwd)":"([^"]*)"/g)) {
    if (!ids.has(m[1])) {
      ids.set(m[1], m[2]);
    }
  }
  const kept = [];
  for (const [id, project] of ids) {
    const files = sessionFilesOf(configDir, id);
    const live = files.some((rel) => {
      try {
        return now - fs.statSync(path.join(configDir, rel)).mtimeMs < 10 * 60_000;
      } catch {
        return false;
      }
    });
    if (files.length && !live) {
      try {
        if (stashSession({ configDir, id, project, env }).length) {
          kept.push(id);
        }
      } catch {
        /* left where it is; tried again at the next launch */
        return kept;
      }
    }
  }
  fs.mkdirSync(stashRoot(env), { recursive: true, mode: 0o700 });
  fs.writeFileSync(marker, `${new Date(now).toISOString()} ${kept.length}\n`, { mode: 0o600 });
  return kept;
}
