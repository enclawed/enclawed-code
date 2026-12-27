// Claude Code's auto-memory for this project, in the session's own config
// directory (the context Enclawed Code seals between sessions,
// session-state.mjs): <session config dir>/projects/<project slug>/memory/.
// Claude Code writes its memory there as a normal feature, so a Write, Edit,
// MultiEdit or NotebookEdit whose target resolves inside it is decided with
// that directory as the workspace: a reversible write with a history snapshot
// and its audit record, like a project file; so is a Bash line run in it or
// naming it (sed -i, tee, a redirection into a memory file). Only that directory: the rest of
// the session's config directory (settings, hooks, agents, commands, skills,
// linked from the person's own) stays outside the allowed roots, and the
// directory counts only when no part of its path is a symbolic link (nothing
// that resolves elsewhere).
//
// The directory comes from the launcher (control.mjs, its pre/post replies),
// never from the call's input.

import fs from "node:fs";
import path from "node:path";
import { realpathNearest } from "./paths.mjs";
import { projectSlug } from "./transcript-watch.mjs";

const WRITE_TOOLS = new Set(["Write", "Edit", "MultiEdit", "NotebookEdit"]);
const SHELL_TOOLS = new Set(["Bash"]);

/** The memory directory of `projectDir` in the session's config directory `contextDir`. */
export function memoryRootFor(contextDir, projectDir) {
  return path.join(contextDir, "projects", projectSlug(realpathNearest(path.resolve(projectDir))), "memory");
}

/** Is every existing component of `p` a real directory (no symbolic link anywhere on the way)? */
function noLinks(p) {
  let cur = path.resolve(p);
  for (;;) {
    try {
      if (fs.lstatSync(cur).isSymbolicLink()) {
        return false;
      }
    } catch {
      /* not there yet: fine */
    }
    const up = path.dirname(cur);
    if (up === cur) {
      return true;
    }
    cur = up;
  }
}

/** The target of a write tool call, absolute, or null. */
function writeTarget(input) {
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
 * The secret paths with the memory directory readable: every secret that is an
 * ancestor of `root` (the session root, /run/user/<uid>/enclawed-code-<uid>,
 * holds the session's sealed context, its transcripts and the session files)
 * is replaced by everything below it except the way down to `root`, one
 * directory level at a time; the rest of the private directory stays secret.
 * A level that cannot be listed keeps the whole ancestor (fail closed).
 */
export function memoryReadableSecrets(secrets, root) {
  const out = [];
  for (const s of secrets ?? []) {
    const top = path.resolve(s);
    const rel = path.relative(top, root);
    if (!rel || rel.startsWith("..") || path.isAbsolute(rel)) {
      out.push(s);
      continue;
    }
    const below = [];
    let cur = top;
    let ok = true;
    for (const comp of rel.split(path.sep)) {
      let names;
      try {
        names = fs.readdirSync(cur);
      } catch {
        ok = false;
        break;
      }
      for (const n of names) {
        if (n !== comp) {
          below.push(path.join(cur, n));
        }
      }
      cur = path.join(cur, comp);
    }
    out.push(...(ok ? below : [s]));
  }
  return [...new Set(out)].sort();
}

/** Does the call's input name the memory directory (its path, as given or resolved)? */
function namesMemory(input, root) {
  let text;
  try {
    text = JSON.stringify(input?.tool_input ?? null) ?? "";
  } catch {
    return false;
  }
  return text.includes(root);
}

/**
 * The context to decide this call under: the hook's own, or, for a write tool
 * whose target resolves inside the session's memory directory, the same with
 * that directory as the workspace (and as a place the agent may overwrite).
 * A call that names the memory directory reads it like any project file: the
 * directory (and only it) is taken out of the secret paths.
 */
export function memoryScoped(ctx, input) {
  const root = ctx?.memoryRoot;
  if (!root || !path.isAbsolute(root) || !noLinks(root) || realpathNearest(root) !== path.resolve(root)) {
    return ctx;
  }
  const r = path.resolve(root);
  const readable = Array.isArray(ctx.secretPaths) && namesMemory(input, r) ? { ...ctx, secretPaths: memoryReadableSecrets(ctx.secretPaths, r) } : ctx;
  // A shell line run in the memory directory, or naming it (`cd <memory> && sed -i ... notes.md`):
  // decided with that directory as the workspace too, so its writes there are reversible writes with
  // a history snapshot, like the write tools'. Anything outside it (the config directory's settings,
  // hooks, credentials; the project) is outside that workspace and asked or refused as before.
  if (SHELL_TOOLS.has(input?.tool_name)) {
    const cwd = typeof input.cwd === "string" && path.isAbsolute(input.cwd) && noLinks(input.cwd) ? realpathNearest(input.cwd) : null;
    const inMemory = cwd !== null && (cwd === r || cwd.startsWith(`${r}${path.sep}`));
    if (inMemory || namesMemory(input, r)) {
      // Where the line runs: the memory directory only when it really does (the call's cwd is in it, or
      // the line starts by changing into exactly it); otherwise the call's own cwd, outside this workspace,
      // so a line that only names the directory is not run contained there (it asks).
      const cmd = typeof input.tool_input?.command === "string" ? input.tool_input.command : "";
      const q = r.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      const cdsIn = new RegExp(`^\\s*cd\\s+(?:${q}|'${q}'|"${q}")\\s*&&`).test(cmd);
      // Run inside it: its files are read like the project's (the rest of the private directory stays secret).
      const base = inMemory && Array.isArray(ctx.secretPaths) ? { ...ctx, secretPaths: memoryReadableSecrets(ctx.secretPaths, r) } : readable;
      return { ...base, projectDir: r, overwritablePaths: [...(ctx.overwritablePaths ?? []), r], memoryScope: r, ...(inMemory || cdsIn ? { memoryShellCwd: inMemory ? cwd : r } : {}) };
    }
    return readable;
  }
  const target = writeTarget(input);
  if (!target || !noLinks(target)) {
    return readable;
  }
  const real = realpathNearest(target);
  if (!(real === r || real.startsWith(`${r}${path.sep}`))) {
    return readable;
  }
  return { ...readable, projectDir: r, overwritablePaths: [...(ctx.overwritablePaths ?? []), r], memoryScope: r };
}
