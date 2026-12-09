// Several project folders in one session (`ecwcode --add-dir DIR ...`). The session's main project
// is where it was launched; each folder given with --add-dir that can be a project is one too:
// writes there keep history, their files are recorded at launch (a change made outside the agent
// is reported, as for the main project), and a contained run there sees that folder read-write.
//
// Each call is still decided for exactly one project (rootForCall): the folder of the file a
// file tool names, or the folder a shell line runs in (its leading `cd DIR`, else its cwd);
// anything else, and anything outside every folder, for the main project. The engine decides it
// completely for that folder, with that folder's history and record and a containment that holds
// that folder only, so choosing among the folders never allows more than one of them allows. A
// call is decided once (the launcher and the Enclaweder count only its first decision).
import fs from "node:fs";
import path from "node:path";
import { realpathNearest } from "./paths.mjs";

/** At most this many folders in one session (the main project included). */
export const MAX_PROJECT_ROOTS = 32;

// The system's own folders: never a project.
const SYSTEM_DIRS = ["/bin", "/boot", "/dev", "/etc", "/lib", "/lib32", "/lib64", "/libx32", "/proc", "/run", "/sbin", "/sys", "/usr", "/var/lib", "/var/run", "/System", "/Library", "/private/etc"];

const inside = (root, p) => {
  const rel = path.relative(root, p);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
};

/**
 * The session's project folders: the main project first, then each --add-dir folder that can be a
 * project. `refused` says why the others are not (they stay readable by Claude Code; a write there
 * keeps no history and asks, as outside any project).
 */
export function sessionProjectRoots({ projectDir, addDirs = [], home = null, protectedPaths = [] }) {
  const main = realpathNearest(path.resolve(projectDir));
  const roots = [main];
  const refused = [];
  const homeReal = home ? realpathNearest(path.resolve(home)) : null;
  for (const given of addDirs) {
    const why = (() => {
      // By its name first (nearest existing real path): the root, a home and the system's folders are
      // never a project, whether or not they can be read here.
      const named = realpathNearest(path.resolve(given));
      if (named === path.parse(named).root) {
        return [named, "the filesystem's root"];
      }
      if (homeReal && (named === homeReal || inside(named, homeReal))) {
        return [named, "your home folder, or a folder that holds it"];
      }
      if (SYSTEM_DIRS.some((d) => inside(d, named) || inside(named, d))) {
        return [named, "a system folder"];
      }
      let real;
      try {
        real = fs.realpathSync(path.resolve(given));
        if (!fs.statSync(real).isDirectory()) {
          return [null, "not a directory"];
        }
      } catch {
        return [null, "does not exist"];
      }
      if (real === path.parse(real).root) {
        return [real, "the filesystem's root"];
      }
      if (homeReal && (real === homeReal || inside(real, homeReal))) {
        return [real, "your home folder, or a folder that holds it"];
      }
      if (SYSTEM_DIRS.some((d) => inside(d, real) || inside(real, d))) {
        return [real, "a system folder"];
      }
      if (inside(main, real)) {
        return [real, "inside the main project, which it already is"];
      }
      if (inside(real, main)) {
        return [real, "a folder that holds the main project"];
      }
      const other = roots.slice(1).find((r) => inside(r, real) || inside(real, r));
      if (other) {
        return [real, `it overlaps ${other}, already a project folder`];
      }
      const prot = protectedPaths.find((p) => inside(real, p) || inside(p, real));
      if (prot) {
        return [real, `it overlaps Enclawed Code's own files (${prot})`];
      }
      if (roots.length >= MAX_PROJECT_ROOTS) {
        return [real, `a session has at most ${MAX_PROJECT_ROOTS} project folders`];
      }
      return [real, null];
    })();
    const [real, reason] = why;
    if (reason) {
      if (reason !== "inside the main project, which it already is") {
        refused.push({ dir: given, why: reason });
      }
    } else {
      roots.push(real);
    }
  }
  return { roots, refused };
}

/**
 * The folder a contained run of a call holds read-write: the one the call was decided for when it is
 * one of the session's project folders, else the main project (as before).
 */
export function containmentRoot(roots, requested) {
  const list = Array.isArray(roots) ? roots : [];
  const asked = typeof requested === "string" && path.isAbsolute(requested) ? realpathNearest(path.resolve(requested)) : null;
  return asked && list.includes(asked) ? asked : (list[0] ?? requested);
}

/**
 * Where a shell line decided for an added project folder is decided to run: the folder its leading
 * `cd` names, when it names it whatever the shell starts in (absolute, or from ~) and the shell
 * starts outside that folder (Claude Code's shell starts in the main project). `cd /web && cp a b`
 * does the same from anywhere; a contained run of it starts there. Else null (decided where it
 * starts, as before).
 */
export function shellCwdFor(roots, root, input, home = null) {
  const list = Array.isArray(roots) ? roots : [];
  const ti = input?.tool_input && typeof input.tool_input === "object" ? input.tool_input : {};
  const cwd = typeof input?.cwd === "string" && path.isAbsolute(input.cwd) ? input.cwd : null;
  if (!root || root === list[0] || typeof ti.command !== "string" || !cwd || inside(root, realpathNearest(cwd))) {
    return null;
  }
  const target = leadingCd(ti.command, null, home);
  if (!target) {
    return null;
  }
  const real = realpathNearest(path.resolve(target));
  return inside(root, real) ? real : null;
}

/** The leading `cd DIR` of a shell line (a plain word, quoted or not), resolved; else null. */
export function leadingCd(command, cwd, home) {
  const m = /^\s*cd\s+(?:"([^"$`\\]*)"|'([^']*)'|([^\s"'$`\;&|<>()]+))\s*(?:&&|;|\n|$)/.exec(String(command ?? ""));
  if (!m) {
    return null;
  }
  let d = m[1] ?? m[2] ?? m[3];
  if (home && (d === "~" || d.startsWith("~/"))) {
    d = path.join(home, d.slice(1));
  }
  return path.isAbsolute(d) ? d : typeof cwd === "string" && path.isAbsolute(cwd) ? path.resolve(cwd, d) : null;
}

/** The project folder a hook input is decided for (the main project when nothing names another). */
export function rootForCall(roots, input, home = null) {
  const list = Array.isArray(roots) ? roots.filter((r) => typeof r === "string" && path.isAbsolute(r)) : [];
  if (list.length < 2) {
    return list[0] ?? null;
  }
  const ti = input?.tool_input && typeof input.tool_input === "object" ? input.tool_input : {};
  const cwd = typeof input?.cwd === "string" && path.isAbsolute(input.cwd) ? input.cwd : null;
  const named = [ti.file_path, ti.notebook_path].find((p) => typeof p === "string" && p !== "");
  let where = null;
  if (named) {
    where = path.isAbsolute(named) ? named : cwd ? path.resolve(cwd, named) : null;
  } else if (typeof ti.command === "string") {
    where = leadingCd(ti.command, cwd, home) ?? cwd;
  } else if (typeof ti.path === "string" && ti.path !== "") {
    where = path.isAbsolute(ti.path) ? ti.path : cwd ? path.resolve(cwd, ti.path) : null;
  } else {
    where = cwd;
  }
  if (!where) {
    return list[0];
  }
  const real = realpathNearest(path.resolve(where));
  if (inside(list[0], real)) {
    return list[0];
  }
  return list.slice(1).find((r) => inside(r, real)) ?? list[0];
}
