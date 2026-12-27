// The runtime load guard of `ecwctl` when it runs as one of the agent's
// host read-only forms (host-readonly.mjs ECWCTL_READ_ONLY_ARGS and FORMS, inside a
// Claude Code session): before anything else of Enclawed Code loads, the
// module-graph pin recorded at the decided install (program-pins.mjs) is
// read from Enclawed Code's own state and every module the program then
// loads must be one of the pinned files (node:module registerHooks, for
// import and require). The hook verified the pinned files' content when it
// decided the call (the kit's hostProgramPins). This module loads only node's
// own modules and two of Enclawed Code's that load only node's own.
//
// Only that case is guarded. The person's own ecwctl (no Claude Code
// session, or any other form) is never refused here.

import fs from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { isEcwctlReadOnlyArgs } from "./host-readonly.mjs";
import { appStateDir } from "./paths.mjs";

/** Where the manifest is kept (program-pins.mjs programPinsFile, the same path). */
export function pinsFileOf(env) {
  return path.join(appStateDir(env), "program-pins.json");
}

/**
 * Is `args` a form the agent may run on the host? Since 1.0.26 every ecwctl command runs
 * without a person (owner, 2026-12-10: Enclawed does not stop its own commands), so inside a
 * session every form loads only the pinned files; only pin-install, which records the pins
 * again (with the person's second factor), is left to load as usual.
 */
export function isReadOnlyForm(args) {
  return args[0] !== "pin-install" || isEcwctlReadOnlyArgs(args);
}

/**
 * What `ecwctl ARGS` does before it loads anything: { mode: "none" } (run as
 * usual), { mode: "guard", pin } or { mode: "refuse", why } (the agent's
 * read-only form with no usable pin: fail closed).
 */
export function guardDecision(args, env) {
  // Inside an Enclawed Code session: its launcher starts claude with ECWCODE_SESSION=1, which every
  // command of the agent inherits. (Not CLAUDECODE: any process started from any Claude Code session
  // has it, the person's own test runs included.)
  if (env.ECWCODE_SESSION !== "1" || !isReadOnlyForm(args)) {
    return { mode: "none" };
  }
  const file = pinsFileOf(env);
  let doc;
  try {
    const st = fs.lstatSync(file);
    if (!st.isFile() || (process.getuid && st.uid !== process.getuid()) || (st.mode & 0o077) !== 0) {
      return { mode: "refuse", why: `${file} is not Enclawed Code's own private file` };
    }
    doc = JSON.parse(fs.readFileSync(file, "utf8"));
  } catch {
    return { mode: "refuse", why: `no record of the installed files (${file}); record it with: ecwctl pin-install` };
  }
  const pin = Array.isArray(doc?.pins) ? doc.pins.find((p) => p?.kind === "module-graph" && p.runtimeGuard === true) : null;
  if (!pin || typeof pin.files !== "object" || typeof pin.trees !== "object") {
    return { mode: "refuse", why: "the record of the installed files has no module pin; record it again with: ecwctl pin-install" };
  }
  return { mode: "guard", pin };
}

const BUILTIN = new Set(createRequire(import.meta.url)("node:module").builtinModules.flatMap((m) => [m, `node:${m}`]));

/** Is the file (a real path) one the pin lets the program load (the kit's moduleGraphPinAllows)? */
export function pinAllows(pin, file) {
  return Object.prototype.hasOwnProperty.call(pin.files, file) || Object.keys(pin.trees).some((r) => file === r || file.startsWith(`${r}/`));
}

/** Refuse every module outside `pin` from now on (throws when node cannot guard). */
export async function installGuard(pin) {
  const mod = await import("node:module");
  if (typeof mod.registerHooks !== "function") {
    throw new Error("this node has no module.registerHooks: the pinned program cannot be guarded");
  }
  const check = (url) => {
    if (url.startsWith("node:")) {
      return;
    }
    if (!url.startsWith("file:")) {
      throw Object.assign(new Error(`refused to load ${url}: not a pinned file`), { code: "ERR_ENCLAWED_UNPINNED_MODULE" });
    }
    let real;
    try {
      real = fs.realpathSync(fileURLToPath(url));
    } catch {
      real = fileURLToPath(url);
    }
    if (!pinAllows(pin, real)) {
      throw Object.assign(new Error(`refused to load ${real}: not in the program's pinned files`), { code: "ERR_ENCLAWED_UNPINNED_MODULE" });
    }
  };
  mod.registerHooks({
    resolve: (specifier, context, next) => {
      const r = next(specifier, context);
      if (!BUILTIN.has(specifier)) {
        check(r.url);
      }
      return r;
    },
    load: (url, context, next) => {
      check(url);
      return next(url, context);
    },
  });
}
