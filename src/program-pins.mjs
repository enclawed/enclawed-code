// Enclawed Code's own installed programs pinned by content (the kit's
// EngineOptions.hostProgramPins): the module graph of ecwctl (what it can
// load, guarded at run time by module-guard.mjs) and the node binary it runs
// with, else the whole installed tree, made at a decided install or update (npm's
// global install runs `ecwctl pin-install`; the person can run it after an
// update), kept in Enclawed Code's own state (0600). Built at launch only when
// the record is merely stale and every recorded file's content still matches
// (refreshStalePins: building takes seconds). Above the package, only the names
// it may look up are pinned (scopeToPackage), so other global packages do not
// make it stale. The hook passes it only for a shell line
// that names one of the package's programs (its verification walks the whole
// tree); missing or unreadable: nothing is passed (the programs are then
// decided as any program the person can write).

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import { builtinModules } from "node:module";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { FRAMEWORK_ENTRY } from "./framework.mjs";
import { ECWCTL_READ_ONLY_ARGS } from "./host-readonly.mjs";
import { kit } from "./kit.mjs";
import { APP_ROOT, appStateDir } from "./paths.mjs";

const VERSION = 2;
// How many read-only forms a recording runs at once (an internal constant).
const RECORD_PARALLEL = 6;

/** Where the manifest is kept (module-guard.mjs pinsFileOf reads the same path). */
export function programPinsFile(env = process.env) {
  return path.join(appStateDir(env), "program-pins.json");
}

/**
 * The files the read-only forms load when they run (lazily loaded modules a
 * static graph does not follow): each form run once under a recording load
 * hook, at the decided install, with this environment (they only read).
 */
export function recordLoads(root, env = process.env, { forms = null } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "enclawed-code-loads-"));
  const log = path.join(dir, "loads.txt");
  const recorder = path.join(dir, "recorder.mjs");
  fs.writeFileSync(
    recorder,
    `import fs from "node:fs";\nimport { registerHooks } from "node:module";\nregisterHooks({ load(url, c, next) { if (url.startsWith("file:")) fs.appendFileSync(${JSON.stringify(log)}, url + "\\n"); return next(url, c); } });\n`,
  );
  const ecwctl = path.join(root, "bin", "ecwctl.mjs");
  try {
    // The forms run side by side, a few at a time (each appends its loads, a line per module), so a
    // recording takes a few seconds rather than one node start per form in turn.
    const list = forms ?? ECWCTL_READ_ONLY_ARGS;
    const q = (a) => `'${String(a).replaceAll("'", `'\\''`)}'`;
    const one = (form) => [process.execPath, "--import", pathToFileURL(recorder).href, ecwctl, ...form].map(q).join(" ");
    const batches = [];
    for (let i = 0; i < list.length; i += RECORD_PARALLEL) {
      batches.push(`${list.slice(i, i + RECORD_PARALLEL).map((f) => `${one(f)} >/dev/null 2>&1 </dev/null &`).join(" ")} wait`);
    }
    if (batches.length) {
      spawnSync("/bin/sh", ["-c", batches.join("; ")], { env: { ...env, CLAUDECODE: "" }, cwd: root, stdio: "ignore", timeout: 180_000 });
    }
    const text = fs.existsSync(log) ? fs.readFileSync(log, "utf8") : "";
    return [...new Set(text.split("\n").filter(Boolean).map((u) => { try { return fs.realpathSync(fileURLToPath(u)); } catch { return null; } }).filter(Boolean))].sort();
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

/** The node binary as the kit pins it (null when it is a system program). */
function nodePinOf(node) {
  if (!node) {
    return null;
  }
  const empty = fs.mkdtempSync(path.join(os.tmpdir(), "enclawed-code-node-pin-"));
  try {
    return kit.buildHostProgramPin(empty, fs.realpathSync(node)).node ?? null;
  } finally {
    fs.rmSync(empty, { recursive: true, force: true });
  }
}

/**
 * Build and store the pins of the package at `root` (default: this installation):
 * the module graph of `bin/ecwctl.mjs` (with the runtime guard, what the read-only
 * forms load when they run, the framework the program loads by a computed path),
 * else the whole installed tree (the fallback, slower to check).
 */
export function writeProgramPins(env = process.env, { root = APP_ROOT, node = process.execPath, framework = FRAMEWORK_ENTRY, forms = null } = {}) {
  const real = fs.realpathSync(root);
  const pkg = JSON.parse(fs.readFileSync(path.join(real, "package.json"), "utf8"));
  const bins = Object.keys(typeof pkg.bin === "object" && pkg.bin ? pkg.bin : {}).filter((b) => /^[A-Za-z0-9._-]+$/.test(b));
  const nodePin = nodePinOf(node);
  let pin = null;
  let kind = "module-graph";
  try {
    const fwFile = path.join(real, "src", "framework.mjs");
    const dev = path.join(real, ".enclawed-dev");
    const computed = fs.existsSync(fwFile) && framework ? { [fwFile]: { loads: [fs.realpathSync(framework)], absent: fs.existsSync(dev) ? [] : [dev] } } : {};
    pin = kit.buildModuleGraphPin([fs.realpathSync(path.join(real, "bin", "ecwctl.mjs"))], {
      runtimeGuard: true,
      followLazy: false,
      computed,
      files: recordLoads(real, env, { forms }),
      node: nodePin,
    });
  } catch (err) {
    // The fallback: the whole installed tree.
    kind = `whole-tree (module graph: ${String(err?.message ?? err).slice(0, 200)})`;
    pin = kit.buildHostProgramPin(real, node ? fs.realpathSync(node) : null);
  }
  if (pin?.kind === "module-graph") {
    pin = scopeToPackage(pin, real);
  }
  const file = programPinsFile(env);
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const tmp = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify({ v: VERSION, made: new Date().toISOString(), bins, root: real, pins: [pin] }), { mode: 0o600 });
  fs.renameSync(tmp, file);
  return { file, kind, entries: pin.files ? Object.keys(pin.files).length : Object.keys(pin.entries).length, bins };
}

// A bare specifier in a pinned file (import ... from "x", import "x", import("x"), require("x"),
// export ... from "x"): over-inclusive (comments and strings count too: more names, never fewer).
const SPECIFIER = /(?:\bfrom\s*|\bimport\s*\(?\s*|\brequire\s*\(\s*)["']([^"'\s]+)["']/g;
const BUILTINS = new Set(builtinModules);

/** The package names the pinned code may look up by a bare specifier (scoped: "@s/n"). */
function bareNamesOf(files) {
  const names = new Set();
  for (const f of files) {
    let text;
    try {
      text = fs.readFileSync(f, "utf8");
    } catch {
      continue;
    }
    for (const m of text.matchAll(SPECIFIER)) {
      const spec = m[1];
      if (spec.startsWith(".") || spec.startsWith("/") || spec.startsWith("node:") || spec.startsWith("#") || /^[a-z]+:/i.test(spec)) {
        continue;
      }
      const parts = spec.split("/");
      const name = spec.startsWith("@") ? parts.slice(0, 2).join("/") : parts[0];
      if (name && !BUILTINS.has(name) && /^(?:@[A-Za-z0-9._-]+\/)?[A-Za-z0-9._-]+$/.test(name)) {
        names.add(name);
      }
    }
  }
  return [...names].sort();
}

const inside = (p, root) => p === root || p.startsWith(root.endsWith(path.sep) ? root : `${root}${path.sep}`);

/**
 * The kit's module-graph pin records the whole listing of every node_modules directory a bare
 * specifier was looked up in: the ones above the package (a global install: the shared
 * ~/.npm-global/lib/node_modules), where any other global package made the pin stale, and the
 * package's own, where npm writes its hidden lockfile after the install script ran (so the first
 * launch after every install re-recorded). Node's resolution looks in a node_modules directory
 * only at the looked-up name (NAME, or @SCOPE/NAME), so each one is recorded instead by those
 * names: absent ones as absent, present ones by their own listing (a package resolved there also
 * has its files pinned by content). The names are every bare specifier of the pinned code (the
 * over-inclusive SPECIFIER set) and every package a pinned file lies in. A looked-up name that is
 * something other than a directory keeps the whole listing (fail closed). Every other directory
 * keeps its listing as the kit made it.
 */
export function scopeToPackage(pin, root) {
  const pinned = [...Object.keys(pin.files ?? {}), ...Object.keys(pin.packageFiles ?? {}), ...Object.keys(pin.links ?? {}), ...Object.keys(pin.trees ?? {})];
  const isNm = (d) => path.basename(d) === "node_modules";
  const isScopeDir = (d) => path.basename(d).startsWith("@") && isNm(path.dirname(d));
  // Every node_modules directory, the package's own too (npm writes its hidden lockfile
  // node_modules/.package-lock.json there after the install script ran, which changed the listing).
  const nms = Object.keys(pin.dirs ?? {}).filter(isNm);
  if (!nms.length) {
    return pin;
  }
  // The names a lookup may ask a node_modules directory for: the pinned code's bare specifiers, and
  // every package a pinned file lies in (what the kit resolved there, whatever spelled it).
  const names = new Set(bareNamesOf(Object.keys(pin.files ?? {})));
  for (const f of pinned) {
    const m = /[\\/]node_modules[\\/]((?:@[^\\/]+[\\/])?[^\\/]+)/.exec(f.slice(f.lastIndexOf("node_modules") - 1));
    if (m) {
      names.add(m[1].split(path.sep).join("/"));
    }
  }
  const dirs = { ...pin.dirs };
  const absent = new Set(pin.absent ?? []);
  for (const nm of nms) {
    const entries = {};
    for (const name of names) {
      const at = path.join(nm, ...name.split("/"));
      let st = null;
      try {
        st = fs.lstatSync(at);
      } catch {
        st = null;
      }
      if (st === null) {
        entries[at] = null;
      } else if (st.isDirectory()) {
        // Present: its own listing, as strict as before (a package resolved there has its files pinned too).
        entries[at] = fs.readdirSync(at).sort();
      } else {
        entries[at] = false;
      }
    }
    if (Object.values(entries).includes(false)) {
      // Something else of a looked-up name (a file, a link): this directory keeps its whole listing (fail closed).
      continue;
    }
    for (const [at, listing] of Object.entries(entries)) {
      if (listing === null) {
        absent.add(at);
      } else if (!Object.hasOwn(dirs, at)) {
        dirs[at] = listing;
      }
    }
    delete dirs[nm];
    // Its scope directories are covered by the scoped names' own entries (absent, or listed).
    for (const sd of Object.keys(dirs).filter((d) => isScopeDir(d) && path.dirname(d) === nm)) {
      delete dirs[sd];
    }
  }
  return { ...pin, dirs, absent: [...absent].sort() };
}

/**
 * At launch (the launcher, outside the agent): the stored pins no longer match, but only because
 * the record is stale (directory listings, file identities), not because a pinned file's content
 * changed: record them again, so ecwctl's read-only forms do not ask until `ecwctl pin-install`.
 * Content that changed is left as it is (the read-only forms then ask, as for any program).
 * Returns { action: "none" | "refreshed" | "content-changed" | "no-pins", why }.
 */
export function refreshStalePins(env = process.env, { write = writeProgramPins, onRefresh = null, root = APP_ROOT } = {}) {
  const p = readProgramPins(env);
  // No record for THIS installation (none, another version's, or another installation's: a
  // copy moved or removed, an install whose postinstall did not run): record the installation
  // this launcher runs from. The launcher is that code, so this trusts nothing it does not run.
  let here = root;
  try {
    here = fs.realpathSync(root);
  } catch {
    /* as given */
  }
  if (!p || p.root !== here) {
    try {
      onRefresh?.();
      write(env, { root: here });
      return { action: "refreshed", why: p ? `the record was for ${p.root}` : "there was no record for this version" };
    } catch (err) {
      return { action: "no-pins", why: `could not record (${String(err?.message ?? err).slice(0, 200)})` };
    }
  }
  const pin = p?.pins?.[0];
  if (!pin || pin.kind !== "module-graph" || typeof kit.moduleGraphPinMismatch !== "function") {
    return { action: "no-pins", why: null };
  }
  const why = kit.moduleGraphPinMismatch(pin);
  if (why === null) {
    return { action: "none", why: null };
  }
  for (const [f, e] of [...Object.entries(pin.files ?? {}), ...Object.entries(pin.packageFiles ?? {})]) {
    let st;
    try {
      st = fs.lstatSync(f);
    } catch {
      return { action: "content-changed", why: `${f} is gone` };
    }
    if (!st.isFile() || (st.mode & 0o7777) !== e.mode || sha256Of(f) !== e.sha256) {
      return { action: "content-changed", why: `${f} changed` };
    }
  }
  try {
    onRefresh?.();
    write(env, { root: p.root });
  } catch (err) {
    return { action: "content-changed", why: `could not record again (${String(err?.message ?? err).slice(0, 200)})` };
  }
  return { action: "refreshed", why };
}

function sha256Of(f) {
  return createHash("sha256").update(fs.readFileSync(f)).digest("hex");
}

/** The stored pins ({ bins, root, pins }), or null (missing, unreadable, not this user's, readable by others, malformed). */
export function readProgramPins(env = process.env) {
  const file = programPinsFile(env);
  try {
    const st = fs.lstatSync(file);
    if (!st.isFile() || (process.getuid && st.uid !== process.getuid()) || (st.mode & 0o077) !== 0) {
      return null;
    }
    const doc = JSON.parse(fs.readFileSync(file, "utf8"));
    if (doc?.v !== VERSION || !Array.isArray(doc.bins) || typeof doc.root !== "string" || !Array.isArray(doc.pins) || !doc.pins.length || doc.pins.some((p) => !p || typeof p !== "object")) {
      return null;
    }
    return { bins: doc.bins.filter((b) => typeof b === "string"), root: doc.root, pins: doc.pins };
  } catch {
    return null;
  }
}

/** The pins for one call: only for a shell line that names one of the pinned package's programs or its tree. */
export function programPinsFor(env, input) {
  const cmd = typeof input?.tool_input?.command === "string" ? input.tool_input.command : null;
  if (!cmd) {
    return null;
  }
  // A cheap look first (no read of the manifest) at the names a pinned program can be run by.
  const words = new Set(cmd.split(/[\s;&|()<>'"`]+/).map((w) => path.basename(w)));
  if (![...words].some((w) => /^(?:ecwctl|ecwcode|ecwcode-hook|ecwcode-mcp-proxy|ecwcode-wrap|ecw\w*)(?:\.mjs)?$/.test(w)) && !cmd.includes("enclawed-code")) {
    return null;
  }
  const p = readProgramPins(env);
  if (!p) {
    return null;
  }
  const named = [...words].some((w) => p.bins.includes(w.replace(/\.mjs$/, ""))) || cmd.includes(p.root);
  return named ? p.pins : null;
}
