import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// Session 7b2243a5 (two forks working in parallel): a fork's Edit of
// src/simulation.cpp was recorded (gated write), then the record went back to
// the file's earlier digest and the next Edit and a grep of it were denied as
// "changed outside the agent". Cause, in the kit (enclawed-oss
// adapter/file-integrity.ts endAuditedAction): a checked shell call that ends
// takes its snapshot of the project BEFORE it takes the record's lock, and
// then credits that (older) snapshot to itself, overwriting a gated write
// another hook process recorded in between. This reproduces it exactly: the
// shell call's end is held at the lock while the Edit lands and is recorded.
// Fixed in the kit (enclawed-oss 4ae1c75ec): every path the walk saw differ
// from the record is read again under the lock. Run against the kit's source
// (bundled here), since the framework build in use may predate the fix.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, before, test } from "node:test";
import { pathToFileURL } from "node:url";
import { ROOT } from "./helpers.mjs";
import { ledgerFileFor, openFileIntegrity } from "../src/file-integrity.mjs";

const OSS = path.resolve(process.env.ENCLAWED_OSS_DIR || path.join(import.meta.dirname, "..", "..", "enclawed-oss"));
const SRC = path.join(OSS, "src", "enclawed", "adapter", "file-integrity.ts");
const ESBUILD = path.join(OSS, "node_modules", "esbuild", "lib", "main.js");
const skip = fs.existsSync(SRC) && fs.existsSync(ESBUILD) ? false : "enclawed-oss source not found (set ENCLAWED_OSS_DIR)";

let tmp;
let bundle;
let kit;
before(async () => {
  tmp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "ecw-fi-race-")));
  if (skip) {
    return;
  }
  const { build } = await import(pathToFileURL(ESBUILD).href);
  bundle = path.join(tmp, "kit-file-integrity.mjs");
  await build({ entryPoints: [SRC], bundle: true, platform: "node", format: "esm", outfile: bundle, logLevel: "silent" });
  kit = await import(pathToFileURL(bundle).href);
});
after(() => fs.rmSync(tmp, { recursive: true, force: true }));

test("a gated write recorded while a parallel shell call ends stays recorded (no false 'changed outside the agent')", { skip }, async () => {
  const dir = path.join(tmp, "proj");
  fs.mkdirSync(path.join(dir, "src"), { recursive: true });
  const file = path.join(dir, "src", "simulation.cpp");
  fs.writeFileSync(file, "v1\n");
  const env = { HOME: path.join(tmp, "home"), ENCLAWED_STATE_DIR: path.join(tmp, "state") };
  const ledger = await openFileIntegrity({ env, projectDir: dir, deps: { kit } });
  ledger.compareAtLaunch(ledger.snapshot(ledger.state().files));
  ledger.beginAuditedAction("toolu_shell", null); // a fork's contained `sed -n` (write scope: any)
  const lockDir = `${ledgerFileFor(env, dir)}.lock`;
  fs.mkdirSync(lockDir); // another hook holds the record for a moment
  // The shell call ends in its own process: it snapshots (v1), then waits for the lock.
  const code = `
    const { openFileIntegrity } = await import(${JSON.stringify(path.join(ROOT, "src", "file-integrity.mjs"))});
    const kit = await import(${JSON.stringify(pathToFileURL(bundle).href)});
    const l = await openFileIntegrity({ env: ${JSON.stringify(env)}, projectDir: ${JSON.stringify(dir)}, deps: { kit } });
    process.stdout.write("snap\\n");
    l.endAuditedAction("toolu_shell");
  `;
  const child = spawn(process.execPath, ["--input-type=module", "-e", code], { stdio: ["ignore", "pipe", "inherit"] });
  await new Promise((r) => child.stdout.once("data", r));
  await new Promise((r) => setTimeout(r, 300)); // its snapshot is taken; it is waiting on the lock
  // Meanwhile the other fork's Edit lands and its PostToolUse records it (simulated under the held lock).
  fs.writeFileSync(file, "v2\n");
  fs.rmdirSync(lockDir);
  ledger.noteGatedWrite(file, "edit");
  await new Promise((r) => child.on("exit", r));
  const st = ledger.check(["src/simulation.cpp"])[0];
  assert.equal(st.state, "clean", JSON.stringify(st));
});
