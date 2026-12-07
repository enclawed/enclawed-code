import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// 0.666.6: Enclawed Code's program pin (program-pins.mjs) in a global npm install. Installing or
// updating any OTHER global package changed the shared node_modules directory's listing, which the
// pin recorded whole, so `ecwctl --help` asked. The pin now covers Enclawed Code's own package tree
// and the files it loads by content, and, above the package, only the names it may look up there.
// A record merely stale (content unchanged) is recorded again at launch; changed content is not.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { after, before, test } from "node:test";
import { kit } from "../src/kit.mjs";
import { readProgramPins, refreshStalePins, scopeToPackage, writeProgramPins } from "../src/program-pins.mjs";
import { sandbox } from "./helpers.mjs";

let sb;
before(() => {
  sb = sandbox();
});
after(() => sb.cleanup());

/** <prefix>/lib/node_modules/{enclawed-code, other-global}: enclawed-code with its own dependency and an optional one it never installed. */
function globalInstall() {
  const prefix = fs.mkdtempSync(path.join(sb.dir, "npm-global-"));
  const gnm = path.join(prefix, "lib", "node_modules");
  const pkg = path.join(gnm, "enclawed-code");
  for (const d of ["bin", "src", path.join("node_modules", "dep"), path.join("..", "other-global")]) {
    fs.mkdirSync(path.join(pkg, d), { recursive: true });
  }
  fs.writeFileSync(path.join(pkg, "package.json"), JSON.stringify({ name: "enclawed-code", type: "module", bin: { ecwctl: "bin/ecwctl.mjs" } }));
  fs.writeFileSync(path.join(pkg, "bin", "ecwctl.mjs"), 'import { x } from "../src/a.mjs";\nconsole.log(x);\n', { mode: 0o755 });
  fs.writeFileSync(path.join(pkg, "src", "a.mjs"), 'import d from "dep";\nexport const x = d;\nimport "optional-missing";\n');
  fs.writeFileSync(path.join(pkg, "node_modules", "dep", "package.json"), JSON.stringify({ name: "dep", main: "index.js" }));
  fs.writeFileSync(path.join(pkg, "node_modules", "dep", "index.js"), "module.exports = 1;\n");
  fs.writeFileSync(path.join(gnm, "other-global", "package.json"), JSON.stringify({ name: "other-global" }));
  return { gnm, pkg: fs.realpathSync(pkg), env: { ...sb.env, ENCLAWED_STATE_DIR: path.join(prefix, "state") } };
}
const write = (env, o) => writeProgramPins(env, { ...o, node: null, framework: null, forms: [] });
const mismatch = (env) => kit.moduleGraphPinMismatch(readProgramPins(env).pins[0]);

test("installing or updating another global package leaves ecwctl's pin matching; a package planted under a name it looks up does not", () => {
  const { gnm, pkg, env } = globalInstall();
  write(env, { root: pkg });
  const pin = readProgramPins(env).pins[0];
  assert.equal(pin.kind, "module-graph");
  // The premise: the kit's own pin lists the shared directory (an unresolved name is looked up there).
  const raw = kit.buildModuleGraphPin([path.join(pkg, "bin", "ecwctl.mjs")], { runtimeGuard: true, followLazy: true, files: [] });
  assert.ok(Object.hasOwn(raw.dirs, fs.realpathSync(gnm)), "the kit's pin records the global node_modules listing");
  assert.ok(!Object.hasOwn(pin.dirs, fs.realpathSync(gnm)), "the stored pin does not");
  assert.equal(mismatch(env), null);
  // Another global package installed, one removed, one updated.
  fs.mkdirSync(path.join(gnm, "brand-new-tool"));
  fs.writeFileSync(path.join(gnm, "brand-new-tool", "package.json"), "{}");
  fs.rmSync(path.join(gnm, "other-global"), { recursive: true });
  assert.equal(mismatch(env), null, "an unrelated global package changes nothing");
  // Enclawed Code's own tree and content still count.
  fs.writeFileSync(path.join(pkg, "src", "planted.mjs"), "x\n");
  assert.notEqual(mismatch(env), null, "a file planted in the package");
  fs.rmSync(path.join(pkg, "src", "planted.mjs"));
  assert.equal(mismatch(env), null);
  fs.writeFileSync(path.join(pkg, "node_modules", "dep", "index.js"), "module.exports = 2;\n");
  assert.notEqual(mismatch(env), null, "its dependency's content");
});

test("a package planted in the shared directory under a name the program looks up there is seen", () => {
  const { gnm, pkg, env } = globalInstall();
  write(env, { root: pkg });
  fs.mkdirSync(path.join(gnm, "optional-missing"));
  assert.match(String(mismatch(env)), /optional-missing appeared after the recorded install/);
});

test("at launch a merely stale record is recorded again (content unchanged); changed content is not", () => {
  const { pkg, env } = globalInstall();
  write(env, { root: pkg });
  assert.equal(refreshStalePins(env, { root: pkg, write }).action, "none");
  // Stale: a new directory in the package (its listing changed), no pinned content changed.
  fs.mkdirSync(path.join(pkg, "docs"));
  assert.notEqual(mismatch(env), null);
  const r = refreshStalePins(env, { root: pkg, write });
  assert.equal(r.action, "refreshed", r.why);
  assert.equal(mismatch(env), null);
  // Changed content: left for the person (ecwctl pin-install), never blessed at launch.
  fs.writeFileSync(path.join(pkg, "src", "a.mjs"), 'import d from "dep";\nexport const x = d + 1;\n');
  const c = refreshStalePins(env, { root: pkg, write });
  assert.equal(c.action, "content-changed");
  assert.notEqual(mismatch(env), null);
});

test("scopeToPackage records each node_modules directory by the names looked up there: a resolved package by its own listing, a missing one as absent", () => {
  const { pkg, env } = globalInstall();
  write(env, { root: pkg });
  const pin = readProgramPins(env).pins[0];
  const nm = path.join(pkg, "node_modules");
  assert.ok(!Object.hasOwn(pin.dirs, nm), "the package's node_modules listing is not recorded whole");
  assert.deepEqual(pin.dirs[path.join(nm, "dep")], ["index.js", "package.json"], "the resolved dependency's own listing");
  assert.ok(pin.absent.includes(path.join(nm, "optional-missing")));
  // A file planted in the resolved dependency is seen.
  fs.writeFileSync(path.join(nm, "dep", "evil.js"), "x\n");
  assert.notEqual(mismatch(env), null);
  // Something other than a directory under a looked-up name: the whole listing is kept (fail closed).
  const fake = { kind: "module-graph", files: {}, dirs: { [nm]: ["dep"] }, absent: [], links: {}, trees: {}, packageFiles: {} };
  fs.writeFileSync(path.join(nm, "optional-missing"), "not a package");
  assert.deepEqual(scopeToPackage({ ...fake, files: { [path.join(pkg, "src", "a.mjs")]: {} } }, pkg).dirs[nm], ["dep"]);
});

test("a fresh install: what npm writes after the install script (its hidden lockfile in the package's node_modules and in the global one) leaves the install's record matching, so the first launch renews nothing", () => {
  const { gnm, pkg, env } = globalInstall();
  write(env, { root: pkg }); // the postinstall (src/postinstall.mjs writeProgramPins)
  fs.writeFileSync(path.join(pkg, "node_modules", ".package-lock.json"), "{}\n");
  fs.writeFileSync(path.join(gnm, ".package-lock.json"), "{}\n");
  fs.mkdirSync(path.join(pkg, "node_modules", ".bin"), { recursive: true });
  assert.equal(mismatch(env), null);
  let said = 0;
  assert.equal(refreshStalePins(env, { root: pkg, write, onRefresh: () => said++ }).action, "none");
  assert.equal(said, 0, "no renewal, nothing said");
  // A package planted in the package's own node_modules under a name it looks up is still seen.
  fs.mkdirSync(path.join(pkg, "node_modules", "optional-missing"));
  assert.match(String(mismatch(env)), /optional-missing appeared/);
  // And a renewal, when needed, says so first.
  fs.rmSync(path.join(pkg, "node_modules", "optional-missing"), { recursive: true });
  fs.mkdirSync(path.join(pkg, "assets"));
  assert.equal(refreshStalePins(env, { root: pkg, write, onRefresh: () => said++ }).action, "refreshed");
  assert.equal(said, 1);
});

test("at launch, no record for THIS installation (none, or one for another installation, moved or removed) is recorded for the one running; a changed file of the same installation still is not", () => {
  const { pkg, env } = globalInstall();
  // None at all (an install whose postinstall did not run, or another version's record).
  const r0 = refreshStalePins(env, { root: pkg, write });
  assert.equal(r0.action, "refreshed", r0.why);
  assert.equal(readProgramPins(env).root, fs.realpathSync(pkg));
  assert.equal(mismatch(env), null);
  // A record for another installation (a test copy, since deleted): recorded for this one.
  const other = globalInstall();
  write(env, { root: other.pkg });
  fs.rmSync(other.pkg, { recursive: true, force: true });
  const r1 = refreshStalePins(env, { root: pkg, write });
  assert.equal(r1.action, "refreshed", r1.why);
  assert.match(String(r1.why), /the record was for/);
  assert.equal(readProgramPins(env).root, fs.realpathSync(pkg));
  // The same installation with a changed file: never blessed at launch.
  fs.writeFileSync(path.join(pkg, "src", "a.mjs"), 'import d from "dep";\nexport const x = d + 2;\n');
  assert.equal(refreshStalePins(env, { root: pkg, write }).action, "content-changed");
});
