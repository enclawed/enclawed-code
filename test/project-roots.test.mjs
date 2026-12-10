import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// Several project folders in one session (`ecwcode --add-dir DIR`, project-roots.mjs). The owner's
// openmc session copied pages into ~/metereindustries_website: every write there asked
// ("outside-allowed-roots", no history). Each --add-dir folder that can be a project is one now;
// a call is decided for exactly one folder (the file a tool names, the folder a shell line runs
// in), never more than one folder allows.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { after, before, test } from "node:test";
import { containmentRoot, leadingCd, rootForCall, sessionProjectRoots } from "../src/project-roots.mjs";
import { containment } from "../src/kit.mjs";
import { updateSession } from "../src/session.mjs";
import { hookSession, pre, recordProject, runHook, sandbox } from "./helpers.mjs";

let sb;
let site;
before(() => {
  sb = sandbox();
  site = fs.realpathSync(fs.mkdirSync(path.join(sb.dir, "website"), { recursive: true }) ?? path.join(sb.dir, "website"));
  fs.writeFileSync(path.join(site, "index.html"), "<p>old</p>\n");
  const git = (...a) => spawnSync("git", ["-c", "user.name=t", "-c", "user.email=t@e.invalid", ...a], { cwd: site });
  git("init", "-q");
  git("add", "-A");
  git("commit", "-qm", "init");
});
after(() => sb.cleanup());

test("which --add-dir folders can be project folders", () => {
  const main = fs.realpathSync(sb.project);
  fs.mkdirSync(path.join(sb.home, ".enclawed"), { recursive: true });
  fs.mkdirSync(path.join(main, "sub"), { recursive: true });
  fs.mkdirSync(path.join(site, "inner"), { recursive: true });
  const other = fs.mkdtempSync(path.join(sb.dir, "other-"));
  fs.writeFileSync(path.join(sb.dir, "a-file"), "x");
  const { roots, refused } = sessionProjectRoots({
    projectDir: main,
    home: sb.home,
    protectedPaths: [path.join(sb.home, ".enclawed")],
    addDirs: [site, other, path.join(main, "sub"), "/", sb.home, path.dirname(sb.home), "/etc", "/usr/share", path.join(sb.dir, "missing"), path.join(sb.dir, "a-file"), path.dirname(main), path.join(site, "inner"), path.join(sb.home, ".enclawed")],
  });
  assert.deepEqual(roots, [main, site, fs.realpathSync(other)]);
  const why = Object.fromEntries(refused.map((r) => [r.dir, r.why]));
  assert.match(why["/"], /^the filesystem's root$/);
  assert.match(why[sb.home], /^your home folder/);
  assert.match(why[path.dirname(sb.home)], /^your home folder/);
  assert.match(why["/etc"], /^a system folder$/);
  assert.match(why["/usr/share"], /^a system folder$/);
  assert.match(why[path.join(site, "inner")], /^it overlaps .*already a project folder$/);
  assert.match(why[path.join(sb.dir, "missing")], /does not exist/);
  assert.match(why[path.join(sb.dir, "a-file")], /not a directory/);
  assert.match(why[path.dirname(main)], /holds the main project|home/);
  assert.match(why[path.join(sb.home, ".enclawed")], /^your home folder|^it overlaps Enclawed Code's own files/);
  // A folder that holds the main project (and not a home): refused.
  const outer = fs.mkdtempSync(path.join(sb.dir, "outer-"));
  fs.mkdirSync(path.join(outer, "proj"));
  const held = sessionProjectRoots({ projectDir: path.join(outer, "proj"), home: sb.home, addDirs: [outer] });
  assert.deepEqual(held.roots, [fs.realpathSync(path.join(outer, "proj"))]);
  assert.match(held.refused[0].why, /^a folder that holds the main project$/);
  // Enclawed Code's own files: refused.
  const own = fs.mkdtempSync(path.join(sb.dir, "own-"));
  const ownRefused = sessionProjectRoots({ projectDir: main, home: sb.home, addDirs: [own], protectedPaths: [path.join(own, "state")] });
  assert.match(ownRefused.refused[0].why, /^it overlaps Enclawed Code's own files/);
  assert.equal(why[path.join(main, "sub")], undefined, "inside the main project: already part of it, no warning");
});

test("the folder a call is decided for", () => {
  const main = fs.realpathSync(sb.project);
  const roots = [main, site];
  const at = (tool_input, cwd = main) => rootForCall(roots, { tool_input, cwd }, sb.home);
  assert.equal(at({ file_path: path.join(site, "index.html") }), site);
  assert.equal(at({ file_path: path.join(main, "a.cpp") }), main);
  assert.equal(at({ command: `cd ${site} && mkdir -p meteremc && cp a b` }), site);
  assert.equal(at({ command: `cd "${site}"; ls` }), site);
  assert.equal(at({ command: "ls" }, site), site);
  assert.equal(at({ command: "cd ../x && ls" }, path.join(site, "sub")), site);
  assert.equal(leadingCd(`cd ~/web && ls`, "/x", "/home/u"), "/home/u/web");
  // attack: what is not plainly one folder is the main project's (decided as before: outside it asks)
  assert.equal(at({ command: `cd $SITE && rm -rf .` }), main);
  assert.equal(at({ command: `cd \`pwd\`/x && ls` }), main);
  assert.equal(at({ file_path: "/etc/passwd" }), main);
  assert.equal(at({ command: `ls && cd ${site} && touch x` }), main, "only a leading cd chooses the folder");
  assert.equal(rootForCall([main], { tool_input: { file_path: path.join(site, "x") }, cwd: main }), main);
});

test("an edit in an added project folder keeps its history and runs; in a folder not added it asks", () => {
  const base = hookSession(sb);
  const edit = () => pre(sb, "Edit", { file_path: path.join(site, "index.html"), old_string: "old", new_string: "new" });
  const before = runHook(sb, edit(), {}, { session: base }).out?.hookSpecificOutput ?? {};
  assert.equal(before.permissionDecision, "ask", JSON.stringify(before));
  assert.match(before.permissionDecisionReason, /outside-allowed-roots/);
  const s = updateSession(base, { projectRoots: [base.session.projectDir, site] });
  const s2 = { ...s, command: s.command.replace(/--digest [0-9a-f]{64}/, `--digest ${s.digest}`) };
  recordProject({ ...sb, project: site });
  const o = runHook(sb, edit(), {}, { session: s2 }).out?.hookSpecificOutput ?? {};
  assert.equal(o.permissionDecision, "allow", JSON.stringify(o));
  assert.match(o.permissionDecisionReason, /reversible/);
});

test("a contained run holds the folder its call was decided for, only when it is a project folder", () => {
  const main = fs.realpathSync(sb.project);
  assert.equal(containmentRoot([main, site], site), site);
  assert.equal(containmentRoot([main, site], main), main);
  // attack: a request naming any other folder is contained to the main project
  assert.equal(containmentRoot([main, site], sb.home), main);
  assert.equal(containmentRoot([main, site], "/"), main);
  assert.equal(containmentRoot([main], site), main);
  assert.equal(containmentRoot([main, site], null), main);
});

// The line is run contained: checked only where this machine can contain (the framework's own answer).
const support = containment.containmentSupport();

test("where the launcher found this machine cannot contain, the same line is asked about instead of decided as contained and then denied", () => {
  const base = hookSession(sb, {}, { patch: { containment: { available: false, reason: "no seccomp listener here (test)" } } });
  const line = `cd ${site} && mkdir -p meteremc && cp index.html meteremc/index.html`;
  const s = updateSession(base, { projectRoots: [base.session.projectDir, site] });
  const s2 = { ...s, command: s.command.replace(/--digest [0-9a-f]{64}/, `--digest ${s.digest}`) };
  recordProject({ ...sb, project: site });
  const r = runHook(sb, pre(sb, "Bash", { command: line }), {}, { session: s2 }).out?.hookSpecificOutput ?? {};
  assert.equal(r.permissionDecision, "ask", JSON.stringify(r));
  assert.doesNotMatch(r.permissionDecisionReason ?? "", /runs only contained, and it could not be/);
});

test("a shell line in an added folder is decided for it (the owner's mkdir and cp)", { skip: !support.ok && `this machine cannot contain: ${support.reason}` }, () => {
  const base = hookSession(sb);
  const line = `cd ${site} && mkdir -p meteremc && cp index.html meteremc/index.html`;
  const without = runHook(sb, pre(sb, "Bash", { command: line }), {}, { session: base }).out?.hookSpecificOutput ?? {};
  const s = updateSession(base, { projectRoots: [base.session.projectDir, site] });
  const s2 = { ...s, command: s.command.replace(/--digest [0-9a-f]{64}/, `--digest ${s.digest}`) };
  recordProject({ ...sb, project: site });
  const withRoot = runHook(sb, pre(sb, "Bash", { command: line }), {}, { session: s2 }).out?.hookSpecificOutput ?? {};
  // In this test session nothing runs contained (no launcher); what matters is that the line is decided
  // for the website folder: its files are inside the project now, not outside it.
  assert.match(without.permissionDecisionReason ?? "", /outside/);
  assert.doesNotMatch(withRoot.permissionDecisionReason ?? "", /outside the project|outside-allowed-roots/);
  // Run contained, with the website folder as the project the containment holds read-write.
  assert.equal(withRoot.permissionDecision, "allow", JSON.stringify(withRoot));
  const spec = /ENCLAWED_CONTAIN_FILE=([^']+)'/.exec(withRoot.updatedInput?.command ?? "")?.[1];
  assert.ok(spec && fs.existsSync(spec), "the containment request");
  const req = JSON.parse(fs.readFileSync(spec, "utf8"));
  const binds = (req.ops ?? []).filter((x) => x.op === "bind");
  assert.ok(binds.some((x) => x.src === site && x.ro === false), "the website folder is read-write in the run");
  const main = base.session.projectDir;
  assert.ok(!binds.some((x) => x.src === main || String(x.src).startsWith(`${main}/`)), "the main project is not in the run's view");
});
