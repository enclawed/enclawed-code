import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// Enclawed Code's own read-only command forms (src/host-readonly.mjs, the
// gate's hostReadOnlyCommands): `ecwctl files; grep ...` runs without asking
// like any read-only line; `ecwctl files accept` (it writes the record) and
// any form not listed exactly still ask.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, before, test } from "node:test";
import { ECWCTL_READ_ONLY_ARGS, hostReadOnlyCommands } from "../src/host-readonly.mjs";
import { kit } from "../src/kit.mjs";
import { guardDecision, isReadOnlyForm } from "../src/module-guard.mjs";
import { FRAMEWORK_ENTRY } from "../src/framework.mjs";
import { ROOT, pre, runHookAsync as runHook, sandbox } from "./helpers.mjs";

// The gate option arrives with enclawed 2.0.3 (enclawed-oss 0d28e07f0); with an older framework the forms still ask.
const frameworkDir = path.dirname(FRAMEWORK_ENTRY);
const supported = fs.readdirSync(frameworkDir).some((f) => f.endsWith(".js") && fs.readFileSync(path.join(frameworkDir, f), "utf8").includes("hostReadOnlyCommands"));

let sb;
// ecwctl on PATH, as an install puts it: a directory outside the project and the temporary
// directories (the kit verifies the program word: a directory the agent can write never counts).
const binDir = path.join(ROOT, ".test-bin-host-readonly");
before(() => {
  sb = sandbox();
  fs.rmSync(binDir, { recursive: true, force: true });
  fs.mkdirSync(binDir, { mode: 0o755 });
  fs.symlinkSync(path.join(ROOT, "bin", "ecwctl.mjs"), path.join(binDir, "ecwctl"));
  sb.env.PATH = `${binDir}${path.delimiter}${sb.env.PATH}`;
  fs.mkdirSync(path.join(sb.project, "src"), { recursive: true });
  fs.writeFileSync(path.join(sb.project, "src", "a.c"), "int x;\n");
});
after(() => {
  sb.cleanup();
  fs.rmSync(binDir, { recursive: true, force: true });
});

const decide = async (command) => JSON.parse((await runHook(sb, pre(sb, "Bash", { command }))).stdout).hookSpecificOutput;

test("the listed forms: exact vectors, with ecwctl by name and as found on PATH; never doctor, never plain audit verify, never a writing form", () => {
  const all = hostReadOnlyCommands({ PATH: binDir }).filter(Array.isArray);
  assert.ok(all.some((a) => a.join(" ") === "ecwctl files"));
  assert.ok(all.some((a) => a.join(" ") === `${path.join(binDir, "ecwctl")} policy show`));
  const forms = ECWCTL_READ_ONLY_ARGS.map((a) => a.join(" "));
  for (const no of ["doctor", "audit verify", "files accept", "files restore", "policy edit", "policy remove-rule"]) {
    assert.ok(!forms.includes(no), no);
  }
});

// A checkout under a temporary directory (a release clone in /var/tmp) puts binDir where the agent
// can write: there ecwctl found on PATH must not count as Enclawed Code's own program, and the
// read-only forms ask for that reason. That is the product's answer, so the test checks it instead.
const TEMPS = ["/tmp", "/var/tmp", "/dev/shm", os.tmpdir()].map((d) => { try { return fs.realpathSync(d); } catch { return d; } });
const binInTemp = TEMPS.some((t) => { const r = path.relative(t, fs.realpathSync(ROOT)); return r === "" || (!r.startsWith("..") && !path.isAbsolute(r)); });

test("in a checkout under a temporary directory, ecwctl found on PATH there is a program the agent can write: the read-only forms ask and say why", { skip: (!supported && "the framework in use predates hostReadOnlyCommands (enclawed 2.0.3)") || (!binInTemp && "this checkout is outside the temporary directories") }, async () => {
  const d = await decide("ecwctl files; grep -n x src/a.c");
  assert.equal(d.permissionDecision, "ask", JSON.stringify(d));
  assert.match(d.permissionDecisionReason, /a directory the agent can write/);
});

test("the agent's `ecwctl files; grep ...` line runs without asking; `ecwctl files accept` and an unlisted form still ask", { skip: (!supported && "the framework in use predates hostReadOnlyCommands (enclawed 2.0.3)") || (binInTemp && "this checkout is under a temporary directory, which the agent can write (the test above covers it)") }, async () => {
  const ok = await decide("ecwctl files; grep -n x src/a.c");
  assert.equal(ok.permissionDecision, "allow", JSON.stringify(ok));
  assert.equal((await decide("ecwctl policy show")).permissionDecision, "allow");
  assert.equal((await decide("ecwctl audit verify --no-device")).permissionDecision, "allow");
  // A form spec (enclawed 2.0.9): history list with a path inside the project, a limit and --json.
  assert.equal((await decide("ecwctl history list --path src/a.c --limit 5 --json")).permissionDecision, "allow");
  // Help (2026-11-29: the agent's `ecwctl help policy | grep ...` asked).
  for (const c of ["ecwctl --help 2>&1 | head -40", "ecwctl help policy 2>&1 | grep -i tool", "ecwctl help gpu", "ecwctl -h", "ecwctl version"]) {
    assert.equal((await decide(c)).permissionDecision, "allow", c);
  }
  for (const c of ["ecwctl policy --help", "ecwctl help files accept", "ecwctl help x"]) {
    assert.notEqual((await decide(c)).permissionDecision, "allow", c);
  }
  for (const c of ["ecwctl files accept src/a.c", "ecwctl doctor", "ecwctl audit verify", "ecwctl files --all", "ecwctl history list --path /etc/passwd", "ecwctl history list --limit 0"]) {
    assert.notEqual((await decide(c)).permissionDecision, "allow", c);
  }
});

test("form specs (enclawed 2.0.9): `ecwctl history list` with --path inside the project, --limit and --json is read-only, as the kit matches it; the runtime guard covers the same forms", { skip: typeof kit.matchesHostForms !== "function" && "the framework in use predates form specs (enclawed 2.0.9)" }, () => {
  // The version-1 read-only specs alone (the version-2 own-program entry matches every form by design: own-commands.test.mjs).
  const forms = hostReadOnlyCommands({ PATH: binDir }).filter((f) => Array.isArray(f) || f.v === 1);
  const specs = forms.filter((f) => !Array.isArray(f));
  assert.ok(specs.length > 0 && specs.every((f) => f.v === 1));
  const ctx = { cwd: sb.project, projectDir: sb.project };
  const yes = ["history list --path src/a.c --limit 5 --json", "history list --limit=3", "history list --json --path src", "history list"];
  const no = ["history list --path /etc/passwd", "history list --path ../x", "history list --limit 0", "history list --limit 5 --limit 6", "history list --all", "history list --path", "history restore x", "history list extra"];
  for (const w of ["ecwctl", path.join(binDir, "ecwctl")]) {
    for (const c of yes) {
      const argv = [w, ...c.split(" ")];
      assert.ok(kit.matchesHostForms(forms, argv, ctx), c);
      assert.ok(isReadOnlyForm(argv.slice(1)), `guard: ${c}`);
    }
    for (const c of no) {
      assert.ok(!kit.matchesHostForms(forms, [w, ...c.split(" ")], ctx), c);
    }
  }
  // Since 1.0.26 the agent runs every ecwctl form on the host (own commands), so in a session every
  // form is guarded, these too; only pin-install, which records the pins again, is not.
  for (const c of ["history list --all", "history list extra", "history list --limit 5 --limit 6", "history list --path", "doctor"]) {
    assert.equal(isReadOnlyForm(c.split(" ")), true, c);
  }
  assert.equal(isReadOnlyForm(["pin-install"]), false);
  // In a session, a form ecwctl runs as the agent's read-only command is guarded (fail closed without a pin).
  assert.equal(guardDecision(["history", "list", "--limit", "5"], { ...sb.env, ECWCODE_SESSION: "1" }).mode, "refuse");
});
