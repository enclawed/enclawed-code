import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// Session 7b2243a5: `python3 - <<'EOF' ... EOF` scripts were asked with
// containment-setup-failed and then not run. The host can contain (the
// framework's containmentSupport() is ok here, as on the user's WSL2 host);
// what fails is the kit's list of programs a contained command needs
// (enclawed-oss adapter/contained-launch.ts programsOf, over
// exec-provenance.ts segments): it does not know here-documents, so every
// line of the script's body is taken for a command, and its first word
// (`p='src/mesh.cpp'` -> "p") for a program that must exist:
// containment-program-missing. Fixed in enclawed 2.0.3 (the kit skips a
// here-document's body, scanning an unquoted one only for substitutions).
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, before, test } from "node:test";
import { containment, kit } from "../src/kit.mjs";

let tmp;
before(() => {
  tmp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "ecw-heredoc-")));
});
after(() => fs.rmSync(tmp, { recursive: true, force: true }));

// The framework's own answer for this machine: a host whose kernel refuses the name guard's
// seccomp listener (WSL 2 with mirrored networking) cannot contain, and says why.
const support = containment.containmentSupport();
const cannot = process.platform !== "linux" ? "Linux containment" : support.ok ? false : `this machine cannot contain: ${support.reason}`;

test("this host can contain a project script, or says why it cannot", { skip: cannot }, async () => {
  assert.deepEqual(await containment.containmentSupport(), { ok: true });
});

test("a python here-document script is contained (not refused for a 'missing program' named by its body)", { skip: cannot }, async () => {
  const proj = path.join(tmp, "proj");
  fs.mkdirSync(path.join(proj, "src"), { recursive: true });
  fs.writeFileSync(path.join(proj, "src", "mesh.cpp"), "int x;\n");
  const s = kit.scriptContainer({ stateDir: path.join(tmp, "state") });
  try {
    const command = "python3 - <<'EOF'\np='src/mesh.cpp'\ns=open(p).read()\nopen(p,'w').write(s+'//x\\n')\nEOF";
    const r = await s.contain({ kind: "project-script", label: "a python script", command, dialect: "posix", cwd: proj, projectDir: proj, tool: "python3" });
    assert.equal(r.ok, true, JSON.stringify(r));
  } finally {
    await s.close();
  }
});
