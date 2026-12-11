import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// Where the launcher found this machine cannot contain (WSL 2 with networkingMode=mirrored: no seccomp
// listener), two kinds of line are decided differently, on purpose, and both are pinned here side by side:
//   - an ordinary line that would have run contained is asked about (1.0.19, 24a1fcc): approving it runs it;
//   - a project script or install may run only contained, never bare even approved (the engine's code-pins
//     attack test), so it is refused at once, saying why, and nobody is asked for an approval that could
//     never take effect (enclawed engine refuseUncontainedAsk; the owner's npm test, 2026-12-09).
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { after, before, test } from "node:test";
import { hookSession, pre, runHook, sandbox } from "./helpers.mjs";

let sb;
before(() => {
  sb = sandbox();
  fs.writeFileSync(path.join(sb.project, "package.json"), '{ "name": "x", "scripts": { "test": "node --test" } }\n');
});
after(() => sb.cleanup());

const decide = (command) => {
  const s = hookSession(sb, {}, { patch: { containment: { available: false, reason: "no seccomp listener here (test)" } } });
  return runHook(sb, pre(sb, "Bash", { command }), {}, { session: s }).out?.hookSpecificOutput ?? {};
};

test("no containment on this machine: an ordinary line is asked about; a project script is refused at once, saying why", () => {
  const ordinary = decide("mkdir -p notes && cp package.json notes/package.json && sed -i s/x/y/ notes/package.json");
  assert.notEqual(ordinary.permissionDecision, "deny", JSON.stringify(ordinary));
  assert.doesNotMatch(ordinary.permissionDecisionReason ?? "", /no sandbox for it/);
  const script = decide("npm test");
  assert.equal(script.permissionDecision, "deny", JSON.stringify(script));
  // The launcher's reason for the missing sandbox is said (the engine names no cause of its own).
  assert.match(script.permissionDecisionReason ?? "", /no sandbox for it \(no seccomp listener here \(test\)\), so it was not run and nobody was asked/);
  assert.doesNotMatch(script.permissionDecisionReason ?? "", /not approved|runs only contained, and it could not be/);
});
