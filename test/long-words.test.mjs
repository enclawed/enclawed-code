import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// A shell word longer than any file name can be (`echo <5000 characters> > out.txt`) was refused
// with no recourse: "the record of the project's files could not be checked (ENAMETOOLONG ...)".
// A name too long to exist names no file: the line is decided as any other.
import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { hookSession, pre, runHook, sandbox } from "./helpers.mjs";

let sb;
before(() => {
  sb = sandbox();
});
after(() => sb.cleanup());

test("a word too long to be a file name does not stop the line", () => {
  const s = hookSession(sb);
  for (const command of [`echo ${"a".repeat(5000)} > out.txt`, `printf '%s\\n' ${"b".repeat(300)} | wc -c`, `grep -c ${"c".repeat(4096)} README.md`]) {
    const r = runHook(sb, pre(sb, "Bash", { command }), {}, { session: s }).out?.hookSpecificOutput ?? {};
    assert.notEqual(r.permissionDecision, "deny", `${command.slice(0, 40)}: ${r.permissionDecisionReason}`);
    assert.doesNotMatch(r.permissionDecisionReason ?? "", /could not be checked|ENAMETOOLONG/);
  }
});
