import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// 0.666.6: an enforced tool allowlist and Claude Code's built-in tools that only read or keep the
// session's books (tools.mjs READ_ONLY_BUILTINS). `ecwctl policy init` includes them by default; a
// denial for a missing one names the command that adds it; `ecwctl doctor` lists the missing ones.
// The person's allowlist is never widened automatically.
import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { allowlistFix } from "../src/hook.mjs";
import { buildInitDoc, defaultAllowedTools } from "../src/policy-cli.mjs";
import { READ_ONLY_BUILTINS, missingReadOnlyBuiltins, toolKind } from "../src/tools.mjs";
import { pre, runCtl, runHook, sandbox } from "./helpers.mjs";

let sb;
before(() => {
  sb = sandbox();
});
after(() => sb.cleanup());

test("the reviewed read-only and bookkeeping built-ins, and policy init's default allowlist holds every one", () => {
  for (const t of ["ToolSearch", "TaskOutput", "BashOutput", "TaskStop", "KillShell", "TodoWrite", "TaskCreate", "TaskGet", "TaskList", "TaskUpdate", "AskUserQuestion", "EnterPlanMode", "ExitPlanMode", "LSP", "LS", "Glob", "Grep", "Read", "NotebookRead", "Monitor"]) {
    assert.ok(READ_ONLY_BUILTINS.includes(t), t);
  }
  // Monitor runs a command: decided as any shell line (admitting the tool admits nothing unchecked).
  assert.equal(toolKind("Monitor"), "shell");
  assert.equal(toolKind("TaskStop"), "session");
  const doc = buildInitDoc({ enforce: true });
  assert.deepEqual(missingReadOnlyBuiltins(doc.enclawed.policy.allowedTools), []);
  assert.ok(doc.enclawed.policy.allowedTools.includes("toolsearch"));
  assert.deepEqual(defaultAllowedTools(), doc.enclawed.policy.allowedTools);
  // A list the person gives is theirs, as given.
  assert.deepEqual(buildInitDoc({ enforce: true, tools: ["read", "bash"] }).enclawed.policy.allowedTools, ["read", "bash"]);
  assert.equal(buildInitDoc({}).enclawed.policy.allowedTools, undefined, "no allowlist when none is enforced");
});

test("an enforced allowlist without toolsearch, where no person can be asked (bypass mode, no Enclawed Code prompt): ToolSearch is denied, and the denial names `ecwctl policy add-tool toolsearch`; an unlisted writing tool gets no such hint; doctor lists what is missing", () => {
  sb.writePolicy({ enforceAllowlists: true, allowedTools: ["read", "grep", "glob", "bash"] });
  // (Where a person can be asked, the engine offers the tool instead: test/tool-offer.test.mjs.)
  const noPerson = { permission_mode: "bypassPermissions" };
  const o = runHook(sb, pre(sb, "ToolSearch", { query: "select:Monitor", max_results: 1 }, noPerson)).out?.hookSpecificOutput ?? {};
  assert.equal(o.permissionDecision, "deny", JSON.stringify(o));
  assert.match(o.permissionDecisionReason, /ecwctl policy add-tool toolsearch/);
  const w = runHook(sb, pre(sb, "Write", { file_path: "x.txt", content: "x" }, noPerson)).out?.hookSpecificOutput ?? {};
  assert.equal(w.permissionDecision, "deny");
  assert.doesNotMatch(w.permissionDecisionReason, /policy add-tool/);
  assert.equal(allowlistFix({ codes: ["tool-not-allowlisted"] }, { tool_name: "Write" }), null);
  // With it on the list, it is allowed (the person added it; nothing added it for them).
  sb.writePolicy({ enforceAllowlists: true, allowedTools: ["read", "grep", "glob", "bash", "toolsearch"] });
  assert.equal(runHook(sb, pre(sb, "ToolSearch", { query: "select:Monitor", max_results: 1 }, noPerson)).out?.hookSpecificOutput?.permissionDecision, "allow");
  sb.writePolicy({ enforceAllowlists: true, allowedTools: ["read", "bash"] });
  const d = runCtl(sb, ["doctor"]);
  const text = `${d.stdout}${d.stderr}`;
  assert.match(text, /the tool allowlist lacks Claude Code's read-only and bookkeeping tools [^\n]*toolsearch[^\n]*; add them with: ecwctl policy add-tool [^\n]*toolsearch/, text);
  assert.doesNotMatch(text.match(/policy add-tool ([^\n]*)/)[1], /\bread\b|\bbash\b/, "only what is missing");
});
