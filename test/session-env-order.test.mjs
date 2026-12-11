import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// Claude Code's session-env sourcing (shell-env.mjs SESSION_ENV_FILE, sessionEnvFilesInOrder) is
// verified per reviewed Claude Code version (test/fixtures/claude-session-env-<version>.json): the
// binary must hold exactly the recorded file-name pattern and event ranks. A reviewed version
// without a recorded verification, or a binary whose pattern or ranks differ, fails until the review
// re-reads how that version sources the files.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { SESSION_ENV_FILE } from "../src/shell-env.mjs";

const reviewed = JSON.parse(fs.readFileSync(new URL("../legal/reviewed-terms.json", import.meta.url), "utf8")).claudeCode.versions;
const VERSIONS = path.join(process.env.ECWCODE_REAL_HOME ?? os.homedir(), ".local", "share", "claude", "versions");

for (const v of reviewed) {
  const binary = path.join(VERSIONS, v);
  const fixture = new URL(`./fixtures/claude-session-env-${v}.json`, import.meta.url);
  test(`Claude Code ${v}: session-env files are sourced as recorded (pattern and event order)`, { skip: (!fs.existsSync(binary) && `Claude Code ${v} is not installed here`) || (!fs.existsSync(fixture) && v !== reviewed.at(-1) && `no verification recorded for ${v} (reviewed before the check)`) || false }, () => {
    assert.ok(fs.existsSync(fixture), `no verification of the session-env order for the reviewed Claude Code ${v}`);
    const want = JSON.parse(fs.readFileSync(fixture, "utf8"));
    assert.equal(want.pattern, String(SESSION_ENV_FILE), "the pattern Enclawed Code uses is the recorded one");
    const text = fs.readFileSync(binary).toString("latin1");
    assert.ok(text.includes(want.pattern), `Claude Code ${v} no longer has the recorded session-env file pattern`);
    assert.ok(text.includes(want.rank), `Claude Code ${v} no longer has the recorded session-env event order`);
  });
}
