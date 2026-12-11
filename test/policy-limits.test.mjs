import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// Claude Code's policy-limits.json never changes how the Bash tool's shell runs
// (shell-env.mjs reads it not at all). The verification, per reviewed Claude
// Code version, is test/fixtures/claude-policy-limits-<version>.json: what the
// file's schema holds and that every part of it is read only by feature gates
// and notices. This test is the version gate's tripwire: for every reviewed
// version (legal/reviewed-terms.json claudeCode.versions) installed here, the
// top-level keys of the policy-limits schema in the binary must be exactly the
// verified ones; a new or renamed key fails until the review re-checks how the
// file is consumed and records it. A reviewed version without a fixture fails too.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";

const reviewed = JSON.parse(fs.readFileSync(new URL("../legal/reviewed-terms.json", import.meta.url), "utf8")).claudeCode.versions;
const VERSIONS = path.join(process.env.ECWCODE_REAL_HOME ?? os.homedir(), ".local", "share", "claude", "versions");

/** The top-level keys of the policy-limits schema object in a Claude Code binary (`{restrictions:..., compliance_taints:..., ...}`). */
export function policyLimitsKeys(binary) {
  const text = fs.readFileSync(binary).toString("latin1");
  let i = text.indexOf("{restrictions:");
  while (i !== -1 && !text.slice(i, i + 400).includes("compliance_taints:")) {
    i = text.indexOf("{restrictions:", i + 1);
  }
  if (i === -1) {
    return null;
  }
  const keys = [];
  let depth = 0;
  let q = null;
  for (let j = i; j < Math.min(text.length, i + 20000); j++) {
    const c = text[j];
    if (q) {
      if (c === "\\") {
        j++;
      } else if (c === q) {
        q = null;
      }
      continue;
    }
    if (c === '"' || c === "'" || c === "`") {
      q = c;
    } else if (c === "{" || c === "(" || c === "[") {
      depth++;
      const m = depth === 1 ? /^\{([A-Za-z_$][\w$]*):/.exec(text.slice(j, j + 80)) : null;
      if (m) {
        keys.push(m[1]);
      }
    } else if (c === "}" || c === ")" || c === "]") {
      depth--;
      if (depth === 0) {
        return keys;
      }
    } else if (c === "," && depth === 1) {
      const m = /^,([A-Za-z_$][\w$]*):/.exec(text.slice(j, j + 80));
      if (m) {
        keys.push(m[1]);
      }
    }
  }
  return null;
}

for (const v of reviewed) {
  const binary = path.join(VERSIONS, v);
  const fixture = new URL(`./fixtures/claude-policy-limits-${v}.json`, import.meta.url);
  test(`Claude Code ${v}: policy-limits.json's schema is the verified one (it reaches no setting, environment or shell)`, { skip: (!fs.existsSync(binary) && `Claude Code ${v} is not installed here`) || (!fs.existsSync(fixture) && v !== reviewed.at(-1) && `no verification recorded for ${v} (reviewed before the check)`) || false }, () => {
    assert.ok(fs.existsSync(fixture), `no verification of policy-limits.json for the reviewed Claude Code ${v}: read how it consumes the file and record it in test/fixtures/claude-policy-limits-${v}.json`);
    const want = JSON.parse(fs.readFileSync(fixture, "utf8"));
    assert.deepEqual(policyLimitsKeys(binary), want.keys, `Claude Code ${v}'s policy-limits schema changed: re-check how it consumes the file before reviewing ${v}`);
  });
}
