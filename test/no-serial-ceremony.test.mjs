import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// No ecwctl device command asks the person to type the device's serial (owner decision): a typed
// serial proves nothing a process of this user could not type. The device is named in the output;
// what authorizes is the device's own check (its code, the operators' signatures). `audit accept`
// asks for ACCEPT, `recover-anchor` for TAKEOVER.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { test } from "node:test";
import { ROOT } from "./helpers.mjs";

test("no Enclawed Code source asks for the device's serial; the confirmations are words", () => {
  const src = fs.readdirSync(path.join(ROOT, "src")).filter((n) => n.endsWith(".mjs"));
  for (const n of src) {
    const t = fs.readFileSync(path.join(ROOT, "src", n), "utf8");
    assert.doesNotMatch(t, /Type the device's serial|serial-mismatch/, n);
  }
  assert.match(fs.readFileSync(path.join(ROOT, "src", "admin.mjs"), "utf8"), /Type ACCEPT to accept the log as found/);
  assert.match(fs.readFileSync(path.join(ROOT, "src", "auth-cli.mjs"), "utf8"), /Type TAKEOVER to proceed/);
});
