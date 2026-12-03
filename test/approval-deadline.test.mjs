import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// An approval the person gives is never refused afterwards as expired (owner report 2026-12-01:
// "not approved at Enclawed Code's prompt (approved at Enclawed Code's prompt)"): the prompt closes
// before the engine's own approval window does, and saving "always" asks no second factor.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import { createApprover, promptText } from "../src/approval.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

test("a question whose engine window has already closed is not put to the person", async () => {
  const shown = [];
  const ap = createApprover({ write: (s) => shown.push(s), ttyPath: "/nonexistent" });
  const r = await ap.ask({ id: "t1", tool: "Bash", reason: "Enclawed: x", deadline: Date.now() + 5_000 });
  assert.equal(r.approved, false);
  assert.equal(r.reason, "no answer in time");
  assert.deepEqual(shown, [], "nothing is shown");
});

test("the time shown is the time left, never rounded up past the engine's window", () => {
  const t = promptText({ tool: "Bash", reason: "x", effect: { summary: "runs make" }, expected: "make kqz", timeoutMs: 290_000, color: false });
  assert.match(t, /No answer in 4 minutes = denied\./);
  assert.match(promptText({ tool: "Bash", reason: "x", effect: { summary: "runs make" }, expected: "make kqz", timeoutMs: 300_000, color: false }), /No answer in 5 minutes = denied\./);
});

test("the hook sends the engine request's expiry, and the control channel passes it to the prompt", () => {
  const hook = fs.readFileSync(path.join(ROOT, "src", "hook.mjs"), "utf8");
  assert.match(hook, /offered\.rule, offered\.noRule, askingParts, toolOffer, req\.expiresAt[,)]/);
  assert.match(hook, /Number\.isFinite\(deadline\) \? \{ deadline \} : \{\}/);
  assert.match(fs.readFileSync(path.join(ROOT, "src", "control.mjs"), "utf8"), /Number\.isFinite\(msg\.deadline\) \? \{ deadline: msg\.deadline \} : \{\}/);
});

test("the remember line names no authenticator, passkey or security key", () => {
  const t = promptText({ tool: "Bash", reason: "x", effect: { summary: "runs make" }, expected: "make kqz", timeoutMs: 300_000, color: false, remember: 'Bash with exactly these words: "make"' });
  assert.doesNotMatch(t, /authenticator|passkey|security key/i);
  assert.match(t, /To approve and remember it, type instead:/);
});
