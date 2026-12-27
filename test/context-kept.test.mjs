import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// The whole conversation before Claude Code compacts it, and as the session ends, kept in
// the history store (owner, 2026-12-10: "enclawed must be able to store the full llm context
// before compaction occurs. this way history can be preserved with full accuracy").
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { after, before, test } from "node:test";
import { loadFramework } from "../src/framework.mjs";
import { hookSession, runCtl, runHook, sandbox } from "./helpers.mjs";

let sb;
before(() => {
  sb = sandbox();
});
after(() => sb.cleanup());

const event = (name, transcript, extra = {}) => ({
  session_id: "sess-1",
  transcript_path: transcript,
  cwd: sb.project,
  hook_event_name: name,
  ...extra,
});

const auditRecords = () =>
  fs
    .readFileSync(path.join(sb.home, ".enclawed", "claude-code", "audit.jsonl"), "utf8")
    .split("\n")
    .filter(Boolean)
    .map((l) => JSON.parse(l));

test("before a compaction and at the session's end, the transcript is kept whole: on record, listed, byte for byte in the store", async () => {
  const s = hookSession(sb);
  const dir = path.join(sb.home, ".claude", "projects", "-p");
  fs.mkdirSync(dir, { recursive: true });
  const transcript = path.join(dir, "sess-1.jsonl");
  const lines = Array.from({ length: 2000 }, (_, i) => JSON.stringify({ type: "user", i, text: `message ${i} `.repeat(20) }));
  fs.writeFileSync(transcript, `${lines.join("\n")}\n`);
  const want = createHash("sha256").update(fs.readFileSync(transcript)).digest("hex");

  const r = runHook(sb, event("PreCompact", transcript, { trigger: "auto", custom_instructions: "" }), {}, { session: s });
  assert.equal(r.status, 0, r.stderr);
  const kept = auditRecords().filter((x) => x.type === "claude-code.context.kept").at(-1);
  assert.ok(kept, "a context record");
  assert.equal(kept.payload.kept, true, JSON.stringify(kept.payload));
  assert.equal(kept.payload.sha256, want);
  assert.equal(kept.payload.trigger, "auto");

  // Kept encrypted, under a keyed name (enclawed history-seal): no file of the history holds the
  // conversation in the clear, and it reassembles, checked, to exactly the transcript.
  const historyDir = path.join(sb.home, ".enclawed", "history");
  const objects = fs.readdirSync(path.join(historyDir, "objects"));
  assert.ok(objects.length > 0, "stored");
  for (const o of objects) {
    const raw = fs.readFileSync(path.join(historyDir, "objects", o));
    assert.equal(raw.subarray(0, 4).toString(), "ECWH");
    assert.equal(raw.includes(Buffer.from("message 1 ")), false);
    assert.equal(fs.statSync(path.join(historyDir, "objects", o)).mode & 0o077, 0, "private to the person");
  }
  const { fw } = await loadFramework();
  const saved = process.env.ENCLAWED_STATE_DIR;
  process.env.ENCLAWED_STATE_DIR = path.join(sb.home, ".enclawed");
  try {
    const store = new fw.HistoryStore({ dir: historyDir, limits: fw.defaultEnclavedPolicy().history });
    const whole = await store.context(fs.realpathSync(transcript), want);
    assert.equal(createHash("sha256").update(whole).digest("hex"), want);
  } finally {
    if (saved === undefined) delete process.env.ENCLAWED_STATE_DIR;
    else process.env.ENCLAWED_STATE_DIR = saved;
  }

  // The session goes on; at its end, the transcript as it then is is kept too.
  fs.appendFileSync(transcript, `${JSON.stringify({ type: "user", text: "after the compaction" })}\n`);
  runHook(sb, event("SessionEnd", transcript, { reason: "exit" }), {}, { session: s });
  const end = auditRecords().filter((x) => x.type === "claude-code.session.end").at(-1);
  assert.equal(end.payload.context?.kept, true, JSON.stringify(end.payload));
  assert.notEqual(end.payload.context.sha256, want);

  const list = runCtl(sb, ["history", "list"]);
  assert.match(list.stdout, /context \(before compaction\)/, list.stdout + list.stderr);
  assert.match(list.stdout, /context \(session end\)/);
});

test("attack: a transcript path outside Claude Code's projects folder is not read", () => {
  const s = hookSession(sb);
  const secret = path.join(sb.home, "not-a-transcript.jsonl");
  fs.writeFileSync(secret, "do not copy\n");
  runHook(sb, event("PreCompact", secret, { trigger: "manual" }), {}, { session: s });
  const kept = auditRecords().filter((x) => x.type === "claude-code.context.kept").at(-1);
  assert.equal(kept.payload.kept, false);
  assert.match(kept.payload.why, /not a Claude Code transcript/);
});
