import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// `ecwctl stats --page`: what Enclawed did for you, as one page anyone can read.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { after, before, test } from "node:test";
import { collectGood, renderGoodPage } from "../src/stats-page.mjs";
import { runCtl, sandbox } from "./helpers.mjs";

let sb;
before(() => {
  sb = sandbox();
});
after(() => sb.cleanup());

const now = Date.now();
const rec = (type, payload, ts = now - 1000) => JSON.stringify({ ts, type, actor: "test", level: null, payload });

test("counts what Enclawed stopped, kept undoable and left alone, in plain words, from the audit log", () => {
  const log = sb.auditFile;
  fs.mkdirSync(path.dirname(log), { recursive: true });
  const pre = (decision, extra = {}) => rec("claude-code.tool.pre", { sessionId: "s1", decision, codes: [], ...extra });
  fs.writeFileSync(
    log,
    [
      pre("allow", { targets: [{ basis: "snapshot" }, { basis: "snapshot" }] }),
      pre("allow"),
      pre("deny", { codes: ["secret-path"] }),
      pre("deny", { codes: ["host-not-allowlisted"] }),
      pre("deny", { codes: ["download-and-execute"] }),
      pre("ask", { answered: "allow", codes: ["shell:redirect"] }),
      pre("ask", { answered: "deny", codes: ["some-new-code"] }),
      rec("claude-code.context.kept", { kept: true }),
      rec("claude-code.history.agent-undo", {}),
      rec("claude-code.file-integrity.contained", { paths: [] }),
      rec("claude-code.tool.pre", { sessionId: "s1", decision: "deny", codes: ["secret-path"] }, now - 40 * 86_400_000),
    ].join("\n") + "\n",
  );
  const g = collectGood(sb.env, { days: 30, now });
  assert.equal(g.actions, 7);
  assert.equal(g.ranFreely, 2);
  assert.equal(g.secretsKeptOut, 1, "the one outside the window is not counted");
  assert.equal(g.dataKeptHome, 1);
  assert.equal(g.downloadsNotRun, 1);
  assert.equal(g.otherStopped, 1, "the question you said no to");
  assert.equal(g.copiesKept, 2);
  assert.equal(g.conversationsSaved, 1);
  assert.equal(g.undos, 1);
  assert.equal(g.sandboxRuns, 1);
  const html = renderGoodPage(g);
  assert.match(html, /secrets kept private/);
  assert.match(html, /another safety check/);
  assert.doesNotMatch(html, /some-new-code|shell:redirect/, "no reason codes on the page");
  assert.doesNotMatch(html, /<script|https?:\/\//i, "no script, nothing loaded from anywhere");
  assert.match(html, /Content-Security-Policy" content="default-src 'none'/);
  // The command writes it, readable by the person alone, and says where.
  const r = runCtl(sb, ["stats", "--page", "--days", "7"]);
  assert.equal(r.status, 0, r.stderr);
  const file = /file:\/\/(\S+)/.exec(r.stdout)?.[1];
  assert.ok(file && fs.existsSync(file), r.stdout);
  assert.equal(fs.statSync(file).mode & 0o077, 0);
});
