import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// Per-call hook latency, the way Claude Code runs the hook (a fresh process
// per event): a budget that catches regressions (a per-call scan of every
// process, a second read and write of the whole file-integrity record).
// Measured on the development host (WSL2): about 0.4 s per decision in a small
// project, about 0.6 s (Read) and 1.3 s (Bash) with 50,000 files; most of it is
// node compiling the framework bundle and the kit's whole-record reads and
// writes and its per-command project rescan.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { after, before, test } from "node:test";
import { hookSession, pre, sandbox } from "./helpers.mjs";

let sb;
before(() => {
  sb = sandbox();
});
after(() => sb.cleanup());

const BUDGET_MS = { small: 1500, large: 3000 };

function median(sbx, s, input) {
  const runs = [0, 1, 2].map(() => {
    const t0 = performance.now();
    const r = spawnSync("/bin/sh", ["-c", s.command], { input: JSON.stringify(input), env: { ...sbx.env, CLAUDE_PROJECT_DIR: sbx.project }, cwd: sbx.project, encoding: "utf8" });
    assert.equal(r.status, 0, r.stderr);
    return performance.now() - t0;
  });
  return runs.sort((a, b) => a - b)[1];
}

for (const [label, files] of [["small", 20], ["large", 5000]]) {
  test(`hook latency, ${label} project (${files} files): Read, a read-only Bash and a Write each decide within ${BUDGET_MS[label]} ms`, { timeout: 120_000 }, () => {
    for (let i = 0; i < files; i++) {
      const d = path.join(sb.project, label, `d${i % 50}`);
      fs.mkdirSync(d, { recursive: true });
      fs.writeFileSync(path.join(d, `f${i}.c`), `int x${i};\n`);
    }
    const s = hookSession(sb);
    for (const [tool, ti] of [["Read", { file_path: `${label}/d1/f1.c` }], ["Bash", { command: `ls ${label}` }], ["Write", { file_path: `${label}/d2/new.c`, content: "x" }]]) {
      const ms = median(sb, s, pre(sb, tool, ti));
      assert.ok(ms < BUDGET_MS[label], `${tool}: ${Math.round(ms)} ms`);
    }
  });
}
