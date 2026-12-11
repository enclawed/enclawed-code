#!/usr/bin/env node
// Inside the isolated namespace scripts/test.mjs sets up: run the planned passes of
// `node --test` one after another (each pass with its own concurrency), every pass
// even when an earlier one failed, and exit non-zero when any did.
import { spawnSync } from "node:child_process";

const { passes } = JSON.parse(process.argv[2]);
let status = 0;
for (const p of passes) {
  if (!p.args.some((a) => a.endsWith(".mjs"))) {
    continue;
  }
  const r = spawnSync(process.execPath, ["--test", `--test-concurrency=${p.concurrency}`, ...p.args], { stdio: "inherit" });
  if (r.status !== 0) {
    status = r.status ?? 1;
  }
}
process.exit(status);
