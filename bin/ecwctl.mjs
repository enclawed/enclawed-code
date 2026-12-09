#!/usr/bin/env node
// @enclawed-code-launcher: Enclawed Code's own commands (ecwcode is Claude Code itself).
// As the agent's host read-only form, the program guards its own module loads first
// (module-guard.mjs: only node's own modules are loaded before the guard).
import { guardDecision, installGuard } from "../src/module-guard.mjs";

const g = guardDecision(process.argv.slice(2), process.env);
if (g.mode === "refuse") {
  process.stderr.write(`ecwctl: not running: ${g.why}\n`);
  process.exit(1);
}
if (g.mode === "guard") {
  await installGuard(g.pin);
}
const { main } = await import("../src/ctl.mjs");
await main();
