#!/usr/bin/env node
// @enclawed-code-launcher: Enclawed Code's own commands (ecwcode is Claude Code itself).
// As the agent's host read-only form, the program guards its own module loads first
// (module-guard.mjs: only node's own modules are loaded before the guard).
// Node.js 22 or newer, checked before anything is loaded: an older one fails deep inside the
// framework (Array.prototype.toSorted ...). Node's own modules only, nothing imported yet.
if (Number(process.versions.node.split(".")[0]) < 22) {
  process.stderr.write(`ecwctl: Node.js ${process.versions.node} (${process.execPath}) is too old: Enclawed Code needs Node.js 22 or newer.\nInstall Node.js 22 without administrator rights: curl -fsSL https://raw.githubusercontent.com/nvm-sh/nvm/v0.41.0/install.sh | bash && . ~/.nvm/nvm.sh && nvm install 22 (or from https://nodejs.org),\nthen install Enclawed Code again with that Node: npm install -g enclawed-code (on Linux, the enclawed-code .deb brings its own Node.js).\n`);
  process.exit(1);
}
const { guardDecision, installGuard } = await import("../src/module-guard.mjs");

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
