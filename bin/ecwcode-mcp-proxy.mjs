#!/usr/bin/env node
// The stdio MCP server Claude Code starts for each admitted server (see src/mcp-proxy.mjs).
// Node.js 22 or newer, checked before anything is loaded: an older one fails deep inside the
// framework (Array.prototype.toSorted ...). Node's own modules only, nothing imported yet.
if (Number(process.versions.node.split(".")[0]) < 22) {
  process.stderr.write(`ecwcode-mcp-proxy: Node.js ${process.versions.node} (${process.execPath}) is too old: Enclawed Code needs Node.js 22 or newer.\nInstall Node.js 22 without administrator rights: curl -fsSL https://raw.githubusercontent.com/nvm-sh/nvm/v0.41.0/install.sh | bash && . ~/.nvm/nvm.sh && nvm install 22 (or from https://nodejs.org),\nthen install Enclawed Code again with that Node: npm install -g enclawed-code (on Linux, the enclawed-code .deb brings its own Node.js).\n`);
  process.exit(1);
}
const { main } = await import("../src/mcp-proxy.mjs");

await main();
