import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// ecwctl commands that changed security state with no second factor (internal
// audit, 2026-12-10; vulnerability log 139-141). Without a person at a terminal,
// each now refuses before it changes anything, and before it reaches the network
// or starts a server.
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { after, before, test } from "node:test";
import { runCtl, sandbox } from "./helpers.mjs";

let sb;
before(() => {
  sb = sandbox();
});
after(() => sb.cleanup());

const refusedForPerson = (r) => {
  assert.notEqual(r.status, 0, r.stdout + r.stderr);
  assert.match(r.stderr + r.stdout, /needs a person at a terminal|second factor|not configured/i, r.stderr);
};

test("pin-install: re-trusting the installed files by content needs the person", () => {
  const before = fs.readdirSync(sb.state ?? sb.home, { recursive: true }).filter((f) => String(f).includes("program-pins")).length;
  const r = runCtl(sb, ["pin-install"]);
  refusedForPerson(r);
  assert.doesNotMatch(r.stdout, /recorded \d+ installed entries/);
  const now = fs.readdirSync(sb.state ?? sb.home, { recursive: true }).filter((f) => String(f).includes("program-pins")).length;
  assert.equal(now, before, "no pin record was written");
});

test("history prune: deleting kept versions needs the person", () => {
  const r = runCtl(sb, ["history", "prune"]);
  refusedForPerson(r);
  assert.doesNotMatch(r.stdout, /removed \d+ entries/);
});

test("attack: mcp pin / mcp login of a remote server refuse before any contact with it", async () => {
  let contacts = 0;
  const server = http.createServer((_req, res) => {
    contacts += 1;
    res.writeHead(401, { "www-authenticate": 'Bearer resource_metadata="http://127.0.0.1/x"' });
    res.end();
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  try {
    const url = `http://127.0.0.1:${server.address().port}/mcp`;
    fs.writeFileSync(path.join(sb.project, ".mcp.json"), JSON.stringify({ mcpServers: { remote: { type: "http", url } } }));
    // Before the fix, `mcp pin` went straight into the OAuth flow (printing the authorization
    // address and waiting for tokens to store) with no second factor; now the person comes first.
    const r = runCtl(sb, ["mcp", "pin", "remote"]);
    refusedForPerson(r);
    assert.doesNotMatch(r.stdout + r.stderr, /authoriz|oauth|connecting to remote/i);
    const l = runCtl(sb, ["mcp", "login", "remote"]);
    assert.notEqual(l.status, 0);
    assert.doesNotMatch(l.stdout + l.stderr, /asks for authorization|oauth-failed/i);
    assert.equal(contacts, 0, "the server was never contacted");
  } finally {
    server.close();
  }
});
