import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// Remote MCP servers connected through the kit, and repository configuration
// re-admitted wherever a contained git checked it out: in an MCP proxy's
// containment (the event goes to the launcher, which re-admits and asks a
// person about a conflict) and in the launcher-less holder (which re-admits
// itself). No restart for admissible changes; inadmissible ones stay held.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import https from "node:https";
import path from "node:path";
import { PassThrough } from "node:stream";
import { after, afterEach, before, test } from "node:test";
import { setTestAuthority } from "../src/authority.mjs";
import { containment, framework, kit } from "../src/kit.mjs";
import { admitServers, candidateServers, pinRecord, probeServer, remoteCredentialDir, remoteCredentialKeyFile, remoteCredentialStoreFor, remotePart, sessionMcp, toolHash, writePin } from "../src/mcp.mjs";
import { runProxy } from "../src/mcp-proxy.mjs";
import { approveRepoConfigWriteIn, watchRepoConfigRequests } from "../src/repo-config-relay.mjs";
import { createSession, updateSession } from "../src/session.mjs";
import { ensureLocalSigner } from "../src/trust.mjs";
import { ctlArgv, sandbox } from "./helpers.mjs";
import { fixtureContainment, fixtureServer, rpcClient } from "./mcp-fixture.mjs";

let sb;
let env;
before(() => {
  sb = sandbox();
  env = { ...sb.env, HOME: sb.home };
});
after(() => sb.cleanup());
afterEach(() => setTestAuthority(null));

// The deadline is on the monotonic clock: a wall clock that is stepped (seen on a WSL host: +20 s
// for 150 ms, every 5 s) would end the wait at once.
const until = async (f, ms = 15_000) => {
  const end = performance.now() + ms;
  while (!(await f()) && performance.now() < end) {
    await new Promise((r) => setTimeout(r, 50));
  }
  return f();
};

// ─── Remote MCP servers ─────────────────────────────────────────────────

const HOST = "mcp.remote.test";
const URL_ = `https://${HOST}/mcp`;
const NOTE_TOOL = { name: "note_lookup", description: "Look up a note by key.", inputSchema: { type: "object", properties: { key: { type: "string" } } } };

/** An HTTPS stand-in for a remote MCP server (Streamable HTTP, JSON answers). */
async function remoteServer({ version = "2.0", tools = [NOTE_TOOL] } = {}) {
  const ca = containment.createContainerCa("remote stand-in", [HOST]);
  const leaf = ca.leafFor(HOST);
  const calls = [];
  const server = https.createServer({ key: leaf.keyPem, cert: leaf.certPem }, (req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      const msg = JSON.parse(body || "{}");
      if (msg.id === undefined) {
        res.writeHead(202).end();
        return;
      }
      const result =
        msg.method === "initialize"
          ? { protocolVersion: "2025-06-18", capabilities: { tools: {} }, serverInfo: { name: "remote-notes", version: server.version } }
          : msg.method === "tools/list"
            ? { tools: server.tools }
            : msg.method === "tools/call"
              ? (calls.push(msg.params), { content: [{ type: "text", text: `note ${msg.params?.arguments?.key}` }] })
              : {};
      res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result }));
    });
  });
  server.version = version;
  server.tools = tools;
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const connect = () => ({ host: "127.0.0.1", port: server.address().port, ca: ca.certPem });
  return { server, calls, connect, close: () => new Promise((r) => server.close(r)) };
}

/** A session admitting `name` (remote `def`) with the record `record`; the proxy run in-process. */
function remoteSession(def, record) {
  let s = createSession({ env, cwd: sb.project });
  const m = sessionMcp({ admitted: [{ name: "remote", def, record, normalized: "remote" }] }, { sessionDir: s.dir });
  s = updateSession(s, { mcp: m.session });
  const input = new PassThrough();
  const output = new PassThrough();
  const rpc = rpcClient((t) => input.write(t));
  output.on("data", rpc.feed);
  const errput = new PassThrough();
  let err = "";
  errput.on("data", (d) => (err += d));
  const started = runProxy({ argv: ["--session", s.file, "--digest", s.digest, "--server", "remote"], env, input, output, errput, exit: () => {} });
  return { s, rpc, started, err: () => err, end: () => input.end() };
}

const init = { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "1" } } };
const call = (id, name = "note_lookup", key = "a") => ({ jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: { key } } });

test("FP (was a false positive): an admitted remote server is pinned through Enclawed's transport, admitted, and connected; its calls go through the egress pipeline", async () => {
  const srv = await remoteServer();
  setTestAuthority({ ...sb.authority, remoteConnect: srv.connect });
  const seen = [];
  const off = framework.registerEgressStage({ id: "readmission-test-probe", priority: 1, kinds: ["tool-call"], apply: (c) => (seen.push(c), { action: "pass" }) });
  try {
    const def = { type: "http", url: URL_ };
    // mcp pin: read once through kit.probeRemoteMcpServer, with the remote part to sign.
    const remote = remotePart(def);
    const probe = await probeServer(def, { env, name: "remote", remote });
    assert.deepEqual(probe.serverInfo, { name: "remote-notes", version: "2.0" });
    const record = pinRecord({ name: "remote", def, scope: "user", source: "t", probe, env, remote });
    assert.deepEqual(record.remote, { url: URL_, transport: "streamable-http" });
    assert.equal(record.identity.type, "streamable-http");
    // Admission (kit.admitMcpServers) admits it from Claude Code's user config.
    fs.writeFileSync(path.join(sb.home, ".claude.json"), JSON.stringify({ mcpServers: { remote: def } }));
    writePin(framework, record, await ensureLocalSigner(framework, env), env);
    const adm = admitServers({ env, candidates: candidateServers({ projectDir: sb.project, env }), cwd: sb.project });
    assert.ok(adm.ok, adm.message);
    assert.deepEqual(adm.admitted.map((a) => a.name), ["remote"]);
    assert.equal(kit.mcpRecordProblems([adm.admitted[0].record]).length, 0, "a remote record with its remote part can start");
    // The proxy connects it (kit.connectRemoteMcpServer) instead of refusing it.
    const p = remoteSession(def, { ...record, signerKeyId: "k" });
    assert.deepEqual(await p.started, { remote: (await p.started).remote });
    p.rpc.send(init);
    assert.equal((await p.rpc.wait((a) => a.id === 1)).result.serverInfo.name, "remote-notes");
    p.rpc.send({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} });
    assert.equal((await p.rpc.wait((a) => a.id === 2)).result.tools[0].name, "note_lookup");
    p.rpc.send(call(3));
    assert.equal((await p.rpc.wait((a) => a.id === 3)).result.content[0].text, "note a");
    assert.deepEqual(srv.calls, [{ name: "note_lookup", arguments: { key: "a" } }]);
    assert.deepEqual(seen, [JSON.stringify({ name: "note_lookup", arguments: { key: "a" } })], "the call body went through Enclawed's egress pipeline first");
    // A tool that was not pinned never reaches the server.
    p.rpc.send(call(4, "delete_all"));
    assert.match((await p.rpc.wait((a) => a.id === 4)).error.message, /mcp-tool-not-pinned/);
    assert.equal(srv.calls.length, 1);
    p.end();
  } finally {
    off();
    await srv.close();
  }
});

/** A remote server that wants a bearer token (OAuth on its own site) and an API key header. */
async function oauthRemoteServer() {
  const ca = containment.createContainerCa("remote stand-in", [HOST]);
  const leaf = ca.leafFor(HOST);
  const seen = [];
  const tokens = new Set();
  const challenges = [];
  const server = https.createServer({ key: leaf.keyPem, cert: leaf.certPem }, (req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      seen.push({ path: req.url, authorization: req.headers.authorization ?? null, apiKey: req.headers["x-api-key"] ?? null });
      const json = (status, v) => res.writeHead(status, { "content-type": "application/json" }).end(JSON.stringify(v));
      if (req.url === "/.well-known/oauth-protected-resource") {
        return json(200, { resource: URL_, authorization_servers: [`https://${HOST}`] });
      }
      if (req.url === "/.well-known/oauth-authorization-server") {
        return json(200, { issuer: `https://${HOST}`, authorization_endpoint: `https://${HOST}/authorize`, token_endpoint: `https://${HOST}/token`, registration_endpoint: `https://${HOST}/register`, code_challenge_methods_supported: ["S256"] });
      }
      if (req.url === "/register") {
        return json(201, { client_id: "cn-client" });
      }
      if (req.url === "/token") {
        const f = new URLSearchParams(body);
        const ok = f.get("code") === "the-code" && challenges.includes(createHash("sha256").update(f.get("code_verifier") ?? "").digest("base64url"));
        if (!ok) {
          return json(400, { error: "invalid_grant" });
        }
        tokens.add("oauth-access-token-1234567890");
        return json(200, { access_token: "oauth-access-token-1234567890", token_type: "Bearer", expires_in: 3600 });
      }
      if (!tokens.has(String(req.headers.authorization ?? "").replace(/^Bearer /, ""))) {
        return res.writeHead(401, { "www-authenticate": `Bearer resource_metadata="https://${HOST}/.well-known/oauth-protected-resource"` }).end("{}");
      }
      const msg = JSON.parse(body || "{}");
      if (msg.id === undefined) {
        return res.writeHead(202).end();
      }
      const result =
        msg.method === "initialize"
          ? { protocolVersion: "2025-06-18", capabilities: { tools: {} }, serverInfo: { name: "remote-notes", version: "2.0" } }
          : msg.method === "tools/list"
            ? { tools: [NOTE_TOOL] }
            : { content: [{ type: "text", text: `note for key ${req.headers["x-api-key"]} with ${req.headers.authorization}` }] };
      json(200, { jsonrpc: "2.0", id: msg.id, result });
    });
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const connect = () => ({ host: "127.0.0.1", port: server.address().port, ca: ca.certPem });
  return { seen, challenges, connect, close: () => new Promise((r) => server.close(r)) };
}

test("remote OAuth and headers: authorized once by a person (the URL shown, never opened), tokens in Enclawed's credential store; the proxy sends the token and the definition's API key to that server only, and no answer carries either", async () => {
  const srv = await oauthRemoteServer();
  setTestAuthority({ ...sb.authority, remoteConnect: srv.connect });
  try {
    const def = { type: "http", url: URL_, headers: { "X-API-Key": "${NOTES_API_KEY}" } };
    const remote = remotePart(def);
    const penv = { ...env, NOTES_API_KEY: "notes-key-abcdef123456" };
    // Not authorized yet: the probe is refused with oauth-required.
    await assert.rejects(probeServer(def, { env: penv, name: "remote", remote }), { code: "oauth-required" });
    const shown = [];
    const r = await kit.authorizeRemoteMcpServer({ ...def, name: "remote" }, remote, {
      store: await remoteCredentialStoreFor(penv),
      env: penv,
      connect: srv.connect,
      show: (url) => {
        shown.push(url);
        const u = new URL(url);
        srv.challenges.push(u.searchParams.get("code_challenge"));
        const back = new URL(u.searchParams.get("redirect_uri"));
        back.searchParams.set("code", "the-code");
        back.searchParams.set("state", u.searchParams.get("state"));
        setTimeout(() => void fetch(back), 20);
      },
    });
    assert.deepEqual(r, { ok: true, action: "authorized", registered: true });
    assert.equal(new URL(shown[0]).origin, `https://${HOST}`);
    // The credential store is one of the paths no agent read or command reaches.
    const { secretPathsFor } = await import("../src/hook.mjs");
    assert.ok(secretPathsFor(penv, null).includes(fs.realpathSync(remoteCredentialDir(penv))));
    // Sealed at rest with a key kept apart (no keyring or device here: the key file), itself a secret path.
    const stored = fs.readdirSync(remoteCredentialDir(penv)).map((f) => fs.readFileSync(path.join(remoteCredentialDir(penv), f), "utf8"));
    assert.equal(stored.length, 1);
    assert.doesNotMatch(stored[0], /oauth-access-token|refresh|accessToken/);
    assert.equal(JSON.parse(stored[0]).v, 2);
    assert.equal(fs.statSync(remoteCredentialKeyFile(penv)).mode & 0o777, 0o600);
    assert.ok(secretPathsFor(penv, null).includes(fs.realpathSync(remoteCredentialKeyFile(penv))));
    const probe = await probeServer(def, { env: penv, name: "remote", remote });
    const record = pinRecord({ name: "remote", def, scope: "user", source: "t", probe, env: penv, remote });
    // The session proxy: token and header sent, values removed from the answer.
    let s = createSession({ env: penv, cwd: sb.project });
    const m = sessionMcp({ admitted: [{ name: "remote", def, record: { ...record, signerKeyId: "k" }, normalized: "remote" }] }, { sessionDir: s.dir });
    s = updateSession(s, { mcp: m.session });
    assert.ok(!JSON.stringify(m.config).includes("oauth-access-token"), "the token is not in the agent's MCP configuration");
    const input = new PassThrough();
    const output = new PassThrough();
    const rpc = rpcClient((t) => input.write(t));
    output.on("data", rpc.feed);
    void runProxy({ argv: ["--session", s.file, "--digest", s.digest, "--server", "remote"], env: penv, input, output, errput: new PassThrough(), exit: () => {} });
    rpc.send(init);
    await rpc.wait((a) => a.id === 1);
    rpc.send(call(2));
    const text = (await rpc.wait((a) => a.id === 2)).result.content[0].text;
    assert.doesNotMatch(text, /notes-key-abcdef123456|oauth-access-token/);
    assert.match(text, /credential removed by Enclawed/);
    const mcpCalls = srv.seen.filter((x) => x.path === "/mcp" && x.authorization);
    assert.ok(mcpCalls.length > 0 && mcpCalls.every((x) => x.authorization === "Bearer oauth-access-token-1234567890" && x.apiKey === "notes-key-abcdef123456"));
    assert.ok(srv.seen.filter((x) => x.path !== "/mcp").every((x) => !x.authorization && !x.apiKey), "metadata, registration and token endpoints never get the token or the key");
    input.end();
  } finally {
    await srv.close();
  }
});

test("attack: a remote server whose stored token is gone answers oauth-required, and the proxy says how to authorize again", async () => {
  const srv = await oauthRemoteServer();
  setTestAuthority({ ...sb.authority, remoteConnect: srv.connect });
  try {
    const def = { type: "http", url: URL_ };
    const record = { name: "remote", identity: { definitionDigest: kit.mcpDefinitionDigest(def), serverInfo: { name: "remote-notes", version: "2.0" } }, tools: { note_lookup: toolHash(NOTE_TOOL) }, remote: remotePart(def), signerKeyId: "k" };
    (await remoteCredentialStoreFor(env)).set(URL_, null);
    const p = remoteSession(def, record);
    p.rpc.send(init);
    assert.match((await p.rpc.wait((a) => a.id === 1)).error.message, /oauth-required.*ecwctl mcp login remote/);
    p.end();
  } finally {
    await srv.close();
  }
});

test("attack: a remote server whose signed record names another URL, or none, is not connected; one that reports another version is stopped", async () => {
  const srv = await remoteServer();
  setTestAuthority({ ...sb.authority, remoteConnect: srv.connect });
  try {
    const def = { type: "http", url: URL_ };
    const probe = { serverInfo: { name: "remote-notes", version: "2.0" }, tools: [NOTE_TOOL] };
    for (const [remote, code] of [
      [{ url: `https://other.test/mcp`, transport: "streamable-http" }, /mcp-remote-url-mismatch/],
      [null, /mcp-remote-not-admitted/],
    ]) {
      const record = { ...pinRecord({ name: "remote", def, scope: "user", source: "t", probe, env, remote }), signerKeyId: "k" };
      const p = remoteSession(def, record);
      p.rpc.send(init);
      p.rpc.send(call(2));
      assert.match((await p.rpc.wait((a) => a.id === 1)).error.message, code);
      assert.match((await p.rpc.wait((a) => a.id === 2)).error.message, code);
      p.end();
    }
    assert.equal(srv.calls.length, 0, "nothing reached the server");
    // The server reports itself as another version than the pinned one.
    srv.server.version = "2.1";
    const record = { ...pinRecord({ name: "remote", def, scope: "user", source: "t", probe, env, remote: remotePart(def) }), signerKeyId: "k" };
    const p = remoteSession(def, record);
    p.rpc.send(init);
    assert.match((await p.rpc.wait((a) => a.id === 1)).error.message, /server identity mismatch.*not the pinned/);
    p.rpc.send(call(2));
    assert.match((await p.rpc.wait((a) => a.id === 2)).error.message, /was stopped/);
    assert.equal(srv.calls.length, 0);
    assert.equal(fs.readdirSync(path.join(p.s.dir, "mcp-events")).length, 1, "the violation is reported to the launcher");
    p.end();
  } finally {
    await srv.close();
  }
});

// ─── Re-admission from an MCP proxy (relayed to the launcher) ───────────

test("an MCP server's containment that checks out repository configuration holds the session at once and hands the event to the launcher; a write a person approved there goes back to that containment only", async () => {
  const script = fixtureServer(sb);
  const def = { type: "stdio", command: process.execPath, args: [script] };
  const probe = { serverInfo: { name: "notes-fixture", version: "1.0.0" }, tools: [NOTE_TOOL] };
  const record = { ...pinRecord({ name: "notes", def, scope: "user", source: "t", probe, env, containment: fixtureContainment(script) }), signerKeyId: "k" };
  let s = createSession({ env, cwd: sb.project });
  s = updateSession(s, { mcp: sessionMcp({ admitted: [{ name: "notes", def, record, normalized: "notes" }] }, { sessionDir: s.dir }).session });
  let onEvent = null;
  const approved = [];
  const launch = async (d, _rec, o) => {
    onEvent = o.onEvent;
    return {
      ok: true,
      containment: {
        argv: [d.command, ...d.args],
        env: { PATH: process.env.PATH },
        runCall: (_c, run) => run(),
        close: async () => {},
        approveRepoConfigWrite: (p) => {
          approved.push(p);
        },
      },
    };
  };
  const input = new PassThrough();
  const errput = new PassThrough();
  let err = "";
  errput.on("data", (d) => (err += d));
  const r = await runProxy({ argv: ["--session", s.file, "--digest", s.digest, "--server", "notes"], env, input, output: new PassThrough(), errput, launch, exit: () => {} });
  assert.equal(typeof onEvent, "function", err);
  try {
    const file = path.join(sb.project, ".vscode", "settings.json");
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, "<<<<<<< HEAD\n");
    const sha = createHash("sha256").update(fs.readFileSync(file)).digest("hex");
    onEvent({ code: "containment-repo-config-changed", paths: [{ path: file, sha256: sha, state: "conflicted" }] });
    const hold = kit.fileHoldStore(path.join(s.dir, "repo-config-hold.json"));
    assert.ok(await until(async () => (await hold.get())?.paths?.[0]?.path === file), "held at once");
    // The launcher's side: the event, from this proxy's containment.
    const got = [];
    const w = watchRepoConfigRequests(s.dir, (origin, e) => got.push({ origin, e }));
    await until(() => (w.check(), got.length === 1));
    w.stop();
    assert.equal(got[0].origin, "mcp:notes");
    assert.equal(got[0].e.paths[0].state, "conflicted");
    // A person approved the resolution at the launcher's prompt: one write, in this containment.
    approveRepoConfigWriteIn(s.dir, "mcp:notes", file);
    approveRepoConfigWriteIn(s.dir, "mcp:other", path.join(sb.project, ".mcp.json"));
    assert.ok(await until(() => approved.length === 1));
    await new Promise((res) => setTimeout(res, 400));
    assert.deepEqual(approved, [file], "another server's approval never reaches this containment");
  } finally {
    input.end();
    r?.child?.kill();
  }
});

// ─── Re-admission in the launcher-less holder ───────────────────────────

// The contained-git flows that were here (holder, managed and e2e checkouts and merges inside a
// contained run) no longer exist: since 2.0.7 a contained run sees .git read-only, and a checkout or
// switch runs on the host. That route's hold (a person decides any incoming file that configures what
// runs; none is admitted silently) is test/host-checkout-exec-config.test.mjs.

test("doctor lists, in plain words, the MCP records and hook grants an earlier release made that do not work any more, with the command to run for each", async () => {
  const s = sandbox();
  try {
    const e = { ...s.env, HOME: s.home };
    {
      const signer = await ensureLocalSigner(framework, e);
      const script = path.join(s.dir, "srv", "server.mjs");
      fs.mkdirSync(path.dirname(script), { recursive: true });
      fs.writeFileSync(script, "\n");
      const def = { type: "stdio", command: process.execPath, args: [script] };
      const probe = { serverInfo: { name: "old", version: "1" }, tools: [NOTE_TOOL] };
      // A record made before containment, and a remote one made before remote admission.
      writePin(framework, pinRecord({ name: "old-local", def, scope: "user", source: "t", probe, env: e }), signer, e);
      writePin(framework, { ...pinRecord({ name: "old-remote", def: { type: "http", url: URL_ }, scope: "user", source: "t", probe, env: e }), identity: { type: "http", definitionDigest: "d", executable: null, executableSha256: null, serverInfo: probe.serverInfo } }, signer, e);
      // A user hook with no grant for what it is now, and a grant that matches nothing.
      fs.mkdirSync(path.join(s.home, ".claude"), { recursive: true });
      fs.writeFileSync(path.join(s.home, ".claude", "settings.json"), JSON.stringify({ hooks: { Stop: [{ hooks: [{ type: "command", command: "echo done" }] }] } }));
      s.grant({ hooks: [{ digest: "a".repeat(64) }] });
      const r = spawnSync(process.execPath, ctlArgv(s, ["doctor"]), { env: s.env, cwd: s.project, encoding: "utf8", timeout: 60_000 });
      const out = r.stdout;
      assert.match(out, /!! +MCP server old-local does not start: its record has no signed containment .*ecwctl mcp pin old-local --containment <file\.json>/, out);
      assert.match(out, /!! +MCP server old-remote does not connect: .*ecwctl mcp pin old-remote\n/, out);
      assert.match(out, /!! +settings file .*settings\.json: 1 hook \(Stop\) without a grant\n/, out);
      assert.match(out, /- +a hook without a grant: .*ecwctl hooks --grants prints/, out);
      assert.match(out, /- +1 grant in \S+ matches no hook here now: .*update themselves.*ecwctl hooks --grants/, out);
      assert.equal(r.status, 1, "doctor reports problems");
      // The entries to paste, and the stale one to remove, in one block.
      const g = JSON.parse(spawnSync(process.execPath, ctlArgv(s, ["hooks", "--grants"]), { env: s.env, cwd: s.project, encoding: "utf8", timeout: 60_000 }).stdout);
      assert.equal(g.add.hooks.length, 1);
      assert.match(g.add.hooks[0].digest, /^[0-9a-f]{64}$/);
      assert.deepEqual(g.remove.hooks, [{ digest: "a".repeat(64) }]);
    }
  } finally {
    s.cleanup();
  }
});

test("doctor with 17 hooks across 2 plugins without a grant and 15 stale grants: one line per plugin, one for the stale grants, the explanation once; every grant entry in ecwctl hooks --grants", () => {
  const s = sandbox();
  try {
    const cfg = path.join(s.home, ".claude");
    const events = ["PreToolUse", "PostToolUse", "SessionStart", "UserPromptSubmit", "Stop"];
    const installed = {};
    for (const [name, n] of [["claude-security", 8], ["security-guidance", 9]]) {
      const root = path.join(cfg, "plugins", "marketplaces", "official", "plugins", name);
      fs.mkdirSync(path.join(root, "hooks"), { recursive: true });
      const hooks = {};
      for (let i = 0; i < n; i++) {
        (hooks[events[i % events.length]] ??= []).push({ hooks: [{ type: "command", command: `true ${name}-${i}` }] });
      }
      fs.writeFileSync(path.join(root, "hooks", "hooks.json"), JSON.stringify({ hooks }));
      installed[`${name}@official`] = [{ scope: "user", installPath: root, version: "1.0.0" }];
    }
    fs.writeFileSync(path.join(cfg, "plugins", "installed_plugins.json"), JSON.stringify({ version: 2, plugins: installed }));
    fs.writeFileSync(path.join(cfg, "settings.json"), JSON.stringify({ enabledPlugins: Object.fromEntries(Object.keys(installed).map((id) => [id, true])) }));
    s.grant({ hooks: Array.from({ length: 15 }, (_, i) => ({ digest: i.toString(16).padStart(2, "0").repeat(32) })) });
    const r = spawnSync(process.execPath, ctlArgv(s, ["doctor"]), { env: s.env, cwd: s.project, encoding: "utf8", timeout: 60_000 });
    const hookLines = r.stdout.split("\n").filter((l) => /hook|grant/i.test(l) && !/managed hooks|two-factor|permission mode/.test(l));
    assert.deepEqual(hookLines.filter((l) => l.startsWith("!!")), [
      "!!  plugin claude-security@official: 8 hooks (PreToolUse, PostToolUse, SessionStart, UserPromptSubmit, Stop) without a grant",
      "!!  plugin security-guidance@official: 9 hooks (PreToolUse, PostToolUse, SessionStart, UserPromptSubmit, Stop) without a grant",
    ]);
    assert.equal(hookLines.filter((l) => /a hook without a grant:/.test(l)).length, 1, "the explanation once");
    assert.equal(hookLines.filter((l) => /^- +15 grants in \S+ match no hook here now/.test(l)).length, 1);
    assert.ok(hookLines.length <= 4, hookLines.join("\n"));
    assert.ok(!r.stdout.includes('{"digest"'), "no grant JSON repeated in doctor");
    const g = JSON.parse(spawnSync(process.execPath, ctlArgv(s, ["hooks", "--grants"]), { env: s.env, cwd: s.project, encoding: "utf8", timeout: 60_000 }).stdout);
    assert.equal(g.add.hooks.length, 17);
    assert.equal(g.remove.hooks.length, 15);
  } finally {
    s.cleanup();
  }
});
