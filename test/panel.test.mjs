import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// ecwctl panel: Enclawed Code's control panel for people who do not use a
// terminal. It answers only its own address with its own token; it shows
// Claude Code, two-factor, VS Code and the desktop app; it connects VS Code
// (keeping the person's settings file as it was, with a copy) and disconnects
// it only after the passkey; it lists file history; and it refuses to start
// inside an Enclawed Code session.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { after, before, test } from "node:test";
import { panelActions } from "../src/panel-actions.mjs";
import { questionChannel, startPanel } from "../src/panel.mjs";
import { WRAP_BIN } from "../src/gui-cli.mjs";
import { setWrapper, wrapperIn } from "../src/vscode-settings.mjs";
import { ctlArgv, runCtl, sandbox } from "./helpers.mjs";

let sb;
let proc;
let base;
let token;
before(async () => {
  sb = sandbox();
  // VS Code's user settings in the sandbox's home only (the panel reads $HOME).
  const user = path.join(sb.home, ".config", "Code", "User");
  fs.mkdirSync(user, { recursive: true });
  fs.writeFileSync(path.join(user, "settings.json"), '// mine\n{\n  "editor.fontSize": 14, // big\n}\n');
  proc = spawn(process.execPath, ctlArgv(sb, ["panel", "--no-open"]), { env: { ...sb.env, XDG_CONFIG_HOME: path.join(sb.home, ".config") }, cwd: sb.project, stdio: ["ignore", "pipe", "pipe"] });
  const url = await new Promise((resolve, reject) => {
    let out = "";
    proc.stdout.on("data", (d) => {
      out += d;
      const m = /(http:\/\/127\.0\.0\.1:\d+\/\?t=[0-9a-f]+)/.exec(out);
      if (m) {
        resolve(m[1]);
      }
    });
    proc.on("exit", (c) => reject(new Error(`panel exited ${c}`)));
  });
  const u = new URL(url);
  base = u.origin;
  token = u.searchParams.get("t");
});
after(async () => {
  proc?.kill("SIGTERM");
  sb.cleanup();
});

const req = (p, { method = "GET", headers = {}, body } = {}) =>
  fetch(`${base}${p}`, { method, headers: { "X-Panel-Token": token, ...(body ? { "Content-Type": "application/json" } : {}), ...headers }, body: body ? JSON.stringify(body) : undefined });

test("the panel answers only on 127.0.0.1, its own address and its own token; its page loads nothing from elsewhere", async () => {
  const page = await fetch(`${base}/`);
  assert.equal(page.status, 200);
  const csp = page.headers.get("content-security-policy");
  assert.match(csp, /default-src 'none'/);
  assert.match(csp, /script-src 'self'/);
  assert.match(csp, /frame-ancestors 'none'/);
  assert.equal(page.headers.get("referrer-policy"), "no-referrer");
  assert.doesNotMatch(await page.text(), /https?:\/\//, "no outside resources");
  assert.equal((await fetch(`${base}/api/status`)).status, 403, "no token");
  assert.equal((await req("/api/status", { headers: { "X-Panel-Token": "0".repeat(48) } })).status, 403, "wrong token");
  // Another name for the same address (DNS rebinding), another page's origin, a form post.
  const port = new URL(base).port;
  const http = await import("node:http");
  const status = (headers) =>
    new Promise((resolve) => http.get({ host: "127.0.0.1", port, path: "/api/status", headers: { "X-Panel-Token": token, ...headers } }, (r) => resolve(r.statusCode)));
  assert.equal(await status({ Host: `evil.example:${port}` }), 421);
  assert.equal(await status({ Origin: "https://evil.example" }), 403);
  assert.equal((await fetch(`${base}/api/enroll`, { method: "POST", headers: { "X-Panel-Token": token, "Content-Type": "text/plain" }, body: "{}" })).status, 415);
});

test("status: Claude Code and its version, two-factor, VS Code and the desktop app", async () => {
  const s = await (await req("/api/status")).json();
  assert.equal(s.claude.found, true);
  assert.equal(s.claude.reviewed, true, JSON.stringify(s.claude));
  assert.equal(s.twoFactor.enrolled, true);
  assert.equal(s.vscode.length, 1);
  assert.ok(s.vscode[0].file.startsWith(sb.home), "only the sandbox's VS Code settings");
  assert.equal(s.vscode[0].connected, false);
  assert.equal(typeof s.desktop.managedHooks, "boolean");
});

test("connect VS Code: the setting is added, the person's comments stay, a copy is kept; status says connected", async () => {
  const file = path.join(sb.home, ".config", "Code", "User", "settings.json");
  const before = fs.readFileSync(file, "utf8");
  const r = await (await req("/api/vscode", { method: "POST", body: { connect: true } })).json();
  assert.equal(r.ok, true, r.text);
  const after = fs.readFileSync(file, "utf8");
  assert.ok(after.includes("// mine") && after.includes("// big"), after);
  assert.equal(wrapperIn(file), WRAP_BIN);
  const copies = fs.readdirSync(path.dirname(file)).filter((f) => f.startsWith("settings.json.enclawed-backup-"));
  assert.equal(copies.length, 1);
  assert.equal(fs.readFileSync(path.join(path.dirname(file), copies[0]), "utf8"), before);
  const s = await (await req("/api/status")).json();
  assert.equal(s.vscode[0].connected, true);
});

test("disconnect VS Code only after the passkey: refused, the setting stays; verified, it goes and nothing else changes", async () => {
  const dir = fs.mkdtempSync(path.join(sb.dir, "vs-"));
  const file = path.join(dir, "settings.json");
  fs.writeFileSync(file, '{\n  "a": 1\n}\n');
  assert.equal(setWrapper(file, WRAP_BIN).ok, true);
  const files = () => [{ file, kind: "user" }];
  const refused = await panelActions({ env: sb.env, settingsFiles: files, verify: async () => ({ ok: false, text: "not verified" }) }).vscode(false);
  assert.equal(refused.ok, false);
  assert.equal(wrapperIn(file), WRAP_BIN);
  const ok = await panelActions({ env: sb.env, settingsFiles: files, verify: async () => ({ ok: true }) }).vscode(false);
  assert.equal(ok.ok, true, ok.text);
  assert.equal(fs.readFileSync(file, "utf8"), '{\n  "a": 1\n}\n');
  // Another program's wrapper is never removed by Enclawed Code.
  fs.writeFileSync(file, '{\n  "claudeCode.claudeProcessWrapper": "/opt/other"\n}\n');
  await panelActions({ env: sb.env, settingsFiles: files, verify: async () => ({ ok: true }) }).vscode(false);
  assert.equal(wrapperIn(file), "/opt/other");
});

test("file history is listed; a restore names an entry id, nothing else", async () => {
  const h = await (await req("/api/history")).json();
  assert.equal(h.ok, true, h.text);
  assert.ok(Array.isArray(h.entries));
  const bad = await (await req("/api/restore", { method: "POST", body: { id: "../../etc/passwd" } })).json();
  assert.equal(bad.ok, false);
  assert.match(bad.text, /not a history entry id/);
});

test("a question for the person (an Enclaweder's code) waits for the page's answer, once", async () => {
  const q = questionChannel({ timeoutMs: 5000 });
  const answered = q.ask("Authenticator code:");
  const p = q.pending();
  assert.equal(p.text, "Authenticator code:");
  assert.equal(q.answer("wrong-id", "1"), false);
  assert.equal(q.answer(p.id, "123456"), true);
  assert.equal(await answered, "123456");
  assert.equal(q.pending(), null);
  assert.equal(q.answer(p.id, "again"), false);
});

test("the panel closes from its page; it refuses to start inside an Enclawed Code session", async () => {
  const panel = await startPanel({ actions: { status: async () => ({}) } });
  const r = await fetch(`http://127.0.0.1:${panel.port}/api/close`, { method: "POST", headers: { "X-Panel-Token": panel.token, "Content-Type": "application/json" }, body: "{}" });
  assert.equal(r.status, 200);
  await panel.closed;
  const inside = runCtl(sb, ["panel", "--no-open"], { ECWCODE_SESSION: "1" });
  assert.equal(inside.status, 2);
  assert.match(inside.stderr, /not for an agent/);
});
