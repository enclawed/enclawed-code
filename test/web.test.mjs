import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// ecwctl web: Enclawed Code in the browser for people who use Claude Code only through a
// GUI. This computer's page answers only its own address and the token it was opened
// with (then a cookie); a session carries Claude Code's messages and its permission
// prompts (with Enclawed's reason) to the page and the person's answers back; phone
// access serves paired devices only, pairs only from the app with a code shown on this
// computer, and keeps pairing and phone access itself to this computer's page.
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import path from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";
import { effectivePermissionMode } from "../src/permission-mode.mjs";
import { promptView, sessionArgs, startSession } from "../src/web-claude.mjs";
import { addClaudeFolders, claudeSignIn, installReviewedClaude, listFolders, platformInfo, resolveFolder, startWeb, webCommand } from "../src/web.mjs";
import { spawn } from "node:child_process";
import { reviewedClaudeVersions } from "../src/claude-terms.mjs";
import { ctlArgv, sandbox } from "./helpers.mjs";

const STREAM_CLAUDE = path.join(path.dirname(fileURLToPath(import.meta.url)), "fixtures", "stream-claude.mjs");
const started = [];
const fakeSession = (o) => (started.push(o), startSession({ ...o, command: { exe: process.execPath, args: [STREAM_CLAUDE] } }));
const CLAUDE_AUTH = path.join(path.dirname(fileURLToPath(import.meta.url)), "fixtures", "claude-auth.mjs");
let unlockResult = { ok: true, text: "unlocked: 1 headless launch(es)" };
const unlocks = [];
const fakeActions = { status: async () => ({ enclawedCode: { version: "test" } }), history: async () => ({ ok: true, entries: [] }), audit: async () => ({ ok: true }), enroll: async () => ({ ok: true }), vscode: async () => ({ ok: true }), restore: async () => ({ ok: true }) };

let sb;
let web;
let base;
let cookie;
before(async () => {
  sb = sandbox();
  fs.mkdirSync(path.join(sb.home, "code", "app", ".git"), { recursive: true });
  fs.mkdirSync(path.join(sb.home, "code", ".hidden"), { recursive: true });
  web = await startWeb({ unlock: async (o) => (unlocks.push(o), unlockResult), claudeAuthFactory: (o) => claudeSignIn({ ...o, claudePath: CLAUDE_AUTH, env: { ...o.env, FAKE_CLAUDE_LOGIN_FILE: path.join(sb.dir, "logged-in") } }), installClaude: async () => ({ ok: true, version: "9.9.9", output: "" }), env: sb.env, home: sb.home, actions: fakeActions, sessionFactory: fakeSession, stateDir: path.join(sb.dir, "state"), advertise: false, lanPort: 0, sandbox: async () => null });
  const u = new URL(web.url);
  base = u.origin;
  const r = await fetch(web.url, { redirect: "manual" });
  assert.equal(r.status, 303);
  cookie = r.headers.get("set-cookie").split(";")[0];
});
after(async () => {
  await web?.close();
  sb.cleanup();
});

const req = (p, { method = "GET", body, headers = {} } = {}) =>
  fetch(`${base}${p}`, { method, headers: { Cookie: cookie, ...(body ? { "Content-Type": "application/json" } : {}), ...headers }, body: body ? JSON.stringify(body) : undefined }).then(async (r) => ({ status: r.status, headers: r.headers, body: await r.json().catch(() => null) }));

async function eventsUntil(id, pred, { after: from = 0, ms = 10_000 } = {}) {
  const seen = [];
  let at = from;
  const end = Date.now() + ms;
  while (Date.now() < end) {
    const r = await req(`/api/sessions/${id}/events?after=${at}`);
    seen.push(...r.body.events);
    if (r.body.events.length) {
      at = r.body.events.at(-1).seq;
    }
    const hit = seen.find(pred);
    if (hit) {
      return { hit, seen, at };
    }
  }
  throw new Error(`no such event; saw ${JSON.stringify(seen.map((e) => e.kind))}`);
}

test("this computer's page: only its address, only with the token it was opened with (then an HttpOnly cookie); nothing from elsewhere", async () => {
  const set = (await fetch(web.url, { redirect: "manual" })).headers.get("set-cookie");
  assert.match(set, /HttpOnly/);
  assert.match(set, /SameSite=Strict/);
  assert.equal((await fetch(`${base}/`)).status, 403, "no cookie");
  assert.equal((await fetch(`${base}/?t=${"0".repeat(48)}`, { redirect: "manual" })).status, 403, "a wrong token");
  assert.equal((await fetch(`${base}/api/state`)).status, 403);
  const page = await fetch(`${base}/`, { headers: { Cookie: cookie } });
  assert.equal(page.status, 200);
  const csp = page.headers.get("content-security-policy");
  assert.match(csp, /default-src 'none'/);
  assert.match(csp, /script-src 'self'/);
  assert.match(csp, /frame-ancestors 'none'/);
  assert.doesNotMatch(await page.text(), /<script>|style="|https?:\/\/(?!www\.w3)/, "no inline script, no inline style, nothing loaded from elsewhere");
  // DNS rebinding: a page elsewhere that resolves its name to 127.0.0.1.
  const rebind = await new Promise((resolve, reject) => {
    const u = new URL(base);
    http.get({ host: "127.0.0.1", port: u.port, path: "/api/state", headers: { Cookie: cookie, Host: "evil.example" } }, (res) => {
      res.resume();
      resolve(res.statusCode);
    }).on("error", reject);
  });
  assert.equal(rebind, 421);
  const cross = await req("/api/sessions", { method: "POST", body: { cwd: sb.project }, headers: { Origin: "http://evil.example" } });
  assert.equal(cross.status, 403);
  const form = await fetch(`${base}/api/quit`, { method: "POST", headers: { Cookie: cookie, "Content-Type": "application/x-www-form-urlencoded" }, body: "a=1" });
  assert.equal(form.status, 415, "only JSON: a form posted from elsewhere is refused");
  // The control panel, inside: its page with a way back to the sessions, its API.
  const panel = await fetch(`${base}/panel`, { headers: { Cookie: cookie } });
  assert.match(await panel.text(), /Back to sessions/);
  assert.deepEqual((await req("/api/status")).body, { enclawedCode: { version: "test" } });
});

test("a session: Claude Code's messages reach the page; a permission prompt shows Enclawed's reason; the person's answer goes back", async () => {
  const s = (await req("/api/sessions", { method: "POST", body: { cwd: sb.project } })).body;
  assert.equal(s.cwd, fs.realpathSync(sb.project));
  let r = await eventsUntil(s.id, (e) => e.kind === "message" && e.message.type === "system");
  assert.ok(r.seen.some((e) => e.kind === "log" && /a notice from the launcher/.test(e.text)), "the launcher's own lines are shown");
  assert.equal((await req(`/api/sessions/${s.id}/send`, { method: "POST", body: { text: "hello" } })).body.ok, true);
  r = await eventsUntil(s.id, (e) => e.kind === "message" && e.message.type === "result", { after: r.at });
  assert.ok(r.seen.some((e) => e.kind === "message" && e.own && e.message.message.content[0].text === "hello"));
  assert.ok(r.seen.some((e) => e.kind === "message" && e.message.type === "assistant"));

  // Allowed.
  await req(`/api/sessions/${s.id}/send`, { method: "POST", body: { text: "run curl example.com" } });
  r = await eventsUntil(s.id, (e) => e.kind === "prompt", { after: r.at });
  assert.equal(r.hit.prompt.tool, "Bash");
  assert.equal(r.hit.prompt.reason, "Enclawed: this command reaches the network");
  assert.deepEqual(r.hit.prompt.input, { command: "curl example.com", description: "Run it" });
  const st = (await req("/api/state")).body.sessions.find((x) => x.id === s.id);
  assert.equal(st.pending, 1, "the session list shows that Enclawed asks");
  assert.equal((await req(`/api/sessions/${s.id}/answer`, { method: "POST", body: { rid: r.hit.rid, allow: true } })).body.ok, true);
  assert.equal((await req(`/api/sessions/${s.id}/answer`, { method: "POST", body: { rid: r.hit.rid, allow: true } })).body.ok, false, "answered once");
  r = await eventsUntil(s.id, (e) => e.kind === "message" && e.message.type === "user" && !e.own, { after: r.at });
  assert.equal(r.hit.message.message.content[0].content, "ran curl example.com");

  // Denied, with the person's words.
  await req(`/api/sessions/${s.id}/send`, { method: "POST", body: { text: "run rm -rf build" } });
  r = await eventsUntil(s.id, (e) => e.kind === "prompt", { after: r.at });
  await req(`/api/sessions/${s.id}/answer`, { method: "POST", body: { rid: r.hit.rid, allow: false, note: "not now" } });
  r = await eventsUntil(s.id, (e) => e.kind === "message" && e.message.type === "user" && !e.own, { after: r.at });
  assert.equal(r.hit.message.message.content[0].is_error, true);
  assert.equal(r.hit.message.message.content[0].content, "not now");
  assert.ok(r.seen.some((e) => e.kind === "prompt-closed" && e.answer === "denied"));

  // Stop: the turn is interrupted, a waiting prompt is withdrawn.
  await req(`/api/sessions/${s.id}/send`, { method: "POST", body: { text: "run sleep 100" } });
  r = await eventsUntil(s.id, (e) => e.kind === "prompt", { after: r.at });
  await req(`/api/sessions/${s.id}/interrupt`, { method: "POST", body: {} });
  r = await eventsUntil(s.id, (e) => e.kind === "prompt-closed" && e.answer === "cancelled", { after: r.at });

  // End, then remove.
  await req(`/api/sessions/${s.id}/stop`, { method: "POST", body: {} });
  r = await eventsUntil(s.id, (e) => e.kind === "exit", { after: r.at });
  assert.equal((await req(`/api/sessions/${s.id}/send`, { method: "POST", body: { text: "more" } })).body.ok, false);
  await req(`/api/sessions/${s.id}/close`, { method: "POST", body: {} });
  assert.equal((await req(`/api/sessions/${s.id}/events`)).status, 404);
  assert.ok((await req("/api/state")).body.recent.includes(fs.realpathSync(sb.project)), "the folder is remembered");
});

test("a session starts Claude Code as a host that answers its prompts: Claude Code's default mode, so Enclawed's questions reach the page", () => {
  const args = sessionArgs({ model: "sonnet" });
  assert.deepEqual(args.slice(0, 7), ["--output-format", "stream-json", "--input-format", "stream-json", "--verbose", "--permission-prompt-tool", "stdio"]);
  assert.deepEqual(args.slice(7), ["--model", "sonnet"]);
  assert.equal(effectivePermissionMode(args, { uid: 1000 }).source, "host");
  assert.deepEqual(promptView({ tool_name: "Edit", input: { file_path: "/x" }, decision_reason: { reason: "outside the project" }, hook_ask_reason: "Enclawed asks" }).reason, "Enclawed asks\noutside the project");
  assert.equal(promptView({ tool_name: "Read", input: {} }).reason, null);
});

test("project folders: a full path to an existing folder; the picker lists folders, not hidden ones", async () => {
  assert.throws(() => resolveFolder("", sb.home), /choose a project folder/);
  assert.throws(() => resolveFolder("relative/dir", sb.home), /full path/);
  assert.throws(() => resolveFolder(path.join(sb.home, "nope"), sb.home), /there is no folder/);
  fs.writeFileSync(path.join(sb.home, "file.txt"), "x");
  assert.throws(() => resolveFolder(path.join(sb.home, "file.txt"), sb.home), /is not a folder/);
  assert.equal(resolveFolder("~/code", sb.home), fs.realpathSync(path.join(sb.home, "code")));
  const l = listFolders(path.join(sb.home, "code"), sb.home);
  assert.deepEqual(l.dirs, ["app"]);
  assert.equal(listFolders(path.join(sb.home, "code", "app"), sb.home).git, true);
  assert.equal((await req("/api/sessions", { method: "POST", body: { cwd: "relative" } })).status, 400);
});

function lanReq(port, p, { method = "GET", body, headers = {} } = {}) {
  return new Promise((resolve, reject) => {
    const r = https.request({ host: "127.0.0.1", port, path: p, method, rejectUnauthorized: false, headers: { ...(body ? { "Content-Type": "application/json" } : {}), ...headers } }, (res) => {
      const cert = res.socket.getPeerCertificate?.();
      let data = "";
      res.on("data", (d) => (data += d));
      res.on("end", () => {
        let json = null;
        try {
          json = JSON.parse(data);
        } catch {
          json = null;
        }
        resolve({ status: res.statusCode, headers: res.headers, body: json, text: data, cert });
      });
    });
    r.on("error", reject);
    r.end(body ? JSON.stringify(body) : undefined);
  });
}

test("phone access: started from this computer's page only; paired devices only; pairing from the app, with the code shown here", async () => {
  const off = (await req("/api/state")).body.lan;
  assert.equal(off.on, false);
  const on = (await req("/api/lan", { method: "POST", body: { on: true } })).body;
  assert.equal(on.on, true);
  assert.match(on.fp, /^[0-9a-f]{64}$/);
  const port = on.port;

  // Unpaired: nothing.
  assert.equal((await lanReq(port, "/")).status, 403);
  assert.equal((await lanReq(port, "/api/state")).status, 403);
  const first = await lanReq(port, "/");
  assert.equal(first.cert.fingerprint256.replaceAll(":", "").toLowerCase(), on.fp, "the certificate the app pins");

  // Pairing by code: only the app; the code is shown on this computer's page only.
  assert.equal((await lanReq(port, "/api/pair/request", { method: "POST", body: { device: "Pixel" } })).status, 403);
  const asked = await lanReq(port, "/api/pair/request", { method: "POST", body: { device: "Pixel" }, headers: { "X-Enclawed-Code": "1" } });
  assert.equal(asked.status, 200);
  const shown = (await req("/api/state")).body.pairing;
  assert.equal(shown.length, 1);
  assert.equal(shown[0].device, "Pixel");
  assert.equal(shown[0].check, asked.body.check);
  const wrong = await lanReq(port, "/api/pair/confirm", { method: "POST", body: { rid: asked.body.rid, code: shown[0].code === "000000" ? "111111" : "000000" }, headers: { "X-Enclawed-Code": "1" } });
  assert.equal(wrong.status, 403);
  const ok = await lanReq(port, "/api/pair/confirm", { method: "POST", body: { rid: asked.body.rid, code: shown[0].code }, headers: { "X-Enclawed-Code": "1" } });
  assert.equal(ok.status, 200);
  const signin = await lanReq(port, `/?t=${encodeURIComponent(ok.body.token)}`);
  assert.equal(signin.status, 303);
  assert.match(signin.headers["set-cookie"][0], /HttpOnly; SameSite=Strict; Secure/);
  const phone = { Cookie: signin.headers["set-cookie"][0].split(";")[0] };
  const st = await lanReq(port, "/api/state", { headers: phone });
  assert.equal(st.status, 200);
  assert.equal(st.body.remote, true);
  assert.equal(st.body.lan, undefined, "a phone does not see phone access, pairing codes or devices");
  assert.equal(st.body.pairing, undefined);

  // What only this computer does: pairing more devices, phone access itself, quitting.
  for (const p of ["/api/lan/pair", "/api/lan", "/api/lan/forget", "/api/quit", "/api/claude/install"]) {
    assert.equal((await lanReq(port, p, { method: "POST", body: { on: false }, headers: phone })).status, 403, p);
  }

  // A QR code from this computer: a one-time link for the app.
  const qr = (await req("/api/lan/pair", { method: "POST", body: { name: "phone" } })).body;
  assert.match(qr.link, /^enclawedcode:\/\/pair\?u=https%3A%2F%2F.+&t=.+&fp=[0-9a-f]{64}&n=/);
  assert.match(qr.svg, /^<svg/);

  // Forgotten: the device is out.
  const dev = (await req("/api/state")).body.lan.devices.find((d) => d.name === "Pixel");
  assert.equal((await req("/api/lan/forget", { method: "POST", body: { id: dev.id } })).body.ok, true);
  assert.equal((await lanReq(port, "/api/state", { headers: phone })).status, 403);

  // Off: nothing listens.
  await req("/api/lan", { method: "POST", body: { on: false } });
  await assert.rejects(lanReq(port, "/"));
});

test("ecwctl web refuses to start inside an Enclawed Code session", async () => {
  let err = "";
  const code = await webCommand(["--no-open"], { write: () => true }, { write: (s) => ((err += s), true) }, { env: { ...sb.env, ECWCODE_SESSION: "1" } });
  assert.equal(code, 2);
  assert.match(err, /not for an agent/);
});

test("installing a reviewed Claude Code for a person with no terminal: the newest reviewed version, with Claude Code's own installer, only from this computer's page", async () => {
  assert.equal((await req("/api/claude/install", { method: "POST", body: {} })).body.version, "9.9.9");
  const newest = reviewedClaudeVersions().sort((a, b) => a.localeCompare(b, undefined, { numeric: true })).at(-1);
  let ran = null;
  const r = await installReviewedClaude({ env: sb.env, run: async (exe, args) => ((ran = [exe, args]), { code: 0, output: "\x1b[1mClaude Code installed\x1b[0m\n" }) });
  assert.equal(r.ok, true);
  assert.equal(r.version, newest);
  assert.equal(r.output, "Claude Code installed", "terminal colors removed");
  assert.match(ran[0], /^\/(usr\/)?bin\/bash$/);
  assert.equal(ran[1][0], "-c");
  assert.match(ran[1][1], new RegExp(`^set -o pipefail; "/(usr/)?bin/curl" -fsSL https://claude\\.ai/install\\.sh \\| "/(usr/)?bin/bash" -s ${newest.replaceAll(".", "\\.")}$`));
  const failed = await installReviewedClaude({ env: sb.env, run: async () => ({ code: 1, output: "no network" }) });
  assert.equal(failed.ok, false);
  assert.equal(failed.output, "no network");
});

test("with no terminal, a session starts only after the person's factor: a one-use unlock ticket is issued first; refused, nothing starts", async () => {
  const before = started.length;
  unlockResult = { ok: false, text: "two-factor is not set up yet: ecwctl auth enroll" };
  const r = await req("/api/sessions", { method: "POST", body: { cwd: sb.project } });
  assert.equal(r.status, 403);
  assert.match(r.body.error, /The session did not start: two-factor is not set up yet/);
  assert.equal(started.length, before, "no Claude Code was started");
  unlockResult = { ok: false, text: "Enclawed requires two-factor authentication, and no second factor is enrolled on this install.\nEnroll a FIDO2 security key: 1. install libfido2" };
  const r2 = await req("/api/sessions", { method: "POST", body: { cwd: sb.project } });
  assert.equal(r2.body.error, "The session did not start: set up two-factor first (Set up two-factor, above), then start again.", "no terminal steps on the page");
  unlockResult = { ok: true, text: "unlocked" };
  const ok = (await req("/api/sessions", { method: "POST", body: { cwd: sb.project, resume: "0123abcd-0000-4000-8000-000000000000" } })).body;
  assert.equal(started.at(-1).resume, "0123abcd-0000-4000-8000-000000000000", "Resume continues Claude Code's own session");
  assert.equal(unlocks.at(-1).cwd, fs.realpathSync(sb.project));
  assert.equal((await req("/api/sessions", { method: "POST", body: { cwd: sb.project, resume: "--dangerously-skip-permissions" } })).status, 400, "a resume id is only an id");
  await req(`/api/sessions/${ok.id}/close`, { method: "POST", body: {} });
});

test("signing in to Claude with no terminal: Claude Code's own sign-in, its link on the page, the code typed on the page", async () => {
  assert.deepEqual((await req("/api/claude/auth")).body, { found: true, loggedIn: false, method: "claude.ai" });
  const started1 = (await req("/api/claude/login", { method: "POST", body: {} })).body;
  assert.equal(started1.state, "waiting");
  assert.equal(started1.url, "https://claude.ai/oauth/authorize?abc");
  // A wrong code: Claude Code's own words, and a new sign-in can start.
  await req("/api/claude/login/code", { method: "POST", body: { code: "bad" } });
  let v;
  for (let i = 0; i < 50 && (v = (await req("/api/claude/login")).body).state === "checking"; i++) {
    await new Promise((r) => setTimeout(r, 100));
  }
  assert.equal(v.state, "failed");
  assert.match(v.message, /That code wasn't accepted/);
  assert.equal((await req("/api/claude/login/code", { method: "POST", body: { code: "late" } })).body.ok, false, "no sign-in waits for a code");
  // Console accounts, then the right code.
  const c = (await req("/api/claude/login", { method: "POST", body: { console: true } })).body;
  assert.match(c.url, /-console$/);
  assert.equal((await req("/api/claude/login/code", { method: "POST", body: { code: "a\nb" } })).body.ok, false, "one line only");
  await req("/api/claude/login/code", { method: "POST", body: { code: "good-code" } });
  for (let i = 0; i < 50 && (v = (await req("/api/claude/login")).body).state === "checking"; i++) {
    await new Promise((r) => setTimeout(r, 100));
  }
  assert.equal(v.state, "done");
  assert.equal((await req("/api/claude/auth")).body.loggedIn, true);
});

test("where the page runs: WSL on Windows (full protection, a Windows folder to start from), Windows itself and macOS (reduced, said plainly)", () => {
  const wsl = platformInfo({ WSL_DISTRO_NAME: "EnclawedCode", ECWCODE_DESKTOP: "windows-wsl", ECWCODE_WINDOWS_USER: "ada" }, { platform: "linux", exists: (p) => p === "/mnt/c/Users/ada" });
  assert.equal(wsl.kind, "windows-wsl");
  assert.match(wsl.note, /full protection/);
  assert.deepEqual(wsl.shortcuts, [{ label: "Windows: your user folder", path: "/mnt/c/Users/ada" }]);
  const win = platformInfo({}, { platform: "win32" });
  assert.equal(win.kind, "windows-native");
  assert.match(win.note, /reduced protection.*turn on WSL/s);
  assert.match(platformInfo({}, { platform: "darwin" }).note, /no sandbox .* asks you before each one/);
  assert.deepEqual(platformInfo({}, { platform: "linux" }), { kind: "linux", note: null, shortcuts: [] });
  // The note follows the framework's own answer (containment.containmentSupport), not the kind of machine alone.
  const mirrored = "the kernel refuses the name guard's seccomp listener because a process this one descends from already holds one (WSL 2 with networkingMode=mirrored does; so do LXD containers with system-call interception)";
  const wslEnv = { WSL_DISTRO_NAME: "EnclawedCode", ECWCODE_DESKTOP: "windows-wsl", ECWCODE_WINDOWS_USER: "ada" };
  const m = platformInfo(wslEnv, { platform: "linux", exists: () => false, support: { ok: false, reason: mirrored } });
  assert.doesNotMatch(m.note, /full protection/);
  assert.match(m.note, /cannot sandbox builds, tests and scripts here: WSL's mirrored networking is on/);
  assert.match(m.note, /remove the line networkingMode=mirrored from C:\\Users\\ada\\\.wslconfig/);
  assert.match(m.note, /asks you about each one instead/);
  assert.match(platformInfo(wslEnv, { platform: "linux", exists: () => false, support: { ok: true } }).note, /with its full protection/);
  const other = platformInfo(wslEnv, { platform: "linux", exists: () => false, support: { ok: false, reason: "bubblewrap (bwrap) is not installed" } });
  assert.match(other.note, /cannot sandbox builds, tests and scripts here \(bubblewrap \(bwrap\) is not installed\)/);
  assert.match(platformInfo({}, { platform: "linux", support: { ok: false, reason: "bubblewrap (bwrap) is not installed." } }).note, /cannot sandbox builds, tests and scripts on this machine \(bubblewrap \(bwrap\) is not installed\)\. It checks every action/);
});

test("opened from a menu or an app, Claude Code's folders join the PATH (Windows: its Path; macOS: Homebrew's too), after what is there", () => {
  const w = { USERPROFILE: "C:\\Users\\ada", Path: "C:\\Windows\\System32" };
  addClaudeFolders(w, "win32");
  assert.equal(w.Path, "C:\\Windows\\System32;C:\\Users\\ada\\.local\\bin;C:\\Users\\ada\\.claude\\local");
  const m = { HOME: "/Users/ada", PATH: "/usr/bin:/bin" };
  addClaudeFolders(m, "darwin");
  assert.equal(m.PATH, "/usr/bin:/bin:/Users/ada/.local/bin:/Users/ada/.claude/local:/opt/homebrew/bin:/usr/local/bin");
  addClaudeFolders(m, "darwin");
  assert.equal(m.PATH.split(":").length, 6, "added once");
  const w2 = { HOME: "/home/ada", PATH: "/usr/bin:/bin", WSL_DISTRO_NAME: "EnclawedCode" };
  addClaudeFolders(w2, "linux", (p) => p === "/mnt/c/Windows/System32/cmd.exe");
  assert.equal(w2.PATH, "/usr/bin:/bin:/home/ada/.local/bin:/home/ada/.claude/local:/mnt/c/Windows/System32", "in WSL without Windows' PATH, the passkey page can still open on Windows");
});

test("installing a reviewed Claude Code on Windows itself: Claude Code's PowerShell installer, for the reviewed version", async () => {
  const newest = reviewedClaudeVersions().sort((a, b) => a.localeCompare(b, undefined, { numeric: true })).at(-1);
  let ran = null;
  const r = await installReviewedClaude({ platform: "win32", env: { ...sb.env, SystemRoot: "C:\\Windows", ECWCODE_CLAUDE_PATH: "" }, run: async (exe, args) => ((ran = [exe, args]), { code: 0, output: "done\r\n" }) });
  assert.equal(r.ok, true);
  assert.equal(ran[0], "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe");
  assert.deepEqual(ran[1].slice(0, 5), ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command"]);
  assert.equal(ran[1][5], `& ([scriptblock]::Create((Invoke-RestMethod -UseBasicParsing https://claude.ai/install.ps1))) ${newest}`);
});

test("one page per person: opening Enclawed Code again opens the page already running (its address, not a second page); quitting it frees the next start", async () => {
  const start = () =>
    new Promise((resolve, reject) => {
      const p = spawn(process.execPath, ctlArgv(sb, ["web", "--no-open"]), { env: { ...sb.env }, cwd: sb.project, stdio: ["ignore", "pipe", "pipe"] });
      let out = "";
      p.stdout.on("data", (d) => {
        out += d;
        const m = /Enclawed Code: (http:\/\/127\.0\.0\.1:\d+\/\?t=[0-9a-f]+)\n(.*)/.exec(out);
        if (m) {
          resolve({ p, url: m[1], again: /already open/.test(m[2]) });
        }
      });
      p.on("exit", (c) => (out.includes("Enclawed Code:") ? null : reject(new Error(`exited ${c}: ${out}`))));
    });
  const first = await start();
  assert.equal(first.again, false);
  const second = await start();
  assert.equal(second.again, true);
  assert.equal(second.url, first.url, "the same page");
  await new Promise((r) => second.p.once("exit", r));
  const c = (await fetch(first.url, { redirect: "manual" })).headers.get("set-cookie").split(";")[0];
  const base = first.url.slice(0, first.url.indexOf("/?t="));
  await fetch(`${base}/api/quit`, { method: "POST", headers: { Cookie: c, "Content-Type": "application/json" }, body: "{}" });
  await new Promise((r) => (first.p.exitCode !== null ? r() : first.p.once("exit", r)));
  const third = await start();
  assert.equal(third.again, false, "a new page after the old one quit");
  assert.notEqual(third.url, first.url);
  third.p.kill("SIGTERM");
  await new Promise((r) => third.p.once("exit", r));
});
