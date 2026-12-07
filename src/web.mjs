// `ecwctl web`: Enclawed Code in the browser, for people who use Claude Code only
// through a GUI. Sessions with Claude Code in any project folder, Enclawed's questions
// as Allow and Deny on the page, and the control panel (panel.mjs) beside them.
//
//   - On this computer: a page at 127.0.0.1, a random port, opened in the browser with
//     a one-time token in its address that becomes a cookie only this page can read.
//   - Phone access (--lan, or "Phone access" on the page): the same page over HTTPS on
//     the local network, to the Enclawed Code app for Android (android/) or any
//     browser, for paired devices only (web-lan.mjs: QR code or a 6-digit code shown
//     here; the certificate is made here once and pinned by the app).
//
// Each session is an ecwcode session (web-claude.mjs): started through ecwcode-wrap,
// activated with Enclawed's second factor, every tool call decided by Enclawed's
// hooks. The page decides nothing: it shows the questions Enclawed asks and carries
// the person's answers. Pairing, the paired devices and phone access itself are
// managed only from this computer's own page.

import { randomBytes, timingSafeEqual } from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import { panelApi, questionChannel, readBody, SECURITY_HEADERS } from "./panel.mjs";
import { panelPage } from "./panel-page.mjs";
import { qrSvg } from "./qr.mjs";
import { startSession } from "./web-claude.mjs";
import { webPage } from "./web-page.mjs";

export const WEB_HELP = `usage: ecwctl web [--lan] [--no-open] [--port N] [--lan-port N]

Opens Enclawed Code in your browser: Claude Code sessions in your project folders,
Enclawed's questions answered on the page, and the control panel.

  --lan          also on your local network, over HTTPS, for paired phones (the
                 Enclawed Code app for Android) and browsers; pair them from the page
  --no-open      print the address instead of opening the browser
  --port N       this computer's page on port N (default: any free port)
  --lan-port N   the network address on port N (default 8443, or any free port)

It runs until you close it (Ctrl+C here, or "Quit" on the page). Closing it ends
its sessions.
`;

const MAX_SESSIONS = 8;
const POLL_MS = 25_000;

/**
 * Start the web interface. Test seams: `actions` (the panel's), `sessionFactory`
 * (web-claude.mjs startSession), `stateDir` (where phone access keeps its certificate
 * and paired devices), `home` (the folder picker's start).
 */
export async function startWeb({ unlock = unlockForSession, claudeAuthFactory = claudeSignIn, installClaude = installReviewedClaude, port = 0, lanPort = 8443, lan = false, env = process.env, actions = null, sessionFactory = startSession, stateDir = null, home = env.HOME || os.homedir(), log = () => {}, advertise = true, sandbox = sandboxSupport } = {}) {
  const token = randomBytes(24).toString("hex");
  const person = questionChannel();
  const act = actions ?? (await import("./panel-actions.mjs")).panelActions({ env, person });
  const panel = panelApi({ act, person });
  const page = webPage();
  const embedded = panelPage({ embedded: true });
  const sessions = new Map();
  const claudeAuth = claudeAuthFactory({ env, onChange: () => wake() });
  const waiters = new Set();
  let closeResolve;
  const closed = new Promise((r) => {
    closeResolve = r;
  });
  const stateRoot = stateDir ?? (await import("./paths.mjs")).appStateDir(env);
  const recentFile = path.join(stateRoot, "web", "recent.json");

  // ---- phone access (web-lan.mjs), started and stopped from this computer's page ----
  let lanState = null;
  const pairingCodes = new Map();
  async function lanStart() {
    if (lanState) {
      return lanState.info();
    }
    const L = await import("./web-lan.mjs");
    const tls = L.loadOrCreateTls(stateRoot);
    const devices = L.createDevices(stateRoot);
    const name = os.hostname();
    const pairing = L.createPairing({
      devices,
      name,
      fp: tls.fp,
      onCode: (c) => {
        pairingCodes.set(c.rid, { ...c, expires: Date.now() + c.seconds * 1000 });
        log(`A device asks to pair: ${c.device}. Its code: ${c.code} (check ${c.check})`);
        wake();
      },
      onDone: ({ rid }) => {
        pairingCodes.delete(rid);
        wake();
      },
    });
    const server = https.createServer({ cert: tls.cert, key: tls.key }, (req, res) => handle(req, res, { remote: true }));
    const bound = await listen(server, lanPort, "0.0.0.0").catch(() => listen(server, 0, "0.0.0.0"));
    const urls = L.lanAddresses().map((ip) => `https://${ip}:${bound}`);
    let ad = null;
    if (advertise) {
      try {
        ad = L.advertise({ instance: `Enclawed Code on ${name}`, port: bound, txt: { v: "1", n: name, fp: tls.fp, p: String(bound) }, log });
      } catch {
        ad = null;
      }
    }
    lanState = {
      server,
      devices,
      pairing,
      tls,
      port: bound,
      urls,
      L,
      ad,
      info: () => ({ on: true, port: bound, urls, fp: tls.fp, check: L.checkOf(tls.fp), devices: devices.list() }),
    };
    log(`Phone access is on: ${urls.join(", ") || `port ${bound} (no network address found)`}`);
    return lanState.info();
  }
  async function lanStop() {
    if (!lanState) {
      return;
    }
    const s = lanState;
    lanState = null;
    pairingCodes.clear();
    s.ad?.stop?.();
    await new Promise((r) => s.server.close(() => r()));
    s.server.closeAllConnections?.();
  }

  // ---- long polls: a change anywhere wakes every waiting page ----
  function wake() {
    for (const w of [...waiters]) {
      w();
    }
  }

  // A session starts with no terminal, so the launcher needs a one-use unlock ticket (ecwctl auth
  // unlock): issued here, in this process, when the person presses Start. The factor is asked as
  // at the control panel: the passkey's page opens in the browser, an Enclaweder's code on this page.
  let starting = Promise.resolve();
  async function addSession({ cwd, model, resume }) {
    if ([...sessions.values()].filter((s) => s.state !== "ended").length >= MAX_SESSIONS) {
      throw httpError(429, `at most ${MAX_SESSIONS} sessions run at once: stop one first`);
    }
    const dir = resolveFolder(cwd, home);
    const run = starting.then(() => unlock({ env, cwd: dir }));
    starting = run.catch(() => {});
    const u = await run;
    if (!u.ok) {
      if (/no second factor is enrolled/i.test(u.text)) {
        throw httpError(403, "The session did not start: set up two-factor first (Set up two-factor, above), then start again.");
      }
      throw httpError(403, `The session did not start: ${u.text || "two-factor was not completed"}`);
    }
    const s = sessionFactory({ cwd: dir, env, model: model || null, resume: resume || null, onEvent: () => wake() });
    sessions.set(s.id, s);
    remember(recentFile, dir);
    wake();
    return s.summary();
  }

  // What the framework's containment says about this machine, asked once (it probes the kernel).
  const support = await sandbox();
  const state = (remote) => ({
    sessions: [...sessions.values()].map((s) => s.summary()),
    question: person.pending(),
    recent: readRecent(recentFile),
    home,
    platform: platformInfo(env, { support }),
    remote,
    ...(remote ? {} : { lan: lanState ? lanState.info() : { on: false }, pairing: [...pairingCodes.values()].filter((c) => c.expires > Date.now()).map(({ device, code, check, expires }) => ({ device, code, check, expires })) }),
  });

  // ---- one handler for both listeners ----
  async function handle(req, res, { remote }) {
    const send = (status, body, type = "application/json; charset=utf-8", extra = {}) => {
      res.writeHead(status, { ...SECURITY_HEADERS, ...(remote ? { "Strict-Transport-Security": "max-age=31536000" } : {}), "Content-Type": type, ...extra });
      res.end(type.startsWith("application/json") ? JSON.stringify(body) : body);
    };
    const hostHeader = String(req.headers.host ?? "");
    if (!remote && hostHeader !== `127.0.0.1:${localPort}`) {
      // Only this page's own address: a page elsewhere that resolves a name to 127.0.0.1 (DNS rebinding) is refused.
      return send(421, { error: "wrong host" });
    }
    const origin = `${remote ? "https" : "http"}://${hostHeader}`;
    if (req.headers.origin && req.headers.origin !== origin) {
      return send(403, { error: "wrong origin" });
    }
    const url = new URL(req.url, origin);
    const cookieName = remote ? "ecw_web" : `ecw_web_${localPort}`;
    let body = {};
    if (req.method === "POST") {
      if (!String(req.headers["content-type"] ?? "").startsWith("application/json")) {
        return send(415, { error: "JSON only" });
      }
      try {
        body = JSON.parse((await readBody(req, 256 * 1024)) || "{}");
      } catch {
        return send(400, { error: "not JSON" });
      }
    }
    // Pairing (network only, before a device holds a secret): the code is shown on this computer's page.
    if (remote && req.method === "POST" && (url.pathname === "/api/pair/request" || url.pathname === "/api/pair/confirm")) {
      // Only the app (or a page that sets this header, which a page on another site cannot without asking first).
      if (req.headers["x-enclawed-code"] !== "1") {
        return send(403, { error: "pair from the Enclawed Code app" });
      }
      try {
        const r = url.pathname.endsWith("request") ? lanState.pairing.request(body, req.socket.remoteAddress ?? "?") : lanState.pairing.confirm(body);
        return send(200, r);
      } catch (err) {
        return send(err.status ?? 400, { error: err.message });
      }
    }
    // The secret in the address (this computer's token, or a paired device's) becomes a cookie; the address is then clean.
    const given = url.searchParams.get("t");
    if (req.method === "GET" && url.pathname === "/" && given) {
      if (!signedIn(given, remote)) {
        return send(403, "This address is not valid any more. Open Enclawed Code again, or pair this device again.", "text/plain; charset=utf-8");
      }
      return send(303, "", "text/plain", { Location: "/", "Set-Cookie": `${cookieName}=${encodeURIComponent(given)}; Path=/; HttpOnly; SameSite=Strict${remote ? "; Secure; Max-Age=31536000" : ""}` });
    }
    const who = signedIn(cookies(req)[cookieName], remote);
    if (!who) {
      if (req.method === "GET" && url.pathname === "/") {
        return send(403, remote ? "This device is not paired with this computer. Pair it in the Enclawed Code app, or with the QR code on the computer." : "Open Enclawed Code again from your applications menu (this page needs the address it opens).", "text/plain; charset=utf-8");
      }
      return send(403, { error: "not signed in" });
    }
    const files = {
      "/": [page.html, "text/html; charset=utf-8"],
      "/web.js": [page.js, "text/javascript; charset=utf-8"],
      "/web.css": [page.css, "text/css; charset=utf-8"],
      "/panel": [embedded.html, "text/html; charset=utf-8"],
      "/panel.js": [embedded.js, "text/javascript; charset=utf-8"],
      "/panel.css": [embedded.css, "text/css; charset=utf-8"],
    };
    if (req.method === "GET" && files[url.pathname]) {
      return send(200, ...files[url.pathname]);
    }
    if (!url.pathname.startsWith("/api/")) {
      return send(404, { error: "not found" });
    }
    const route = `${req.method} ${url.pathname}`;
    try {
      // This computer only: phone access, pairing, quitting.
      const localOnly = {
        "POST /api/lan": async () => (body.on ? await lanStart() : (await lanStop(), { on: false })),
        "POST /api/lan/pair": async () => {
          const info = await lanStart();
          const url0 = lanState.urls[0];
          if (!url0) {
            throw httpError(409, "this computer has no address on a network: connect it to Wi-Fi or a cable first");
          }
          const secret = lanState.devices.issue(String(body.name || "a phone"), { pendingMs: 10 * 60_000 });
          const link = lanState.L.pairingLink({ url: url0, token: secret, fp: info.fp, name: os.hostname() });
          return { link, svg: qrSvg(link, { scale: 5 }), check: info.check, urls: info.urls, expiresInMinutes: 10 };
        },
        "POST /api/lan/forget": async () => ({ ok: Boolean(lanState?.devices.forget(String(body.id ?? ""))), lan: lanState?.info() ?? { on: false } }),
        "POST /api/claude/install": async () => await installClaude({ env }),
        "POST /api/quit": async () => {
          setImmediate(() => close());
          return { ok: true };
        },
      }[route];
      if (localOnly) {
        if (remote) {
          return send(403, { error: "only on the computer itself" });
        }
        return send(200, await localOnly());
      }
      if (route === "GET /api/state") {
        return send(200, state(remote));
      }
      if (route === "GET /api/wait") {
        // Wait for any change (sessions, questions, pairing), then the page reads what it needs.
        const since = Number(url.searchParams.get("v") ?? 0);
        const version = () => [...sessions.values()].reduce((n, s) => n + s.seq, 0) + sessions.size * 1e9 + (person.pending() ? 7 : 0) + pairingCodes.size * 13;
        if (version() !== since) {
          return send(200, { v: version() });
        }
        await waitFor(waiters, POLL_MS, req);
        return send(200, { v: version() });
      }
      if (route === "GET /api/folders") {
        return send(200, listFolders(url.searchParams.get("path") || home, home));
      }
      if (route === "POST /api/sessions") {
        const resume = body.resume ? String(body.resume) : null;
        if (resume && !/^[0-9a-f-]{8,64}$/i.test(resume)) {
          return send(400, { error: "not a Claude Code session id" });
        }
        return send(200, await addSession({ cwd: String(body.cwd ?? ""), model: body.model ? String(body.model) : null, resume }));
      }
      // Claude Code's own sign-in (claude auth login), with no terminal: its page's link, and the code it shows typed here.
      if (route === "GET /api/claude/auth") {
        return send(200, await claudeAuth.status());
      }
      if (route === "GET /api/claude/login") {
        return send(200, claudeAuth.signIn());
      }
      if (route === "POST /api/claude/login") {
        return send(200, await claudeAuth.start({ console: body.console === true, openBrowser: !remote }));
      }
      if (route === "POST /api/claude/login/code") {
        return send(200, claudeAuth.code(String(body.code ?? "")));
      }
      if (route === "POST /api/claude/login/cancel") {
        return send(200, claudeAuth.cancel());
      }
      const m = url.pathname.match(/^\/api\/sessions\/([a-f0-9]{6,32})(?:\/(events|send|answer|interrupt|stop|close))?$/);
      if (m) {
        const s = sessions.get(m[1]);
        if (!s) {
          return send(404, { error: "no such session (it may have been closed)" });
        }
        const op = `${req.method} ${m[2] ?? ""}`;
        if (op === "GET events") {
          const after = Number(url.searchParams.get("after") ?? 0);
          if (s.seq <= after && s.state !== "ended") {
            await waitFor(waiters, POLL_MS, req);
          }
          return send(200, { summary: s.summary(), events: s.events(after) });
        }
        if (op === "POST send") {
          return send(200, { ok: s.send(body.text) });
        }
        if (op === "POST answer") {
          return send(200, { ok: s.answer(String(body.rid ?? ""), body.allow === true, String(body.note ?? "")) });
        }
        if (op === "POST interrupt") {
          return send(200, { ok: s.interrupt() });
        }
        if (op === "POST stop") {
          s.stop();
          return send(200, { ok: true });
        }
        if (op === "POST close") {
          s.stop();
          sessions.delete(s.id);
          wake();
          return send(200, { ok: true });
        }
        return send(404, { error: "not found" });
      }
      // The control panel's own API (panel.mjs), for /panel.
      if (route === "POST /api/close") {
        return send(200, { ok: true });
      }
      const r = await panel(route, body);
      return r === undefined ? send(404, { error: "not found" }) : send(200, r);
    } catch (err) {
      return send(err.status ?? 500, { ok: false, error: String(err?.message ?? err) });
    }
  }

  function signedIn(secret, remote) {
    if (!secret) {
      return null;
    }
    if (!remote) {
      const a = Buffer.from(String(secret));
      const b = Buffer.from(token);
      return a.length === b.length && timingSafeEqual(a, b) ? { local: true } : null;
    }
    return lanState?.devices.check(String(secret)) ?? null;
  }

  const local = http.createServer((req, res) => handle(req, res, { remote: false }));
  const localPort = await listen(local, port, "127.0.0.1");
  if (lan) {
    await lanStart();
  }

  async function close() {
    person.cancel();
    claudeAuth.cancel();
    for (const s of sessions.values()) {
      s.stop();
    }
    wake();
    await lanStop();
    await new Promise((r) => local.close(() => r()));
    local.closeAllConnections?.();
    closeResolve();
  }

  return {
    url: `http://127.0.0.1:${localPort}/?t=${token}`,
    port: localPort,
    token,
    close,
    closed,
    ask: (q) => person.ask(q),
    lan: () => (lanState ? lanState.info() : { on: false }),
    sessions,
  };
}

/** `ecwctl web`: start, open the browser, run until closed. */
export async function webCommand(args, out, err, { env = process.env } = {}) {
  const { parseFlags, positiveInt, setPanelPerson } = await import("./cli-util.mjs");
  const { flags } = parseFlags(args, { bool: ["--no-open", "--help", "--lan"], value: ["--port", "--lan-port"], maxPositionals: 0 });
  if (flags["--help"]) {
    out.write(WEB_HELP);
    return 0;
  }
  if (env.ECWCODE_SESSION === "1") {
    err.write("ecwctl: the web interface is for you, not for an agent: open it from your desktop (or a terminal of your own), not inside an Enclawed Code session\n");
    return 2;
  }
  addClaudeFolders(env);
  const port = flags["--port"] !== undefined ? positiveInt(flags["--port"], "--port") : 0;
  const lanPort = flags["--lan-port"] !== undefined ? positiveInt(flags["--lan-port"], "--lan-port") : 8443;
  const { appStateDir } = await import("./paths.mjs");
  const { VERSION } = await import("./version.mjs");
  const instanceFile = path.join(appStateDir(env), "web", "instance.json");
  const openUrl = async (url) => {
    if (flags["--no-open"]) {
      return;
    }
    const { isWsl, openTarget, which } = await import("./report.mjs");
    const { spawnSync } = await import("node:child_process");
    const opened = openTarget({ env, platform: process.platform, wsl: isWsl(env), has: (n) => Boolean(which(n, env)), run: (c, a, o) => spawnSync(c, a, o) }, "url", url);
    if (!opened.ok) {
      out.write("Open that address in your browser.\n");
    }
  };
  // One per person: opening Enclawed Code again (its menu entry, its app) opens the page already
  // running; one of another version (an update) is quit first.
  if (flags["--port"] === undefined) {
    const running = await runningInstance(instanceFile);
    if (running && running.version === VERSION) {
      if (flags["--lan"]) {
        await instanceRequest(running, "POST", "/api/lan", { on: true }).catch(() => null);
      }
      out.write(`Enclawed Code: ${running.url}\n(already open)\n`);
      await openUrl(running.url);
      return 0;
    }
    if (running) {
      await instanceRequest(running, "POST", "/api/quit", {}).catch(() => null);
      await waitGone(running.pid, 10_000);
    }
  }
  const web = await startWeb({ port, lanPort, lan: Boolean(flags["--lan"]), env, log: (line) => out.write(`${line}\n`) });
  setPanelPerson({ ask: web.ask });
  writeInstance(instanceFile, { pid: process.pid, url: web.url, version: VERSION, started: new Date().toISOString() });
  web.closed.then(() => {
    try {
      if (JSON.parse(fs.readFileSync(instanceFile, "utf8")).pid === process.pid) {
        fs.rmSync(instanceFile, { force: true });
      }
    } catch {
      // gone already
    }
  });
  out.write(`Enclawed Code: ${web.url}\n(keep this open; close it with Ctrl+C or "Quit" on the page)\n`);
  await openUrl(web.url);
  const stop = () => web.close();
  process.once("SIGINT", stop);
  process.once("SIGTERM", stop);
  await web.closed;
  setPanelPerson(null);
  return 0;
}

// ---------- helpers ----------

/**
 * Opened from an applications menu or an app, the PATH lacks what a login shell adds: the
 * folders Claude Code's installers use (and Homebrew's, on macOS). Added after the PATH it has.
 */
export function addClaudeFolders(env, platform = process.platform, exists = fs.existsSync) {
  const home = env.HOME || env.USERPROFILE || os.homedir();
  const sep = platform === "win32" ? ";" : ":";
  const key = platform === "win32" ? Object.keys(env).find((k) => k.toUpperCase() === "PATH") ?? "Path" : "PATH";
  const have = String(env[key] ?? "").split(sep);
  const want =
    platform === "win32"
      ? [path.win32.join(home, ".local", "bin"), path.win32.join(home, ".claude", "local")]
      : [
          `${home}/.local/bin`,
          `${home}/.claude/local`,
          ...(platform === "darwin" ? ["/opt/homebrew/bin", "/usr/local/bin"] : []),
          // In WSL without Windows' PATH (the Windows installer's own distro): Windows' System32, so the
          // browser can still be opened on Windows for the passkey (cmd.exe, rundll32.exe).
          ...(platform === "linux" && env.WSL_DISTRO_NAME && exists("/mnt/c/Windows/System32/cmd.exe") ? ["/mnt/c/Windows/System32"] : []),
        ];
  const extra = want.filter((d) => !have.includes(d));
  if (extra.length) {
    env[key] = [...have.filter(Boolean), ...extra].join(sep);
    if (env !== process.env) {
      process.env[key] = env[key];
    }
  }
}

/** The page already running for this person: its record, if its process lives and its address still takes its token. */
export async function runningInstance(file) {
  let rec;
  try {
    rec = JSON.parse(fs.readFileSync(file, "utf8"));
  } catch {
    return null;
  }
  if (!Number.isInteger(rec?.pid) || typeof rec.url !== "string" || !/^http:\/\/127\.0\.0\.1:\d+\/\?t=[0-9a-f]{48}$/.test(rec.url)) {
    return null;
  }
  try {
    process.kill(rec.pid, 0);
  } catch {
    return null;
  }
  try {
    const r = await fetch(rec.url, { redirect: "manual", signal: AbortSignal.timeout(3000) });
    return r.status === 303 ? { ...rec, cookie: String(r.headers.get("set-cookie") ?? "").split(";")[0] } : null;
  } catch {
    return null;
  }
}

/** A request to the running page, as the person (its cookie). */
async function instanceRequest(rec, method, p, body) {
  const base = rec.url.slice(0, rec.url.indexOf("/?t="));
  const r = await fetch(`${base}${p}`, { method, headers: { Cookie: rec.cookie, "Content-Type": "application/json" }, body: JSON.stringify(body), signal: AbortSignal.timeout(5000) });
  return r.json();
}

async function waitGone(pid, ms) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    try {
      process.kill(pid, 0);
    } catch {
      return true;
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  return false;
}

function writeInstance(file, rec) {
  try {
    fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    const tmp = `${file}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, `${JSON.stringify(rec)}\n`, { mode: 0o600 });
    fs.renameSync(tmp, file);
  } catch {
    // only for opening it again
  }
}

/** Where this page runs, for the person: the protection it has here, and folders to start from. */
/**
 * Can builds, tests and scripts run sandboxed here? The framework's own answer
 * (containment.containmentSupport: Linux namespaces, bubblewrap, and the name
 * guard's seccomp listener), or null where it has none to give (not Linux).
 */
export async function sandboxSupport() {
  if (process.platform !== "linux") {
    return null;
  }
  try {
    const { containment } = await import("./kit.mjs");
    const r = containment.containmentSupport();
    return r?.ok ? { ok: true } : { ok: false, reason: String(r?.reason ?? "the containment is not available") };
  } catch (err) {
    return { ok: false, reason: `the containment could not be checked (${err?.message ?? err})` };
  }
}

/**
 * Where Enclawed Code runs and what protection that gives, for the page. `support`: sandboxSupport()
 * (null: not known; the note then says what this kind of machine gives when nothing is missing).
 */
export function platformInfo(env = process.env, { platform = process.platform, exists = fs.existsSync, support = null } = {}) {
  const desktop = String(env.ECWCODE_DESKTOP ?? "");
  const wsl = Boolean(env.WSL_DISTRO_NAME) || desktop === "windows-wsl";
  const shortcuts = [];
  let note = null;
  let kind = platform === "darwin" ? "macos" : platform === "win32" ? "windows-native" : wsl ? "windows-wsl" : "linux";
  const unsandboxed = support && !support.ok ? support.reason.replace(/[.\s]+$/, "") : null;
  if (kind === "windows-wsl") {
    const user = env.ECWCODE_WINDOWS_USER || null;
    if (!unsandboxed) {
      note = "Enclawed Code runs in WSL on this PC, with its full protection: builds, tests and scripts run sandboxed. Your Windows files are under /mnt/c.";
    } else if (/networkingMode=mirrored/.test(unsandboxed)) {
      note =
        `Enclawed Code runs in WSL on this PC, but cannot sandbox builds, tests and scripts here: WSL's mirrored networking is on, and it holds the kernel feature the sandbox needs (a seccomp listener). Enclawed Code asks you about each one instead. ` +
        `To have the sandbox, remove the line networkingMode=mirrored from ${user ? `C:\\Users\\${user}\\.wslconfig` : "the .wslconfig file in your Windows user folder"}, then restart WSL (or the PC) and open Enclawed Code again: this note says whether it works. Your Windows files are under /mnt/c.`;
    } else {
      note = `Enclawed Code runs in WSL on this PC, but cannot sandbox builds, tests and scripts here (${unsandboxed}). It asks you about each one instead. Your Windows files are under /mnt/c.`;
    }
    const winHome = user ? `/mnt/c/Users/${user}` : null;
    if (winHome && exists(winHome)) {
      shortcuts.push({ label: "Windows: your user folder", path: winHome });
    } else if (exists("/mnt/c/Users")) {
      shortcuts.push({ label: "Windows: C:\\Users", path: "/mnt/c/Users" });
    }
  } else if (kind === "windows-native") {
    note = "Enclawed Code runs directly on Windows, with reduced protection: it checks every action, but cannot sandbox builds, tests and scripts here, so it asks you about them (or refuses them). For full protection, turn on WSL (Windows Subsystem for Linux) and open Enclawed Code again: it then runs there.";
  } else if (kind === "macos") {
    note = "On macOS, Enclawed Code checks every action but has no sandbox for builds, tests and scripts yet: it asks you before each one runs, every time.";
  } else if (kind === "linux" && unsandboxed) {
    note = `Enclawed Code cannot sandbox builds, tests and scripts on this machine (${unsandboxed}). It checks every action and asks you about each of those instead.`;
  }
  return { kind, note, shortcuts };
}

/** The one-use unlock ticket a session started from the page needs (ecwctl auth unlock, in this process). */
export async function unlockForSession() {
  const { runCtl } = await import("./panel-actions.mjs");
  const r = await runCtl(["auth", "unlock", "--uses", "1", "--minutes", "5"]);
  const text = `${r.out}${r.err}`.replace(/^ecwctl: /gm, "").trim();
  return { ok: r.code === 0, text };
}

/**
 * Claude Code's own sign-in for a person with no terminal: `claude auth login` (your own Claude
 * Code, as `claude` would sign in), its sign-in link shown on the page, the code the sign-in page
 * shows typed on the page and given to it. Claude Code keeps the login as it always does;
 * Enclawed Code never reads it. `spawnFn` and `claudePath` replace the real ones (tests).
 */
export function claudeSignIn({ env = process.env, onChange = () => {}, spawnFn = null, claudePath = null } = {}) {
  let current = null;
  const locate = async () => claudePath ?? (await import("./claude.mjs")).locateClaude(env);
  const view = () => (current ? { state: current.state, url: current.url, message: current.message } : { state: "none" });
  return {
    async status() {
      const claude = await locate();
      if (!claude) {
        return { found: false, loggedIn: false };
      }
      const r = await runQuiet(spawnFn, claude, ["auth", "status"], env, 15_000);
      try {
        const j = JSON.parse(r.output);
        return { found: true, loggedIn: j.loggedIn === true, method: j.authMethod ?? null };
      } catch {
        return { found: true, loggedIn: false, method: null };
      }
    },
    async start({ console: useConsole = false, openBrowser = true } = {}) {
      this.cancel();
      const claude = await locate();
      if (!claude) {
        throw httpError(409, "Claude Code is not installed yet: install it first");
      }
      const spawn = spawnFn ?? (await import("node:child_process")).spawn;
      const childEnv = { ...env, ...(openBrowser ? {} : { BROWSER: "/bin/true" }) };
      delete childEnv.ECWCODE_SESSION;
      const child = spawn(claude, ["auth", "login", ...(useConsole ? ["--console"] : [])], { env: childEnv, stdio: ["pipe", "pipe", "pipe"], windowsHide: true });
      const me = { child, state: "starting", url: null, message: null, output: "" };
      current = me;
      const timer = setTimeout(() => child.kill("SIGTERM"), 15 * 60_000);
      timer.unref?.();
      const take = (d) => {
        me.output = (me.output + d).slice(-8000);
        const m = /https:\/\/\S+/.exec(me.output.replace(/\x1b\[[0-9;]*[A-Za-z]/g, ""));
        if (m && !me.url) {
          me.url = m[0];
          me.state = "waiting";
          onChange();
        }
      };
      child.stdout.on("data", take);
      child.stderr.on("data", take);
      child.stdin.on("error", () => {});
      child.on("error", (e) => {
        me.state = "failed";
        me.message = e.message;
        onChange();
      });
      child.on("close", (code) => {
        clearTimeout(timer);
        if (me.state === "cancelled") {
          return;
        }
        const clean = me.output.replace(/\x1b\[[0-9;]*[A-Za-z]/g, "").replace(/https:\/\/\S+/g, "").replace(/Paste code here if prompted >/g, "").trim();
        me.state = code === 0 ? "done" : "failed";
        me.message = code === 0 ? "Signed in to Claude." : clean.split("\n").filter(Boolean).slice(-2).join(" ") || `Claude Code's sign-in ended (${code})`;
        onChange();
      });
      // The link appears within a moment; the page shows it.
      for (let i = 0; i < 100 && me.state === "starting"; i++) {
        await new Promise((r) => setTimeout(r, 100));
      }
      return view();
    },
    code(code) {
      const c = String(code).trim();
      if (!current || current.state !== "waiting" || !c || c.length > 4096 || /[\r\n]/.test(c)) {
        return { ok: false, ...view() };
      }
      current.state = "checking";
      current.child.stdin.write(`${c}\n`);
      onChange();
      return { ok: true, ...view() };
    },
    signIn: view,
    cancel() {
      if (current && (current.state === "starting" || current.state === "waiting" || current.state === "checking")) {
        current.state = "cancelled";
        current.child.kill("SIGTERM");
      }
      return { ok: true };
    },
  };
}

async function runQuiet(spawnFn, exe, args, env, ms) {
  const spawn = spawnFn ?? (await import("node:child_process")).spawn;
  return await new Promise((resolve) => {
    const child = spawn(exe, args, { env, stdio: ["ignore", "pipe", "pipe"], windowsHide: true });
    let output = "";
    const t = setTimeout(() => child.kill("SIGTERM"), ms);
    child.stdout.on("data", (d) => (output += d));
    child.on("error", () => resolve({ code: 127, output }));
    child.on("close", (code) => {
      clearTimeout(t);
      resolve({ code, output });
    });
  });
}

/**
 * Install the newest Claude Code version Enclawed Code has reviewed, with Claude Code's own
 * native installer (or npm, for an npm installation), for a person with no terminal. Claude
 * Code's later updates keep it under ~/.local/share/claude/versions, where the launcher
 * finds it (claude-terms.mjs installedReviewedClaude). `run` replaces the real run (tests).
 */
export async function installReviewedClaude({ env = process.env, run = null, platform = process.platform } = {}) {
  const { reviewedClaudeVersions } = await import("./claude-terms.mjs");
  const { locateClaude } = await import("./claude.mjs");
  const { trustedBinary } = await import("./trusted-bin.mjs");
  const versions = reviewedClaudeVersions();
  if (!versions?.length) {
    throw httpError(500, "this installation's record of reviewed Claude Code versions is unreadable");
  }
  const version = [...versions].sort((a, b) => a.localeCompare(b, undefined, { numeric: true })).at(-1);
  if (!/^\d+\.\d+\.\d+$/.test(version)) {
    throw httpError(500, "a reviewed version is not a plain version number");
  }
  let real = "";
  try {
    real = fs.realpathSync(locateClaude(env) ?? "");
  } catch {
    real = "";
  }
  const npmInstall = real.includes(`node_modules${path.sep}@anthropic-ai${path.sep}claude-code`);
  if (platform === "win32" && !npmInstall) {
    // Claude Code's own Windows installer (PowerShell), for the version reviewed.
    const ps = path.win32.join(env.SystemRoot || env.SYSTEMROOT || "C:\\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
    const r = await (run ?? defaultRun(env))(ps, ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", `& ([scriptblock]::Create((Invoke-RestMethod -UseBasicParsing https://claude.ai/install.ps1))) ${version}`]);
    return finish(r, version, "native");
  }
  const bash = trustedBinary("bash");
  const curl = trustedBinary("curl");
  let cmd;
  if (npmInstall) {
    cmd = ["npm", ["install", "-g", `@anthropic-ai/claude-code@${version}`]];
  } else {
    if (!bash || !curl) {
      throw httpError(409, "installing Claude Code needs bash and curl in the system folders");
    }
    cmd = [bash, ["-c", `set -o pipefail; "${curl}" -fsSL https://claude.ai/install.sh | "${bash}" -s ${version}`]];
  }
  const r = await (run ?? defaultRun(env))(...cmd);
  return finish(r, version, npmInstall ? "npm" : "native");
}

function finish(r, version, how) {
  const tail = String(r.output ?? "").replace(/\x1b\[[0-9;]*[A-Za-z]/g, "").replace(/\r/g, "").trim().split("\n").slice(-12).join("\n");
  return { ok: r.code === 0, version, how, output: tail };
}

function defaultRun(env) {
  return async (exe, args) => {
    const { spawn } = await import("node:child_process");
    return await new Promise((resolve) => {
      const child = spawn(exe, args, { env, stdio: ["ignore", "pipe", "pipe"], windowsHide: true });
      let output = "";
      child.stdout.on("data", (d) => (output += d));
      child.stderr.on("data", (d) => (output += d));
      child.on("error", (e) => resolve({ code: 127, output: e.message }));
      child.on("close", (code) => resolve({ code, output }));
    });
  };
}

function httpError(status, message) {
  return Object.assign(new Error(message), { status });
}

function listen(server, port, host) {
  return new Promise((resolve, reject) => {
    const onError = (e) => reject(e);
    server.once("error", onError);
    server.listen(port, host, () => {
      server.off("error", onError);
      resolve(server.address().port);
    });
  });
}

function waitFor(waiters, ms, req) {
  return new Promise((resolve) => {
    const done = () => {
      clearTimeout(t);
      waiters.delete(done);
      resolve();
    };
    const t = setTimeout(done, ms);
    waiters.add(done);
    req.once("close", done);
  });
}

function cookies(req) {
  const out = {};
  for (const part of String(req.headers.cookie ?? "").split(";")) {
    const i = part.indexOf("=");
    if (i > 0) {
      try {
        out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
      } catch {
        // a cookie that is not ours
      }
    }
  }
  return out;
}

/** A project folder: absolute (or ~), existing, a directory. */
export function resolveFolder(p, home) {
  let dir = String(p ?? "").trim();
  if (!dir) {
    throw httpError(400, "choose a project folder");
  }
  if (dir === "~" || dir.startsWith("~/")) {
    dir = path.join(home, dir.slice(1));
  }
  if (!path.isAbsolute(dir)) {
    throw httpError(400, "the project folder must be a full path");
  }
  let st;
  try {
    st = fs.statSync(dir);
  } catch {
    throw httpError(400, `there is no folder ${dir}`);
  }
  if (!st.isDirectory()) {
    throw httpError(400, `${dir} is not a folder`);
  }
  return fs.realpathSync(dir);
}

/** The folders in `p` (not hidden ones), for choosing a project folder. */
export function listFolders(p, home) {
  const dir = resolveFolder(p, home);
  let dirs = [];
  try {
    dirs = fs
      .readdirSync(dir, { withFileTypes: true })
      .filter((d) => !d.name.startsWith(".") && (d.isDirectory() || (d.isSymbolicLink() && isDir(path.join(dir, d.name)))))
      .map((d) => d.name)
      .sort((a, b) => a.localeCompare(b))
      .slice(0, 500);
  } catch {
    dirs = [];
  }
  const parent = path.dirname(dir);
  return { path: dir, parent: parent !== dir ? parent : null, dirs, git: fs.existsSync(path.join(dir, ".git")) };
}

function isDir(p) {
  try {
    return fs.statSync(p).isDirectory();
  } catch {
    return false;
  }
}

function readRecent(file) {
  try {
    return JSON.parse(fs.readFileSync(file, "utf8")).folders.filter((f) => typeof f === "string" && isDir(f)).slice(0, 10);
  } catch {
    return [];
  }
}

function remember(file, dir) {
  try {
    const list = [dir, ...readRecent(file).filter((f) => f !== dir)].slice(0, 10);
    fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    fs.writeFileSync(file, `${JSON.stringify({ folders: list }, null, 2)}\n`, { mode: 0o600 });
  } catch {
    // only a convenience
  }
}
