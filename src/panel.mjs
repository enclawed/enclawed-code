// `ecwctl panel`: Enclawed Code's control panel, for people who do not use a
// terminal. A page on this computer only (127.0.0.1, a random port and a
// random token in the address the panel opens), served by this process:
//
//   - status: Enclawed Code, the Claude Code it runs (a reviewed version?),
//     two-factor setup, VS Code and the desktop app connected or not;
//   - set up two-factor (the passkey ceremony opens in the browser, as from
//     a terminal), connect or disconnect VS Code (vscode-settings.mjs);
//   - the kept versions of files (history), restored with your passkey;
//   - the audit log's check.
//
// Every action is one of ecwctl's own, run in this process; the person at the
// page counts as the person at a terminal (cli-util.mjs setPanelPerson), so
// every factor is still checked: the passkey in the browser, an Enclaweder's
// code typed on this page. Disconnecting VS Code weakens protection and needs
// the passkey too. The page and its API answer only requests that name this
// panel's own address and carry its token; nothing is cached, framed or sent
// anywhere else.

import { randomBytes, timingSafeEqual } from "node:crypto";
import http from "node:http";
import { panelPage } from "./panel-page.mjs";
import { panelActions } from "./panel-actions.mjs";

export const PANEL_HELP = `usage: ecwctl panel [--no-open] [--port N]

Opens Enclawed Code's control panel in your browser: status, two-factor setup,
VS Code connection, file history and restore, and the audit check. The panel
runs until you close it (Ctrl+C here, or "Close panel" on the page).
`;

export const SECURITY_HEADERS = {
  "Cache-Control": "no-store",
  "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  "Referrer-Policy": "no-referrer",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Cross-Origin-Resource-Policy": "same-origin",
  "Cross-Origin-Opener-Policy": "same-origin",
};

/**
 * Start the panel's server. `actions` replaces the real actions (tests).
 * @returns {Promise<{ url: string, port: number, token: string, close: () => Promise<void>, closed: Promise<void>, ask: (q: string) => Promise<string> }>}
 */
export async function startPanel({ port = 0, actions = null, env = process.env } = {}) {
  const token = randomBytes(24).toString("hex");
  const tokenBuf = Buffer.from(token);
  let closeResolve;
  const closed = new Promise((r) => {
    closeResolve = r;
  });
  const person = questionChannel();
  const act = actions ?? panelActions({ env, person });
  const api = panelApi({ act, person });
  const page = panelPage();

  const server = http.createServer(async (req, res) => {
    const origin = `http://127.0.0.1:${server.address().port}`;
    const send = (status, body, type = "application/json; charset=utf-8") => {
      res.writeHead(status, { ...SECURITY_HEADERS, "Content-Type": type });
      res.end(type.startsWith("application/json") ? JSON.stringify(body) : body);
    };
    // Only this panel's own address: a page elsewhere that resolves a name to 127.0.0.1 (DNS rebinding) is refused.
    if (req.headers.host !== origin.slice("http://".length)) {
      return send(421, { error: "wrong host" });
    }
    if (req.headers.origin && req.headers.origin !== origin) {
      return send(403, { error: "wrong origin" });
    }
    const url = new URL(req.url, origin);
    if (req.method === "GET" && url.pathname === "/") {
      return send(200, page.html, "text/html; charset=utf-8");
    }
    if (req.method === "GET" && url.pathname === "/panel.js") {
      return send(200, page.js, "text/javascript; charset=utf-8");
    }
    if (req.method === "GET" && url.pathname === "/panel.css") {
      return send(200, page.css, "text/css; charset=utf-8");
    }
    if (!url.pathname.startsWith("/api/")) {
      return send(404, { error: "not found" });
    }
    const given = Buffer.from(String(req.headers["x-panel-token"] ?? ""));
    if (given.length !== tokenBuf.length || !timingSafeEqual(given, tokenBuf)) {
      return send(403, { error: "this panel's address has a different token; open the panel again" });
    }
    let body = {};
    if (req.method === "POST") {
      if (!String(req.headers["content-type"] ?? "").startsWith("application/json")) {
        return send(415, { error: "JSON only" });
      }
      try {
        body = JSON.parse((await readBody(req, 64 * 1024)) || "{}");
      } catch {
        return send(400, { error: "not JSON" });
      }
    }
    const route = `${req.method} ${url.pathname}`;
    if (route === "POST /api/close") {
      send(200, { ok: true });
      setImmediate(() => close());
      return;
    }
    try {
      const r = await api(route, body);
      return r === undefined ? send(404, { error: "not found" }) : send(200, r);
    } catch (err) {
      return send(500, { ok: false, text: String(err?.message ?? err) });
    }
  });
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, "127.0.0.1", resolve);
  });
  const actualPort = server.address().port;
  async function close() {
    person.cancel();
    await new Promise((r) => server.close(() => r()));
    server.closeAllConnections?.();
    closeResolve();
  }
  return { url: `http://127.0.0.1:${actualPort}/?t=${token}`, port: actualPort, token, close, closed, ask: (q) => person.ask(q) };
}

export function readBody(req, max) {
  return new Promise((resolve, reject) => {
    let n = 0;
    const parts = [];
    req.on("data", (c) => {
      n += c.length;
      if (n > max) {
        reject(new Error("too large"));
        req.destroy();
        return;
      }
      parts.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(parts).toString("utf8")));
    req.on("error", reject);
  });
}

/**
 * The panel's API, for this panel's server and for the web interface (web.mjs):
 * `route` is "METHOD /api/path"; the result to send, or undefined for no such route.
 */
export function panelApi({ act, person }) {
  let busy = Promise.resolve();
  // One action at a time: a verification never overlaps another.
  const serialize = (fn) => {
    const run = busy.then(fn, fn);
    busy = run.catch(() => {});
    return run;
  };
  return async (route, body = {}) => {
    switch (route) {
      case "GET /api/status":
        return await act.status();
      case "GET /api/history":
        return await act.history();
      case "GET /api/question":
        return person.pending();
      case "POST /api/answer":
        return { ok: person.answer(String(body.id ?? ""), String(body.value ?? "")) };
      default:
        break;
    }
    const action = {
      "POST /api/audit": () => act.audit(),
      "POST /api/enroll": () => act.enroll(),
      "POST /api/vscode": () => act.vscode(Boolean(body.connect)),
      "POST /api/restore": () => act.restore(String(body.id ?? "")),
    }[route];
    return action ? await serialize(action) : undefined;
  };
}

/** A question for the person at the page (an Enclaweder's code): asked, shown, answered once. */
export function questionChannel({ timeoutMs = 300_000 } = {}) {
  let current = null;
  return {
    ask(text) {
      if (current) {
        current.reject(new Error("a newer question replaced this one"));
      }
      return new Promise((resolve, reject) => {
        const id = randomBytes(8).toString("hex");
        const timer = setTimeout(() => {
          current = null;
          reject(new Error("nobody answered the question on the panel within 5 minutes"));
        }, timeoutMs);
        current = {
          id,
          text: String(text),
          resolve: (v) => {
            clearTimeout(timer);
            resolve(v);
          },
          reject: (e) => {
            clearTimeout(timer);
            reject(e);
          },
        };
      });
    },
    pending() {
      return current ? { id: current.id, text: current.text } : null;
    },
    answer(id, value) {
      if (!current || current.id !== id) {
        return false;
      }
      const c = current;
      current = null;
      c.resolve(value);
      return true;
    },
    cancel() {
      current?.reject(new Error("the panel closed"));
      current = null;
    },
  };
}

/** `ecwctl panel`: start, open the browser, run until closed. */
export async function panelCommand(args, out, err, { env = process.env } = {}) {
  const { parseFlags, positiveInt, setPanelPerson } = await import("./cli-util.mjs");
  const { flags } = parseFlags(args, { bool: ["--no-open", "--help"], value: ["--port"], maxPositionals: 0 });
  if (flags["--help"]) {
    out.write(PANEL_HELP);
    return 0;
  }
  if (env.ECWCODE_SESSION === "1") {
    err.write("ecwctl: the control panel is for you, not for an agent: open it from your desktop (or a terminal of your own), not inside an Enclawed Code session\n");
    return 2;
  }
  // Opened from an applications menu, the panel may not have the folders Claude Code's own
  // installers use on its PATH (a login shell adds them): they are added after the PATH it has.
  const home = env.HOME;
  if (home && process.platform !== "win32") {
    const have = (env.PATH ?? "").split(":");
    const extra = [`${home}/.local/bin`, `${home}/.claude/local`].filter((d) => !have.includes(d));
    if (extra.length) {
      env.PATH = [...have.filter(Boolean), ...extra].join(":");
      if (env !== process.env) {
        process.env.PATH = env.PATH;
      }
    }
  }
  const port = flags["--port"] !== undefined ? positiveInt(flags["--port"], "--port") : 0;
  const panel = await startPanel({ port, env });
  // The page's person: questions go there (cli-util.mjs).
  setPanelPerson({ ask: panel.ask });
  out.write(`Enclawed Code's control panel: ${panel.url}\n(keep this open; close it with Ctrl+C or "Close panel" on the page)\n`);
  if (!flags["--no-open"]) {
    const { isWsl, openTarget, which } = await import("./report.mjs");
    const { spawnSync } = await import("node:child_process");
    const opened = openTarget({ env, platform: process.platform, wsl: isWsl(env), has: (n) => Boolean(which(n, env)), run: (c, a, o) => spawnSync(c, a, o) }, "url", panel.url);
    if (!opened.ok) {
      out.write("Open that address in your browser.\n");
    }
  }
  const stop = () => panel.close();
  process.once("SIGINT", stop);
  process.once("SIGTERM", stop);
  await panel.closed;
  setPanelPerson(null);
  return 0;
}
