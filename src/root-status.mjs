// The hardware root's state as each running launcher sees it, for `ecwctl status` (read-only).
//
// The held root lives in the launcher process; another process cannot ask it without opening the
// device. So each launcher that holds a root writes a small status file in Enclawed Code's state
// directory, at most every few seconds and on every change: the root's status (OK = CLEAN,
// CHECKING, HALT = anything latched), when its last heartbeat was answered, and a short device id.
// `ecwctl status` only reads these files (no device, no hidraw), skipping launchers that are gone.

import fs from "node:fs";
import path from "node:path";
import { appStateDir } from "./paths.mjs";

const WRITE_EVERY_MS = 5000;

export function rootStatusDir(env = process.env) {
  return path.join(appStateDir(env), "root-status");
}

/** The status word shown for a root status: OK, CHECKING, HALT (latched), or the status itself when unknown. */
export function rootStateWord(status) {
  if (status === "CLEAN") {
    return "OK";
  }
  if (status === "CHECKING") {
    return "CHECKING";
  }
  return typeof status === "string" && status ? "HALT" : "unknown";
}

/**
 * The launcher's writer: `tick({ status, serial, ok })` after each health check (ok: the heartbeat
 * was answered); `stop()` removes the file. Writes atomically, only on a change or every few seconds.
 */
export function rootStatusWriter({ env = process.env, nonce, pid = process.pid, now = () => Date.now() } = {}) {
  const dir = rootStatusDir(env);
  const file = path.join(dir, `${pid}.json`);
  let last = null;
  let lastOkAt = null;
  let wroteAt = 0;
  return {
    file,
    tick({ status, serial = null, ok = false }) {
      const t = now();
      if (ok) {
        lastOkAt = t;
      }
      const doc = { v: 1, pid, nonce: typeof nonce === "string" ? nonce.slice(0, 16) : null, status: String(status ?? "unknown"), device: serial ? String(serial).slice(0, 12) : null, lastOkAt };
      const key = JSON.stringify({ ...doc, lastOkAt: null });
      if (key === last && t - wroteAt < WRITE_EVERY_MS) {
        return;
      }
      try {
        fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
        const tmp = `${file}.tmp`;
        fs.writeFileSync(tmp, JSON.stringify({ ...doc, at: t }), { mode: 0o600 });
        fs.renameSync(tmp, file);
        last = key;
        wroteAt = t;
      } catch {
        /* a status line is a convenience: never a reason to stop the session */
      }
    },
    stop() {
      fs.rmSync(file, { force: true });
    },
  };
}

const pidAlive = (pid) => {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err.code === "EPERM";
  }
};

/** The status lines for `ecwctl status`: one per running launcher that holds a root, or one saying none does. */
export function rootStatusLines({ env = process.env, alive = pidAlive, now = () => Date.now() } = {}) {
  let names = [];
  try {
    names = fs.readdirSync(rootStatusDir(env)).filter((n) => /^\d+\.json$/.test(n));
  } catch {
    names = [];
  }
  const lines = [];
  for (const n of names.sort()) {
    let d;
    try {
      d = JSON.parse(fs.readFileSync(path.join(rootStatusDir(env), n), "utf8"));
    } catch {
      continue;
    }
    if (!Number.isInteger(d?.pid) || !alive(d.pid)) {
      continue;
    }
    const age = Number.isFinite(d.lastOkAt) ? `last heartbeat answered ${Math.max(0, Math.round((now() - d.lastOkAt) / 1000))} s ago` : "no heartbeat answered yet";
    lines.push(`hardware root: ${rootStateWord(d.status)}${d.status && rootStateWord(d.status) === "HALT" ? ` (${String(d.status).slice(0, 40)})` : ""}, device ${d.device ?? "unknown"}, ${age} (launch ${d.nonce ? d.nonce.slice(0, 8) : "?"}, pid ${d.pid})`);
  }
  return lines.length ? lines : ["hardware root: absent (no running Enclawed Code session holds one)"];
}
