// The Claude Code versions Enclawed Code runs with.
//
// Enclawed Code runs Claude Code under Anthropic's terms, reviewed in
// docs/legal-review.md (the terms are web pages, checked at every release).
// A session starts with a Claude Code version listed in
// legal/reviewed-terms.json (`claudeCode.versions`, part of this installation's
// measured code), or with a NEWER version once it has passed Enclawed Code's
// compatibility check on this machine (claude-compat.mjs: one scripted session
// proving the hooks, a hook's deny and a failing hook are all enforced), so the
// newest Enclawed Code always runs with the latest Claude Code. An older
// unreviewed version, a newer one that failed the check, and a version that
// cannot be read refuse (fail closed). No environment variable, setting or
// opt-out changes this.
//
// Inside its own sessions Enclawed Code turns off Claude Code's automatic
// updates with Claude Code's documented variables (DISABLE_AUTOUPDATER and
// DISABLE_UPDATES, https://code.claude.com/docs/en/setup#disable-auto-updates),
// in the session's environment and its generated --settings. The person's own
// settings are never changed.

import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { readCompat } from "./claude-compat.mjs";
import { APP_ROOT } from "./paths.mjs";

/** The reviewed-terms record shipped with this installation. */
export const REVIEWED_TERMS_FILE = path.join(APP_ROOT, "legal", "reviewed-terms.json");

/** Claude Code's documented variables that stop its updates (set only inside Enclawed Code's sessions). */
export const SESSION_UPDATE_ENV = Object.freeze({ DISABLE_AUTOUPDATER: "1", DISABLE_UPDATES: "1" });

const VERSION_RE = /^\d+\.\d+\.\d+$/;

/** The reviewed Claude Code versions, or null when the record is unreadable or malformed. */
export function reviewedClaudeVersions(file = REVIEWED_TERMS_FILE) {
  try {
    const doc = JSON.parse(fs.readFileSync(file, "utf8"));
    const v = doc?.claudeCode?.versions;
    if (!Array.isArray(v) || v.length === 0 || !v.every((x) => typeof x === "string" && VERSION_RE.test(x))) {
      return null;
    }
    return [...v];
  } catch {
    return null;
  }
}

function newest(versions) {
  return [...versions].sort((a, b) => {
    const x = a.split(".").map(Number);
    const y = b.split(".").map(Number);
    return x[0] - y[0] || x[1] - y[1] || x[2] - y[2];
  })[versions.length - 1];
}

/**
 * How to install `version` for the installation at `claudePath` (Claude Code's documented
 * commands, https://code.claude.com/docs/en/setup#install-a-specific-version and #install-with-npm).
 */
export function installReviewedCommand(claudePath, version) {
  let real = claudePath ?? "";
  try {
    real = fs.realpathSync(claudePath);
  } catch {
    /* as given */
  }
  const native = `curl -fsSL https://claude.ai/install.sh | bash -s ${version}`;
  const npm = `npm install -g @anthropic-ai/claude-code@${version}`;
  if (real.includes(`${path.sep}.local${path.sep}share${path.sep}claude${path.sep}versions${path.sep}`)) {
    return `this is a native installation: ${native}`;
  }
  if (real.includes(`node_modules${path.sep}@anthropic-ai${path.sep}claude-code`)) {
    return `this is an npm installation: ${npm}`;
  }
  return `with Claude Code's native installer: ${native} (or, for an npm installation: ${npm})`;
}

/**
 * A reviewed Claude Code already installed beside an unreviewed one: with Claude Code's native
 * installer every version stays under ~/.local/share/claude/versions/<version>, so after an update
 * to a version Enclawed Code has not reviewed, the newest reviewed one is usually still there. Only
 * that same native install is looked at (the directory the unreviewed binary lives in), and a
 * candidate counts only when it is an executable regular file named exactly like a reviewed version
 * and reports that version itself (`readVersion`, claude --version). Null when there is none.
 * @returns {{ path: string, version: string } | null}
 */
export function installedReviewedClaude(claudePath, { readVersion, file = REVIEWED_TERMS_FILE } = {}) {
  const reviewed = reviewedClaudeVersions(file);
  if (!reviewed || typeof readVersion !== "function") {
    return null;
  }
  let real;
  try {
    real = fs.realpathSync(claudePath);
  } catch {
    return null;
  }
  const dir = path.dirname(real);
  if (path.basename(path.dirname(dir)) !== "claude" || path.basename(dir) !== "versions") {
    return null; // not Claude Code's native versions directory
  }
  const order = (v) => v.split(".").map(Number);
  const cmp = (a, b) => {
    const x = order(a);
    const y = order(b);
    for (let i = 0; i < 3; i++) {
      if (x[i] !== y[i]) {
        return x[i] - y[i];
      }
    }
    return 0;
  };
  for (const v of [...reviewed].sort(cmp).reverse()) {
    const candidate = path.join(dir, v);
    try {
      const st = fs.lstatSync(candidate);
      if (!st.isFile() || (st.mode & 0o111) === 0) {
        continue;
      }
    } catch {
      continue;
    }
    if (readVersion(candidate) === v) {
      return { path: candidate, version: v };
    }
  }
  return null;
}

/**
 * The gate. `version`: what `claude --version` printed (claude.mjs claudeVersion), or null.
 * A newer version than every reviewed one is decided by its compatibility check on this computer
 * (`compat`: claude-compat.mjs readCompat): passed, it runs; failed, it refuses; never checked, it
 * refuses with "claude-version-unchecked", which the launcher answers by running the check.
 * @returns {{ ok: true, version: string, checked?: true } | { ok: false, code: "claude-version-unreadable" | "claude-version-unreviewed" | "claude-version-unchecked" | "claude-version-incompatible" | "reviewed-terms-unreadable", message: string }}
 */
export function claudeVersionGate(version, claudePath, { file = REVIEWED_TERMS_FILE, compat = (v, p) => readCompat(v, p) } = {}) {
  const reviewed = reviewedClaudeVersions(file);
  if (!reviewed) {
    return { ok: false, code: "reviewed-terms-unreadable", message: `the list of reviewed Claude Code versions (${file}) cannot be read; reinstall Enclawed Code` };
  }
  const list = reviewed.join(", ");
  const how = installReviewedCommand(claudePath, newest(reviewed));
  if (typeof version !== "string" || !VERSION_RE.test(version)) {
    return {
      ok: false,
      code: "claude-version-unreadable",
      message: `the version of Claude Code at ${claudePath} could not be read, so Enclawed Code cannot tell whether it runs under terms it has reviewed. Enclawed Code was reviewed with Claude Code ${list}. To install a reviewed version, ${how}`,
    };
  }
  const later = (a, b) => {
    const x = a.split(".").map(Number);
    const y = b.split(".").map(Number);
    return x[0] - y[0] || x[1] - y[1] || x[2] - y[2];
  };
  if (!reviewed.includes(version) && later(version, newest(reviewed)) > 0) {
    // Newer than every reviewed version: it runs once it has passed the compatibility check here.
    const checked = compat(version, claudePath);
    if (checked?.ok) {
      return { ok: true, version, checked: true };
    }
    if (checked && !checked.ok) {
      return {
        ok: false,
        code: "claude-version-incompatible",
        message: `Claude Code ${version} (${claudePath}) failed Enclawed Code's compatibility check: ${checked.reason}. Enclawed Code does not start a session with it; update Enclawed Code (npm install -g enclawed-code@latest), or install Claude Code ${newest(reviewed)}: ${how}`,
      };
    }
    return {
      ok: false,
      code: "claude-version-unchecked",
      message: `Claude Code ${version} (${claudePath}) is newer than the versions Enclawed Code was reviewed with (${list}) and has not been checked on this computer yet. ecwcode checks it before its first session (a few seconds), or run: ecwctl claude check`,
    };
  }
  if (!reviewed.includes(version)) {
    return {
      ok: false,
      code: "claude-version-unreviewed",
      message: `Claude Code ${version} (${claudePath}) is not a version Enclawed Code has reviewed; reviewed: ${list}. A newer Claude Code may come with new terms that Enclawed Code has not reviewed yet (docs/legal-review.md), so Enclawed Code does not start a session with it. To install a reviewed version, ${how}`,
    };
  }
  return { ok: true, version };
}

const NOT_CLAUDE = new Set(["sh", "bash", "dash", "zsh", "ksh", "fish", "busybox", "env", "node", "nodejs", "bun", "timeout", "nice", "nohup", "stdbuf"]);

function parentOf(pid, run) {
  if (process.platform === "linux") {
    try {
      const stat = fs.readFileSync(`/proc/${pid}/stat`, "utf8");
      const ppid = Number(stat.slice(stat.lastIndexOf(")") + 2).split(" ")[1]);
      return Number.isInteger(ppid) ? ppid : null;
    } catch {
      return null;
    }
  }
  const r = run("/bin/ps", ["-o", "ppid=", "-p", String(pid)], { encoding: "utf8", timeout: 5000 });
  const ppid = Number(String(r.stdout ?? "").trim());
  return Number.isInteger(ppid) && ppid > 0 ? ppid : null;
}

function exeOf(pid, run) {
  if (process.platform === "linux") {
    try {
      return fs.readlinkSync(`/proc/${pid}/exe`);
    } catch {
      return null;
    }
  }
  const r = run("/bin/ps", ["-o", "comm=", "-p", String(pid)], { encoding: "utf8", timeout: 5000 });
  const exe = String(r.stdout ?? "").trim();
  return exe.startsWith("/") ? exe : null;
}

/**
 * The executable of the Claude Code that runs this hook (managed mode, where no launcher started
 * it): the nearest ancestor process that is not a shell, `env` or a JavaScript runtime. Null when
 * none is found.
 */
export function claudeAncestorExecutable({ run = null } = {}) {
  const runner = run ?? spawnSync;
  let pid = process.ppid;
  for (let i = 0; i < 8 && pid && pid > 1; i++) {
    const exe = exeOf(pid, runner);
    if (exe && !NOT_CLAUDE.has(path.basename(exe).replace(/\.exe$/i, ""))) {
      return exe;
    }
    pid = parentOf(pid, runner);
  }
  return null;
}

/**
 * The gate for a managed hook (no launcher): the version of the Claude Code that runs it.
 * `version`: the suite's stand-in (authority.mjs managedClaudeVersion), else read from the ancestor.
 */
export function managedClaudeVersionGate({ env = process.env, testVersion = undefined, readVersion }) {
  if (testVersion !== undefined) {
    return claudeVersionGate(testVersion, "(the suite's Claude Code)");
  }
  const exe = claudeAncestorExecutable();
  const version = exe ? readVersion(exe, env) : null;
  return checkedGate(version, exe ?? "(the Claude Code that runs this hook)", env);
}

/**
 * The gate, with a newer Claude Code checked here first when it never was (claude-compat-cli.mjs,
 * a few seconds, once per binary; the result is recorded): for callers that are not the launcher
 * (a managed hook, the control panel, ecwctl status), so a current Claude Code never shows as
 * unsupported only because it was not checked yet.
 */
export function checkedGate(version, claudePath, env = process.env) {
  let g = claudeVersionGate(version, claudePath, { compat: (v, p) => readCompat(v, p, { env }) });
  if (!g.ok && g.code === "claude-version-unchecked") {
    spawnSync(process.execPath, [new URL("./claude-compat-cli.mjs", import.meta.url).pathname, claudePath, version], { env: { ...env }, encoding: "utf8", timeout: 180_000, windowsHide: true });
    g = claudeVersionGate(version, claudePath, { compat: (v, p) => readCompat(v, p, { env }) });
  }
  return g;
}
