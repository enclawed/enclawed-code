// VS Code's setting that starts each Claude Code panel through Enclawed Code
// (claudeCode.claudeProcessWrapper, wrap.mjs), read and changed only when the
// person asks at the control panel (panel.mjs). VS Code's settings files are
// JSON with comments: a file with comments is edited in place, as text, so the
// person's comments and layout stay; every change is preceded by a copy of the
// file beside it.

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export const WRAPPER_KEY = "claudeCode.claudeProcessWrapper";

/**
 * The settings files VS Code (and its Insiders build and VSCodium) reads on
 * this machine that exist: the desktop's user settings, and the machine
 * settings of a VS Code server (Remote - WSL, Remote - SSH), which apply to the
 * extension when it runs here.
 * @returns {{ file: string, kind: "user"|"remote" }[]}
 */
export function vscodeSettingsFiles({ env = process.env, home = env.HOME || os.homedir(), platform = process.platform } = {}) {
  const userRoots =
    platform === "darwin"
      ? [path.join(home, "Library", "Application Support")]
      : platform === "win32"
        ? [env.APPDATA ?? path.join(home, "AppData", "Roaming")]
        : [env.XDG_CONFIG_HOME || path.join(home, ".config")];
  const out = [];
  for (const root of userRoots) {
    for (const product of ["Code", "Code - Insiders", "VSCodium"]) {
      const dir = path.join(root, product, "User");
      if (isDir(dir)) {
        out.push({ file: path.join(dir, "settings.json"), kind: "user" });
      }
    }
  }
  for (const server of [".vscode-server", ".vscode-server-insiders", ".vscodium-server"]) {
    const dir = path.join(home, server, "data", "Machine");
    if (isDir(path.join(home, server))) {
      out.push({ file: path.join(dir, "settings.json"), kind: "remote" });
    }
  }
  return out;
}

function isDir(p) {
  try {
    return fs.statSync(p).isDirectory();
  } catch {
    return false;
  }
}

const KEY_RE = /"claudeCode\.claudeProcessWrapper"\s*:\s*"((?:[^"\\]|\\.)*)"/;

/** The wrapper a settings file names, or null. */
export function wrapperIn(file) {
  let text;
  try {
    text = fs.readFileSync(file, "utf8");
  } catch {
    return null;
  }
  const m = KEY_RE.exec(stripComments(text));
  return m ? JSON.parse(`"${m[1]}"`) : null;
}

/**
 * Point the setting at `wrap` (or remove it, `wrap` null). Returns what was
 * done; refuses a file it cannot change safely (not an object, or the key
 * present in a form other than one string).
 * @returns {{ ok: true, changed: boolean, backup: string|null } | { ok: false, reason: string }}
 */
export function setWrapper(file, wrap) {
  let text = "";
  try {
    text = fs.readFileSync(file, "utf8");
  } catch (err) {
    if (err?.code !== "ENOENT") {
      return { ok: false, reason: `${file} cannot be read (${err.code ?? err.message})` };
    }
  }
  const bare = stripComments(text);
  if (bare.trim() !== "" && !/^\s*\{/.test(bare)) {
    return { ok: false, reason: `${file} is not a JSON object` };
  }
  const occurrences = (bare.match(/"claudeCode\.claudeProcessWrapper"\s*:/g) ?? []).length;
  const asString = (bare.match(new RegExp(KEY_RE.source, "g")) ?? []).length;
  if (occurrences !== asString || occurrences > 1) {
    return { ok: false, reason: `${file} sets ${WRAPPER_KEY} in a form Enclawed Code does not change; edit it in VS Code` };
  }
  const current = occurrences ? wrapperIn(file) : null;
  if (current === wrap || (wrap === null && occurrences === 0)) {
    return { ok: true, changed: false, backup: null };
  }
  let next;
  if (occurrences === 1) {
    // Edit the one entry where it is, in the text as written (comments are kept).
    const m = locateKey(text);
    if (!m) {
      return { ok: false, reason: `${file} sets ${WRAPPER_KEY} where Enclawed Code cannot change it (inside a comment-like string); edit it in VS Code` };
    }
    next = wrap === null ? removeEntry(text, m) : text.slice(0, m.valueStart) + JSON.stringify(wrap) + text.slice(m.valueEnd);
  } else if (bare.trim() === "") {
    next = `{\n  ${JSON.stringify(WRAPPER_KEY)}: ${JSON.stringify(wrap)}\n}\n`;
  } else {
    // The first entry of the object; VS Code accepts the trailing comma before a closing brace.
    const brace = text.indexOf("{", firstCodeIndex(text));
    const empty = /^\s*\}/.test(stripComments(text.slice(brace + 1)));
    next = `${text.slice(0, brace + 1)}\n  ${JSON.stringify(WRAPPER_KEY)}: ${JSON.stringify(wrap)}${empty ? "" : ","}${text.slice(brace + 1)}`;
  }
  let backup = null;
  if (text !== "") {
    const stamp = new Date().toISOString().replace(/[:.]/g, "-");
    for (let n = 0; ; n++) {
      backup = `${file}.enclawed-backup-${stamp}${n ? `-${n}` : ""}`;
      try {
        fs.copyFileSync(file, backup, fs.constants.COPYFILE_EXCL);
        break;
      } catch (err) {
        if (err?.code !== "EEXIST" || n > 99) {
          throw err;
        }
      }
    }
  }
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.enclawed-tmp-${process.pid}`;
  fs.writeFileSync(tmp, next, { mode: 0o600, flag: "wx" });
  fs.renameSync(tmp, file);
  if (wrapperIn(file) !== wrap) {
    return { ok: false, reason: `${file} did not read back as intended; the copy before the change is ${backup}` };
  }
  return { ok: true, changed: true, backup };
}

/** The text with // and /* *\/ comments replaced by spaces (strings kept), same length. */
export function stripComments(text) {
  let out = "";
  for (let i = 0; i < text.length; ) {
    const c = text[i];
    if (c === '"') {
      let j = i + 1;
      while (j < text.length && text[j] !== '"') {
        j += text[j] === "\\" ? 2 : 1;
      }
      out += text.slice(i, j + 1);
      i = j + 1;
    } else if (c === "/" && text[i + 1] === "/") {
      const j = text.indexOf("\n", i);
      const end = j < 0 ? text.length : j;
      out += " ".repeat(end - i);
      i = end;
    } else if (c === "/" && text[i + 1] === "*") {
      const j = text.indexOf("*/", i + 2);
      const end = j < 0 ? text.length : j + 2;
      out += text.slice(i, end).replace(/[^\n]/g, " ");
      i = end;
    } else {
      out += c;
      i++;
    }
  }
  return out;
}

function firstCodeIndex(text) {
  const m = /\S/.exec(stripComments(text));
  return m ? m.index : 0;
}

/** Where the key's entry and its string value are, in the text as written (comments are blanked, so offsets match). */
function locateKey(text) {
  const bare = stripComments(text);
  const m = KEY_RE.exec(bare);
  if (!m) {
    return null;
  }
  const valueStart = m.index + m[0].length - m[1].length - 2;
  return { start: m.index, valueStart, valueEnd: m.index + m[0].length };
}

function removeEntry(text, m) {
  const bare = stripComments(text);
  let end = m.valueEnd;
  const after = /^\s*,/.exec(bare.slice(end));
  if (after) {
    end += after[0].length;
  } else {
    // The last entry: take the comma before it instead.
    const before = /,\s*$/.exec(bare.slice(0, m.start));
    if (before) {
      return text.slice(0, before.index) + text.slice(end);
    }
  }
  let start = m.start;
  while (start > 0 && /[ \t]/.test(text[start - 1])) {
    start--;
  }
  if (text[start - 1] === "\n" && /^[ \t]*\r?\n/.test(text.slice(end))) {
    end += /^[ \t]*\r?\n/.exec(text.slice(end))[0].length;
  }
  return text.slice(0, start) + text.slice(end);
}
