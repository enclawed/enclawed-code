// Which program is running (ecwcode, Claude Code itself, or ecwctl, Enclawed
// Code's own commands), for the prefix of the messages shared code prints.
// Each entry point says so (launcher.mjs main, ctl.mjs main); without one, the
// name the program was started under decides.

import path from "node:path";

let current = null;

export function setProgram(name) {
  current = name;
  quietSoftwareOnlyBanner();
}

// The framework's banner for a host with no Enclaweder (several lines, and it names a variable as
// if it were a setting). In Enclawed Code's own programs the software-only state is routine and is
// reported by `ecwctl doctor` (hardware root: software-only); the banner is not printed.
const SOFTWARE_ONLY_BANNER = /^\[enclawed\] hardware root: no enclaweder detected/;
let quieted = false;

/** Drop the framework's software-only banner from console.error in this process (everything else passes). */
export function quietSoftwareOnlyBanner() {
  if (quieted) {
    return;
  }
  quieted = true;
  const orig = console.error.bind(console);
  console.error = (...args) => {
    if (typeof args[0] === "string" && SOFTWARE_ONLY_BANNER.test(args[0])) {
      return;
    }
    orig(...args);
  };
}

/** "ecwctl" or "ecwcode". */
export function program() {
  return current ?? (/ecwctl|ctl-entry|rt-ctl/.test(path.basename(process.argv[1] ?? "")) ? "ecwctl" : "ecwcode");
}

/**
 * One message line for the terminal: the program's prefix, then the text
 * word-wrapped at word boundaries to the terminal's width (never mid-word; a
 * word longer than the width, such as a URL, stands alone on its line).
 * Continuation lines are indented by two spaces. Not a terminal: one line.
 */
export function formatLine(text, columns = null) {
  const line = `${program()}: ${text}`;
  const width = Number.isInteger(columns) && columns >= 20 ? columns - 1 : null;
  if (!width || line.length <= width) {
    return `${line}\n`;
  }
  const out = [];
  let cur = "";
  for (const w of line.split(/ +/).filter(Boolean)) {
    const lead = out.length ? "  " : "";
    if (cur && (lead + cur + " " + w).length > width) {
      out.push(lead + cur);
      cur = w;
    } else {
      cur = cur ? `${cur} ${w}` : w;
    }
  }
  if (cur) {
    out.push((out.length ? "  " : "") + cur);
  }
  return `${out.join("\n")}\n`;
}

/** Write one message line to a stream, wrapped to its width when it is a terminal. */
export function say(stream, text) {
  stream?.write(formatLine(text, stream?.isTTY ? stream.columns : null));
}

/**
 * The one-line pointer to `ecwctl report`, word for word wherever it is
 * printed (doctor's last line, the help, the first-launch welcome, a launch
 * refusal, a hardware halt).
 */
export const REPORT_POINTER = "Report a problem or idea: ecwctl report";

/** The approval prompt's dim footer line, outside its frame (approval.mjs promptText). */
export const APPROVAL_FOOTER = "Wrong question? Tell us: ecwctl report";

/** Doctor's wording for a single enrolled factor (auth status says the same). */
export const ONE_FACTOR_WARNING =
  "only one second factor is enrolled; enroll a backup: this account's passkey on another device (ecwctl auth enroll there), a security key (ecwctl auth enroll --security-key --label backup), or, through SSH, another authenticator app (ecwctl auth enroll --totp --label backup)";

/**
 * A framework message as Enclawed Code says it: the framework's own commands
 * (`enclawed auth ...`, `enclawed hardware-root recover|status`) are Enclawed
 * Code's (`ecwctl auth ...`, `ecwctl recover-root`, `ecwctl doctor`).
 */
export function ecwctlWording(text) {
  const t = String(text ?? "");
  // The framework's one-factor warning (before and since enclawed 2.0.21's authenticator apps).
  if (/^only one (security key|second factor) is enrolled: enroll a backup/.test(t)) {
    return ONE_FACTOR_WARNING;
  }
  return t
    .replace(/`?enclawed auth (enroll|status|test|unlock|lock|remove)\b([^`)]*)`?/g, (_m, cmd, rest) => `ecwctl auth ${cmd}${rest}`)
    .replace(/`?enclawed hardware-root recover`?/g, "ecwctl recover-root")
    .replace(/`?enclawed hardware-root status`?/g, "ecwctl doctor");
}
