// Interactive approval of an "ask" decision by Enclawed Code itself (round 5, N13c).
//
// Why: when Enclawed decides "ask", the hook used to hand the question to
// Claude Code's permission dialog, and the launcher took the genuine hook's
// PostToolUse for the call as evidence that a person approved it. A
// descendant of claude can run the genuine hook command on any input, so it
// can produce that PostToolUse, and every other hook event, PermissionRequest
// and Notification included: they are all delivered the same way (the hook
// command with JSON on stdin), so none of them proves anything a forger
// cannot produce. Claude Code 2.1.326 writes no permission-grant record to
// the transcript, and the transcript is the user's own file anyway. There is
// no approval signal from Claude Code that a process of the same user cannot
// forge.
//
// So in an interactive session the question is asked by the launcher, on
// the terminal it owns, and Claude Code's own dialog is not used for
// Enclawed's asks: the hook sends the "ask" to the launcher (control socket,
// op "approve") and returns "allow" only when the launcher's prompt got the
// answer, "deny" otherwise (no terminal, a timeout, any other answer). The
// launcher records which calls a person approved there; a call that ran with
// an "ask" decision the launcher's prompt did not approve stops claude
// (decision-violated), whoever produced its hook events.
//
// The prompt: claude is paused (SIGSTOP) so it neither draws over the prompt
// nor reads the keys, pending input is discarded, the prompt states the call's
// effect in plain words first (the kit's approvalEffect: what cannot be
// undone, which file, host or program), then Enclawed's reason, and asks for
// an answer derived from that effect (the kit's approvalConfirmation: the name
// of what it acts on, then a random code: "config kqr"), and only that answer
// followed by Enter approves. It cannot be typed without reading what is
// affected, and keys typed before the prompt, or injected into the terminal
// by a process that cannot see the screen, cannot approve. The terminal is
// then put back exactly as Claude Code had it (line discipline, screen,
// cursor; see readAnswer), and claude is continued (SIGCONT, SIGWINCH).
// Prompts are asked one at a time.

//
// Which answer approves which call is the kit's (ApprovalLedger: the code,
// once, before it expires, for the same call and input); this file keeps the
// terminal prompt and pausing claude.

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import tty from "node:tty";
import { kit } from "./kit.mjs";
import { trustedBinary } from "./trusted-bin.mjs";
import { sanitizeText } from "./untrusted.mjs";
import { APPROVAL_FOOTER } from "./program.mjs";
import { VERSION } from "./version.mjs";

// PENDING kit constant: replace with the kit's approval timeout once it is exported (kit approval.ts DEFAULT_APPROVAL_TTL_MS).
export const DEFAULT_APPROVAL_TIMEOUT_MS = 5 * 60 * 1000;
// How long the verdict stays on the prompt's screen before Claude Code's comes back.
const VERDICT_MS = 400;

/** The random part of an approval's answer (three letters, no look-alike i/l/o): kit.approvalCode. */
export function approvalCode() {
  return kit.approvalCode();
}

// The terminal while Claude Code's full-screen UI owns it (it is paused, not
// stopped from drawing halfway: CAN first ends any escape sequence it left
// half-written). Its line discipline is saved with `stty -g` and put back
// exactly; the prompt is drawn on the alternate screen, so the screen Claude
// Code drew is untouched and its own idea of what it drew stays right (when
// Claude Code itself is on the alternate screen, the prompt clears it and
// Claude Code is made to redraw). Which modes are on is asked of the terminal
// (DECRQM) while queued keys are drained; a terminal that does not answer is
// treated as one with Claude Code on the main screen and the cursor hidden.
const MODE_QUERY = "\x18\x1b[?1049$p\x1b[?25$p\x1b[?1000$p\x1b[?1002$p\x1b[?1003$p\x1b[?1006$p\x1b[?1015$p";
// Mouse reporting Claude Code may have on: off while the question is shown, so a drag selects
// text (copy and paste), and on again afterwards exactly as the terminal said it was.
const MOUSE_MODES = ["1000", "1002", "1003", "1006", "1015"];
const DRAIN_MS = 150;
// Preview builds only (the package version is a prerelease, e.g. 0.666.6-preview.3; owner decision
// 2026-11-29, while debugging): a bare Enter approves once. Never a setting: a release build keeps
// the typed approval text. A bare Enter counts only once the prompt has been on screen this long
// (keys typed before it appeared are flushed), so a stray Enter cannot approve.
export const PREVIEW_BUILD = /^\d+\.\d+\.\d+-/.test(VERSION);
const ENTER_MIN_ON_SCREEN_MS = 500;

/** The terminal's line discipline, saved and restored with the system stty (null without one). Each use opens the terminal anew. */
function lineDiscipline(ttyPath) {
  const stty = trustedBinary("stty");
  if (!stty) {
    return null;
  }
  const run = (args) => {
    let fd;
    try {
      fd = fs.openSync(ttyPath, "r+");
    } catch {
      return { status: null, stdout: "" };
    }
    try {
      return spawnSync(stty, args, { stdio: [fd, "pipe", "pipe"], encoding: "utf8", timeout: 5000 });
    } finally {
      fs.closeSync(fd);
    }
  };
  const saved = run(["-g"]);
  if (saved.status !== 0 || !/^[0-9a-fA-F:]+$/.test(saved.stdout.trim())) {
    return null;
  }
  const size = /^(\d+) (\d+)$/.exec(run(["size"]).stdout?.trim() ?? "");
  return {
    raw: () => run(["raw", "-echo"]).status === 0,
    restore: () => run([saved.stdout.trim()]).status === 0,
    rows: size ? Number(size[1]) : null,
    cols: size ? Number(size[2]) : null,
    setRows: (n) => run(["rows", String(n)]).status === 0,
  };
}

/**
 * The keys of a raw terminal, one chunk at a time: Enter, Backspace, Ctrl-C
 * and Escape, the characters typed or pasted (a paste never presses Enter),
 * and nothing of an escape sequence (arrows, focus reports, a terminal's
 * answer, the kitty keyboard protocol's encoding of the same keys).
 */
export function keyReader(on) {
  let pending = "";
  let paste = false;
  return (chunk) => {
    const s = pending + chunk;
    pending = "";
    for (let i = 0; i < s.length; i++) {
      const ch = s[i];
      if (ch === "\x1b") {
        const next = s[i + 1];
        if (next === undefined) {
          if (on.cancel() !== false) {
            return;
          }
          continue;
        }
        if (next === "[") {
          const m = /^\x1b\[([0-?]*)([ -/]*)([@-~])/.exec(s.slice(i));
          if (!m) {
            pending = s.slice(i);
            return;
          }
          i += m[0].length - 1;
          const [, params, , final] = m;
          if (final === "~" && (params === "200" || params === "201")) {
            paste = params === "200";
          } else if (final === "u" && /^\d+(;\d+)?$/.test(params)) {
            const [code, mods = 1] = params.split(";").map(Number);
            if (code === 13) {
              if (!paste && on.enter() !== false) {
                return;
              }
            } else if (code === 27) {
              if (on.cancel() !== false) {
                return;
              }
            } else if (code === 127 || code === 8) {
              on.backspace();
            } else if ((code === 99 || code === 3) && mods === 5) {
              on.interrupt();
              return;
            } else if (code >= 32 && (mods === 1 || mods === 2)) {
              on.char(String.fromCodePoint(code));
            }
          }
          continue;
        }
        if (next === "O") {
          if (s[i + 2] === undefined) {
            pending = s.slice(i);
            return;
          }
          i += 2;
          continue;
        }
        if (on.cancel() !== false) {
          return;
        }
        continue;
      }
      if (ch === "\r" || ch === "\n") {
        if (!paste && on.enter() !== false) {
          return;
        }
        continue;
      }
      if (ch === "\u0003") {
        on.interrupt();
        return;
      }
      if (ch === "\u007f" || ch === "\b") {
        on.backspace();
        continue;
      }
      if (ch >= " ") {
        on.char(ch);
      }
    }
  };
}

/**
 * Read one answer from the terminal at `ttyPath`. `onReady(modes)` draws the
 * prompt once the keys queued before it are gone; `modes` is what the
 * terminal said of the alternate screen (1049) and the cursor (25): true, false
 * or undefined (no answer).
 * @returns {Promise<{ answer: string|null, reason?: string, modes: object, line: object|null }>}
 */
function readAnswer(ttyPath, write, { timeoutMs, onReady, hint = null, retry = null, emptyApproves = false }) {
  return new Promise((resolve) => {
    let fd;
    try {
      fd = fs.openSync(ttyPath, "r+");
    } catch (err) {
      resolve({ answer: null, reason: `no terminal to ask on (${err.code ?? err.message})`, modes: {}, line: null });
      return;
    }
    let stream;
    try {
      stream = new tty.ReadStream(fd);
    } catch (err) {
      fs.closeSync(fd);
      resolve({ answer: null, reason: `cannot read the terminal (${err.message})`, modes: {}, line: null });
      return;
    }
    // Raw, without echo, for the prompt; then exactly what it was (Claude Code's own settings).
    const line = isTTY(fd) ? lineDiscipline(ttyPath) : null;
    let libuvRaw = false;
    if (!line?.raw()) {
      try {
        stream.setRawMode(true);
        libuvRaw = true;
      } catch {
        /* not a real terminal: line mode */
      }
    }
    const modes = {};
    let drained = "";
    let buf = "";
    let draining = true;
    let readyAt = null;
    let done = false;
    const finish = (answer, reason) => {
      if (done) {
        return;
      }
      done = true;
      clearTimeout(timer);
      clearTimeout(drain);
      try {
        if (libuvRaw) {
          stream.setRawMode(false);
        }
      } catch {
        /* the terminal went away */
      }
      stream.destroy();
      resolve({ answer, ...(reason ? { reason } : {}), modes, line });
    };
    const keys = keyReader({
      // Enter on an empty line and Escape take no answer (nobody approves or denies by reflex).
      enter: () => {
        if (buf.trim() === "") {
          // Preview builds: a bare Enter approves once, only after the prompt was on screen long enough.
          if (emptyApproves && readyAt !== null && Date.now() - readyAt >= ENTER_MIN_ON_SCREEN_MS) {
            write("\r\n");
            finish("");
            return true;
          }
          write(`\r\n${hint ?? ""}`);
          return false;
        }
        write("\r\n");
        // Not the approval text: said, and asked again in place (keys here come only from the person).
        const again = retry ? retry(buf) : null;
        if (again) {
          buf = "";
          write(again);
          return false;
        }
        finish(buf);
        return true;
      },
      cancel: () => false,
      interrupt: () => {
        write("\r\n");
        finish("", "interrupted");
      },
      backspace: () => {
        if (buf.length > 0) {
          buf = buf.slice(0, -1);
          write("\b \b");
        }
      },
      char: (c) => {
        if (buf.length < 200) {
          buf += c;
          write(c);
        }
      },
    });
    write(MODE_QUERY);
    // Anything already queued on the terminal was typed for claude, not for
    // this prompt: it is read and thrown away for a short moment first (the
    // terminal's answers to the mode query arrive meanwhile).
    const drain = setTimeout(() => {
      for (const m of drained.matchAll(/\x1b\[\?(\d+);(\d)\$y/g)) {
        modes[m[1]] = m[2] === "1" || m[2] === "3" ? true : m[2] === "2" || m[2] === "4" ? false : undefined;
      }
      draining = false;
      drained = "";
      onReady?.(modes, line);
      readyAt = Date.now();
    }, DRAIN_MS);
    const timer = setTimeout(() => finish(null, "no answer in time"), timeoutMs);
    stream.on("data", (d) => {
      if (draining) {
        drained = (drained + d.toString("latin1")).slice(-4096);
        return;
      }
      keys(d.toString("utf8"));
    });
    stream.on("error", (err) => finish(null, `terminal error (${err.code ?? err.message})`));
    stream.on("end", () => finish(null, "the terminal closed"));
  });
}

function isTTY(fd) {
  try {
    return tty.isatty(fd);
  } catch {
    return false;
  }
}

/** Colors unless NO_COLOR is set or the terminal is dumb. */
function colorOn(env = process.env) {
  return env.NO_COLOR === undefined && env.TERM !== "dumb";
}

/** Word-wrap `text` to `width` columns, never inside a word; continuation lines get `indent`. */
export function wrapWords(text, width, indent = "") {
  const words = String(text).split(/\s+/).filter(Boolean);
  const lines = [];
  let cur = "";
  for (const w of words) {
    const lead = lines.length === 0 ? "" : indent;
    if (cur && (lead + cur + " " + w).length > width) {
      lines.push(cur);
      cur = w;
    } else {
      cur = cur ? `${cur} ${w}` : w;
    }
  }
  if (cur) {
    lines.push(cur);
  }
  return lines.map((l, i) => (i === 0 ? l : indent + l));
}

/** The sentences of the kit's reason the prompt shows (the snapshot and an untrusted target that resolves elsewhere, apart). */
/**
 * Which part of a compound shell line the ask is about: the segment whose
 * program the classifier named (the reason's "Detail (quoted from the
 * command)"; enclawed before 2.0.5: "untrusted, from the command"), with why, or null. The prompt shows it above the whole line, and
 * the denial Claude gets names it, so `ls -la && ...; nvidia-smi -L` is not
 * read as asking about ls.
 */
export function askingSegment(reason) {
  const text = String(reason ?? "");
  const quoted = (label) => {
    const m = new RegExp(`${label} \\((?:untrusted, |quoted |name |value )[^)]*\\): ("(?:[^"\\\\]|\\\\.)*")`).exec(text);
    if (!m) {
      return null;
    }
    try {
      return JSON.parse(m[1]);
    } catch {
      return null;
    }
  };
  const detail = quoted("Detail");
  const command = quoted("Command");
  const why = /command-not-allowlisted/.test(text) ? "not a known read-only command" : "this part needs approval";
  // enclawed 2.0.3 names the simple command that made the line ask (Decision.segment) in the reason itself.
  const named = quoted("Because of");
  if (typeof named === "string" && named && typeof command === "string" && command !== named) {
    return { segment: sanitizeText(named, { max: 200 }), why, command: sanitizeText(command, { max: 600 }) };
  }
  if (!detail || !command || typeof detail !== "string" || typeof command !== "string") {
    return null;
  }
  const parts = command.split(/&&|\|\||[;|&\n]/).map((x) => x.trim()).filter(Boolean);
  if (parts.length < 2) {
    return null;
  }
  const wordsOf = (seg) => seg.split(/\s+/).filter((w) => !/^[A-Za-z_][A-Za-z0-9_]*=/.test(w));
  const seg = parts.find((x) => {
    const w = wordsOf(x);
    return w[0] === detail || w[0]?.endsWith(`/${detail}`);
  }) ?? parts.find((x) => wordsOf(x).includes(detail));
  if (!seg) {
    return null;
  }
  return { segment: sanitizeText(seg, { max: 200 }), why, command: sanitizeText(command, { max: 600 }) };
}

function reasonParts(reason) {
  const text = String(reason ?? "").replace(/^Enclawed: /, "");
  const sentences = text.split(/(?<=\.)\s+(?=[A-Z])/);
  const snap = /snapshot ([0-9a-f]{12})/.exec(text)?.[1] ?? null;
  const why = [];
  let warning = null;
  for (const [i, sentence] of sentences.entries()) {
    if (i === 0 && /^irreversible action|approve only if intended/i.test(sentence)) {
      continue;
    }
    if (/^Approve only if/i.test(sentence) || /snapshot [0-9a-f]{12}/.test(sentence)) {
      continue;
    }
    if (/untrusted, as given by the agent|quoted as the agent gave it/.test(sentence)) {
      // The agent's own words for the target: shown only when they resolve to somewhere else.
      const m = /"(.*)"; resolves to: (.*?)\.?$/s.exec(sentence);
      const given = m?.[1] ?? null;
      const resolved = m?.[2] ?? null;
      // The same place in other words (the absolute path itself, or a plain relative path under it) is no warning.
      const same = given !== null && (given === resolved || (!given.startsWith("/") && !/(^|\/)\.\.(\/|$)/.test(given) && resolved.endsWith(`/${given.replace(/^(\.\/)+/, "")}`)));
      if (/resolves to/.test(sentence) && !same) {
        warning = sentence;
      }
      continue;
    }
    why.push(sentence);
  }
  return { why: why.join(" "), snap, warning };
}

/** Display columns of `s` (ANSI codes 0, combining marks 0, East Asian wide characters 2). */
export function displayWidth(s) {
  let w = 0;
  for (const ch of String(s).replace(/\x1b\[[0-9;?]*[A-Za-z]/g, "")) {
    const c = ch.codePointAt(0);
    if (/\p{M}/u.test(ch) || c === 0x200b) {
      continue;
    }
    w +=
      (c >= 0x1100 && c <= 0x115f) || (c >= 0x2e80 && c <= 0xa4cf) || (c >= 0xac00 && c <= 0xd7a3) || (c >= 0xf900 && c <= 0xfaff) || (c >= 0xfe30 && c <= 0xfe4f) || (c >= 0xff00 && c <= 0xff60) || (c >= 0xffe0 && c <= 0xffe6) || (c >= 0x20000 && c <= 0x3fffd)
        ? 2
        : 1;
  }
  return w;
}

/** Word-wrap by display width, never inside a word (a word longer than the width is cut). */
function wrapCols(text, width) {
  const out = [];
  let cur = "";
  for (let w of String(text).split(/\s+/).filter(Boolean)) {
    while (displayWidth(w) > width) {
      if (cur) {
        out.push(cur);
        cur = "";
      }
      let head = "";
      for (const ch of w) {
        if (displayWidth(head + ch) > width) {
          break;
        }
        head += ch;
      }
      out.push(head);
      w = w.slice(head.length);
    }
    if (cur && displayWidth(`${cur} ${w}`) > width) {
      out.push(cur);
      cur = w;
    } else {
      cur = cur ? `${cur} ${w}` : w;
    }
  }
  if (cur) {
    out.push(cur);
  }
  return out;
}

/** Is the terminal's locale UTF-8 (box-drawing characters)? */
function utf8Locale(env = process.env) {
  return /utf-?8/i.test(env.LC_ALL || env.LC_CTYPE || env.LANG || "");
}

/**
 * The prompt, word-wrapped at word boundaries to the terminal: a frame (box-drawing; ASCII
 * `+ - |` without a UTF-8 locale; none below 60 columns) around what the call does and why it
 * matters; OUTSIDE it, the exact approval text in quotes (highlighted) and how to deny, so a copy
 * of the quoted line never picks up a border. Colors only when on (border in the brand cyan).
 */
export function promptText(args) {
  // The terminal's height known: the box fits it. Long sections are cut, longest first (the
  // command, then why, then the rule's preview), each saying where the whole text is
  // (`ecwctl question`); what to type to answer always stays on screen.
  const rows = Number(args?.rows);
  if (Number.isFinite(rows) && rows > 0 && !args.limits) {
    let text = "";
    for (const limits of FIT_STEPS) {
      text = promptLines({ ...args, limits });
      if (text.split("\r\n").length <= rows - 1) {
        break;
      }
    }
    return text;
  }
  return promptLines(args);
}

// The cuts tried, in order, to fit the terminal's height (lines per section; absent = whole).
const FIT_STEPS = [
  {},
  { cmd: 6, rule: 3 },
  { cmd: 3, why: 4, rule: 1, head: 6 },
  { cmd: 2, why: 3, rule: 1, head: 3 },
  { cmd: 1, why: 2, rule: 1, head: 2 },
  { cmd: 1, why: 1, rule: 1, head: 1 },
];
const CUT_NOTE = "Shortened to fit; the whole question: ecwctl question";

function promptLines({ tool, reason, effect, expected, timeoutMs, cols = 80, color = true, home = process.env.HOME ?? "", env = process.env, warnings = [], remember = null, once = null, command = null, target = null, shellWhy = null, askingParts = null, toolOffer = null, historyFull = null, quick = false, limits = {} }) {
  const truecolor = /truecolor|24bit/i.test(env.COLORTERM ?? "");
  const b = (t) => (color ? `\x1b[1m${t}\x1b[0m` : t);
  const hi = (t) => (color ? `\x1b[1;7m${t}\x1b[0m` : t);
  const warn = (t) => (color ? `\x1b[1;31m${t}\x1b[0m` : t);
  const dim = (t) => (color ? `\x1b[2m${t}\x1b[0m` : t);
  const cyan = (t) => (color ? `${truecolor ? "\x1b[38;2;2;132;199m" : "\x1b[36m"}${t}\x1b[0m` : t);
  const tilde = (t) => (home && home !== "/" ? String(t).split(`${home}/`).join("~/") : String(t));
  const summary = sanitizeText(tilde(effect?.summary ?? `runs the tool ${tool}`), { max: 400 });
  const lead = /^([^:]{1,40}): /.exec(summary)?.[1] ?? null;
  const action = lead ? summary.slice(lead.length + 2) : summary;
  const parts = reasonParts(sanitizeText(tilde(reason), { max: 1500, neutralize: false }));
  // For the person: what the call does and why it is asked, in plain words. The engine's codes, the
  // quotes it already shows above and a bare "cannot be undone" stay in the audit record only.
  const plain = (t) =>
    String(t)
      .replace(/ ?\([a-z]+(?:-[a-z0-9]+)+\)/g, "")
      .replace(/(?:Because of|Detail) \(quoted (?:from the command|as the agent gave it)\): "(?:[^"\\]|\\.)*"\.? ?/g, "")
      .replace(/Command \(quoted as the agent gave it\): "(?:[^"\\]|\\.)*"\.?/g, "")
      .replace(/It cannot run contained without a person because "((?:[^"\\]|\\.)*)"\./g, "It cannot run in Enclawed's sandbox here: $1.")
      .replace(/\s+/g, " ")
      .trim();
  // Advice that names a package manager's option only where that package manager has it.
  const prog = partProgramWord(Array.isArray(askingParts) && askingParts.length === 1 ? askingParts[0] : typeof command === "string" ? command : "") ?? "";
  const advice = (t) => (/^(?:npm|pnpm|yarn|bun|npx)$/.test(prog) ? t : t.replace(/[^.]*--ignore-scripts[^.]*\.\s*/g, ""));
  const why = [lead && !/^(?:it )?cannot be undone$/i.test(lead) ? `it ${lead}.` : "", advice(plain(parts.why))].filter(Boolean).join(" ");
  const termCols = Math.max(20, Math.min(cols || 80, 400));
  const framed = termCols >= 60;
  const W = framed ? Math.min(termCols - 1, 100) : termCols - 1;
  const inner = framed ? W - 5 : W - 2;
  // The body: [text, style] pairs; a label column of 19.
  const body = [];
  let cut = false;
  const labelled = (label, text, style = (x) => x, max = Infinity) => {
    let lines = wrapCols(text, inner - 19);
    if (lines.length > max) {
      // The first lines, the last one ending in "..." (one note below says where the rest is).
      lines = lines.slice(0, Math.max(1, max));
      const last = lines[lines.length - 1];
      lines[lines.length - 1] = `${displayWidth(last) > inner - 23 ? last.slice(0, Math.max(0, inner - 23)) : last} ...`;
      cut = true;
    }
    for (const [i, l] of lines.entries()) {
      body.push([`${(i === 0 ? label : "").padEnd(19)}${l}`, style]);
    }
  };
  body.push(["asked by Enclawed Code, not by Claude Code", (x) => x]);
  body.push(["", (x) => x]);
  // A compound line, each part decided alone (askingParts): exactly one part needs approval and the rest
  // only read: that part is the headline; several: all of them; not split: what the kit says the call does.
  const asking = Array.isArray(askingParts) ? askingParts : null;
  const shown = (x) => sanitizeText(tilde(x), { max: 300 });
  // Not split for a rule but several commands (the kit's parser): every one of them is named, none singled out.
  const unsplit = !asking && tool === "Bash" ? unsplitLine(command) : null;
  labelled(
    "Claude wants to:",
    asking?.length === 1
      ? `run ${shown(asking[0])}`
      : asking && asking.length > 3
        ? `run ${programRuns(asking, shown)} (a line with ${asking.length} parts that need approval)`
        : asking && asking.length > 1
          ? `run a line with ${asking.length} parts that need approval: ${asking.map(shown).join("; ")}`
          : unsplit && unsplit.length > 1
            ? `run a line of ${unsplit.length} commands (any of them may be what needs approval): ${unsplit.map(shown).join("; ")}`
            : unsplit
              ? "run a line of several commands (any of them may be what needs approval; the whole line is below)"
              : action,
    (x) => x,
    limits.head ?? Infinity,
  );
  labelled("", `(tool: ${sanitizeText(tool, { max: 120 })})`);
  const seg = askingSegment(reason);
  // The parts that need approval are the headline above (never listed twice).
  if (seg && !asking) {
    labelled("Asking because of:", `${tilde(seg.segment)} (${seg.why}; other parts of the line may need approval too)`);
  }
  if (typeof command === "string" && command.length <= FULL_COMMAND_MAX) {
    // The whole line as it runs (from the call itself, never the reason's shortened quote), its true length and digest.
    labelled("Full command:", sanitizeText(tilde(command), { max: FULL_COMMAND_MAX + 1000 }), (x) => x, limits.cmd ?? Infinity);
    labelled("", `(${command.length} characters, sha256 ${createHash("sha256").update(command).digest("hex").slice(0, 12)})`);
  } else if (seg) {
    labelled("Command (shortened):", tilde(seg.command));
  }
  // Every destination the call names, as the client connects (user information before @ hides the real host).
  const dests = urlDestinations(typeof command === "string" ? command : target);
  if (dests.length) {
    labelled("Destinations:", [...new Set(dests.map((d) => d.host))].join(", "));
  }
  if (why) {
    labelled("Why it matters:", why, (x) => x, limits.why ?? Infinity);
  }
  if (typeof shellWhy === "string" && shellWhy) {
    // Enclawed Code's own words: why it could not read your shell's setup for this call.
    labelled("Your shell:", `Enclawed could not read your shell's setup for this call: ${sanitizeText(shellWhy, { max: 300 })}.`);
  }
  if (parts.snap) {
    labelled("", `Snapshot kept: ecwctl history restore ${parts.snap}`);
  }
  // The kit's own warning (an untrusted target that resolves elsewhere), then the
  // deterministic signals of a potentially malicious call (warning-signals.mjs).
  const userinfo = dests.filter((d) => d.userinfo).map((d) => `the URL ${sanitizeText(d.url, { max: 200 })} puts text before "@": it goes to ${d.host}, not to the name before the "@".`);
  for (const w of [parts.warning, ...userinfo, ...warnings.map((x) => sanitizeText(tilde(x), { max: 400, neutralize: false }))].filter(Boolean)) {
    for (const l of wrapCols(`Warning: ${w}`, inner)) {
      body.push([l, warn]);
    }
  }
  for (const l of wrapCols("Approve only if you asked for this change.", inner)) {
    body.push([l, (x) => x]);
  }
  if (cut) {
    for (const l of wrapCols(CUT_NOTE, inner)) {
      body.push([l, dim]);
    }
  }
  const out = [];
  if (framed) {
    const u = utf8Locale(env);
    const [tl, tr, bl, br, h, v] = u ? ["┌", "┐", "└", "┘", "─", "│"] : ["+", "+", "+", "+", "-", "|"];
    const title = " Enclawed Code · approval needed ".replace("·", u ? "·" : "-");
    out.push(cyan(`${tl}${h}`) + b(title) + cyan(`${h.repeat(Math.max(0, W - 3 - displayWidth(title)))}${tr}`));
    for (const [text, style] of body) {
      out.push(`${cyan(v)}  ${style(text)}${" ".repeat(Math.max(0, inner - displayWidth(text)))} ${cyan(v)}`);
    }
    out.push(cyan(`${bl}${h.repeat(W - 2)}${br}`));
  } else {
    out.push(b("Enclawed Code - approval needed"));
    for (const [text, style] of body) {
      out.push(`  ${style(text)}`);
    }
  }
  if (expected && quick && !historyFull) {
    // Preview builds: the short answers (the typed approval text works too).
    const t = toolOffer ? sanitizeText(String(toolOffer.tool), { max: 120 }) : null;
    if (t) {
      out.push(...wrapCols(`Claude wants to use ${t}, which your policy's allowed tools do not list.`, W - 4).map((l) => `  ${l}`));
    }
    out.push(`  ${hi(`Enter = approve once · a = always${remember ? " (this project)" : ""} · d = deny`)}`);
    out.push(`  ${dim(`r = approve and report it as a wrong question · rd = deny and report${t ? ` · ${ADD_TOOL} = also add ${t} to your allowed tools` : ""}`)}`);
    // The typed approval text still approves (scripts and people used to it).
    out.push(`  ${dim("Typing this also approves once:")}`);
    out.push(`      ${dim(`"${expected}"`)}`);
    if (remember) {
      out.push(...capLines(wrapCols(`The rule would match only: ${sanitizeText(tilde(remember), { max: 600 })}`, W - 6), limits.rule).map((l) => `  ${dim(l)}`));
    } else if (once) {
      out.push(...wrapCols(`Can be approved once only: ${once}.`, W - 4).map((l) => `  ${dim(l)}`));
    }
  } else if (expected && historyFull) {
    // The history is full and the person's policy says to ask: what it does from now on, in this session.
    out.push(...wrapCols("Enclawed's history is full, so this change would keep no copy. To let it go without a copy (and later writes while the history is full), type or paste exactly what is inside the quotes (without the quotes), then press Enter:", W - 4).map((l) => `  ${l}`));
    out.push(`      ${hi(`"${expected}"`)}`);
    out.push(...wrapCols("To erase the oldest history as needed in this session (this write keeps its copy), type instead:", W - 4).map((l) => `  ${l}`));
    out.push(`      ${hi(`"${expected} ${HISTORY_ERASE}"`)}`);
    out.push(...wrapCols("To let the history grow as needed in this session, while its filesystem stays at or under 80% used (this write keeps its copy), type instead:", W - 4).map((l) => `  ${l}`));
    out.push(`      ${hi(`"${expected} ${HISTORY_EXTEND}"`)}`);
  } else if (expected && toolOffer) {
    // The engine's tool offer: approve this call once, or add the tool to the person's allowed tools.
    const t = sanitizeText(String(toolOffer.tool), { max: 120 });
    out.push(...wrapCols(`Claude wants to use ${t}, which your policy's allowed tools do not list. To allow it this once, type or paste exactly what is inside the quotes (without the quotes), then press Enter:`, W - 4).map((l) => `  ${l}`));
    out.push(`      ${hi(`"${expected}"`)}`);
    out.push(...wrapCols(`To allow it now and add ${t} to your allowed tools (your authenticator or security key is asked to save the policy; one code; without an Enclaweder it applies in this session at once, with one from your next session), type instead:`, W - 4).map((l) => `  ${l}`));
    out.push(`      ${hi(`"${expected} ${ADD_TOOL}"`)}`);
  } else if (expected) {
    out.push(...wrapCols("To approve, type or paste exactly what is inside the quotes (without the quotes), then press Enter:", W - 4).map((l) => `  ${l}`));
    out.push(`      ${hi(`"${expected}"`)}`);
    if (remember) {
      // Remembering is a distinct, longer text: neither a reflex Enter nor the once-text makes a rule.
      out.push(...wrapCols("To approve and remember it, type instead:", W - 4).map((l) => `  ${l}`));
      out.push(`      ${hi(`"${expected} ${REMEMBER_PROJECT}"`)}   for this project`);
      out.push(`      ${hi(`"${expected} ${REMEMBER_GLOBAL}"`)}   for every project`);
      out.push(...capLines(wrapCols(`The rule would match only: ${sanitizeText(tilde(remember), { max: 600 })}`, W - 6), limits.rule).map((l, i) => `  ${i ? "  " : ""}${l}`));
    } else if (once) {
      // Why "always" is not offered (approval-rules.mjs NO_RULE_TEXT: Enclawed Code's own words, never the call's).
      out.push(...wrapCols(`Can be approved once only: ${once} (" ${REMEMBER_PROJECT}" remembers each part of a line that needs approval, file writes and pinned MCP tools).`, W - 4).map((l) => `  ${dim(l)}`));
    }
  }
  if (!quick) {
    out.push("  To deny, type d and press Enter.");
  }
  const min = Math.floor(timeoutMs / 60_000);
  out.push(`  No answer in ${min >= 1 ? `${min} minute${min === 1 ? "" : "s"}` : `${Math.round(timeoutMs / 1000)} s`} = denied.`);
  // Outside the frame and away from the quoted approval text (so a copy of that line never takes it);
  // only drawn on the prompt's own screen, never part of the answer or of what Claude Code receives.
  out.push(`  ${dim(APPROVAL_FOOTER)}`);
  out.push("  > ");
  return out.join("\r\n");
}

/** `lines`, at most `max` of them (the last one then says where the whole text is). */
function capLines(lines, max = Infinity) {
  return lines.length > max ? [...lines.slice(0, Math.max(1, max - 1)), `${lines[Math.max(1, max - 1)].trim().slice(0, 40)} ... (ecwctl question)`] : lines;
}

/**
 * Many parts that need approval, by program: `./warmref x12 (arguments vary)` for runs of one
 * program, each other part as it is, in the order they first appear.
 */
export function programRuns(parts, shown = (x) => x) {
  const groups = new Map();
  for (const p of parts) {
    const w = String(p).trim().split(/\s+/)[0] ?? "";
    const g = groups.get(w);
    if (g) {
      g.n++;
    } else {
      groups.set(w, { n: 1, first: p });
    }
  }
  return [...groups.entries()]
    .map(([w, g]) => (g.n > 1 ? `${shown(w)} x${g.n} (arguments vary)` : shown(g.first)))
    .join("; ");
}

/** Write the question to `file` (owner-only, replaced whole); a failure never stops the prompt. */
function saveQuestion(file, text) {
  if (typeof file !== "string" || !file) {
    return;
  }
  const tmp = `${file}.${process.pid}.tmp`;
  try {
    fs.mkdirSync(file.slice(0, file.lastIndexOf("/")), { recursive: true, mode: 0o700 });
    fs.writeFileSync(tmp, `${text.replace(/\r\n/g, "\n").replace(/\s*> $/, "")}\n`, { mode: 0o600 });
    fs.renameSync(tmp, file);
  } catch {
    try {
      fs.rmSync(tmp, { force: true });
    } catch {
      /* gone */
    }
  }
}

/** The longest command the prompt shows whole; a longer one is not put to a person (an internal constant). */
export const FULL_COMMAND_MAX = 4000;

/**
 * Every URL a call's text names, as the client connects: the real host (after any
 * user information `user@`), and whether user information hides it.
 */
export function urlDestinations(text) {
  const out = [];
  for (const m of String(text ?? "").matchAll(/\b(?:https?|wss?|ftp):\/\/[^\s'"<>`)]+/gi)) {
    try {
      const u = new URL(m[0]);
      if (u.hostname) {
        out.push({ url: m[0], host: u.hostname, userinfo: u.username !== "" || u.password !== "" });
      }
    } catch {
      /* not a URL the client would parse either */
    }
  }
  return out;
}

/**
 * The word the person types (before the code): the kit's, except
 *   - a URL whose user information hides its real host: the real host's word;
 *   - exactly one part of the line needs approval (every other part only reads) and the kit's
 *     word is not a destination's: that part's program.
 * A destination word is never replaced by a program word.
 */
export function approvalWord({ kitWord, askingParts = null, effectTarget = null, command = null, target = null }) {
  const hidden = urlDestinations(typeof command === "string" ? command : target).find((d) => d.userinfo);
  if (hidden && hostWord(hidden.host) && hostWord(hidden.host) !== kitWord) {
    return hostWord(hidden.host);
  }
  if (effectTarget?.kind === "host") {
    return kitWord;
  }
  const partWord = Array.isArray(askingParts) && askingParts.length === 1 ? partProgramWord(askingParts[0]) : null;
  if (partWord) {
    return partWord;
  }
  // A line of several commands whose asking parts are not known (the hook could not split it for a
  // rule: a redirection, a newline, &, a substitution): the kit's word would be its FIRST program,
  // which may be a harmless decoy before the part that matters. A fixed word names no part.
  if (!Array.isArray(askingParts) && unsplitLine(command)) {
    return "line";
  }
  return kitWord;
}

/**
 * The commands of a shell line as the kit's own line parser reads them (texts of their words), when
 * the line holds more than one; [] when the kit cannot parse it (then it may hold several); null for
 * one simple command or no command text.
 */
export function unsplitLine(command) {
  if (typeof command !== "string" || !command.trim()) {
    return null;
  }
  let r;
  try {
    r = kit.parseCompound(command, { cwd: "/", env: {} });
  } catch {
    return [];
  }
  if (!r?.ok || !Array.isArray(r.commands)) {
    return [];
  }
  if (r.commands.length < 2) {
    return null;
  }
  const word = (w) => (/^[A-Za-z0-9_@%+=:,./-]+$/.test(w) ? w : `'${String(w).replace(/'/g, "'\\''")}'`);
  return r.commands.map((c) => (Array.isArray(c.argv) ? c.argv.map(word).join(" ") : "")).filter(Boolean);
}

/** The program word of a simple command's text (assignments skipped, the path's last part), lower-case letters, digits and . _ - only; null when none. */
export function partProgramWord(segment) {
  const words = String(segment ?? "").trim().split(/\s+/).filter((w) => !/^[A-Za-z_][A-Za-z0-9_]*=/.test(w));
  const w = (words[0] ?? "").replace(/^['"]|['"]$/g, "");
  const base = w.slice(w.lastIndexOf("/") + 1).toLowerCase();
  return /^[a-z0-9][a-z0-9._-]{0,40}$/.test(base) ? base : null;
}

/** The word of a host the approval text uses (the label before the top-level one: collector.attacker-example.net -> attacker-example). */
export function hostWord(host) {
  const labels = String(host).toLowerCase().split(".").filter(Boolean);
  return labels.length >= 2 ? labels[labels.length - 2] : (labels[0] ?? "");
}

/** How many times a wrong approval text is asked again before the call is denied (an internal constant). */
export const APPROVAL_TRIES = 3;

/** What follows the approval text to remember the approval (approval-rules.mjs). */
export const REMEMBER_PROJECT = "always";
/** How long before the engine's approval window ends the prompt stops taking answers. */
const DEADLINE_MARGIN_MS = 10_000;
export const REMEMBER_GLOBAL = "always everywhere";
/** What follows the approval text to add a tool the policy does not list to the person's allowed tools. */
export const ADD_TOOL = "add";
/** "The history is full" (history-full.mjs): the answers that also choose what the history does. */
export const HISTORY_ERASE = "erase";
export const HISTORY_EXTEND = "extend";

/**
 * The launcher's prompter. `pause`/`resume` stop and continue claude.
 * @param {{ ttyPath?: string, pause?: () => void, resume?: () => void, timeoutMs?: number, write?: (s: string) => void, code?: () => string }} o
 * @returns {{ ask: (q: { tool: string, reason: string }) => Promise<{ approved: boolean, reason: string }> }}
 */
export function createApprover(o = {}) {
  const ttyPath = o.ttyPath ?? "/dev/tty";
  const timeoutMs = o.timeoutMs ?? DEFAULT_APPROVAL_TIMEOUT_MS;
  // One ledger per prompter: each question is answered once, by its code, before it expires.
  const ledger = new kit.ApprovalLedger({ ttlMs: timeoutMs, ...(o.code ? { code: o.code } : {}) });
  let queue = Promise.resolve();
  const rem = o.remember ?? null;
  const ask = async ({ id = null, tool, reason, params = {}, effect = null, warnings = [], rule: ruleIn = null, noRule: noRuleIn = null, command = null, target = null, shellWhy = null, askingParts = null, toolOffer: offerIn = null, deadline = null, historyFull: fullIn = null }) => {
    // The history is full and the person's policy says to ask (history-full.mjs): erase, extend, or no copy.
    const historyFull = fullIn && typeof o.setHistoryChoice === "function" ? fullIn : null;
    // Already answered "no copy" while the history is full: a write whose only reason is that runs without asking.
    if (historyFull?.only && o.historyChoice?.() === "none") {
      return { approved: true, historyChoice: "none", reason: "approved by your answer at this session's history-full question (writes go without a copy while the history is full)" };
    }
    // A tool not on the person's allowedTools (the engine's offer): "add" adds it, with the second factor (o.addTool).
    const toolOffer = offerIn && typeof o.addTool === "function" ? offerIn : null;
    // A line that would run unsandboxed on this Mac (enclawed 2.0.7): never remembered, whatever the hook sent.
    const unsandboxed = effect?.unsandboxed === true || (typeof effect?.summary === "string" && effect.summary.startsWith("runs on this Mac unsandboxed"));
    const rule = unsandboxed ? null : ruleIn;
    const noRule = unsandboxed ? "unsandboxed" : noRuleIn;
    // A line too long to show whole is never put to a person: nobody can review what they cannot see.
    if (typeof command === "string" && command.length > FULL_COMMAND_MAX) {
      return { approved: false, reason: `the command is too long to review at the prompt (${command.length} characters; at most ${FULL_COMMAND_MAX} are shown whole)` };
    }
    // A remembered approval of exactly this call answers without a prompt (approval-rules.mjs).
    if (rem && rule) {
      let hit = null;
      try {
        hit = await rem.lookup({ id, tool, reason, rule });
      } catch {
        hit = null;
      }
      if (hit) {
        return { approved: true, remembered: hit.id, reason: `approved by the remembered approval ${hit.id}, which a person accepted at Enclawed Code's prompt` };
      }
    }
    let offer = null;
    if (rem && rule) {
      try {
        offer = rem.offer({ id, tool, reason, rule });
      } catch {
        offer = null;
      }
    }
    let once = null;
    if (rem && !offer) {
      try {
        once = rem.noRuleWhy?.({ rule, noRule }) ?? null;
      } catch {
        once = null;
      }
    }
    let out = null;
    const write =
      o.write ??
      ((s) => {
        try {
          out ??= fs.openSync(ttyPath, "w");
          fs.writeSync(out, s);
        } catch {
          /* no terminal: the answer read fails too */
        }
      });
    // The kit derives what approves from the effect (the hook's genuine kit
    // engine computed it from the call); the random part is this prompt's own.
    // The engine's own approval window started when it decided to ask (adapter/approval.ts
    // APPROVAL_TIMEOUT_MS): the prompt closes before it does, so an answer it takes is never
    // refused afterwards as expired.
    const left = Number.isFinite(deadline) ? deadline - Date.now() - DEADLINE_MARGIN_MS : Infinity;
    if (left <= 0) {
      return { approved: false, reason: "no answer in time" };
    }
    const askMs = Math.min(timeoutMs, left);
    const req = ledger.request({ callId: id, tool: String(tool ?? ""), params, reason: String(reason ?? ""), ...(effectOf(effect) ? { effect: effectOf(effect) } : {}) });
    o.pause?.();
    let screen = null;
    let line = null;
    try {
      // The approval text: the target's word and the random code, as the kit made them.
      const m = /type (\S+) ([a-z]{3}) \(/.exec(String(req.confirm));
      // What the kit's ledger takes (its word for the target and the code).
      const kitExpected = m ? `${m[1]} ${m[2]}` : null;
      // The word the person types (approvalWord): the real destination's, or the one asking part's program.
      const expected = m ? `${approvalWord({ kitWord: m[1], askingParts, effectTarget: req.effect?.target ?? null, command, target })} ${m[2]}` : null;
      // What was typed or pasted: outer whitespace trimmed, one surrounding pair of double quotes taken off.
      const clean = (a) => (/^"(.*)"$/s.exec(a.trim())?.[1] ?? a.trim());
      // Preview builds also take the short answers: Enter (empty), "always", "always everywhere", "add".
      // (o.preview: the tests' stand-in for the build's version; the launcher never passes it.)
      // Short answers, every build (owner, 2026-12-11: copy and paste do not work at the prompt on a
      // Mac): Enter approves once, a = always, d = deny, r = approve and report, rd = deny and report.
      // Keys queued before the question are thrown away, and Enter counts only once it has been on
      // screen ENTER_MIN_ON_SCREEN_MS (readAnswer). The typed approval text still works.
      const quick = expected !== null;
      const accepted = (t) => t === expected || /^d$/i.test(t) || (offer && (t === `${expected} ${REMEMBER_PROJECT}` || t === `${expected} ${REMEMBER_GLOBAL}`)) || (toolOffer && t === `${expected} ${ADD_TOOL}`) || (historyFull && (t === `${expected} ${HISTORY_ERASE}` || t === `${expected} ${HISTORY_EXTEND}`)) || (quick && (t === "" || /^(?:a|r|rd)$/i.test(t) || (offer && (t === REMEMBER_PROJECT || t === REMEMBER_GLOBAL)) || (toolOffer && t === ADD_TOOL)));
      let misses = 0;
      const r = await readAnswer(ttyPath, write, {
        timeoutMs: askMs,
        hint: quick ? "  (Enter = approve once, a = always, d = deny, r = approve and report, rd = deny and report) > " : "  (type the approval text, or d to deny, then Enter) > ",
        emptyApproves: quick,
        // A wrong text is asked again, up to APPROVAL_TRIES in all; the last wrong one denies.
        retry: (a) => {
          if (expected === null || accepted(clean(a))) {
            return null;
          }
          misses++;
          const left = APPROVAL_TRIES - misses;
          return left > 0 ? `  That is not the approval text. Type exactly ${expected}${offer ? " (or with always)" : ""}, or d to deny (${left} ${left === 1 ? "try" : "tries"} left) > ` : null;
        },
        onReady: (modes, ln) => {
          // Claude Code's screen stays as it drew it: the prompt goes on the alternate screen.
          screen = { ownAlt: modes["1049"] !== true, cursorShown: modes["25"] === true, mouse: MOUSE_MODES.filter((m) => modes[m] === true) };
          const shared = { tool, reason, effect: req.effect, expected, timeoutMs: askMs, warnings, remember: expected ? offer : null, once: expected ? once : null, command, target, shellWhy, askingParts, toolOffer: expected ? toolOffer : null, historyFull: expected ? historyFull : null, quick };
          // The whole question as plain text, for `ecwctl question` (scrollable, copyable).
          saveQuestion(o.questionFile, promptText({ ...shared, cols: 100, color: false }));
          const text = promptText({ ...shared, cols: ln?.cols ?? 80, rows: ln?.rows ?? null, color: colorOn() });
          const mouseOff = screen.mouse.map((m) => `\x1b[?${m}l`).join("");
          write(`${screen.ownAlt ? "\x1b[?1049h" : ""}${mouseOff}\x1b[H\x1b[2J\x1b[?25h${text}`);
        },
      });
      line = r.line;
      const typed = r.answer === null ? null : clean(r.answer);
      const denyWord = typed !== null && /^(?:d|rd)$/i.test(typed);
      // r / rd: the question is marked as a wrong one (for ecwctl report), with the answer given.
      const reportWord = quick && typed !== null && /^(?:r|rd)$/i.test(typed);
      // a: always, where the call can be remembered; otherwise approved once (the prompt said why).
      const alwaysWord = quick && typed !== null && /^a$/i.test(typed);
      // Remembering: exactly the approval text, a space and the remember words (offered only for a rememberable call).
      const scope = offer && expected && typed !== null ? (typed === `${expected} ${REMEMBER_PROJECT}` || (quick && (typed === REMEMBER_PROJECT || alwaysWord)) ? "project" : typed === `${expected} ${REMEMBER_GLOBAL}` || (quick && typed === REMEMBER_GLOBAL) ? "global" : null) : null;
      // Adding the tool: exactly the approval text, a space and "add" (offered only for the engine's tool offer).
      const addTool = toolOffer && expected && (typed === `${expected} ${ADD_TOOL}` || (quick && typed === ADD_TOOL));
      // The history's answer: the approval text, a space and "erase" or "extend" (offered only when the history is full).
      const historyWord = historyFull && expected && typed !== null ? (typed === `${expected} ${HISTORY_ERASE}` ? "erase" : typed === `${expected} ${HISTORY_EXTEND}` ? "extend" : null) : null;
      // A bare Enter (preview builds): the reader returns "" only for it (Ctrl-C carries its reason).
      const enterOnce = quick && (typed === "" || alwaysWord || /^r$/i.test(typed ?? "x")) && !r.reason;
      const exact = typed !== null && expected !== null && (typed === expected || scope !== null || addTool || historyWord !== null || enterOnce);
      // Only the exact approval text reaches the kit's ledger as typed (its own check is lenient on
      // case and punctuation; this prompt is not); anything else is a denial.
      const v = ledger.answer({ type: "approval-answer", requestId: req.id, typed: exact ? kitExpected : r.answer === null ? null : "-", callId: id, tool: req.tool, params });
      // d (or D) then Enter, or Ctrl-C, is the person's deliberate denial; "no answer" is a timeout or no terminal.
      const byPerson = !v.approved && (denyWord || r.reason === "interrupted");
      const mismatch = !v.approved && !byPerson && typed !== null && typed !== "";
      // The reason Claude gets says the person did not approve, never a format to retry around.
      const why = byPerson ? `denied by the person${r.reason === "interrupted" ? " (Ctrl-C)" : ""}` : mismatch ? "the person did not approve it" : (r.reason ?? v.reason);
      write(v.approved ? "ecwcode: approved\r\n" : mismatch ? `ecwcode: not approved (${APPROVAL_TRIES} times not the approval text): denied\r\n` : `ecwcode: denied${why ? ` (${why})` : ""}\r\n`);
      // Saving the rule is a policy change: the second factor now, while claude is still paused.
      let saved = null;
      if (v.approved && scope) {
        try {
          saved = await rem.save({ id, tool, reason, rule, scope });
        } catch (err) {
          saved = { saved: false, text: `approved once; the rule was not saved: ${err.message}` };
        }
        write(`ecwcode: ${saved?.text ?? "approved once; the rule was not saved"}\r\n`);
      }
      // Adding the tool is a policy change: one code covers the save and the Enclaweder's approval (policy-cli.mjs).
      let added = null;
      if (v.approved && addTool) {
        try {
          added = await o.addTool({ id, tool: toolOffer.tool, policyId: toolOffer.policyId });
        } catch (err) {
          added = { added: false, text: `approved once; ${toolOffer.tool} was not added to your allowed tools: ${err.message}` };
        }
        write(`ecwcode: ${added?.text ?? `approved once; ${toolOffer.tool} was not added`}\r\n`);
      }
      // The history's answer: kept for the session (the launcher writes it where each hook reads it).
      let historyChoice = null;
      if (v.approved && historyFull) {
        historyChoice = historyWord ?? "none";
        try {
          await o.setHistoryChoice({ id, choice: historyChoice });
          write(`ecwcode: ${historyChoice === "erase" ? "the oldest history is erased as needed in this session; the write keeps its copy" : historyChoice === "extend" ? "the history grows as needed in this session (its filesystem stays at or under 80% used); the write keeps its copy" : "writes go without a copy while the history is full; when it has room again and fills, you are asked again"}\r\n`);
        } catch (err) {
          historyChoice = null;
          write(`ecwcode: approved once; your history choice was not kept: ${err.message}\r\n`);
        }
      }
      if (screen) {
        // The verdict stays readable for a moment, then Claude Code's screen comes back as it was.
        await new Promise((res) => setTimeout(res, VERDICT_MS));
        write(`${screen.ownAlt ? "\x1b[?1049l" : "\x1b[H\x1b[2J"}${screen.cursorShown ? "\x1b[?25h" : "\x1b[?25l"}${screen.mouse.map((m) => `\x1b[?${m}h`).join("")}`);
      }
      return { approved: v.approved, ...(reportWord ? { reported: true } : {}), ...(byPerson ? { deniedByPerson: true } : {}), ...(saved?.saved ? { remembered: saved.id } : {}), ...(added?.added ? { toolAdded: true } : {}), ...(historyChoice ? { historyChoice } : {}), reason: v.approved ? "approved at Enclawed Code's prompt" : why ?? "not approved at Enclawed Code's prompt" };
    } finally {
      line?.restore();
      if (out !== null) {
        try {
          fs.closeSync(out);
        } catch {
          /* closed */
        }
      }
      o.resume?.();
      if (screen && !screen.ownAlt && line?.rows > 1) {
        // Claude Code drew on the alternate screen, which the prompt cleared:
        // a real size change makes it draw everything again (a SIGWINCH with
        // the same size does not).
        line.setRows(line.rows - 1);
        await new Promise((res) => setTimeout(res, 120));
        line.setRows(line.rows);
      }
    }
  };
  return {
    // One prompt at a time: parallel tool calls queue up.
    ask: (q) => {
      const p = queue.then(() => ask(q));
      queue = p.catch(() => {});
      return p;
    },
  };
}

/** An effect as the control socket carried it, when it has the kit's shape; null otherwise (the kit then names the tool). */
function effectOf(e) {
  if (!e || typeof e !== "object" || typeof e.summary !== "string" || e.summary.length > 2000) {
    return null;
  }
  const irreversible = e.irreversible === true ? true : e.irreversible === false ? false : null;
  const t = e.target;
  const target =
    t && typeof t === "object" && ["path", "host", "program", "tool"].includes(t.kind) && typeof t.name === "string" && t.name.length <= 4096
      ? { kind: t.kind, name: t.name }
      : null;
  return { summary: e.summary, irreversible, target };
}

/** Pause and continue a process for the prompt (claude). */
export function pauser(getPid) {
  return {
    pause: () => {
      const pid = getPid();
      if (pid) {
        try {
          process.kill(pid, "SIGSTOP");
        } catch {
          /* gone */
        }
      }
    },
    resume: () => {
      const pid = getPid();
      if (pid) {
        for (const sig of ["SIGCONT", "SIGWINCH"]) {
          try {
            process.kill(pid, sig);
          } catch {
            /* gone */
          }
        }
      }
    },
  };
}
