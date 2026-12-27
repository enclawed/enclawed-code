// One line typed at the controlling terminal (/dev/tty), never read from
// standard input: nothing piped in answers it. Keys queued before the question
// appears are discarded; Ctrl-C, Ctrl-D, Escape, no terminal or the timeout
// give null.
//
// `echo: false`: what is typed is not shown (a code).
// `codeEntry` (a code prompt right after another prompt's Enter): the queued
// keys are flushed until the terminal has been quiet for a moment (a CR/LF
// pair's second half, a paste's tail), an empty line is not an answer (the
// prompt waits for a real one), and terminal escape sequences (focus, mouse,
// bracketed-paste reports: ESC [ ... or ESC O x) are skipped, never read as
// Escape. `onEnd(why)`: why it ended without an answer ("interrupted",
// "end-of-input", "escape", "timeout", "no-terminal", "terminal-closed").

import fs from "node:fs";
import tty from "node:tty";

export function askLine(text, { ttyPath = "/dev/tty", timeoutMs = 120_000, max = 64, codeEntry = false, onEnd = null, echo = true } = {}) {
  const ended = (why) => {
    try {
      onEnd?.(why);
    } catch {
      /* the caller's */
    }
  };
  return new Promise((resolve) => {
    let fd;
    try {
      fd = fs.openSync(ttyPath, "r+");
    } catch {
      ended("no-terminal");
      resolve(null);
      return;
    }
    let stream;
    try {
      stream = new tty.ReadStream(fd);
    } catch {
      fs.closeSync(fd);
      ended("no-terminal");
      resolve(null);
      return;
    }
    const write = (s) => {
      try {
        fs.writeSync(fd, s);
      } catch {
        /* the terminal went away */
      }
    };
    let raw = false;
    try {
      stream.setRawMode(true);
      raw = true;
    } catch {
      /* not a real terminal */
    }
    let buf = "";
    let draining = true;
    let done = false;
    const finish = (answer, why = null) => {
      if (done) {
        return;
      }
      done = true;
      if (answer === null) {
        ended(why ?? "cancelled");
      }
      clearTimeout(timer);
      clearTimeout(drain);
      write("\r\n");
      try {
        if (raw) {
          stream.setRawMode(false);
        }
      } catch {
        /* gone */
      }
      stream.destroy();
      resolve(answer);
    };
    // The flush: 150 ms; for a code prompt, until 150 ms pass with no key (at most 1.5 s).
    const QUIET_MS = 150;
    const flushUntil = Date.now() + 1500;
    let drain;
    const startQuiet = () => {
      clearTimeout(drain);
      drain = setTimeout(() => {
        draining = false;
        write(text);
      }, QUIET_MS);
    };
    startQuiet();
    const timer = setTimeout(() => finish(null, "timeout"), timeoutMs);
    // Inside an escape sequence (code prompt): "esc" after ESC, "csi" after ESC [, "ss3" after ESC O.
    let seq = null;
    stream.on("data", (d) => {
      if (draining) {
        if (codeEntry && Date.now() < flushUntil) {
          startQuiet();
        }
        return;
      }
      const chars = [...d.toString("utf8")];
      for (let i = 0; i < chars.length; i++) {
        const ch = chars[i];
        if (codeEntry && seq !== null) {
          if (seq === "esc") {
            seq = ch === "[" ? "csi" : ch === "O" ? "ss3" : null;
          } else if (seq === "ss3" || (seq === "csi" && ch >= "@" && ch <= "~")) {
            seq = null;
          }
          continue;
        }
        if (ch === "\r" || ch === "\n") {
          if (codeEntry && buf.trim() === "") {
            // Not an answer: wait for a real one.
            buf = "";
            continue;
          }
          finish(buf);
          return;
        }
        if (codeEntry && ch === "\u001b" && i + 1 < chars.length) {
          // A sequence the terminal sent, not the Escape key alone.
          seq = "esc";
          continue;
        }
        if (ch === "\u0003" || ch === "\u0004" || ch === "\u001b") {
          finish(null, ch === "\u0003" ? "interrupted" : ch === "\u0004" ? "end-of-input" : "escape");
          return;
        }
        if (ch === "\u007f" || ch === "\b") {
          if (buf.length > 0) {
            buf = buf.slice(0, -1);
            if (echo) {
              write("\b \b");
            }
          }
          continue;
        }
        if (ch >= " " && buf.length < max) {
          buf += ch;
          if (echo) {
            write(ch);
          }
        }
      }
    });
    stream.on("error", () => finish(null, "terminal-closed"));
    stream.on("end", () => finish(null, "terminal-closed"));
  });
}

/**
 * An authenticator code, typed at the controlling terminal and never shown: queued keys flushed,
 * empty lines and terminal reports not taken as the answer (codeEntry). Every code prompt of
 * Enclawed Code reads through this. Throws "no code was given (cancelled)" when none came.
 */
export async function readHiddenCode(q, { ttyPath = "/dev/tty", onEnd = null } = {}) {
  const code = await askLine(q.endsWith(" ") ? q : `${q} `, { ttyPath, codeEntry: true, echo: false, onEnd });
  if (code === null) {
    throw new Error("no code was given (cancelled)");
  }
  return code;
}
