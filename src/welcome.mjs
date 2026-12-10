// What a launch says about routine, default state: nothing, except once.
//
// A launch prints only what the person must act on (a passkey page, a refusal,
// a question) or must know (something switched off for this session, a change
// made outside the agent). The default state (claude.ai connectors off, a
// project's files recorded at its first session) is listed by `ecwctl doctor`;
// the first interactive launch on this installation says so in one line, and
// each launch records it in the audit log.

import fs from "node:fs";
import path from "node:path";
import { appStateDir } from "./paths.mjs";
import { REPORT_POINTER, say } from "./program.mjs";

export const CONNECTORS_OFF_LINE =
  "claude.ai connectors are off (they would let tools act outside Enclawed's checks); to allow some, list them under enclawedCode.claudeAiConnectors with: ecwctl policy edit";

export const BYPASS_WELCOME_LINE =
  "Claude Code runs in bypass permissions mode (shown in its footer): its own permission gates decide nothing, and Enclawed Code's checks decide every call; choose another mode with --permission-mode, or with Shift+Tab in the session";

// One line, shown once: what Enclawed Code does, the mode Claude Code runs in
// (security-relevant: Claude Code's own gates decide nothing), and where the
// rest is. The default state (claude.ai connectors off, project files recorded
// at a project's first session) is listed by `ecwctl doctor`.
export const WELCOME_LINE =
  `Enclawed Code checks every tool call before it runs and asks here before anything that changes files with no copy kept, sends data off the machine, or changes what runs; Claude Code runs in bypass permissions mode, so these checks decide every call. Shown once; the setup any time: ecwctl doctor. ${REPORT_POINTER}`;

/** The same line where Claude Code's own mode is not bypass (the person's or the administrator's choice). */
export const WELCOME_LINE_OWN_MODE =
  `Enclawed Code checks every tool call before it runs and asks here before anything that changes files with no copy kept, sends data off the machine, or changes what runs. Shown once; the setup any time: ecwctl doctor. ${REPORT_POINTER}`;

export const WELCOME_LINES = [WELCOME_LINE];

export function welcomeMarkerPath(env = process.env) {
  return path.join(appStateDir(env), "welcomed");
}

/**
 * The first interactive launch on this installation: the welcome block, and the
 * marker that keeps it from being shown again. Returns whether it was shown.
 */
export function welcomeOnce({ env = process.env, stderr, bypass = true }) {
  const marker = welcomeMarkerPath(env);
  if (fs.existsSync(marker)) {
    return false;
  }
  try {
    fs.mkdirSync(path.dirname(marker), { recursive: true, mode: 0o700 });
    fs.writeFileSync(marker, `${new Date().toISOString()}\n`, { mode: 0o600, flag: "wx" });
  } catch {
    // Written by another launch at the same time, or not writable: say nothing.
    return false;
  }
  say(stderr, bypass ? WELCOME_LINE : WELCOME_LINE_OWN_MODE);
  return true;
}

/** Say something once on this installation (marker <state>/claude-code/noted-<key>). */
export function noteOnce(env, key, fn) {
  const marker = path.join(appStateDir(env), `noted-${key}`);
  try {
    fs.mkdirSync(path.dirname(marker), { recursive: true, mode: 0o700 });
    fs.writeFileSync(marker, `${new Date().toISOString()}\n`, { mode: 0o600, flag: "wx" });
  } catch {
    return false;
  }
  fn();
  return true;
}
