// The launch question about hooks without an administrator's grant, as a
// selection: one line per source (a plugin whole, a settings file, a skill or
// subagent, a --settings value) with its hook count and events. The person
// checks any of them (a number toggles one; `all` and `none` check or
// uncheck every one) and ends with one of two explicit actions typed in full:
//   run   approve the checked sources for this session and continue (the
//         others are switched off for it, exactly as before);
//   skip  approve none and continue (every one switched off for the session);
// `quit` (or Ctrl-C, Escape, no terminal, the timeout) does not start, as the
// old default No did. Enter alone does nothing: there is no default.
//
// `remember` additionally keeps the checked sources' hooks as the person's own
// grants (digest-pinned like an administrator's: a changed hook needs a new
// one), saved only with the second factor at that moment, in Enclawed Code's
// protected rule store (approval-rules.mjs), in the same record as remembered
// approvals (who, when, what). An administrator's grant keeps precedence, and
// a root-owned file can turn the person's own grants off (USER_GRANTS_FILE).
// The question is read from the controlling terminal only (tty-question.mjs):
// nothing piped in, and nothing the session can write, answers it.

import fs from "node:fs";
import path from "node:path";
import { hookCount, sourceLabel } from "./hook-exclusion.mjs";
import { checkAdminFile } from "./opt-outs.mjs";
import { authority } from "./authority.mjs";

/** The root-owned file in the opt-out directories that can turn the person's own hook grants off: { "v": 1, "userHookGrants": false }. */
export const USER_GRANTS_FILE = "enclawed-code-user-grants.json";

/** Does the organization let a person approve hooks themselves (default yes)? A file that is not root-owned or not valid counts as "no". */
export function userGrantsAllowed({ dirs = authority().optOutDirs, check = checkAdminFile } = {}) {
  for (const dir of dirs) {
    const file = path.join(dir, USER_GRANTS_FILE);
    if (!fs.existsSync(file)) {
      continue;
    }
    try {
      check(file);
      const doc = JSON.parse(fs.readFileSync(file, "utf8"));
      if (doc?.v !== 1 || typeof doc.userHookGrants !== "boolean" || Object.keys(doc).some((k) => !["v", "userHookGrants", "note"].includes(k))) {
        return false;
      }
      if (doc.userHookGrants === false) {
        return false;
      }
    } catch {
      return false;
    }
  }
  return true;
}

/** The selection's state, from the grouped sources. */
export function initialState(groups, { userGrants = true } = {}) {
  return { groups, checked: new Set(), remember: false, userGrants, notice: null, done: null };
}

/**
 * One line the person typed. Returns the new state; `done` is set by the
 * final actions: { action: "run"|"skip"|"quit", run: number[], remember: boolean }.
 */
export function applyInput(state, input) {
  const s = { ...state, checked: new Set(state.checked), notice: null };
  if (input === null) {
    return { ...s, done: { action: "quit", run: [], remember: false } };
  }
  const t = input.trim().toLowerCase();
  if (t === "") {
    return s;
  }
  if (t === "quit") {
    return { ...s, done: { action: "quit", run: [], remember: false } };
  }
  if (t === "skip") {
    return { ...s, done: { action: "skip", run: [], remember: false } };
  }
  if (!s.userGrants) {
    return { ...s, notice: "your organization does not let hooks be approved here (an administrator grants them): type skip or quit" };
  }
  if (t === "all") {
    s.groups.forEach((_, i) => s.checked.add(i));
    return s;
  }
  if (t === "none") {
    s.checked.clear();
    return s;
  }
  if (t === "remember") {
    return { ...s, remember: !s.remember };
  }
  if (t === "run") {
    if (s.checked.size === 0) {
      return { ...s, notice: "nothing is checked: check some, or type skip to approve none" };
    }
    return { ...s, done: { action: "run", run: [...s.checked].sort((a, b) => a - b), remember: s.remember } };
  }
  const nums = t.split(/[\s,]+/).filter(Boolean);
  if (nums.length > 0 && nums.every((n) => /^\d+$/.test(n) && Number(n) >= 1 && Number(n) <= s.groups.length)) {
    for (const n of nums) {
      const i = Number(n) - 1;
      s.checked.has(i) ? s.checked.delete(i) : s.checked.add(i);
    }
    return s;
  }
  return { ...s, notice: `not understood: ${JSON.stringify(input.slice(0, 40))}` };
}

/** The question's text for a state (the list is drawn again after every answer). */
export function selectionText(state, grantFile, { first = true } = {}) {
  const total = state.groups.reduce((n, g) => n + g.hooks.length, 0);
  const lines = [];
  if (first) {
    lines.push(`ecwcode: ${total === 1 ? "a hook has" : `${total} hooks have`} no administrator's grant; a hook runs code inside the session, outside Enclawed's checks:`);
  }
  state.groups.forEach((g, i) => {
    lines.push(`  [${state.checked.has(i) ? "x" : " "}] ${i + 1}  ${sourceLabel(g.source)}: ${hookCount(g.hooks.map((h) => h.event))}`);
  });
  if (first) {
    lines.push("  every hook in full: ecwctl hooks");
    if (state.userGrants) {
      lines.push(`Checked sources run in this session; the others are switched off for it (a plugin whole; nothing on disk changes; an administrator grants hooks for good in ${grantFile}).`);
      lines.push("  a number checks or unchecks one, all / none every one, remember also keeps the checked ones as your own grants (asks your security key or passkey)");
      lines.push("  type run = approve the checked ones and continue, skip = approve none and continue, quit = do not start");
    } else {
      lines.push(`Your organization does not let hooks be approved here; an administrator grants them in ${grantFile}.`);
      lines.push("  type skip = start with all of them switched off for this session, quit = do not start");
    }
  }
  if (state.userGrants) {
    lines.push(`  checked: ${state.checked.size} of ${state.groups.length}${state.remember ? "; remember: on" : ""}`);
  }
  if (state.notice) {
    lines.push(`  ${state.notice}`);
  }
  return `${lines.join("\n")}\n> `;
}

/**
 * Ask until a final action. `askLine(text)` reads one line on the controlling
 * terminal (null: Ctrl-C, Escape, no terminal, the timeout).
 * @returns {Promise<{ action: "run"|"skip"|"quit", run: number[], remember: boolean }>}
 */
export async function askSelection(groups, { grantFile, askLine, userGrants = true, maxRounds = 200 }) {
  let state = initialState(groups, { userGrants });
  let first = true;
  for (let i = 0; i < maxRounds; i++) {
    const answer = await askLine(selectionText(state, grantFile, { first }));
    first = false;
    state = applyInput(state, answer);
    if (state.done) {
      return state.done;
    }
  }
  return { action: "quit", run: [], remember: false };
}
