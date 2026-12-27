// Remembered approvals ("approve always") at Enclawed Code's own prompt.
//
// At the prompt the person can approve a call once, or approve it and
// remember it, for this project or for every project of this user. A
// remembered rule is a pre-approval narrowed to one exact call: it matches
// only
//   - a shell call (Bash) with exactly the same words, as the classifier splits
//     a simple command (kit.splitSimpleCommand: no pipes, redirections,
//     substitutions or variables, so spacing and quoting do not matter and one
//     extra argument does not match);
//   - a file write with the same tool and the same resolved path;
//   - an MCP tool of the same pinned server (its definition digest) with the
//     same pinned tool definition.
// Anything else (a compound shell line, a claude.ai connector, a tool with no
// such identity) can only be approved once.
//
// What a rule can do: it answers Enclawed Code's prompt, so it only ever turns
// an "ask" into "allow". A call Enclawed denies is never put to the prompt, so
// no rule reaches it; a target inside Enclawed Code's own protected state is
// never rememberable; a program-starting path matches only the exact path the
// person approved. Rules apply where Enclawed Code's prompt exists (an
// interactive session); in a -p run nothing is asked and nothing changes.
//
// Saving a rule takes the approval text plus "always" typed at Enclawed Code's own
// terminal, which the agent cannot reach; no second factor is asked (owner,
// 2026-12-01). The rules live beside the policy, in Enclawed Code's state
// directory (which the agent cannot write), not in the policy file itself: the
// policy's digest, and the Enclaweder's approval of it, stay as they are.
//
// The record: every rule carries who accepted it (the user, and the second
// factor's credential id and label), when, its scope, its exact match, the
// prompt's decision reason, the call it was made at and the hash of its
// `claude-code.approval-rule.created` audit record; removing one keeps it,
// marked removed with who and when (`claude-code.approval-rule.removed`), and
// each use is recorded (`claude-code.approval-rule.used`). A rule counts only
// while its created record is in the hash-chained audit log with the same
// digest and no removed record follows: an entry written into the file by
// anything else is ignored.

import { createHash, randomBytes } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import { segmentFiles } from "./audit.mjs";
import { writeFileAtomic } from "./cli-util.mjs";
import { kit } from "./kit.mjs";
import { appStateDir, realpathNearest } from "./paths.mjs";
import { sanitizeText } from "./untrusted.mjs";

// The engine's remembered-approval decisions (enclawed adapter kit approval-parts.ts): which parts
// of a line are remembered, a rule's match and its checks, matching, once-only reasons. This file
// only stores rules, records them and renders the engine's words; null on an engine without it.
const parts = kit.approvalParts ?? null;

export const RULE_TYPES = Object.freeze({ created: "claude-code.approval-rule.created", used: "claude-code.approval-rule.used", removed: "claude-code.approval-rule.removed", notSaved: "claude-code.approval-rule.not-saved" });

export function ruleStorePath(env = process.env) {
  return path.join(appStateDir(env), "approval-rules.json");
}

const canon = (v) => (Array.isArray(v) ? `[${v.map(canon).join(",")}]` : v && typeof v === "object" ? `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canon(v[k])}`).join(",")}}` : JSON.stringify(v ?? null));
const sha = (s) => createHash("sha256").update(s).digest("hex");

/** The digest of what a rule is (scope, project, match): what its audit record carries. */
export function ruleDigest(rule) {
  return sha(canon({ id: rule.id, scope: rule.scope, project: rule.project ?? null, match: rule.match }));
}

// The engine decides every remembered-approval question (enclawed adapter kit approval-rules-match.ts
// and approval-parts.ts): a call's match, why one is once only, a compound line's asking part,
// matching shapes, protected state, the words that describe a rule. This file keeps the names
// Enclawed Code's modules import, stores rules, records them and renders the engine's words.
const rules = kit.approvalRules ?? null;
const NONE = Object.freeze({});

/** A shell match: the words and the real directory they run in. */
export function shellMatch(argv, cwd) {
  return rules ? rules.shellMatch(argv, cwd) : null;
}

/**
 * The rule an asked call is remembered by when the engine keyed it beyond its
 * exact words (Decision.rememberKey: a history-preserving git push), or null.
 */
export function rememberKeyMatch(key) {
  return parts ? parts.rememberKeyMatch(key ?? null) : null;
}

/** What a remembered rule for this call would match (the engine's), or null when it is approved once only. */
export function ruleMatchOf({ tool, input, cwd, mcp = null }) {
  return rules ? rules.ruleMatchOf({ tool, input, cwd, mcp }) : null;
}

/** Why a call has no rule (the engine's closed code), or null when it has one. */
export function noRuleCode({ tool, input }) {
  return rules ? rules.noRuleCode({ tool, input }) : "complex";
}

/** The engine's once-only codes as the prompt says them. */
export const NO_RULE_TEXT = rules?.NO_RULE_TEXT ?? NONE;

/** Is `argv` a stdin filter with no file operand (the engine's)? */
export function stdinFilter(argv) {
  return Boolean(rules?.stdinFilter(argv));
}

/** A compound line split for remembering one of its parts (the engine's). */
export function compoundParts(command, cd = null) {
  return rules ? rules.compoundParts(command, cd) : { ok: false, code: "complex" };
}

/** The parts of a compound line that need a person (the engine's), or null. */
export async function askingPartsOf(command, decide, cd = null) {
  return rules ? rules.askingPartsOf(command, decide, cd) : null;
}

/** The part a remembered approval of a compound line would name, or why none (the engine's). */
export async function compoundRulePart(command, decide, cd = null) {
  return rules ? rules.compoundRulePart(command, decide, cd) : { ok: false, code: "complex" };
}

/**
 * The whole choice the prompt offers for one asked call (the engine's
 * rememberOfAskedCall): the rule an "always" saves or why none, and the
 * parts that need a person.
 */
export async function rememberOfAskedCall(o) {
  if (!rules) {
    return { rule: null, noRule: null, askingParts: null };
  }
  const r = await rules.rememberOfAskedCall(o);
  const command = o?.call?.tool === "Bash" ? o.call.input?.command : undefined;
  return Array.isArray(r?.askingParts) && typeof command === "string" ? { ...r, askingParts: partsAsWritten(command, r.askingParts) } : r;
}

/**
 * The words of a quoted simple command (single quotes, double quotes, backslash escapes), or null
 * for anything a shell would expand or that is not one simple command: only to find a part's place
 * in the line, never to decide anything.
 */
function plainWords(text) {
  const words = [];
  let cur = null;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === "'") {
      const j = text.indexOf("'", i + 1);
      if (j < 0) {
        return null;
      }
      cur = (cur ?? "") + text.slice(i + 1, j);
      i = j;
    } else if (c === '"') {
      let j = i + 1;
      let v = "";
      for (; j < text.length && text[j] !== '"'; j++) {
        if (/[$`]/.test(text[j])) {
          return null;
        }
        if (text[j] === "\\" && /["\\$`]/.test(text[j + 1] ?? "")) {
          j++;
        }
        v += text[j];
      }
      if (j >= text.length) {
        return null;
      }
      cur = (cur ?? "") + v;
      i = j;
    } else if (c === "\\") {
      if (i + 1 >= text.length) {
        return null;
      }
      cur = (cur ?? "") + text[++i];
    } else if (/\s/.test(c)) {
      if (cur !== null) {
        words.push(cur);
        cur = null;
      }
    } else if (/[$`;&|<>(){}*?[\]~]/.test(c)) {
      return null;
    } else {
      cur = (cur ?? "") + c;
    }
  }
  if (cur !== null) {
    words.push(cur);
  }
  return words.length ? words : null;
}

/**
 * Each asking part as the agent wrote it: the part of the line (by its place in the line) whose
 * words are the part's words, so a part is shown exactly as it appears in the line, never
 * re-quoted (a quoted argument holding single quotes would otherwise show as '\''-escapes). A part
 * with no single place in the line keeps its quoted form.
 */
export function partsAsWritten(command, parts) {
  const c = compoundParts(command);
  const spans = c.ok ? c.parts.map((p) => ({ text: p.text, key: JSON.stringify(p.argv) })) : [];
  const used = new Set();
  return parts.map((part) => {
    if (typeof part !== "string" || command.includes(part)) {
      return part;
    }
    const argv = plainWords(part);
    if (!argv) {
      return part;
    }
    const key = JSON.stringify(argv);
    const i = spans.findIndex((x, k) => !used.has(k) && x.key === key && command.includes(x.text));
    if (i < 0) {
      return part;
    }
    used.add(i);
    return spans[i].text;
  });
}

/**
 * The rule a line of several commands would be remembered by, as the engine
 * decides it (approval-parts.ts rememberPlanOfLine).
 */
export async function lineRuleOf(command, { cwd, home = null, env = null, zsh = true, projectDir = null, decide }) {
  if (!parts || typeof command !== "string" || typeof cwd !== "string" || !path.isAbsolute(cwd)) {
    return null;
  }
  const r = await parts.rememberPlanOfLine(command, { cwd, home, env, zsh, projectDir, decide });
  return r ? (r.ok ? { ok: true, match: r.match, asking: [...r.asking] } : { ok: false, code: r.code, asking: [...r.asking] }) : null;
}

/**
 * A shape of Python runs the person approved "always" (enclawed 2.0.9 Decision.inlineShape: inline
 * code, kind python-inline, or a script with the project modules it imports, kind python-script).
 * Remembered as its shape, never its words, and never answered at the prompt by an exact match:
 * the hook passes active ones to the engine (EngineOptions.pythonInlineShapes), which then runs
 * such code contained.
 */
export function isPythonRunMatch(m) {
  return typeof kit.validPythonInlineMatch === "function" && kit.validPythonInlineMatch(m);
}

/** A match as the person reads it at the prompt and in the listing (the engine's words). */
export function describeMatch(m, projectDir = null) {
  if (isPythonRunMatch(m)) {
    return kit.describePythonInlineMatch(m);
  }
  // The project the rule is for: the engine says exactly what a program outside it matches.
  return rules ? rules.describeMatch(m, projectDir) : sanitizeText(JSON.stringify(m), { max: 400 });
}

/** Is a match well formed (the engine's shapes; checked again in the launcher)? */
export function validMatch(m) {
  return isPythonRunMatch(m) || Boolean(rules?.validMatch(m));
}

/** Whether a match may be remembered at all (never for Enclawed Code's protected state; the engine decides). */
export function rememberable(m, prot) {
  // A Python run's shape names only the project and the trusted environment (the engine offers it only so).
  if (isPythonRunMatch(m)) {
    return true;
  }
  return Boolean(rules?.rememberable(m, prot ?? null, os.homedir()));
}

function readStore(env) {
  try {
    const doc = JSON.parse(fs.readFileSync(ruleStorePath(env), "utf8"));
    return doc && doc.v === 1 && Array.isArray(doc.rules) ? doc : { v: 1, rules: [] };
  } catch {
    return { v: 1, rules: [] };
  }
}

function writeStore(env, doc) {
  writeFileAtomic(ruleStorePath(env), `${JSON.stringify(doc, null, 2)}\n`);
}

async function* records(file) {
  for (const f of [...segmentFiles(file).map((s) => s.file), file]) {
    if (!fs.existsSync(f)) {
      continue;
    }
    const rl = readline.createInterface({ input: fs.createReadStream(f, "utf8"), crlfDelay: Infinity });
    for await (const line of rl) {
      if (!line.includes("claude-code.approval-rule.")) {
        continue;
      }
      try {
        yield JSON.parse(line);
      } catch {
        /* audit verify reports bad lines */
      }
    }
  }
}

/**
 * Every rule ever saved, each with its state against the audit log:
 * "active", "removed", or "unrecorded" (no matching created record: ignored).
 */
export async function ruleHistory({ env = process.env, auditFile }) {
  const created = new Map();
  const removed = new Map();
  for await (const r of records(auditFile)) {
    if (r.type === RULE_TYPES.created && typeof r.payload?.rule?.id === "string") {
      created.set(r.recordHash, r);
    } else if (r.type === RULE_TYPES.removed && typeof r.payload?.id === "string") {
      removed.set(r.payload.id, r);
    }
  }
  return readStore(env).rules.map((rule) => {
    const c = created.get(rule.createdRecord);
    const recorded = Boolean(c && c.payload.rule.id === rule.id && c.payload.rule.digest === ruleDigest(rule) && validMatch(rule.match));
    const gone = removed.get(rule.id) ?? null;
    const state = !recorded ? "unrecorded" : gone || rule.removed ? "removed" : "active";
    return { ...rule, state, removedRecord: gone?.recordHash ?? rule.removed?.record ?? null };
  });
}

/** ruleHistory, synchronously (the launch decides hooks before anything async runs). */
export function ruleHistorySync({ env = process.env, auditFile }) {
  const created = new Map();
  const removed = new Map();
  for (const f of [...segmentFiles(auditFile).map((x) => x.file), auditFile]) {
    let text = "";
    try {
      text = fs.readFileSync(f, "utf8");
    } catch {
      continue;
    }
    for (const line of text.split("\n")) {
      if (!line.includes("claude-code.approval-rule.")) {
        continue;
      }
      try {
        const r = JSON.parse(line);
        if (r.type === RULE_TYPES.created && typeof r.payload?.rule?.id === "string") {
          created.set(r.recordHash, r);
        } else if (r.type === RULE_TYPES.removed && typeof r.payload?.id === "string") {
          removed.set(r.payload.id, r);
        }
      } catch {
        /* audit verify reports bad lines */
      }
    }
  }
  return readStore(env).rules.map((rule) => {
    const c = created.get(rule.createdRecord);
    const recorded = Boolean(c && c.payload.rule.id === rule.id && c.payload.rule.digest === ruleDigest(rule) && validMatch(rule.match));
    const gone = removed.get(rule.id) ?? null;
    return { ...rule, state: !recorded ? "unrecorded" : gone || rule.removed ? "removed" : "active", removedRecord: gone?.recordHash ?? rule.removed?.record ?? null };
  });
}

/** The person's own active hook grants: { digest, id } for matchHookGrant. */
export function personHookGrants({ env = process.env, auditFile }) {
  return ruleHistorySync({ env, auditFile })
    .filter((r) => r.state === "active" && r.match.kind === "hook")
    .map((r) => ({ digest: r.match.digest, id: r.id }));
}

/** The active rule that matches this call here, or null. */
export async function matchingRule({ env = process.env, auditFile, match, projectDir }) {
  if (!validMatch(match)) {
    return null;
  }
  if (match.kind === "parts") {
    // The engine decides what answers it (approval-parts.ts rememberedHit): every part's own rule.
    const hits = parts ? await parts.rememberedHit(match, (one) => matchingRule({ env, auditFile, match: one, projectDir })) : null;
    if (!hits) {
      return null;
    }
    const ids = [...new Set(hits.map((h) => h.id))];
    return { ...hits[0], id: ids.join("+"), ids, createdRecords: hits.map((h) => h.createdRecord) };
  }
  // A Python run's shape: the same shape already remembered (samePythonInlineMatch), never another kind.
  if (isPythonRunMatch(match)) {
    for (const r of await ruleHistory({ env, auditFile })) {
      if (r.state === "active" && isPythonRunMatch(r.match) && kit.samePythonInlineMatch(r.match, match)) {
        return r;
      }
    }
    return null;
  }
  // Which stored rule answers it is the engine's (ruleAnswers); whether it is active, the audit log's.
  for (const r of await ruleHistory({ env, auditFile })) {
    if (r.state === "active" && !isPythonRunMatch(r.match) && rules?.ruleAnswers(r, match, projectDir)) {
      return r;
    }
  }
  return null;
}

/**
 * The rules a match still needs saved: each of its parts (or the match itself) that no active rule
 * answers yet. Empty: everything is already remembered (nothing to save, no second factor asked).
 */
export async function rulesStillToSave({ env = process.env, auditFile, match, projectDir }) {
  if (!validMatch(match)) {
    return [];
  }
  const all = match.kind === "parts" && parts ? [...parts.rulesToSave(match)] : [match];
  const out = [];
  for (const one of all) {
    if (!(await matchingRule({ env, auditFile, match: one, projectDir }))) {
      out.push(one);
    }
  }
  return out;
}

/** Who a second factor's result names (never a secret). */
export function acceptedBy(factor) {
  let user = null;
  try {
    user = os.userInfo().username;
  } catch {
    user = null;
  }
  const c = factor?.credential ?? null;
  return { user, uid: typeof process.getuid === "function" ? process.getuid() : null, factor: factor?.via ?? factor?.method ?? null, credential: c && typeof c === "object" ? { id: c.id ?? null, label: c.label ?? null } : null };
}

/**
 * Save a rule: the audit record first, then the store.
 * @returns the saved rule
 */
export async function saveRule({ env = process.env, audit, match, scope, projectDir, by, decision, toolUseId, nonce = null }) {
  if (!validMatch(match) || !["project", "global"].includes(scope)) {
    throw new Error("not a rule that can be remembered");
  }
  if (match.kind === "parts") {
    // One rule per part, each with its own created record (removable on its own).
    const saved = [];
    for (const part of parts.rulesToSave(match)) {
      saved.push(await saveRule({ env, audit, match: part, scope, projectDir, by, decision, toolUseId, nonce }));
    }
    return { ...saved[0], id: saved.map((r) => r.id).join("+"), rules: saved };
  }
  const rule = {
    id: randomBytes(4).toString("hex"),
    scope,
    project: scope === "project" ? realpathNearest(path.resolve(projectDir)) : null,
    match,
  };
  const createdAt = new Date().toISOString();
  const body = { ...rule, createdAt, acceptedBy: by, decision: { reason: sanitizeText(decision?.reason ?? "", { max: 1000, neutralize: false }) }, toolUseId: toolUseId ?? null };
  const rec = await audit.append({ type: RULE_TYPES.created, actor: "enclawed-code", level: null, payload: { nonce, rule: { ...body, digest: ruleDigest(rule) } } });
  const saved = { ...body, createdRecord: rec?.recordHash ?? null, removed: null };
  const doc = readStore(env);
  doc.rules.push(saved);
  writeStore(env, doc);
  return saved;
}

/** Record a rule's use (the call it answered). */
export async function recordUse({ audit, rule, toolUseId, nonce = null }) {
  await audit.append({ type: RULE_TYPES.used, actor: "enclawed-code", level: null, payload: { nonce, id: rule.id, createdRecord: rule.createdRecord, toolUseId: toolUseId ?? null } });
}

/** Mark a rule removed (kept in the record), after the second factor. */
export async function removeRule({ env = process.env, audit, id, by }) {
  const joined = typeof id === "string" && parts ? parts.joinedRuleIds(id) : null;
  if (joined) {
    // The rules of a line's parts, remembered together (saveRule of a parts match).
    let last = null;
    for (const one of joined) {
      last = await removeRule({ env, audit, id: one, by });
    }
    return last;
  }
  const doc = readStore(env);
  const rule = doc.rules.find((r) => r.id === id);
  if (!rule) {
    throw new Error(`no remembered approval with id ${id} (see: ecwctl policy rules)`);
  }
  if (rule.removed) {
    throw new Error(`the remembered approval ${id} was already removed on ${rule.removed.at}`);
  }
  const at = new Date().toISOString();
  const rec = await audit.append({ type: RULE_TYPES.removed, actor: "enclawed-code", level: null, payload: { id, createdRecord: rule.createdRecord, at, removedBy: by } });
  rule.removed = { at, by, record: rec?.recordHash ?? null };
  writeStore(env, doc);
  return rule;
}

/** The listing `ecwctl policy rules` and `policy show` print. */
export function rulesText(history) {
  if (history.length === 0) {
    return "  remembered approvals: none (approve and remember a call at Enclawed Code's prompt)\n";
  }
  const out = [`  remembered approvals (${history.filter((r) => r.state === "active").length} active, ${history.length} ever accepted by a person):\n`];
  for (const r of history) {
    const who = r.acceptedBy ? `${r.acceptedBy.user ?? "?"} (${r.acceptedBy.factor ?? "?"}${r.acceptedBy.credential?.label ? ` ${r.acceptedBy.credential.label}` : ""}${r.acceptedBy.credential?.id ? ` ${r.acceptedBy.credential.id}` : ""})` : "?";
    out.push(`    ${r.id} ${r.state.toUpperCase()}: ${describeMatch(r.match, r.scope === "global" ? null : (r.project ?? null))}\n`);
    out.push(`      ${r.scope === "global" ? "every project" : `project ${r.project}`}; accepted by ${who} on ${r.createdAt}; audit record ${r.createdRecord ?? "none"}\n`);
    out.push(`      asked because: ${sanitizeText(r.decision?.reason ?? "", { max: 300, neutralize: false })}\n`);
    if (r.removed) {
      out.push(`      removed on ${r.removed.at} by ${r.removed.by?.user ?? "?"} (${r.removed.by?.factor ?? "?"}); audit record ${r.removedRecord ?? r.removed.record ?? "none"}\n`);
    }
    if (r.state === "unrecorded") {
      out.push("      ignored: no matching record in the audit log (it was not saved by Enclawed Code)\n");
    }
  }
  return out.join("");
}

/**
 * The active remembered Python-run shapes for a project (EngineOptions.pythonInlineShapes): from the
 * protected rule store, each confirmed by its created record in the audit log. The log is read only
 * when the store holds such a rule (most sessions have none, and the hook runs per call).
 */
export async function activePythonRunShapes({ env = process.env, auditFile, projectDir }) {
  const stored = readStore(env).rules.filter((r) => isPythonRunMatch(r.match));
  if (!stored.length) {
    return [];
  }
  const proj = projectDir ? realpathNearest(path.resolve(projectDir)) : null;
  return (await ruleHistory({ env, auditFile }))
    .filter((r) => r.state === "active" && isPythonRunMatch(r.match) && (r.scope === "global" || r.project === proj))
    .map((r) => r.match);
}
