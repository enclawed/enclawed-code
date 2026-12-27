// `ecwctl policy ...`: create and change Enclawed Code's own policy
// file (~/.enclawed/claude-code/enclawed.json by default), at install time
// with non-interactive flags or later. It never writes the Enclawed
// gateway's config (~/.enclawed/enclawed.json) or the managed policy.
//
// Every change is validated exactly as the hook will load it (the framework's
// loader, after the same normalization), written atomically with mode 0600,
// and recorded in the audit log with the digests of the file before and after.

import { READ_ONLY_BUILTINS } from "./tools.mjs";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { AuthError, METHODS, readAuthState, verifyUser } from "./auth.mjs";
import { approveCurrent, deviceApprovalReady } from "./commitments.mjs";
import { readHiddenCode } from "./tty-question.mjs";
import { UsageError, argFile, ask, askYesNo, isInteractive, parseFlags, positiveInt, writeFileAtomic } from "./cli-util.mjs";
import { appConfigPath, auditLogPath, userPolicyPath } from "./paths.mjs";
import { acceptedBy, removeRule, ruleHistory, rulesText } from "./approval-rules.mjs";
import { loadPolicy, migrateOptionsBlock, normalizePolicyDoc, parseOptions, parsePolicyDoc } from "./policy.mjs";
import { shellFlavor } from "./env-authority.mjs";
import { policyCandidates } from "./session.mjs";
import { allProfiles, describeProfile, selectWorkflow } from "./workflow.mjs";
import { realpathNearest } from "./paths.mjs";

/** The tools Claude Code offers (tools reference), with Enclawed Code's default pick. */
export const CLAUDE_TOOLS = [
  // Every built-in tool that only reads or keeps the session's books (tools.mjs READ_ONLY_BUILTINS), on.
  ...READ_ONLY_BUILTINS.map((t) => [t, true]),
  ["Write", true],
  ["Edit", true],
  ["MultiEdit", true],
  ["NotebookEdit", true],
  ["Bash", true],
  ["Agent", true],
  ["Task", true],
  ["WebSearch", true],
  ["WebFetch", false],
  ["PowerShell", false],
];

const sha = (t) => (t === null ? null : createHash("sha256").update(t).digest("hex"));

/** Validate a document as the hook would load it. Throws with the loader's message. */
export function validateDoc(fw, doc, flavor) {
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) {
    throw new Error("the policy file must be a JSON object");
  }
  const p = doc.enclawed?.policy ?? {};
  for (const key of ["allowedTools", "allowedHosts", "preApprovedIrreversibleTools", "scratchPaths"]) {
    if (Array.isArray(p[key]) && p[key].some((v) => typeof v === "string" && v.trim() === "*")) {
      throw new Error(`enclawed.policy.${key} may not contain "*"`);
    }
  }
  const policy = parsePolicyDoc(fw, doc, flavor);
  const options = parseOptions(doc);
  return { policy, options };
}

function readDoc(file) {
  let text = null;
  try {
    text = fs.readFileSync(file, "utf8");
  } catch {
    return { text: null, doc: null };
  }
  try {
    return { text, doc: JSON.parse(text) };
  } catch (err) {
    throw new Error(`${file} is not valid JSON: ${err.message}`, { cause: err });
  }
}

function setList(doc, key, values) {
  const next = structuredClone(doc ?? {});
  next.enclawed ??= {};
  next.enclawed.policy ??= {};
  if (values.length === 0) {
    delete next.enclawed.policy[key];
  } else {
    next.enclawed.policy[key] = values;
  }
  return next;
}

function getList(doc, key) {
  return Array.isArray(doc?.enclawed?.policy?.[key]) ? [...doc.enclawed.policy[key]] : [];
}

/** The doc `policy init` builds from its answers. */
/** The tools `policy init` allows by default when it enforces an allowlist (CLAUDE_TOOLS marked on), as policy ids. */
export function defaultAllowedTools() {
  return CLAUDE_TOOLS.filter(([, on]) => on).map(([t]) => t.toLowerCase());
}

export function buildInitDoc({ tools = null, hosts = [], enforce = false, scratch = [], preApprove = [], maxFileBytes, maxTotalBytes, maxAgeDays, eraseCredentials = true, authMethod = null, inputCleaner = "on" }) {
  const policy = { enforceAllowlists: enforce };
  if (tools && tools.length) {
    policy.allowedTools = tools;
  } else if (enforce) {
    // Enforced with no list given (--enforce --yes): the default list, never an empty one that refuses every tool.
    policy.allowedTools = defaultAllowedTools();
  }
  if (hosts.length) {
    policy.allowedHosts = hosts;
  }
  if (scratch.length) {
    policy.scratchPaths = scratch;
  }
  if (preApprove.length) {
    policy.preApprovedIrreversibleTools = preApprove;
  }
  const history = {};
  if (maxFileBytes !== undefined) {
    history.maxFileBytes = maxFileBytes;
  }
  if (maxTotalBytes !== undefined) {
    history.maxTotalBytes = maxTotalBytes;
  }
  if (maxAgeDays !== undefined) {
    history.maxAgeDays = maxAgeDays;
  }
  if (Object.keys(history).length) {
    policy.history = history;
  }
  const doc = normalizePolicyDoc({ enclawed: { policy } });
  doc.enclawedCode = { onHardwareHalt: { eraseClaudeCredentials: eraseCredentials }, inputCleaner };
  if (authMethod) {
    doc.enclawedCode.auth = { method: authMethod };
  }
  return doc;
}

async function splitAnswer(q, def) {
  const a = await ask(q, { def });
  return a.split(/[,\s]+/).map((x) => x.trim()).filter(Boolean);
}

/**
 * Gate a write: two-factor authentication, always (mandatory). A change that
 * turns off the credential erase is audited as disabling a protection.
 */
/** Does this change turn off the erase of the session's login on a hardware halt (a stronger second-factor purpose)? */
function turnsOffErase(before, after) {
  return (before ? parseOptions(before) : parseOptions(undefined)).onHardwareHalt.eraseClaudeCredentials && !parseOptions(after).onHardwareHalt.eraseClaudeCredentials;
}

async function authorize({ before, after, env, audit, passphraseFd }) {
  try {
    await verifyUser({ purpose: turnsOffErase(before, after) ? "policy-erase-off" : "policy-change", env, interactive: isInteractive(), passphraseFd, audit, allowTicket: false });
  } catch (err) {
    // A fresh install: saving a policy needs the second factor, so it is enrolled first (one line, not the guide).
    if (err instanceof AuthError && (err.code === "not-configured" || err.code === "not-enrolled")) {
      throw new AuthError(err.code, "enroll your second factor first: ecwctl auth enroll (then run this again); nothing was saved");
    }
    throw err;
  }
}

/** The authenticator code, typed at the terminal and not shown (tty-question.mjs readHiddenCode). */
export const hiddenCode = (q) => readHiddenCode(q);

/**
 * Save a policy change. With a bound Enclaweder, the change is saved only together with the
 * device's approval of the new effective policy (commitments.mjs): its one code, checked by the
 * device for this policy's digest, is the change's second factor too (a code works once, so it is
 * never asked for twice in a row). If the device does not approve, the file is put back as it was
 * and the previous approved policy stays in effect. Turning off the halt erase needs its own
 * factor first; then the person is told to wait for the authenticator's next code. Without a
 * bound device: the second factor, then the file, as before.
 */
async function writePolicy({ file, before, beforeText, after, fw, flavor, audit, env, command, passphraseFd, readCode = hiddenCode, out = process.stderr, keepSession = false }) {
  validateDoc(fw, after, flavor);
  const device = await deviceApprovalReady(fw, { keepSession });
  const eraseOff = turnsOffErase(before, after);
  if (!device || eraseOff) {
    await authorize({ before, after, env, audit, passphraseFd });
  }
  const text = `${JSON.stringify(after, null, 2)}\n`;
  writeFileAtomic(file, text);
  if (!device) {
    await audit({ type: "claude-code.policy.change", actor: "enclawed-code", level: null, payload: { file, command, before: sha(beforeText), after: sha(text) } });
    return text;
  }
  if (eraseOff) {
    out.write("ecwctl: now the Enclaweder approves the new policy: wait for your authenticator's NEXT code (each code works once)\n");
  }
  let r;
  try {
    r = await approveCurrent({ kind: "policy", fw, env, readCode, out, keepSession });
  } catch (err) {
    // Not approved: nothing changes (the previous policy, approved, stays in effect).
    if (beforeText === null || beforeText === undefined) {
      fs.rmSync(file, { force: true });
    } else {
      writeFileAtomic(file, beforeText);
    }
    await audit({ type: "claude-code.policy.change-rolled-back", actor: "enclawed-code", level: null, payload: { file, command, before: sha(beforeText), after: sha(text), why: String(err?.message ?? err).slice(0, 300) } });
    throw new Error(`the Enclaweder did not approve the new policy (${err?.message ?? err}); nothing was changed, the previous policy stays in effect`, { cause: err });
  }
  await audit({ type: "claude-code.policy.change", actor: "enclawed-code", level: null, payload: { file, command, before: sha(beforeText), after: sha(text), approvedByDevice: r.digest } });
  await audit({ type: "claude-code.policy.approved", actor: "enclawed-code", level: null, payload: { digest: r.digest } });
  out.write(`ecwctl: the effective policy ${r.digest.slice(0, 16)}… is approved by the Enclaweder\n`);
  return text;
}

export const POLICY_HELP = `usage:
  ecwctl policy init [--tool T]... [--host H]... [--enforce] [--scratch DIR]... [--pre-approve T]...
                                [--max-file-bytes N] [--max-total-bytes N] [--max-age-days N]
                                [--erase-credentials-on-halt yes|no] [--auth-method M] [--input-cleaner on|audit|off]
                                [--file P] [--force] [--yes] [--json]
  ecwctl policy show [--json]           the policy in effect and where it comes from
  ecwctl policy path                    the file policy commands change
  ecwctl policy approve                 approve the policy in effect with an authenticator code the Enclaweder checks
                                                (needed with the hardware root required; every policy change asks for it)
  ecwctl policy edit [--file P]         edit in $EDITOR, validated before it is saved
  ecwctl policy operator-key-on-host refuse|allow   operator key files on this host for recover-root/recover-anchor/recovery-codes reissue
  ecwctl policy add-tool|remove-tool T...
  ecwctl policy history-dir FOLDER | --default   where the history that undoes the agent's changes is kept
                                                (any folder: another SSD or HDD too; created, yours alone)
  ecwctl policy agent-undo on|off       whether the agent may undo agents' changes from the history itself
                                                (off unless turned on; what an undo replaces is kept first)
  ecwctl policy add-host|remove-host H...
  ecwctl policy validate [FILE]
  ecwctl policy rules [--json]           every approval a person remembered at Enclawed Code's prompt, with who and when (removed ones too)
  ecwctl policy remove-rule ID          stop a remembered approval (kept in the record, marked removed)
  ecwctl policy use PATH | --clear      read another policy file instead of Enclawed Code's own
  ecwctl policy workflow list            the workflow profiles (built-in and the policy's)
  ecwctl policy workflow show NAME       one profile in full
  ecwctl policy workflow bind NAME [--project DIR]   run that project only under NAME
  ecwctl policy workflow unbind [--project DIR]
`;

/**
 * @param {string[]} args  after "policy"
 * @param {{ out: any, err: any, fw: any, env: object, audit: (r: object) => Promise<unknown> }} ctx
 */
export async function policyCommand(args, { out, err, fw, env, audit, readCode = null, keepSession = false }) {
  // The device's approval code prompt (hidden); tests give their own.
  const ctxReadCode = readCode ?? hiddenCode;
  const sub = args[0];
  const rest = args.slice(1);
  // The shell can only raise the flavor; the managed policy decides it (policy.mjs).
  const flavor = shellFlavor(env).flavor ?? "open";
  const common = ["--file", "--passphrase-fd"];
  // --file names any file to read, and an agent (no terminal) may not name one: ecwctl would read
  // it before the hook's path rules or a second factor (red team round 6: `policy agent-undo on
  // --file ~/.netrc` showed its first characters in the JSON error). Not by an environment
  // marker the agent could clear: by the terminal.
  const target = (flags) => {
    return flags["--file"] !== undefined ? argFile(flags["--file"], "--file") : path.resolve(userPolicyPath(env));
  };
  switch (sub) {
    case "approve": {
      // The person approves the effective policy with a code the Enclaweder checks.
      parseFlags(rest, { maxPositionals: 0 });
      if (!isInteractive()) {
        throw new UsageError("policy approve needs a person at the terminal (an authenticator code the Enclaweder checks)");
      }
      const r = await approveCurrent({ kind: "policy", fw, env, readCode: ctxReadCode, out });
      await audit({ type: "claude-code.policy.approved", actor: "enclawed-code", level: null, payload: { digest: r.digest } });
      out.write(`approved by the Enclaweder: policy ${r.digest}\n`);
      return 0;
    }
    case "path": {
      parseFlags(rest, { maxPositionals: 0 });
      out.write(`${userPolicyPath(env)}\n`);
      return 0;
    }
    case "show": {
      const { flags } = parseFlags(rest, { bool: ["--json"], maxPositionals: 0 });
      const candidates = policyCandidates(env, { fw });
      const loaded = loadPolicy(fw, { candidates, flavor });
      const doc = loaded.kind ? readDoc(loaded.source).doc : null;
      const summary = {
        source: loaded.source,
        kind: loaded.kind,
        flavor: loaded.flavor,
        refused: loaded.refused,
        precedence: candidates.map((c) => ({ ...c, exists: fs.existsSync(c.path) })),
        effective: {
          enforceAllowlists: loaded.policy.enforceAllowlists,
          allowedTools: [...loaded.policy.allowedTools],
          allowedHosts: [...loaded.policy.allowedHosts],
          preApprovedIrreversibleTools: [...loaded.policy.preApprovedIrreversibleTools],
          scratchPaths: [...loaded.policy.scratchPaths],
          history: { maxFileBytes: loaded.policy.history.maxFileBytes, maxTotalBytes: loaded.policy.history.maxTotalBytes, whenFull: loaded.policy.history.whenFull ?? "extend", maxAgeDays: loaded.policy.history.maxAgeDays },
        },
        enclawedCode: loaded.options,
        workflow: (() => {
          const sel = selectWorkflow({ requested: null, options: loaded.options, projectDir: realpathNearest(process.cwd()) });
          return sel.ok && sel.profile ? { active: sel.profile.name, source: sel.source, boundTo: sel.boundTo } : { active: null };
        })(),
        note: loaded.note,
        document: doc,
      };
      if (flags["--json"]) {
        out.write(`${JSON.stringify(summary, null, 2)}\n`);
        return 0;
      }
      out.write(`policy: ${summary.source}${summary.kind ? ` (${summary.kind})` : ""}, flavor ${summary.flavor}\n`);
      for (const r of summary.refused ?? []) {
        out.write(`  ignored (a user file can only tighten ${loaded.baseSource}): ${r}\n`);
      }
      out.write(`  allowlists ${summary.effective.enforceAllowlists ? "enforced" : "not enforced"}\n`);
      out.write(`  allowed tools: ${summary.effective.allowedTools.join(", ") || "(any)"}\n`);
      out.write(`  allowed hosts: ${summary.effective.allowedHosts.join(", ") || "(none: WebFetch asks)"}\n`);
      out.write(`  pre-approved irreversible tools: ${summary.effective.preApprovedIrreversibleTools.join(", ") || "none"}\n`);
      out.write(`  scratch paths: ${summary.effective.scratchPaths.join(", ") || "none"}\n`);
      out.write(`  on hardware halt: ${summary.enclawedCode.onHardwareHalt.eraseClaudeCredentials ? "erase the session's Claude Code login storage and the sealed API key (never your own Claude Code login)" : "keep the session's Claude Code login and the sealed API key"}\n`);
      out.write(`  operator keys on this host: ${loaded.policy.hardwareRoot?.operatorKeyOnHost === "allow" ? "allowed (a key file signs recover-root, recover-anchor and recovery-codes reissue itself; a key found here is a warning)" : "refused (operators sign elsewhere and paste the signatures; the default)"}\n`);
      out.write(`  activation auth method: ${summary.enclawedCode.auth?.method ?? readAuthState(env)?.method ?? "not set"}\n`);
      out.write(
        `  input cleaner: ${{ on: "on (hidden characters are removed from tool results)", audit: "audit only (recorded, not removed)", off: "off" }[summary.enclawedCode.inputCleaner] ?? summary.enclawedCode.inputCleaner}\n`,
      );
      out.write(
        `  workflow profile here: ${summary.workflow.active ? `${summary.workflow.active} (bound to ${summary.workflow.boundTo})` : "none bound (base policy only; select one at launch with --workflow NAME)"}\n`,
      );
      out.write(`  workflow profiles: ${Object.keys(allProfiles(loaded.options.workflows)).sort().join(", ")}\n`);
      const bindings = Object.entries(loaded.options.projectWorkflows ?? {});
      for (const [dir, name] of bindings) {
        out.write(`    ${dir} -> ${name}\n`);
      }
      out.write(`  claude.ai connectors: ${loaded.options.claudeAiConnectors.length ? `only ${loaded.options.claudeAiConnectors.join(", ")}` : "off"}\n`);
      out.write(`  skills: unverified ones ${loaded.options.skills.unverified === "exclude" ? "are switched off" : "refuse the launch"}; bundled skills ${loaded.options.skills.bundled}\n`);
      if (summary.note) {
        out.write(`  note: ${summary.note}\n`);
      }
      out.write(rulesText(await ruleHistory({ env, auditFile: auditLogPath(env) })));
      out.write("precedence (first existing file wins):\n");
      for (const c of summary.precedence) {
        out.write(`  ${c.exists ? "*" : " "} ${c.kind.padEnd(14)} ${c.path}\n`);
      }
      return 0;
    }
    case "rules": {
      const { flags } = parseFlags(rest, { bool: ["--json"], maxPositionals: 0 });
      const history = await ruleHistory({ env, auditFile: auditLogPath(env) });
      out.write(flags["--json"] ? `${JSON.stringify(history, null, 2)}\n` : rulesText(history));
      return 0;
    }
    case "remove-rule": {
      // A remembered approval is a policy change: removing it takes the second factor too.
      const { positionals, flags } = parseFlags(rest, { value: ["--passphrase-fd"], maxPositionals: 1 });
      if (!positionals[0]) {
        throw new UsageError("policy remove-rule needs a rule id (see: ecwctl policy rules)");
      }
      const known = (await ruleHistory({ env, auditFile: auditLogPath(env) })).find((r) => r.id === positionals[0]);
      if (!known) {
        throw new UsageError(`no remembered approval with id ${positionals[0]} (see: ecwctl policy rules)`);
      }
      const factor = await verifyUser({ purpose: "policy-change", env, interactive: isInteractive(), passphraseFd: flags["--passphrase-fd"], audit, allowTicket: false });
      const rule = await removeRule({ env, audit: { append: (r) => audit(r) }, id: positionals[0], by: acceptedBy(factor) });
      out.write(`removed the remembered approval ${rule.id}; it stays in the record (ecwctl policy rules)\n`);
      return 0;
    }
    case "validate": {
      const { positionals } = parseFlags(rest, { maxPositionals: 1 });
      // A check that changes nothing, run by scripts too: no terminal needed. The hook asks before a
      // secret path named on the line (it scans Enclawed's own command lines; round 7).
      const file = path.resolve(positionals[0] ?? userPolicyPath(env));
      const { doc } = readDoc(file);
      if (!doc) {
        err.write(`ecwctl: ${file} does not exist\n`);
        return 1;
      }
      try {
        validateDoc(fw, doc, flavor);
      } catch (e) {
        err.write(`ecwctl: ${file}: ${e.message}\n`);
        return 1;
      }
      out.write(`${file}: valid\n`);
      return 0;
    }
    case "use": {
      const { positionals, flags } = parseFlags(rest, { bool: ["--clear"], value: ["--passphrase-fd"], maxPositionals: 1 });
      const cfgFile = appConfigPath(env);
      const cfg = readDoc(cfgFile).doc ?? {};
      if (flags["--clear"]) {
        delete cfg.policyPath;
      } else {
        if (!positionals[0]) {
          throw new UsageError("policy use needs a path (or --clear)");
        }
        const p = argFile(positionals[0], "policy use FILE");
        const { doc } = readDoc(p);
        if (!doc) {
          throw new UsageError(`${p} does not exist`);
        }
        validateDoc(fw, doc, flavor);
        cfg.policyPath = p;
      }
      // As writePolicy: with a bound Enclaweder its one approval code is the second factor, and the
      // switch is undone unless the device approves the policy it makes effective.
      const device = await deviceApprovalReady(fw);
      if (!device) {
        await verifyUser({ purpose: "policy-use", env, interactive: isInteractive(), passphraseFd: flags["--passphrase-fd"], audit, allowTicket: false });
      }
      const cfgBefore = fs.existsSync(cfgFile) ? fs.readFileSync(cfgFile, "utf8") : null;
      writeFileAtomic(cfgFile, `${JSON.stringify(cfg, null, 2)}\n`);
      if (device) {
        try {
          const r = await approveCurrent({ kind: "policy", fw, env, readCode: ctxReadCode, out: err });
          await audit({ type: "claude-code.policy.approved", actor: "enclawed-code", level: null, payload: { digest: r.digest } });
        } catch (e) {
          if (cfgBefore === null) {
            fs.rmSync(cfgFile, { force: true });
          } else {
            writeFileAtomic(cfgFile, cfgBefore);
          }
          await audit({ type: "claude-code.policy.change-rolled-back", actor: "enclawed-code", level: null, payload: { file: cfgFile, command: "use", why: String(e?.message ?? e).slice(0, 300) } });
          throw new Error(`the Enclaweder did not approve that policy (${e?.message ?? e}); nothing was changed, the previous policy stays in effect`, { cause: e });
        }
      }
      await audit({ type: "claude-code.policy.use", actor: "enclawed-code", level: null, payload: { policyPath: cfg.policyPath ?? null } });
      out.write(cfg.policyPath ? `Enclawed Code now reads ${cfg.policyPath}\n` : "Enclawed Code reads its own policy file again\n");
      return 0;
    }
    case "init": {
      const { flags } = parseFlags(rest, {
        bool: ["--enforce", "--yes", "--json", "--force"],
        value: [...common, "--max-file-bytes", "--max-total-bytes", "--max-age-days", "--erase-credentials-on-halt", "--auth-method", "--input-cleaner"],
        multi: ["--tool", "--host", "--scratch", "--pre-approve"],
        maxPositionals: 0,
      });
      const file = target(flags);
      const { doc: before, text: beforeText } = readDoc(file);
      if (before && !flags["--force"]) {
        err.write(`ecwctl: ${file} already exists; change it with \`ecwctl policy edit\` or the add/remove commands, or pass --force to replace it\n`);
        return 1;
      }
      const erase = flags["--erase-credentials-on-halt"];
      if (erase !== undefined && !["yes", "no"].includes(erase)) {
        throw new UsageError("--erase-credentials-on-halt takes yes or no");
      }
      if (flags["--input-cleaner"] !== undefined && !["on", "audit", "off"].includes(flags["--input-cleaner"])) {
        throw new UsageError("--input-cleaner takes on, audit or off");
      }
      if (flags["--auth-method"] !== undefined && ![...METHODS, "auto"].includes(flags["--auth-method"])) {
        throw new UsageError(`--auth-method takes one of auto, ${METHODS.join(", ")}`);
      }
      const answers = {
        tools: flags["--tool"] ?? null,
        hosts: flags["--host"] ?? [],
        enforce: flags["--enforce"] === true,
        scratch: (flags["--scratch"] ?? []).map((p) => path.resolve(p)),
        preApprove: flags["--pre-approve"] ?? [],
        maxFileBytes: flags["--max-file-bytes"] !== undefined ? positiveInt(flags["--max-file-bytes"], "--max-file-bytes") : undefined,
        maxTotalBytes: flags["--max-total-bytes"] !== undefined ? positiveInt(flags["--max-total-bytes"], "--max-total-bytes") : undefined,
        maxAgeDays: flags["--max-age-days"] !== undefined ? positiveInt(flags["--max-age-days"], "--max-age-days") : undefined,
        eraseCredentials: erase !== "no",
        authMethod: flags["--auth-method"] ?? null,
        inputCleaner: flags["--input-cleaner"] ?? "on",
      };
      if (!flags["--yes"] && isInteractive()) {
        out.write(`Setting up Enclawed Code's policy in ${file}\n`);
        answers.enforce = await askYesNo("Enforce a tool allowlist (unlisted tools are refused)?", answers.enforce);
        if (answers.enforce) {
          const def = CLAUDE_TOOLS.filter(([, on]) => on).map(([t]) => t).join(",");
          out.write(`Claude Code tools: ${CLAUDE_TOOLS.map(([t]) => t).join(", ")}\n`);
          answers.tools = await splitAnswer("Allowed tools (comma-separated)?", (answers.tools ?? []).join(",") || def);
        }
        answers.hosts = await splitAnswer("Hosts WebFetch may reach without asking (comma-separated, empty for none)?", answers.hosts.join(","));
        answers.preApprove = await splitAnswer("Tools pre-approved for calls with lasting consequences (they run without asking; empty for none)?", answers.preApprove.join(","));
        answers.scratch = (await splitAnswer("Scratch directories (no history kept; empty for none)?", answers.scratch.join(","))).map((p) => path.resolve(p));
        answers.eraseCredentials = await askYesNo("On a hardware-root halt, erase the session's Claude Code login storage and the sealed API key (never your own Claude Code login)?", answers.eraseCredentials);
        for (;;) {
          const c = await ask("Remove hidden characters from tool results before the model reads them (on, audit, off)?", { def: answers.inputCleaner });
          if (["on", "audit", "off"].includes(c)) {
            answers.inputCleaner = c;
            break;
          }
          out.write("ecwctl: answer on, audit or off\n");
        }
      }
      const doc = buildInitDoc(answers);
      if (answers.authMethod && ![...METHODS, "auto"].includes(answers.authMethod)) {
        throw new UsageError(`unknown auth method ${answers.authMethod}`);
      }
      const text = await writePolicy({ file, before, beforeText, after: doc, fw, flavor, audit, env, command: "init", passphraseFd: flags["--passphrase-fd"], readCode: ctxReadCode, out: err, keepSession });
      if (flags["--json"]) {
        out.write(text);
      } else {
        out.write(`wrote ${file}\n`);
        if (!readAuthState(env)?.method) {
          out.write("next: enroll a passkey (two-factor is mandatory): ecwctl auth enroll (a FIDO2 security key instead: ecwctl auth enroll --security-key)\n");
        }
      }
      return 0;
    }
    case "operator-key-on-host": {
      // hardwareRoot.operatorKeyOnHost (enclawed 2.0.9): "refuse" (the default, written as no key)
      // or "allow". A policy change like any other: saved with the second factor, approved by the Enclaweder.
      const { positionals, flags } = parseFlags(rest, { value: common, maxPositionals: 1 });
      const v = String(positionals[0] ?? "");
      if (v !== "refuse" && v !== "allow") {
        throw new UsageError('policy operator-key-on-host takes "refuse" or "allow"');
      }
      const file = target(flags);
      const { doc: before, text: beforeText } = readDoc(file);
      const after = structuredClone(before ?? { enclawed: { policy: {} } });
      after.enclawed ??= {};
      after.enclawed.policy ??= {};
      if (v === "allow") {
        after.enclawed.policy.hardwareRoot = { ...(after.enclawed.policy.hardwareRoot ?? {}), operatorKeyOnHost: "allow" };
      } else if (after.enclawed.policy.hardwareRoot) {
        delete after.enclawed.policy.hardwareRoot.operatorKeyOnHost;
        if (Object.keys(after.enclawed.policy.hardwareRoot).length === 0) {
          delete after.enclawed.policy.hardwareRoot;
        }
      }
      await writePolicy({ file, before, beforeText, after, fw, flavor, audit, env, command: sub, passphraseFd: flags["--passphrase-fd"], readCode: ctxReadCode, out: err, keepSession });
      out.write(`${file}: hardwareRoot.operatorKeyOnHost = ${v}${v === "allow" ? " (operator key files are accepted by recover-root, recover-anchor and recovery-codes reissue; a key on this host is a warning)" : " (operators sign elsewhere; a key on this host refuses those commands)"}\n`);
      return 0;
    }
    case "history-dir": {
      const { positionals, flags } = parseFlags(rest, { value: common, bool: ["--default"] });
      if ((positionals.length !== 1) === !flags["--default"] || (flags["--default"] && positionals.length)) {
        throw new UsageError("policy history-dir needs one folder, or --default");
      }
      const file = target(flags);
      const { doc: before, text: beforeText } = readDoc(file);
      const after = structuredClone(before ?? { enclawed: { policy: {} } });
      after.enclawed ??= {};
      after.enclawed.policy ??= {};
      const history = { ...(after.enclawed.policy.history ?? {}) };
      let dir = null;
      if (flags["--default"]) {
        delete history.dir;
      } else {
        dir = path.resolve(positionals[0].replace(/^~(?=$|\/)/, env.HOME ?? os.homedir()));
        history.dir = dir;
      }
      if (Object.keys(history).length) {
        after.enclawed.policy.history = history;
      } else {
        delete after.enclawed.policy.history;
      }
      await writePolicy({ file, before, beforeText, after, fw, flavor, audit, env, command: sub, passphraseFd: flags["--passphrase-fd"], readCode: ctxReadCode, out: err, keepSession });
      if (dir) {
        // The folder is made only now, after the person's second factor approved the change (made
        // before it, an agent could make any folder anywhere: red team round 6), and never at a
        // launch (paths.mjs settingsHistoryDir). Not made: the change is put back.
        try {
          fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
        } catch (e) {
          if (beforeText === null || beforeText === undefined) {
            fs.rmSync(file, { force: true });
          } else {
            writeFileAtomic(file, beforeText);
          }
          throw new UsageError(`${dir}: the folder could not be made (${e.code ?? e.message}); history.dir is unchanged`);
        }
      }
      out.write(`${file}: history.dir = ${dir ?? "(default: the state folder's history)"}; from the next session on (kept versions already stored stay where they are)\n`);
      return 0;
    }
    case "agent-undo": {
      const { positionals, flags } = parseFlags(rest, { value: common });
      if (positionals.length !== 1 || !["on", "off"].includes(positionals[0])) {
        throw new UsageError("policy agent-undo takes on or off");
      }
      const file = target(flags);
      const { doc: before, text: beforeText } = readDoc(file);
      const after = structuredClone(before ?? { enclawed: { policy: {} } });
      after.enclawed ??= {};
      after.enclawed.policy ??= {};
      const history = { ...(after.enclawed.policy.history ?? {}) };
      if (positionals[0] === "on") {
        history.agentUndo = true;
      } else {
        delete history.agentUndo;
      }
      if (Object.keys(history).length) {
        after.enclawed.policy.history = history;
      } else {
        delete after.enclawed.policy.history;
      }
      await writePolicy({ file, before, beforeText, after, fw, flavor, audit, env, command: sub, passphraseFd: flags["--passphrase-fd"], readCode: ctxReadCode, out: err, keepSession });
      out.write(`${file}: history.agentUndo = ${positionals[0] === "on" ? "on (the agent may undo agents' changes itself; what it replaces is kept)" : "off"}\n`);
      return 0;
    }
    case "add-tool":
    case "remove-tool":
    case "add-host":
    case "remove-host": {
      const { positionals, flags } = parseFlags(rest, { value: common });
      if (positionals.length === 0) {
        throw new UsageError(`policy ${sub} needs at least one value`);
      }
      const file = target(flags);
      const { doc: before, text: beforeText } = readDoc(file);
      const key = sub.endsWith("tool") ? "allowedTools" : "allowedHosts";
      const vals = positionals.map((v) => v.trim().toLowerCase());
      let list = getList(before, key).map((v) => v.toLowerCase());
      if (sub.startsWith("add")) {
        for (const v of vals) {
          if (!list.includes(v)) {
            list.push(v);
          }
        }
      } else {
        list = list.filter((v) => !vals.includes(v));
      }
      const after = setList(before ?? { enclawed: { policy: {} } }, key, list);
      await writePolicy({ file, before, beforeText, after, fw, flavor, audit, env, command: sub, passphraseFd: flags["--passphrase-fd"], readCode: ctxReadCode, out: err, keepSession });
      out.write(`${file}: ${key} = ${list.join(", ") || "(empty)"}\n`);
      return 0;
    }
    case "workflow": {
      const wsub = rest[0];
      const wrest = rest.slice(1);
      const loaded = loadPolicy(fw, { candidates: policyCandidates(env, { fw }), flavor });
      const profiles = allProfiles(loaded.options.workflows);
      if (wsub === "list") {
        const { flags } = parseFlags(wrest, { bool: ["--json"], maxPositionals: 0 });
        if (flags["--json"]) {
          out.write(`${JSON.stringify({ profiles, bindings: loaded.options.projectWorkflows }, null, 2)}\n`);
          return 0;
        }
        for (const p of Object.values(profiles).sort((a, b) => (a.name < b.name ? -1 : 1))) {
          out.write(`${p.name.padEnd(10)} ${p.origin.padEnd(8)} ${p.description}\n`);
        }
        for (const [dir, name] of Object.entries(loaded.options.projectWorkflows ?? {})) {
          out.write(`bound: ${dir} -> ${name}\n`);
        }
        return 0;
      }
      if (wsub === "show") {
        const { positionals, flags } = parseFlags(wrest, { bool: ["--json"], maxPositionals: 1 });
        const p = profiles[positionals[0]];
        if (!p) {
          throw new UsageError(`unknown workflow ${JSON.stringify(positionals[0] ?? "")}; known: ${Object.keys(profiles).sort().join(", ")}`);
        }
        out.write(flags["--json"] ? `${JSON.stringify(p, null, 2)}\n` : `${describeProfile(p)}\n`);
        return 0;
      }
      if (wsub === "bind" || wsub === "unbind") {
        const { positionals, flags } = parseFlags(wrest, { value: [...common, "--project"], maxPositionals: wsub === "bind" ? 1 : 0 });
        const project = realpathNearest(path.resolve(flags["--project"] ?? process.cwd()));
        if (wsub === "bind" && !Object.hasOwn(profiles, positionals[0] ?? "")) {
          throw new UsageError(`unknown workflow ${JSON.stringify(positionals[0] ?? "")}; known: ${Object.keys(profiles).sort().join(", ")}`);
        }
        const file = target(flags);
        const { doc: before, text: beforeText } = readDoc(file);
        const after = migrateOptionsBlock(structuredClone(before ?? { enclawed: { policy: {} } }));
        after.enclawedCode ??= {};
        after.enclawedCode.projectWorkflows ??= {};
        if (wsub === "bind") {
          after.enclawedCode.projectWorkflows[project] = positionals[0];
        } else {
          delete after.enclawedCode.projectWorkflows[project];
          if (Object.keys(after.enclawedCode.projectWorkflows).length === 0) {
            delete after.enclawedCode.projectWorkflows;
          }
        }
        await writePolicy({ file, before, beforeText, after, fw, flavor, audit, env, command: `workflow-${wsub}`, passphraseFd: flags["--passphrase-fd"], readCode: ctxReadCode, out: err });
        await audit({ type: "claude-code.workflow.binding", actor: "enclawed-code", level: null, payload: { file, project, workflow: wsub === "bind" ? positionals[0] : null } });
        out.write(wsub === "bind" ? `${project} now runs only under the workflow "${positionals[0]}"\n` : `${project} is no longer bound to a workflow\n`);
        return 0;
      }
      err.write(POLICY_HELP);
      return 2;
    }
    case "edit": {
      const { flags } = parseFlags(rest, { value: common, maxPositionals: 0 });
      const file = target(flags);
      const { doc: before, text: beforeText } = readDoc(file);
      const editor = process.env.VISUAL || process.env.EDITOR || "vi";
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), "enclawed-code-policy-"));
      const tmp = path.join(dir, "enclawed.json");
      try {
        fs.writeFileSync(tmp, beforeText ?? `${JSON.stringify({ enclawed: { policy: {} } }, null, 2)}\n`, { mode: 0o600 });
        const r = spawnSync(editor, [tmp], { stdio: "inherit", shell: true });
        if (r.status !== 0) {
          err.write("ecwctl: the editor did not exit cleanly; nothing was changed\n");
          return 1;
        }
        let after;
        try {
          after = JSON.parse(fs.readFileSync(tmp, "utf8"));
        } catch (e) {
          err.write(`ecwctl: not valid JSON (${e.message}); nothing was changed\n`);
          return 1;
        }
        try {
          await writePolicy({ file, before, beforeText, after, fw, flavor, audit, env, command: "edit", passphraseFd: flags["--passphrase-fd"], readCode: ctxReadCode, out: err, keepSession });
        } catch (e) {
          err.write(`ecwctl: ${e.message}; nothing was changed\n`);
          return 1;
        }
        out.write(`saved ${file}\n`);
        return 0;
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }
    default:
      err.write(POLICY_HELP);
      return 2;
  }
}
