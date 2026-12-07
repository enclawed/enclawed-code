// `ecwctl hooks [--json]`: every hook a session started here would see, in full.
//
// A launch says one line about hooks (hook-exclusion.mjs: a count per plugin
// for those without an administrator's grant, one summary line for the granted
// ones); this lists each of them: its source, event and command, whether the
// root-owned opt-out file grants it (and by which digest), the grant entry an
// administrator would add, and for a granted PreToolUse hook that Enclawed Code
// reports input-changed-after-decision if it rewrites a call's input. It reads
// only; it decides nothing (the launch decides the same way, prepareLaunch).

import os from "node:os";
import path from "node:path";
import { parseFlags } from "./cli-util.mjs";
import { groupBySource, hookCount, sourceLabel } from "./hook-exclusion.mjs";
import { OPT_OUT_FILENAME, SYSTEM_POLICY_DIR, resolveGrants } from "./opt-outs.mjs";
import { auditLogPath, realpathNearest } from "./paths.mjs";
import { personHookGrants } from "./approval-rules.mjs";
import { userGrantsAllowed } from "./hook-selection.mjs";
import { matchGrant, matchHookGrant, staleGrants } from "./project-grants.mjs";
import { otherHooks, repositoryCommandSettings } from "./session.mjs";
import { sanitizeText } from "./untrusted.mjs";

const GRANT_FILE = `${SYSTEM_POLICY_DIR}/${OPT_OUT_FILENAME}`;

/** The hooks and repository commands a session started in `projectDir` would see, each with its grant state. */
export function hookListing({ projectDir, env = process.env }) {
  const project = realpathNearest(path.resolve(projectDir));
  const grants = resolveGrants(env).grants;
  let person = null;
  const hooks = otherHooks({ projectDir: project, env }).map((h) => {
    const repo = h.scope === "project" || h.scope === "local";
    let m = repo
      ? matchGrant({ kind: "hook", file: h.file, event: h.event, matcher: h.matcher, value: h.raw ?? h.command }, project, grants.projectHooks)
      : matchHookGrant(h, { home: env.HOME, projectDir: project, grants: grants.hooks });
    let by = m.granted ? "administrator" : null;
    if (!repo && !m.granted && !m.error) {
      // The person's own grants (remembered at the launch question), unless the organization turned them off.
      person ??= userGrantsAllowed() ? personHookGrants({ env, auditFile: auditLogPath(env) }) : [];
      const p = person.length ? matchHookGrant(h, { home: env.HOME, projectDir: project, grants: person }) : null;
      if (p?.granted) {
        m = p;
        by = "you";
      }
    }
    return { ...h, repo, granted: m.granted, grantedBy: by, digest: m.digest ?? null, grantEntry: m.granted ? null : m.grant, error: m.error ?? null };
  });
  const commands = repositoryCommandSettings({ projectDir: project, env }).map((c) => {
    const m = matchGrant({ kind: "command", file: c.file, key: c.key, value: c.raw ?? c.command }, project, grants.projectCommands);
    return { ...c, granted: m.granted, digest: m.digest ?? null, grantEntry: m.granted ? null : m.grant, error: m.error ?? null };
  });
  return { projectDir: project, hooks, commands };
}

/** The grants that match no hook here now (a hook changed or is gone; marketplace plugins update themselves). */
export function staleHookGrants(hooks, { env = process.env, projectDir }) {
  return staleGrants(hooks, { home: env.HOME, projectDir, grants: resolveGrants(env).grants });
}

/** One line per source for the hooks without a grant (doctor), and their count. */
export function ungrantedSummary(list, { env = process.env } = {}) {
  const configDir = env.CLAUDE_CONFIG_DIR || path.join(env.HOME || os.homedir(), ".claude");
  const no = list.hooks.filter((h) => !h.granted && !h.error);
  const lines = [];
  for (const g of groupBySource(no.filter((h) => !h.repo), { configDir })) {
    lines.push(`${sourceLabel(g.source)}: ${hookCount(g.hooks.map((h) => h.event))} without a grant`);
  }
  const repo = no.filter((h) => h.repo);
  const byFile = new Map();
  for (const h of repo) {
    byFile.set(h.file, [...(byFile.get(h.file) ?? []), h.event]);
  }
  for (const [file, events] of byFile) {
    lines.push(`repository file ${sanitizeText(file, { max: 300 })}: ${hookCount(events)} without a grant`);
  }
  return { lines, count: no.length, repo: repo.length };
}

/** `--grants`: what an administrator pastes into the grant file, and the stale entries to remove, as JSON. */
export function grantBlock(list, { env = process.env } = {}) {
  const add = { hooks: [], projectHooks: [] };
  for (const h of list.hooks) {
    if (!h.granted && h.grantEntry) {
      (h.repo ? add.projectHooks : add.hooks).push(h.grantEntry);
    }
  }
  const projectCommands = list.commands.filter((c) => !c.granted && c.grantEntry).map((c) => c.grantEntry);
  const stale = staleHookGrants(list.hooks, { env, projectDir: list.projectDir });
  return {
    grantFile: GRANT_FILE,
    add: { ...(add.hooks.length ? { hooks: add.hooks } : {}), ...(add.projectHooks.length ? { projectHooks: add.projectHooks } : {}), ...(projectCommands.length ? { projectCommands } : {}) },
    remove: { ...(stale.hooks.length ? { hooks: stale.hooks } : {}), ...(stale.projectHooks.length ? { projectHooks: stale.projectHooks } : {}) },
  };
}

function hookLine(h) {
  const state = h.granted ? `granted${h.grantedBy === "you" ? " by you (ecwctl policy rules)" : ""} (digest ${String(h.digest).slice(0, 12)})` : "NO GRANT";
  const note = h.granted && h.event === "PreToolUse" && !h.repo ? "; if it rewrites a call's input, Enclawed Code reports input-changed-after-decision" : "";
  return `    ${sanitizeText(h.event, { max: 60 })}: ${sanitizeText(h.command, { max: 400 })}\n      ${state}${note}`;
}

function ungrantedHow(h) {
  if (h.error) {
    return `      it cannot be granted: ${sanitizeText(h.error, { max: 300 })}\n`;
  }
  return h.grantEntry ? `      to grant it, an administrator adds to "${h.repo ? "projectHooks" : "hooks"}" in ${GRANT_FILE}: ${JSON.stringify(h.grantEntry)}\n` : "";
}

export async function hooksCommand(args, out, { env = process.env, cwd = process.cwd() } = {}) {
  const { flags } = parseFlags(args, { bool: ["--json", "--grants"], maxPositionals: 0 });
  const list = hookListing({ projectDir: cwd, env });
  if (flags["--grants"]) {
    // One block to paste: the entries for every hook and command here without a grant (add to the
    // lists of the same name in the grant file), and the grants that match nothing here now (remove).
    out.write(`${JSON.stringify(grantBlock(list, { env }), null, 2)}\n`);
    return 0;
  }
  if (flags["--json"]) {
    const strip = ({ raw, ...x }) => x;
    out.write(`${JSON.stringify({ projectDir: list.projectDir, grantFile: GRANT_FILE, hooks: list.hooks.map(strip), commands: list.commands.map(strip) }, null, 2)}\n`);
    return 0;
  }
  if (list.hooks.length === 0 && list.commands.length === 0) {
    out.write(`no hooks or repository commands besides Enclawed Code's own in a session started in ${list.projectDir}\n`);
    return 0;
  }
  out.write(`Hooks a session started in ${list.projectDir} would run besides Enclawed Code's own (each runs code outside Enclawed's checks):\n`);
  const configDir = env.CLAUDE_CONFIG_DIR || path.join(env.HOME || os.homedir(), ".claude");
  const repoHooks = list.hooks.filter((h) => h.repo);
  for (const g of groupBySource(list.hooks.filter((h) => !h.repo), { configDir })) {
    const where = g.source.kind === "plugin" && g.source.ids?.length ? ` (${sanitizeText(g.source.root, { max: 300 })})` : g.source.kind === "skill" || g.source.kind === "agent" ? ` (${sanitizeText(g.source.file, { max: 300 })})` : "";
    out.write(`  ${sourceLabel(g.source)}${where}: ${hookCount(g.hooks.map((h) => h.event))}\n`);
    for (const h of g.hooks) {
      out.write(`${hookLine(h)}\n${h.granted ? "" : ungrantedHow(h)}`);
    }
  }
  for (const h of repoHooks) {
    out.write(`  repository file ${sanitizeText(h.file, { max: 300 })}: 1 hook (${sanitizeText(h.event, { max: 60 })})\n${hookLine(h)}\n${h.granted ? "" : ungrantedHow(h)}`);
  }
  for (const c of list.commands) {
    out.write(`  repository file ${sanitizeText(c.file, { max: 300 })}: ${sanitizeText(c.key, { max: 120 })} runs ${sanitizeText(c.command, { max: 400 })}\n      ${c.granted ? `granted (digest ${String(c.digest).slice(0, 12)})` : `NO GRANT${c.key.startsWith("mcpServers.") ? " (a pinned server runs through Enclawed Code's MCP proxy instead: ecwctl mcp list)" : ""}`}\n`);
    if (!c.granted) {
      out.write(c.error ? `      it cannot be granted: ${sanitizeText(c.error, { max: 300 })}\n` : c.grantEntry ? `      to grant it, an administrator adds to "projectCommands" in ${GRANT_FILE}: ${JSON.stringify(c.grantEntry)}\n` : "");
    }
  }
  const all = [...list.hooks, ...list.commands];
  const granted = all.filter((x) => x.granted).length;
  const userNo = list.hooks.filter((h) => !h.repo && !h.granted).length;
  const repoNo = all.length - granted - userNo;
  out.write(
    `${granted} granted by ${GRANT_FILE}${userNo ? `; ${userNo} without a grant: a launch at a terminal asks whether to start without their sources (a plugin is switched off whole), a -p launch is refused` : ""}${repoNo ? `; ${repoNo} from the repository without a grant: a launch here is refused` : ""}. Plugins from --plugin-dir and hooks in --settings are listed at the launch that names them.\n`,
  );
  return 0;
}
