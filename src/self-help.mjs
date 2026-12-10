// Claude Code, started by Enclawed Code, knows Enclawed Code (0.666.6): a session-only plugin with
// an `enclawed` skill, and a short appended context, passed to claude as `--plugin-dir` and
// `--append-system-prompt-file` (never the person's ~/.claude, never the project).
//
// Both are shipped in the installed package (assets/claude-plugin, built from these texts and the
// docs by scripts/build-self-help.mjs; the skill's content digest is pinned in self-help-digest.mjs)
// and the skill is admitted by the engine's host-skill admission (kit.admitHostSkill).
//
// The skill holds Enclawed Code's user guide as shipped (docs/usage.md, docs/commands.md) and a
// short self-help guide (SELF_HELP_GUIDE): what the prompt's lines mean, how to answer, the
// read-only commands Claude may run to explain a question, and the commands only the person may
// run. It says how to use Enclawed Code, never how its checks work inside.
//
// Every byte is a function of the installed version alone (no time, session, path or order that
// varies): two launches of one version give byte-identical files, so Claude's prompt cache holds.

import fs from "node:fs";
import path from "node:path";
import { kit } from "./kit.mjs";
import { APP_ROOT } from "./paths.mjs";
import { SELF_HELP_SKILL_DIGEST } from "./self-help-digest.mjs";
import { VERSION } from "./version.mjs";

/** What Claude is told, appended to its system prompt (stable for a version). */
export const SELF_HELP_CONTEXT = `You run under Enclawed Code: every tool call you make is checked by Enclawed before it runs, and some are asked of the person at Enclawed Code's own prompt.
When the person asks anything about Enclawed, Enclawed Code, ecwcode or ecwctl, an approval question ("why did it ask", "why was this denied"), kept file history, authenticator codes, the Enclaweder or their policy, use the enclawed skill.
To explain a recent question or denial, you may run \`ecwctl why last\` (or \`ecwctl why 5\`), \`ecwctl status\`, \`ecwctl files\` and \`ecwctl history list\`: they only read.
You can never approve a call, change the policy, accept or restore files, remember an approval, or enter an authenticator code for the person, and you must not try: tell them the exact ecwctl command to run themselves, in their own terminal.
To work smoothly under Enclawed: edit files with the Edit and Write tools rather than sed -i or a Python here-document; do not edit a script and run it in the same Bash line (run it in the next call); keep one interpreter per line.
`;

/** A short guide for the skill: how to use Enclawed Code (WHAT, never how its checks work inside). */
export const SELF_HELP_GUIDE = `# Enclawed Code: helping the person

## Why was I asked?

Enclawed checks every tool call. Most run without a question: reading, searching, ordinary builds and tests (often contained: only the project is writable, no network), edits that keep their earlier version in history. A call is asked of the person when Enclawed cannot keep it reversible or cannot tell everything it changes, for example a push, a delete outside history, a network fetch to a new host, or code from a file changed outside the agent.

To explain a specific question, run \`ecwctl why last\` (or \`ecwctl why N\` for the last N decisions of this session). It prints each decision, its codes and the reason Enclawed gave. Explain that reason in plain words; do not guess beyond it.

## What the approval prompt asks

- "Claude wants to:" what the call does; "Asking because of:" the part of the line that needs a person; "Full command:" the whole line as it runs.
- To approve once: type the approval text shown (in preview builds, press Enter).
- To approve and remember it: the approval text followed by \`always\` (this project) or \`always everywhere\`; the person's authenticator or security key is asked to save the rule. \`ecwctl policy rules\` lists remembered approvals; \`ecwctl policy remove-rule ID\` stops one.
- A tool the policy does not list: the approval text allows it once; followed by \`add\` it is also added to the allowed tools (one authenticator code saves it; without an Enclaweder it applies in the running session at once, with one from the next session).
- \`d\` denies. No answer in time denies.

## Files and history

- \`ecwctl files\` lists project files changed outside the agent (by the person, an editor or another program). Code from such a file runs only contained until the person accepts it: \`ecwctl files accept PATH\` (a directory accepts every changed file under it), or puts it back: \`ecwctl files restore PATH\`. Both need the person's authenticator or security key.
- \`ecwctl history list [--path P] [--limit N]\` lists the earlier versions kept before writes; \`ecwctl history restore <id>\` puts one back (the person's second factor).
- An ordinary git commit accepts nothing and deletes no kept history.

## Policy

- \`ecwctl policy show\` prints the policy in effect. Changes (\`ecwctl policy add-tool T\`, \`add-host H\`, \`edit\`) need the person's second factor; with an Enclaweder, one authenticator code saves and approves it. A running session keeps the policy it started with when the policy is changed elsewhere (it applies from the next \`ecwcode\` session); a tool added at the prompt applies at once when no Enclaweder is used.
- \`ecwctl doctor\` checks the installation and names missing pieces (for example read-only tools an enforced allowlist lacks).

## Codes and the Enclaweder

- Authenticator codes are typed by the person at Enclawed Code's own prompt; the prompt does not show what is typed. Each code works once: if two are needed, wait for the next one.
- A refused launch says why and which command fixes it (for example \`ecwctl policy approve\`, \`ecwctl measurement approve\`, \`ecwctl recover-root\`). These are the person's to run.

## What you may run, and what only the person may

- You may run (they only read): \`ecwctl why\`, \`ecwctl status\`, \`ecwctl --version\`, \`ecwctl files\`, \`ecwctl history list\`, \`ecwctl policy show\`, \`ecwctl policy rules\`, \`ecwctl help\`.
- Only the person may run: \`ecwctl files accept|restore\`, \`ecwctl history restore\`, \`ecwctl policy ...\` changes, \`ecwctl policy approve\`, \`ecwctl measurement approve\`, \`ecwctl auth ...\`, \`ecwctl recover-root\`, \`ecwctl recover-anchor\`. Tell them the exact command and why; never run it for them.

## Something wrong

\`ecwctl report\` (the person sees every part before sending) or \`ecwctl doctor\`.
`;

const SKILL_DESCRIPTION =
  "How Enclawed Code works for the person using it: why a tool call was asked or denied, what the approval prompt means and how to answer it (approve once, always, add, deny), remembered approvals, files changed outside the agent (ecwctl files accept/restore), kept file history, policy and allowed tools, authenticator codes, the Enclaweder, ecwcode and ecwctl commands, and troubleshooting. Use it for any question about Enclawed, HITL approvals or \"why did it ask\".";

/** The files of the session's plugin, as [relative path, text], in a fixed order. */
export function selfHelpFiles({ root = APP_ROOT, version = VERSION } = {}) {
  const doc = (n) => {
    try {
      return fs.readFileSync(path.join(root, "docs", n), "utf8");
    } catch {
      return `(${n} is not in this installation)\n`;
    }
  };
  const skill = `---
name: enclawed
description: ${JSON.stringify(SKILL_DESCRIPTION)}
---

# Enclawed Code ${version}

Read references/guide.md first. For details: references/usage.md (the user guide) and references/commands.md (every command).

To explain a question or a denial in this session, run \`ecwctl why last\` (it only reads) and explain its reason in plain words. Never approve, accept, restore, change the policy or enter a code for the person: tell them the exact command to run in their own terminal.
`;
  return [
    [".claude-plugin/plugin.json", `${JSON.stringify({ name: "enclawed-code-help", version, description: "Enclawed Code's own help for this session" }, null, 2)}\n`],
    ["skills/enclawed/SKILL.md", skill],
    ["skills/enclawed/references/guide.md", SELF_HELP_GUIDE],
    ["skills/enclawed/references/usage.md", doc("usage.md")],
    ["skills/enclawed/references/commands.md", doc("commands.md")],
  ];
}

/**
 * Write the session's plugin and context file under `dir` (the session's protected directory):
 * returns { pluginDir, contextFile }. Files are 0600, directories 0700.
 */
export function writeSelfHelp(dir, opts = {}) {
  const pluginDir = path.join(dir, "enclawed-help");
  for (const [rel, text] of selfHelpFiles(opts)) {
    const f = path.join(pluginDir, rel);
    fs.mkdirSync(path.dirname(f), { recursive: true, mode: 0o700 });
    fs.writeFileSync(f, text, { mode: 0o600 });
  }
  const contextFile = path.join(dir, "enclawed-context.md");
  fs.writeFileSync(contextFile, SELF_HELP_CONTEXT, { mode: 0o600 });
  return { pluginDir, contextFile };
}

/** The arguments that load them, unless the person passed their own appended system prompt (theirs is kept as given). */
export function selfHelpArgs({ pluginDir, contextFile }, personArgs = []) {
  const own = personArgs.some((a) => typeof a === "string" && /^--append-system-prompt(?:-file)?(?:=|$)/.test(a));
  return ["--plugin-dir", pluginDir, ...(own ? [] : ["--append-system-prompt-file", contextFile])];
}

/**
 * The skill's name as Claude Code's Skill tool names a plugin's skill ("plugin:skill"), and as the
 * session's verified set holds it (the kit's host-skill admission takes the plugin's naming as it is).
 */
export const SELF_HELP_SKILL = "enclawed-code-help:enclawed";

/** The plugin and context as shipped in the installed package (built by scripts/build-self-help.mjs). */
export function shippedSelfHelp(root = APP_ROOT) {
  return { pluginDir: path.join(root, "assets", "claude-plugin", "enclawed-help"), contextFile: path.join(root, "assets", "claude-plugin", "enclawed-context.md") };
}

/**
 * Admit the shipped help skill into the session's verified set with the engine's host-skill
 * admission (kit.admitHostSkill): by the content digest pinned in this package's code
 * (self-help-digest.mjs), no capability, from Enclawed Code's own installed tree, never a directory
 * the agent can write. Returns { session, record } (the record goes to the audit log) or
 * { session, why } when it is not admitted (the skill then simply does not load).
 */
export function admitSelfHelpSkill(sessionSkills, { projectDir, protectedList = [], root = APP_ROOT, digest = SELF_HELP_SKILL_DIGEST }) {
  if (!sessionSkills || typeof kit.admitHostSkill !== "function") {
    return { session: sessionSkills, why: "no skill set, or a framework without host-skill admission" };
  }
  const dir = path.join(shippedSelfHelp(root).pluginDir, "skills", "enclawed");
  const inside = (p, d) => p === d || p.startsWith(d.endsWith(path.sep) ? d : `${d}${path.sep}`);
  const a = kit.admitHostSkill(sessionSkills, { name: SELF_HELP_SKILL, dir, contentDigest: digest, capabilities: [] }, { projectDir, hostRoots: [root], agentWritable: (abs) => !protectedList.some((d) => inside(abs, d)) });
  return a.ok ? { session: a.session, record: a.record } : { session: sessionSkills, why: a.why };
}
