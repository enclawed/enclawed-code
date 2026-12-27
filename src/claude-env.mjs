// Environment variables that change WHERE Claude Code (or a process it
// starts) sends traffic, WHAT it trusts, WHOSE account it uses, WHAT code it
// loads, or WHAT it exports as telemetry.
//
// Claude Code applies the `env` block of every settings file it merges to its
// own process and to everything it starts, and a repository's
// `.claude/settings.json` / `.claude/settings.local.json` is one of those
// files (CVE-2026-21852: a committed ANTHROPIC_BASE_URL sent the session to an
// attacker). The classification is Enclawed's (adapter kit `classifyEnv`,
// with Claude Code's own names from `hostEnvExtra("claude-code")`); this
// module only adds the Claude Code names the kit's table does not carry yet
// and keeps the export names the rest of Enclawed Code uses. The table for
// every name the Claude Code binary reads is pinned in
// test/fixtures/claude-env-names-*.json and checked by the tests.

import { kit } from "./kit.mjs";

/** Classes whose repository-supplied value refuses the launch. */
export const REFUSED_CLASSES = kit.REFUSED_ENV_CLASSES;

/** Loader-injection variables (LD_PRELOAD, LD_AUDIT, DYLD_INSERT_LIBRARIES): removed from claude's environment unless an administrator grants them. */
export const LOADER_INJECTION_ENV = kit.LOADER_INJECTION_ENV;

/**
 * Claude Code switches whose effect on hooks, plugins or feature
 * configuration is not documented: treated as weakening (trust) until shown
 * otherwise. Host data the kit's claude-code table does not list.
 */
const CLAUDE_TRUST_NAMES = Object.freeze([
  "CLAUDE_CODE_DISABLE_HOOK_FORWARDING",
  "CLAUDE_CODE_DISABLE_PLUGIN_FORWARDING",
  // 2.1.334: turns off the organization-served (policy) skills; an administrator's setting.
  "CLAUDE_CODE_DISABLE_POLICY_SKILLS",
  // 2.1.337: in Claude Code's own sensitive list (its effect is not documented).
  "CLAUDE_CODE_MARL_SORREL",
  "CLAUDE_CODE_MARL_SORREL_UNTIL",
  // 2.1.337: a sandbox marker, listed with IS_SANDBOX and CLAUDE_CODE_SHELL_PREFIX in Claude Code.
  "CLAUDE_CODE_BUBBLEWRAP",
  // 2.1.337: switches whose names say they turn off a check or replace tools; effects not documented.
  "CLAUDE_CODE_DISABLE_UNCHECKED_ACTIONS_ERROR",
  "CLAUDE_CODE_EVAL_MOCKED_TOOLS",
  // The program git runs for SSH (like GIT_SSH_COMMAND): it runs code. In Claude Code's sensitive list from 2.1.337.
  "GIT_SSH",
  // 2.1.341: with --args-from-env, claude's arguments (settings, permission flags ...) come from here.
  "CLAUDE_CODE_ARGS_FROM_ENV",
  // 2.1.345: the plugin marketplace's login: a switch on its guard, and the protocol it uses (no downgrade to plain HTTP).
  "CLAUDE_CODE_MARKETPLACE_LOGIN_GUARD",
  "CLAUDE_CODE_MARKETPLACE_LOGIN_PROTOCOL",
  // 2.1.348: switches on the launch environment, Claude Code's own appended prompt, and when it asks or
  // waits for a person; an evaluation mode; an undocumented feature code name. Effects not documented.
  "CLAUDE_CODE_BLANK_LAUNCH_ENV",
  "CLAUDE_CODE_OWN_APPENDED_PROMPT",
  "CLAUDE_CODE_LINKED_COMPUTER_NEEDS_VERDICT",
  "CLAUDE_CODE_POST_TURN_MEMORY_ASK_FIRST",
  "CLAUDE_CODE_INPUT_WAITS_FOR_AUTO_MODE",
  "CLAUDE_CODE_PARKED_WAITS_FOR_PERSON",
  "CLAUDE_CODE_EVAL_REVIEW",
  "CLAUDE_CODE_LINEN_TAMARACK",
  // 2.1.353: =0 uploads the repository to the cloud without asking; two undocumented MCP-serve switches.
  "CLAUDE_CODE_ASK_BEFORE_CLOUD_UPLOAD",
  "CLAUDE_CODE_MCP_SERVE_CHILD",
  "CLAUDE_CODE_MCP_SERVE_START_REPOS",
  // 2.1.355: when Claude Code asks again with no connection, a retry switch and a list of model hashes; effects not documented.
  "CLAUDE_CODE_ASK_AGAIN_WHEN_NOT_CONNECTED",
  "CLAUDE_CODE_STARTER_RETRY_SAVINGS",
  "CLAUDE_CODE_TIMED_MODEL_HASHES",
  "CLAUDE_CODE_EVAL_ALLOW_FLAG_OVERRIDES",
  "CLAUDE_INTERNAL_FC_OVERRIDES",
]);

/** Claude Code's names for the kit's classifier (its known table plus the ones above). */
export const CLAUDE_ENV_EXTRA = Object.freeze(kit.hostEnvExtra("claude-code", { trust: CLAUDE_TRUST_NAMES }));

/** Is `name` credential-shaped (its value is never written to the audit log)? */
export function credentialLike(name) {
  return kit.credentialLike(String(name), CLAUDE_ENV_EXTRA);
}

/**
 * The class of one variable (only model and provider-selection variables look at the value).
 * @returns {{ class: "destination"|"trust"|"credential"|"load"|"telemetry"|"provider"|"benign", why: string }}
 */
export function classifyEnv(name, value = undefined) {
  return kit.classifyEnv(String(name), value, CLAUDE_ENV_EXTRA);
}

export function isRefusedClass(c) {
  return kit.REFUSED_ENV_CLASSES.includes(c);
}

/** What the audit log may hold of a value: userinfo removed from URLs, bounded; credentials as a digest only. */
export function recordableValue(name, value) {
  return kit.recordableEnvValue(String(name), value);
}
