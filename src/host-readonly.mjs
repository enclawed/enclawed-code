// Enclawed Code's own command forms that only read, for the gate's
// EngineOptions.hostReadOnlyCommands (enclawed-oss, 2.0.3): a simple shell
// command whose words are exactly one of these runs without asking, like `ls`.
// Exact argument vectors only (one more or one different word is decided as
// any other command); the kit still checks that the program word resolves
// along PATH to the machine's own file.
//
// Each entry was checked in src/ for what it does (re-check when one changes):
//   files                 files list: reads the file-integrity record (state()) only;
//                         restore and accept, which write, are not listed.
//   files list --json     the same, as JSON.
//   hooks                 hooks-cli.mjs: reads settings, plugins, the grant file and the rule
//                         store; writes nothing (--grants is not listed: it is read-only too,
//                         but not needed by the agent).
//   policy show           policy-cli.mjs: loads the policy and lists the rules; writes nothing.
//   policy rules          approval-rules.mjs ruleHistory: reads the rule store and the audit log.
//   history list          admin.mjs: reads the audit log's history records.
//   auth status           auth-cli.mjs: the framework's secondFactorStatus over the enrolled
//                         credentials; no device is asked (no device factor in its context).
//   --version, version    prints the version.
//   --help, -h, help, help <command>
//                         admin.mjs runCtlCommand: any of these prints the help text
//                         (help report: the report help) before any command runs; nothing
//                         else is read or written. `<command> --help` is not listed (each
//                         command parses its own arguments).
//   audit verify --no-device
//                         verifies the chain and anchors from the files only; plain `audit verify`
//                         is not listed (it reads the device anchor, the hardware root).
// Not listed: doctor (boots the hardware root), and every command that changes state.

import fs from "node:fs";
import path from "node:path";
import { APP_ROOT } from "./paths.mjs";

// The command names `ecwctl --help` lists.
const HELP_TOPICS = ["why", "stats", "question", "status", "audit", "auth", "conformance", "context", "demo", "doctor", "files", "gpu", "history", "hooks", "login", "managed", "mcp", "measurement", "pin-install", "policy", "probe", "recover-anchor", "recover-root", "report", "review", "skills", "trust", "version"];

export const ECWCTL_READ_ONLY_ARGS = Object.freeze([
  ["files"],
  ["files", "list", "--json"],
  ["hooks"],
  ["policy", "show"],
  ["policy", "rules"],
  ["history", "list"],
  ["auth", "status"],
  ["--version"],
  ["version"],
  ["audit", "verify", "--no-device"],
  // why: why.mjs reads the audit log's newest decisions; status: admin.mjs statusCommand reads the policy.
  ["why"],
  ["why", "last"],
  ["status"],
  // stats: stats.mjs reads the audit log's records of the last day(s) and counts them.
  ["stats"],
  ["stats", "--json"],
  ...["1", "7", "30"].flatMap((d) => [
    ["stats", "--days", d],
    ["stats", "--days", d, "--json"],
  ]),
  ["--help"],
  ["-h"],
  ["help"],
  ...HELP_TOPICS.map((t) => ["help", t]),
]);

// Form specs (enclawed 2.0.9, form version 1): fixed words, then typed options and flags, each at
// most once (the kit's matchesHostForm). Checked in src/ like the vectors above:
//   history list [--path P] [--limit N] [--json]
//                         admin.mjs history(): the plain `history list` read path, plus a
//                         realpath of --path (inside the project: project-path) and a filter,
//                         and --limit slicing the list; writes nothing. --all is not listed.
// `ecwctl why N` (N = 1..50): the same read as `why`, exact vectors (their loads are `why`'s: not recorded apart).
export const ECWCTL_WHY_COUNTS = Object.freeze(Array.from({ length: 50 }, (_, i) => Object.freeze(["why", String(i + 1)])));

export const ECWCTL_READ_ONLY_FORMS = Object.freeze([
  // why --last N: the same read, of the last N decisions (positive-integer).
  Object.freeze({ words: Object.freeze(["why"]), options: Object.freeze({ "--last": Object.freeze({ type: "positive-integer" }) }), flags: Object.freeze([]) }),
  Object.freeze({ words: Object.freeze(["history", "list"]), options: Object.freeze({ "--path": Object.freeze({ type: "project-path" }), "--limit": Object.freeze({ type: "positive-integer" }) }), flags: Object.freeze(["--json"]) }),
]);

/**
 * Do the words after the program word match one of the forms ecwctl runs as the agent's read-only
 * command (an exact vector, or a form spec by name alone: option values are not checked here, so
 * this is a superset of what the kit lets through)? For the runtime guard (module-guard.mjs).
 */
export function isEcwctlReadOnlyArgs(args) {
  if ([...ECWCTL_READ_ONLY_ARGS, ...ECWCTL_WHY_COUNTS].some((f) => f.length === args.length && f.every((w, i) => w === args[i]))) {
    return true;
  }
  return ECWCTL_READ_ONLY_FORMS.some((f) => {
    if (args.length < f.words.length || !f.words.every((w, i) => w === args[i])) {
      return false;
    }
    const seen = new Set();
    for (let i = f.words.length; i < args.length; i++) {
      const a = args[i];
      const eq = a.startsWith("--") ? a.indexOf("=") : -1;
      const name = eq > 0 ? a.slice(0, eq) : a;
      if (seen.has(name)) {
        return false;
      }
      seen.add(name);
      if (f.flags.includes(name) && eq < 0) {
        continue;
      }
      if (!Object.hasOwn(f.options, name)) {
        return false;
      }
      if (eq < 0 && ++i >= args.length) {
        return false;
      }
    }
    return true;
  });
}

/** The program words the session reaches ecwctl by: the name, each `ecwctl` on PATH (as found and resolved), and Enclawed Code's own bin. */
export function ecwctlWords(env = process.env) {
  const words = new Set(["ecwctl", path.join(APP_ROOT, "bin", "ecwctl.mjs")]);
  for (const dir of String(env.PATH ?? "").split(path.delimiter).filter((d) => path.isAbsolute(d))) {
    const p = path.join(dir, "ecwctl");
    try {
      fs.accessSync(p, fs.constants.X_OK);
      words.add(p);
      words.add(fs.realpathSync(p));
    } catch {
      /* not here */
    }
  }
  return [...words];
}

// Enclawed's own commands the agent runs without a person (owner, 2026-12-10: "enclawed should
// not stop its own commands or its own app commands, unless they are being used to extract or
// exfiltrate settings in an unauthorized/malicious manner, which means: the user did not ask for
// it"). An allowlist of subcommands, each right after the program word (a global option first,
// an alias or any other subcommand is decided as any program): an exception list let
// `enclawed --profile default mcp show` print a token, `enclawed clawbot qr` mint a pairing code,
// `ecwctl review export --out ~/.bashrc` overwrite a file and `ecwctl context discard` erase the
// sealed context (red team round 1). Listed, checked in src/ for what each does:
//   reads only: status, stats, why, version, help, doctor, question, hooks, gui print, managed
//     print, conformance, demo (its own temporary sandbox), audit verify/path/reconcile, history
//     list, files [list|diff], mcp list/show (the signed record, no environment), trust list,
//     skills list/verify, gpu list, policy show/rules/path/validate/workflow list|show, auth
//     status, context status, review status;
//   change something only after the person's second factor, which an agent without a terminal
//     cannot give (each refuses itself): history restore/prune/key, files restore/accept, audit
//     accept/review-gap, policy init/add-*/remove-*/operator-key-on-host/remove-rule/use/
//     history-dir/agent-undo/workflow bind|unbind/approve, auth test/enroll/unlock/remove, gpu
//     grant/revoke, review enable, skills sign/unsign, mcp pin/login/import/unpin, trust add/remove,
//     pin-install, recover-root, recover-anchor, recovery-codes reissue, measurement approve.
// Not listed (asked): web, panel, policy edit (starts $EDITOR), login (erases stored logins),
// context discard, review run/export/label/disable, report, claude check, probe, auth lock.
export const ECWCTL_OWN_FREE = Object.freeze(
  [
    ["status"], ["stats"], ["why"], ["version"], ["--version"], ["help"], ["--help"], ["-h"], ["doctor"],
    ["question"], ["hooks"], ["gui", "print"], ["managed", "print"], ["conformance"], ["demo"],
    ["audit", "verify"], ["audit", "path"], ["audit", "reconcile"], ["audit", "accept"], ["audit", "review-gap"],
    ["history", "list"], ["history", "restore"], ["history", "prune"], ["history", "key"],
    ["files"], ["mcp", "list"], ["mcp", "show"], ["mcp", "pin"], ["mcp", "login"], ["mcp", "import"], ["mcp", "unpin"],
    ["trust", "list"], ["trust", "add"], ["trust", "remove"], ["skills", "list"], ["skills", "verify"],
    ["skills", "sign"], ["skills", "unsign"], ["gpu"],
    ["policy", "show"], ["policy", "rules"], ["policy", "path"], ["policy", "validate"], ["policy", "workflow"],
    ["policy", "init"], ["policy", "add-tool"], ["policy", "remove-tool"], ["policy", "add-host"], ["policy", "remove-host"],
    ["policy", "operator-key-on-host"], ["policy", "remove-rule"], ["policy", "use"], ["policy", "history-dir"],
    ["policy", "agent-undo"], ["policy", "approve"],
    ["auth", "status"], ["auth", "test"], ["auth", "enroll"], ["auth", "unlock"], ["auth", "remove"],
    ["context", "status"], ["review", "status"], ["review", "enable"],
    ["pin-install"], ["recover-root"], ["recover-anchor"], ["recovery-codes", "reissue"], ["measurement", "approve"],
  ].map((x) => Object.freeze(x)),
);

// The framework's own CLI (`enclawed`): what only reads this computer's own files. Nothing that
// contacts the gateway: those clients follow ENCLAWED_GATEWAY_URL, so `enclawed health` sent an
// agent-chosen path to an agent-chosen host (red team round 2).
export const ENCLAWED_OWN_FREE = Object.freeze(
  [["--version"], ["help"], ["--help"], ["auth", "status"], ["config", "get"], ["history", "list"], ["policy", "show"], ["audit", "verify"]].map((x) =>
    Object.freeze(x),
  ),
);

/** The program words the session reaches the framework's `enclawed` CLI by: the name and each `enclawed` on PATH. */
export function enclawedWords(env = process.env) {
  const words = new Set(["enclawed"]);
  for (const dir of String(env.PATH ?? "").split(path.delimiter).filter((d) => path.isAbsolute(d))) {
    const p = path.join(dir, "enclawed");
    try {
      fs.accessSync(p, fs.constants.X_OK);
      words.add(p);
    } catch {
      /* not here */
    }
  }
  return [...words];
}

/** The exact argument vectors and form specs for EngineOptions.hostReadOnlyCommands. */
export function hostReadOnlyCommands(env = process.env) {
  return ecwctlWords(env).flatMap((w) => [
    ...[...ECWCTL_READ_ONLY_ARGS, ...ECWCTL_WHY_COUNTS].map((a) => [w, ...a]),
    ...ECWCTL_READ_ONLY_FORMS.map((f) => ({ v: 1, words: [w, ...f.words], options: f.options, flags: f.flags })),
    // Form version 2 (enclawed 2.0.23): an engine before it ignores the entry (no match).
    { v: 2, words: [w], only: ECWCTL_OWN_FREE },
  ]).concat(enclawedWords(env).map((w) => ({ v: 2, words: [w], only: ENCLAWED_OWN_FREE })));
}
