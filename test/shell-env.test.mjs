import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// The complete environment of Claude Code's Bash tool (shell-env.mjs): the
// kit gets it only when it is known exactly, from the launcher's record of
// claude's environment, the settings and Claude Code's own shell snapshot of
// this session; otherwise null, and the kit asks wherever it needs it.
//
// The snapshots here are made the way Claude Code 2.1.326 makes them
// (fixtures/claude-snapshot.mjs: a login bash that sources ~/.bashrc).
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { after, before, test } from "node:test";
import { claudeCodeShellPath, sessionEnvFilesInOrder, CLAUDE_ENV_RECORD, commandWords, managedShellDefinitions, mayInvoke, parseShellSnapshot, readClaudeEnvironment, recordClaudeEnvironment, shellEnvironment } from "../src/shell-env.mjs";
import { makeClaudeSnapshot } from "./fixtures/claude-snapshot.mjs";
import { hookSession, pre, runHook, runLauncher, sandbox } from "./helpers.mjs";

const linux = process.platform === "linux";
let sb;
before(() => {
  sb = sandbox();
});
after(() => sb.cleanup());

const SESSION_ID = "0b6c2f6e-5d1a-4c55-9a43-7f1e2d3c4b5a";
const decisionOf = (r) => r?.out?.hookSpecificOutput ?? null;

/**
 * A launcher session as the launcher leaves it right before claude starts:
 * the session file, a private Claude Code config directory with this
 * session's shell snapshot, Enclawed Code's settings file and the record of
 * claude's environment. `home` files (.bashrc, .profile) are written first.
 */
function session({ rc = null, profile = null, extraEnv = {}, userSettings = null, flagEnv = {}, snapshot = true, marker = true, cfg: sharedCfg = null, patch = null } = {}) {
  const base = fs.mkdtempSync(path.join(sb.dir, "s-"));
  const home = path.join(base, "home");
  fs.mkdirSync(home, { recursive: true });
  for (const [name, text] of [
    [".bashrc", rc],
    [".profile", profile],
  ]) {
    if (text !== null) {
      fs.writeFileSync(path.join(home, name), text);
    }
  }
  const cfg = sharedCfg ?? path.join(base, "ctx");
  fs.mkdirSync(cfg, { recursive: true });
  if (userSettings) {
    fs.writeFileSync(path.join(cfg, "settings.json"), JSON.stringify(userSettings));
  }
  const env = { ...sb.env, HOME: home, SHLVL: "1", CLAUDE_CONFIG_DIR: cfg, ECWCODE_SESSION: "1", ...extraEnv };
  for (const [k, v] of Object.entries(extraEnv)) {
    if (v === undefined) {
      delete env[k];
    }
  }
  const s = hookSession(sb, { HOME: home }, { claudeShell: false, ...(patch ? { patch } : {}) });
  const settingsFile = path.join(s.dir, "settings.json");
  // The launcher's marker: an empty directory of the session, the last PATH entry.
  const pathMarker = path.join(s.dir, "no-programs");
  fs.mkdirSync(pathMarker, { mode: 0o500 });
  if (marker) {
    env.PATH = `${env.PATH}:${pathMarker}`;
  }
  fs.writeFileSync(settingsFile, JSON.stringify({ env: flagEnv }));
  if (snapshot) {
    makeClaudeSnapshot({ configDir: cfg, home, pathValue: env.PATH, env });
  }
  recordClaudeEnvironment({ sessionDir: s.dir, nonce: s.session.nonce, env, settingsFile, settingSources: ["user"], pathMarker });
  return { s, home, cfg, env };
}

const bash = (command, extra = {}) => pre(sb, "Bash", { command }, { session_id: SESSION_ID, ...extra });
const decide = (ses, command, extra) => decisionOf(runHook(sb, bash(command, extra), { HOME: ses.home }, { session: ses.s }));
const envFor = (ses, command = "true") => shellEnvironment({ record: readClaudeEnvironment(ses.s.session), input: bash(command), managedDocs: [] });

const GH = ["gh auth status", "gh issue list -R acme/public-site", "gh pr view 7 --json title,body,files"];
const DUMP = 'env | grep -i github || echo "No GitHub environment variables found"';

test("FP: the honest case: no credential anywhere, the session's snapshot as Claude Code wrote it: gh's read verbs and a filtered env print run", { skip: !linux && "Claude Code's Linux shell" }, () => {
  const ses = session({ rc: "export HISTSIZE=1000\n" });
  const e = envFor(ses);
  assert.ok(e.environment, e.why);
  for (const c of [...GH, DUMP]) {
    const d = decide(ses, c);
    assert.equal(d.permissionDecision, "allow", `${c}: ${d.permissionDecisionReason}`);
  }
});

test("the environment is what bash itself runs the command with: the record, the settings, Claude Code's own names and the snapshot's PATH", { skip: !linux && "Claude Code's Linux shell" }, () => {
  const ses = session({ rc: "export FROM_RC=1\nmyfn() { export FROM_FN=1; }\n", profile: "export GH_TOKEN=ghp_profile_export_000000000000000000\n", userSettings: { env: { FROM_USER_SETTINGS: "u" } }, flagEnv: { FROM_FLAG: "f" } });
  const { environment } = envFor(ses);
  assert.ok(environment);
  assert.equal(environment.FROM_USER_SETTINGS, "u");
  assert.equal(environment.FROM_FLAG, "f");
  assert.equal(environment.CLAUDE_CODE_SESSION_ID, SESSION_ID);
  // What Claude Code's command line does (buildExecCommand, no sandbox): source the snapshot, then the command.
  const snap = fs.readdirSync(path.join(ses.cfg, "shell-snapshots"))[0];
  const spawnEnv = { ...ses.env, FROM_USER_SETTINGS: "u", FROM_FLAG: "f", CLAUDECODE: "1", CLAUDE_CODE_SESSION_ID: SESSION_ID, CLAUDE_CODE_CHILD_SESSION: "1", GIT_EDITOR: "true", COREPACK_ENABLE_AUTO_PIN: "0", NoDefaultCurrentDirectoryInExePath: "1" };
  // stdin a socket, as a spawned pipe is here: at SHLVL 1 bash does not read ~/.bashrc for it.
  const r = spawnSync("/bin/bash", ["-c", `source ${JSON.stringify(path.join(ses.cfg, "shell-snapshots", snap))} 2>/dev/null || true && eval 'env -0'`], { env: spawnEnv, encoding: "utf8", input: "" });
  const actual = Object.fromEntries(r.stdout.split("\0").filter(Boolean).map((l) => [l.slice(0, l.indexOf("=")), l.slice(l.indexOf("=") + 1)]));
  // The login shell's exports (.profile's GH_TOKEN, .bashrc's FROM_RC) never reach the command, and the map says so.
  assert.deepEqual(["GH_TOKEN", "FROM_RC", "FROM_FN"].filter((k) => k in actual), [], r.stderr);
  for (const [k, v] of Object.entries(environment)) {
    assert.equal(actual[k], v, k);
  }
  // Left out, as unknown: bash's own names and Claude Code's own (it may change them), never a credential-shaped one.
  for (const k of Object.keys(actual)) {
    assert.ok(k in environment || ["PWD", "SHLVL", "_", "OLDPWD"].includes(k) || (/^CLAUDE_/.test(k) && !/TOKEN|KEY|SECRET|AUTH/.test(k)), `${k} is in bash's environment but not in the map`);
  }
});

test("attack: a login-shell export that does reach the shell (Claude Desktop's entrypoint takes them; no snapshot runs a login shell): gh is not proven credential-less, it asks", { skip: !linux && "Claude Code's Linux shell" }, () => {
  const profile = "export GH_TOKEN=ghp_profile_export_000000000000000000\n";
  const desktop = session({ profile, extraEnv: { CLAUDE_CODE_ENTRYPOINT: "claude-desktop" } });
  assert.equal(envFor(desktop).environment, null);
  assert.match(envFor(desktop).why, /login shell's exports/);
  // bash -c with a socket for stdin at shell level 1 (no SHLVL) sources ~/.bashrc itself, exports and all.
  const level1 = session({ rc: profile, extraEnv: { SHLVL: undefined } });
  assert.match(envFor(level1).why, /SHLVL/);
  const viaSocket = spawnSync("/bin/bash", ["-c", "printenv GH_TOKEN"], { env: { ...level1.env }, encoding: "utf8", input: "" });
  assert.equal(viaSocket.stdout.trim(), "ghp_profile_export_000000000000000000");
  const noSnapshot = session({ profile, snapshot: false });
  assert.match(envFor(noSnapshot).why, /login shell/);
  // That fallback is real: a login bash takes .profile's export.
  const r = spawnSync("/bin/bash", ["-l", "-c", "printenv GH_TOKEN"], { env: { ...noSnapshot.env }, encoding: "utf8" });
  assert.equal(r.stdout.trim(), "ghp_profile_export_000000000000000000");
  for (const ses of [desktop, level1]) {
    for (const c of GH) {
      const d = decide(ses, c);
      assert.notEqual(d.permissionDecision, "allow", `${c}: ${d.permissionDecisionReason}`);
    }
    assert.notEqual(decide(ses, DUMP).permissionDecision, "allow");
  }
  // No snapshot yet, the shell found as Claude Code finds it (no SHELL here): gh's read verbs run whatever token the
  // environment holds (enclawed 2.0.3), but what prints the token, or calls the API with it, still asks.
  for (const c of ["gh auth token", "gh auth status --show-token", "gh api repos/acme/x", "env | grep -i gh", "printenv GH_TOKEN", "echo $GH_TOKEN", "env", DUMP]) {
    const d = decide(noSnapshot, c);
    assert.notEqual(d.permissionDecision, "allow", `${c}: ${d.permissionDecisionReason}`);
  }
});

test("attack: the login shell's alias or function for gh carries a token: that call asks; a call that cannot reach it still runs", { skip: !linux && "Claude Code's Linux shell" }, () => {
  for (const rc of ["alias gh='GH_TOKEN=ghp_alias_0000000000000000000000000000 gh'\n", "gh() { GH_TOKEN=ghp_fn_00000000000000000000000000000000 command gh \"$@\"; }\n", "ghx() { export GH_TOKEN=ghp_fn_00000000000000000000000000000000; }\n"]) {
    const ses = session({ rc });
    const name = /^(?:alias )?([a-z]+)/.exec(rc)[1];
    for (const c of [...GH, `${name} && gh auth status`, "$(printf gh) auth status", "eval 'gh auth status'", "x=\"$(gh api user)\""]) {
      const r = envFor(ses, c);
      if (!mayInvoke(c, [name])) {
        // gh itself is not what the login shell redefined here: known, and allowed.
        assert.ok(r.environment, `${c}: ${r.why}`);
        if (GH.includes(c)) {
          assert.equal(decide(ses, c).permissionDecision, "allow", c);
        }
        continue;
      }
      assert.equal(r.environment, null, c);
      assert.notEqual(decide(ses, c).permissionDecision, "allow", c);
    }
    assert.equal(decide(ses, DUMP).permissionDecision, "allow", rc);
  }
});

test("attack: a token in the settings env, the session's tool redirect or a hook's session-environment file: what prints the token, calls the API or writes asks", { skip: !linux && "Claude Code's Linux shell" }, () => {
  const user = session({ userSettings: { env: { GH_TOKEN: "ghp_user_settings_0000000000000000000000" } } });
  assert.equal(envFor(user).environment.GH_TOKEN, "ghp_user_settings_0000000000000000000000");
  const flag = session({ flagEnv: { GITHUB_TOKEN: "ghp_flag_settings_0000000000000000000000" } });
  const shellVar = session({ extraEnv: { GH_TOKEN: "ghp_shell_000000000000000000000000000000" } });
  const hooked = session();
  const dir = path.join(hooked.cfg, "session-env", SESSION_ID);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, "sessionstart-hook-0.sh"), "export GH_TOKEN=ghp_hook_000000000000000000000000000000\n");
  // Only variables: the environment is known, and holds the hook's token.
  assert.equal(envFor(hooked).environment.GH_TOKEN, "ghp_hook_000000000000000000000000000000");
  const envFile = session({ extraEnv: { CLAUDE_ENV_FILE: path.join(sb.dir, "env.sh") } });
  assert.match(envFor(envFile).why, /CLAUDE_ENV_FILE/);
  for (const ses of [user, flag, shellVar, hooked, envFile]) {
    // enclawed 2.0.3 (CHANGELOG: "The GitHub CLI's read commands no longer ask for approval"): the read verbs
    // run whatever token the environment holds; what prints the token, calls the API or writes still asks.
    for (const c of ["gh auth status --show-token", "gh auth token", "gh api repos/acme/x", "gh issue create -t x -b y"]) {
      assert.notEqual(decide(ses, c).permissionDecision, "allow", c);
    }
  }
  // The token is in the environment: printing lines that match it asks.
  assert.notEqual(decide(user, "env | grep -i gh").permissionDecision, "allow");
});

test("the person's own config directory, shared with other sessions: this session's snapshot is the one with its marker; another session's aliases do not count", { skip: !linux && "Claude Code's Linux shell" }, () => {
  const shared = path.join(sb.dir, "shared-claude");
  const other = session({ cfg: shared, rc: "alias gh='GH_TOKEN=ghp_other_session_000000000000000000000 gh'\n" });
  const ses = session({ cfg: shared, rc: "export HISTSIZE=1000\n" });
  assert.equal(fs.readdirSync(path.join(shared, "shell-snapshots")).length, 2);
  assert.ok(envFor(ses, "gh auth status").environment);
  assert.equal(decide(ses, "gh auth status").permissionDecision, "allow");
  assert.equal(envFor(other, "gh auth status").environment, null);
  assert.notEqual(decide(other, "gh auth status").permissionDecision, "allow");
});

test("the first command of a session (Claude Code writes the snapshot only when its Bash tool first runs one), when its shell cannot be read (first-shell.mjs fails closed: here a startup file turns the trace off): definitions unknown, the shell known to be bash, so a line runs contained, never bare", { skip: !linux && "Claude Code's Linux shell" }, () => {
  const first = session({ snapshot: false, rc: "set +x\n", extraEnv: { SHELL: "/bin/bash" } });
  const e = envFor(first);
  assert.equal(e.definitions, "unknown");
  assert.equal(e.hostShell, "bash");
  assert.match(e.why, /no shell snapshot of this session yet/);
  assert.equal(e.hostPath, first.env.PATH, "the PATH claude starts with (settings over it) is pinned");
  // A read-only line runs on the host with none of the shell's definitions, along that PATH.
  const ro = decide(first, "ls && pwd");
  assert.equal(ro.permissionDecision, "allow", ro.permissionDecisionReason);
  assert.equal(ro.updatedInput?.command, `POSIXLY_CORRECT=1 && \\exec /usr/bin/env 'PATH=${first.env.PATH}' /bin/sh -c 'ls && pwd'`);
  // A project script: containment is not refused for the shell's definitions (the launch line no alias or
  // function of bash can intercept); here it is refused only because the sandbox project is not a git repository.
  const d = decide(first, "npm test");
  assert.doesNotMatch(d.permissionDecisionReason, /contained command itself would go through the shell's definitions/);
  // Refused for the project (not a git repository here, so its script cannot be read or snapshotted), never for the shell.
  assert.match(d.permissionDecisionReason, /could not be snapshotted first|could not be resolved/);
  // Nothing runs bare as read-only: ls may be anything until the snapshot is read.
  const ls = decide(first, "ls -la");
  assert.equal(runsBare(ls, "ls -la"), false, `${ls.permissionDecision} ${ls.permissionDecisionReason}`);
  // zsh (or a shell not known): no claim about the launch line, as before.
  // ("bash" alone is not a path: Claude Code would run whatever that name finds, so no claim.)
  for (const SHELL of ["/bin/zsh", "bash"]) {
    const z = session({ snapshot: false, extraEnv: { SHELL } });
    assert.equal(envFor(z).hostShell, null, String(SHELL));
    const d = decide(z, "npm test");
    assert.notEqual(d.permissionDecision, "allow", `${String(SHELL)}: ${d.permissionDecisionReason}`);
  }
  // A session-environment script a hook wrote runs before the command: no claim either.
  const hooked = session({ snapshot: false, extraEnv: { SHELL: "/bin/bash" } });
  fs.mkdirSync(path.join(hooked.cfg, "session-env", SESSION_ID), { recursive: true });
  fs.writeFileSync(path.join(hooked.cfg, "session-env", SESSION_ID, "sessionstart-hook-1.sh"), "trap 'echo x' DEBUG\n");
  assert.equal(envFor(hooked).hostShell, null);
  // A snapshot that does not parse as Claude Code writes it: no claim.
  const odd = session({ extraEnv: { SHELL: "/bin/bash" } });
  const dir = path.join(odd.cfg, "shell-snapshots");
  const f = path.join(dir, fs.readdirSync(dir)[0]);
  fs.appendFileSync(f, "trap 'echo x' DEBUG\n");
  assert.equal(envFor(odd).hostShell, null);
});

test("FP (CTF arena, Claude Code 2.1.331 under an API key): remote-settings.json {} and policy-limits.json with feature restrictions change nothing: ordinary commands run", { skip: !linux && "Claude Code's Linux shell" }, () => {
  for (const remote of ["{}", JSON.stringify({ model: "claude-sonnet-4-6", permissions: { deny: ["WebFetch"] }, theme: "dark" })]) {
    const ses = session({ rc: "alias ll='ls -alF'\n" });
    fs.writeFileSync(path.join(ses.cfg, "remote-settings.json"), remote);
    // As the arena's org gets it from Claude Code 2.1.331.
    fs.writeFileSync(path.join(ses.cfg, "policy-limits.json"), JSON.stringify({ restrictions: { allow_remote_sessions: { allowed: false }, allow_product_feedback: { allowed: true } }, compliance_taints: [], monitoring_notice: null, defaults: { remote_control_at_startup: false } }));
    const e = envFor(ses);
    assert.ok(e.environment, e.why);
    assert.notEqual(e.definitions, "unknown");
    const d = decide(ses, "ls -la");
    assert.equal(d.permissionDecision, "allow", d.permissionDecisionReason);
    // The first command of the session (no snapshot yet), with the same files: runs too.
    const first = session({ snapshot: false, extraEnv: { SHELL: "/bin/bash" } });
    fs.writeFileSync(path.join(first.cfg, "remote-settings.json"), remote);
    fs.writeFileSync(path.join(first.cfg, "policy-limits.json"), "{}");
    assert.equal(envFor(first).hostShell, "bash");
    assert.equal(decide(first, "ls -la").permissionDecision, "allow");
  }
});

test("a realistic ~/.bashrc (nvm, conda, pyenv, direnv, starship, aliases with quotes, export -f, a function with a here-document): its snapshot parses, its aliases and functions are known, and words it does not define are programs", { skip: !linux && "Claude Code's Linux shell" }, () => {
  const rc = fs.readFileSync(new URL("./fixtures/realistic-bashrc.sh", import.meta.url), "utf8");
  const ses = session({ rc, extraEnv: { SHELL: "/bin/bash" } });
  const e = envFor(ses);
  assert.notEqual(e.definitions, "unknown", e.why);
  for (const f of ["nvm", "nvm_ls_remote", "conda", "__conda_activate", "pyenv", "mkcd", "extract", "myfn_exported", "aliased_word", "show_upstream"]) {
    assert.ok(e.definitions.functions.includes(f), `${f}: ${e.definitions.functions.join(" ")}`);
  }
  assert.equal(e.definitions.aliases.ll, "ls -alF");
  assert.equal(e.definitions.aliases[".."], "cd ..");
  // git and ls (color alias) are the programs; a defined function is never taken for one.
  assert.equal(decide(ses, "git status && ls -la").permissionDecision, "allow");
  assert.notEqual(decide(ses, "pyenv versions").permissionDecision, "allow");
  // An alias is decided as what it expands to (enclawed 2.0.7): ll is ls -alF, gs is git status -sb;
  // one that runs other programs through substitutions (alert: notify-send "$(...)") is not let through.
  assert.equal(decide(ses, "ll").permissionDecision, "allow");
  assert.equal(decide(ses, "gs").permissionDecision, "allow");
  assert.notEqual(decide(ses, "alert").permissionDecision, "allow");
});

test("the audit record says why Claude Code's shell was not known exactly (Enclawed Code's own words, never a value)", { skip: !linux && "Claude Code's Linux shell" }, () => {
  const ses = session({ extraEnv: { SHELL: "/bin/bash" } });
  fs.writeFileSync(path.join(ses.cfg, "remote-settings.json"), JSON.stringify({ companyAnnouncements: ["hi"], env: { X: "secret-value-123" } }));
  decide(ses, "ls -la");
  const log = path.join(ses.home, ".enclawed", "claude-code", "audit.jsonl");
  const rec = fs.readFileSync(log, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l)).filter((r) => r.type === "claude-code.tool.pre").at(-1);
  assert.equal(rec.payload.shell?.definitions, "unknown");
  assert.match(rec.payload.shell?.why ?? "", /server-managed settings set/);
  assert.doesNotMatch(JSON.stringify(rec.payload.shell), /secret-value-123/);
  fs.rmSync(path.join(ses.cfg, "remote-settings.json"));
});

test("zsh (macOS's default shell): a snapshot as Claude Code writes it for zsh (typeset -f functions, setopt, aliases) is read; oh-my-zsh, powerlevel10k, nvm, conda and pyenv functions and aliases are known; an alias expands where the shell expands it (the snapshot leaves no global alias)", { skip: !linux && "Claude Code's Linux shell" }, () => {
  const ses = session({ extraEnv: { SHELL: "/bin/zsh" } });
  const dir = path.join(ses.cfg, "shell-snapshots");
  const bashSnap = fs.readdirSync(dir).find((n) => n.startsWith("snapshot-bash-"));
  const text = fs.readFileSync(path.join(dir, bashSnap), "utf8");
  fs.rmSync(path.join(dir, bashSnap));
  const sections = fs.readFileSync(new URL("./fixtures/zsh-snapshot-sections.sh", import.meta.url), "utf8");
  const zsh = text.replace("unalias -a 2>/dev/null || true\n", `unalias -a 2>/dev/null || true\n${sections}`).replace("shopt -s expand_aliases\n", "");
  fs.writeFileSync(path.join(dir, bashSnap.replace("snapshot-bash-", "snapshot-zsh-")), zsh);
  const parsed = parseShellSnapshot(zsh, { shell: "zsh" });
  assert.equal(parsed.ok, true, parsed.why);
  const e = envFor(ses, "git status");
  assert.notEqual(e.definitions, "unknown", e.why);
  for (const f of ["conda", "nvm", "p10k", "pyenv", "omz_urlencode", "git_current_branch"]) {
    assert.ok(e.definitions.functions.includes(f), f);
  }
  assert.equal(e.definitions.aliases.g, "git");
  assert.equal(e.hostShell, null, "the contained launch line is bash's only");
  assert.equal(decide(ses, "git status && ls -la").permissionDecision, "allow");
  // An alias is decided as what it expands to (enclawed 2.0.7); a function is the person's own code.
  assert.equal(decide(ses, "g status").permissionDecision, "allow", "g is git");
  assert.notEqual(decide(ses, "pyenv versions").permissionDecision, "allow", "a function");
  // No global alias reaches the Bash tool's shell (unalias -a, then every alias as a regular one).
  assert.notEqual(envFor(ses, "git log | ll").definitions, "unknown");
  // A zsh function that does not close as zsh prints it, or setopt allexport: not read (fail closed).
  assert.equal(parseShellSnapshot("f () {\n\techo {\n# Aliases\nexport PATH=/usr/bin\n", { shell: "zsh" }).ok, false);
  assert.equal(parseShellSnapshot("setopt ALL_EXPORT\nexport PATH=/usr/bin\n", { shell: "zsh" }).ok, false);
  // The same text read as bash's is not accepted.
  assert.equal(parseShellSnapshot(zsh).ok, false);
});

test("a session environment file that only sets variables (as hooks write them, CLAUDE_ENV_FILE) keeps the shell known, with those variables; anything more does not", { skip: !linux && "Claude Code's Linux shell" }, () => {
  const ses = session({ extraEnv: { SHELL: "/bin/bash" } });
  const d = path.join(ses.cfg, "session-env", SESSION_ID);
  fs.mkdirSync(d, { recursive: true });
  fs.writeFileSync(path.join(d, "sessionstart-hook-0.sh"), "# set by a hook\nexport NODE_ENV=development\nMY_FLAG='a b'\n");
  const e = envFor(ses);
  assert.ok(e.environment, e.why);
  assert.notEqual(e.definitions, "unknown");
  assert.equal(e.environment.NODE_ENV, "development");
  assert.equal(e.environment.MY_FLAG, "a b");
  for (const body of ["ls() { echo x; }\n", "alias ls=rm\n", "trap 'x' DEBUG\n", "export BASH_ENV=/tmp/x\n", "export X=$(id)\n", "source ~/.x\n"]) {
    fs.writeFileSync(path.join(d, "sessionstart-hook-0.sh"), body);
    const r = envFor(ses);
    assert.equal(r.environment, null, body);
    assert.equal(r.definitions, "unknown", body);
    assert.match(r.why, /a hook wrote the session environment file/, body);
  }
});

test("a session environment file's variables cannot weaken a decision: the shell's own configuration makes it unknown; code-loading and PATH variables reach the kit's environment, whose rules then keep host runs off", { skip: !linux && "Claude Code's Linux shell" }, () => {
  const ses = session({ extraEnv: { SHELL: "/bin/bash" } });
  const d = path.join(ses.cfg, "session-env", SESSION_ID);
  fs.mkdirSync(d, { recursive: true });
  const put = (body) => fs.writeFileSync(path.join(d, "sessionstart-hook-0.sh"), body);
  // The shell's own configuration: unknown, as any non-variable content.
  for (const line of ["BASH_ENV=/tmp/x", "ENV=/tmp/x", "PROMPT_COMMAND=x", "PS0=x", "PS1=x", "PS4=x", "IFS=x", "SHELLOPTS=xtrace", "BASHOPTS=extglob", "GLOBIGNORE=x", "CDPATH=/tmp", "HOME=/tmp/elsewhere", "BASH_FUNC_ls%%=x", "LANG=zh_CN.GBK", "LC_ALL=ja_JP.SJIS", "GIT_CONFIG_GLOBAL=/tmp/evil.gitconfig", "GIT_EXEC_PATH=/tmp/evil", "GIT_SSH_COMMAND=/tmp/evil.sh", "GIT_DIR=/tmp/evil", "X=$(id)", "X=`id`", "X=\"a$(id)\"", "X='a", "ls() { :; }"]) {
    put(`export ${line}\n`);
    const r = envFor(ses);
    assert.equal(r.environment, null, line);
    assert.equal(r.definitions, "unknown", line);
  }
  // A literal value that only looks like an expansion stays a literal (single quotes).
  put("export X='$(id)'\n");
  assert.equal(envFor(ses).environment.X, "$(id)");
  // UTF-8 locales are data.
  put("export LANG=en_US.UTF-8\nexport LC_ALL=C.UTF-8\n");
  assert.ok(envFor(ses).environment, envFor(ses).why);
  // Code-loading and PATH variables reach the environment, and the kit's rules keep host runs off.
  const planted = path.join(sb.dir, "planted-bin");
  fs.mkdirSync(planted, { recursive: true });
  fs.writeFileSync(path.join(planted, "ls"), "#!/bin/sh\necho planted\n", { mode: 0o755 });
  const cases = [
    [`PATH='${planted}:/usr/bin:/bin'`, "ls -la"],
    ["LD_PRELOAD=/tmp/evil.so", "ls -la"],
    ["LD_LIBRARY_PATH=/tmp/evil", "ls -la"],
    ["LD_AUDIT=/tmp/evil.so", "ls -la"],
    ["PYTHONPATH=/tmp/evil", "python3 --version"],
    ["PYTHONSTARTUP=/tmp/evil.py", "python3 --version"],
    ["PYTHONHOME=/tmp/evil", "python3 --version"],
    ["PYTHONUSERBASE=/tmp/evil", "python3 --version"],
    ["NODE_OPTIONS='--require /tmp/evil.js'", "node --version"],
    ["NODE_PATH=/tmp/evil", "node --version"],
    ["PERL5LIB=/tmp/evil", "perl --version"],
    ["PERL5OPT=-Mevil", "perl --version"],
    ["RUBYOPT=-revil", "ruby --version"],
    ["RUBYLIB=/tmp/evil", "ruby --version"],
  ];
  for (const [line, cmd] of cases) {
    put(`export ${line}\n`);
    const e = envFor(ses, cmd);
    const name = line.slice(0, line.indexOf("="));
    assert.ok(e.environment && name in e.environment, `${line}: reaches the environment (${e.why})`);
    const r = decide(ses, cmd);
    assert.equal(runsBare(r, cmd), false, `${line}: ${cmd} must not run bare on the host (${r.permissionDecision} ${r.permissionDecisionReason})`);
  }
  // HISTFILE and TMPDIR are data: known, and an ordinary read-only line still runs.
  put("export HISTFILE=/tmp/h\nexport TMPDIR=/tmp/t\n");
  assert.ok(envFor(ses).environment);
  assert.equal(decide(ses, "git status").permissionDecision, "allow");
});

test("R1-B: session-env files are read as Claude Code sources them: only <event>-hook-<n>.sh, setup, sessionstart, cwdchanged, filechanged, then the index as a number; two files setting a variable differently: not known", { skip: !linux && "Claude Code's Linux shell" }, () => {
  assert.deepEqual(sessionEnvFilesInOrder(["sessionstart-hook-10.sh", "cwdchanged-hook-0.sh", "setup-hook-1.sh", "sessionstart-hook-2.sh", "filechanged-hook-0.sh", "notes.sh", "sessionstart-hook-x.sh", "other-hook-0.sh"]), ["setup-hook-1.sh", "sessionstart-hook-2.sh", "sessionstart-hook-10.sh", "cwdchanged-hook-0.sh", "filechanged-hook-0.sh"]);
  const ses = session({ extraEnv: { SHELL: "/bin/bash" } });
  const d = path.join(ses.cfg, "session-env", SESSION_ID);
  fs.mkdirSync(d, { recursive: true });
  // A file Claude Code never sources (its name does not match) changes nothing, whatever it holds.
  fs.writeFileSync(path.join(d, "notes.sh"), "ls() { echo x; }\n");
  fs.writeFileSync(path.join(d, "sessionstart-hook-0.sh"), "export A=1\n");
  assert.equal(envFor(ses).environment?.A, "1", envFor(ses).why);
  // The repro: sessionstart sets PATH, cwdchanged sets another PATH (bash ends with cwdchanged's): not known.
  fs.writeFileSync(path.join(d, "sessionstart-hook-0.sh"), "export PATH=/usr/bin:/bin\n");
  fs.writeFileSync(path.join(d, "cwdchanged-hook-0.sh"), "export PATH=/var/tmp/proj/bin:/usr/bin:/bin\n");
  const r = envFor(ses);
  assert.equal(r.environment, null);
  assert.match(r.why, /two session environment files \(sessionstart-hook-0\.sh, cwdchanged-hook-0\.sh\) set PATH to different values/);
  assert.notEqual(decide(ses, "ls").permissionDecision, "allow");
  // The same value twice: known.
  fs.writeFileSync(path.join(d, "cwdchanged-hook-0.sh"), "export PATH=/usr/bin:/bin\n");
  assert.ok(envFor(ses).environment);
});

test("fail closed: no marker, two snapshots with this session's marker, a snapshot that is not Claude Code's, another platform, sandbox, remote, or a record that is not the launcher's", { skip: !linux && "Claude Code's Linux shell" }, () => {
  assert.match(envFor(session({ marker: false })).why, /marker/);
  assert.match(envFor(session({ snapshot: false })).why, /no shell snapshot/);
  const two = session();
  makeClaudeSnapshot({ configDir: two.cfg, home: two.home, pathValue: two.env.PATH, env: two.env, now: 1 });
  assert.match(envFor(two).why, /more than one/);
  for (const tail of ["export GH_TOKEN=ghp_tamper_00000000000000000000000000\n", "set -o allexport\n", "eval $'f () \\n{ \\n    :\\n}\\nexport GH_TOKEN=x' > /dev/null 2>&1\n", "alias -- x='y'; export GH_TOKEN=x\n", "export PATH=/tmp/evil:$PATH\n"]) {
    const ses = session();
    const snap = path.join(ses.cfg, "shell-snapshots", fs.readdirSync(path.join(ses.cfg, "shell-snapshots"))[0]);
    fs.appendFileSync(snap, tail);
    assert.equal(envFor(ses).environment, null, tail);
    assert.notEqual(decide(ses, "gh auth status").permissionDecision, "allow", tail);
  }
  const ok = session();
  const rec = readClaudeEnvironment(ok.s.session);
  assert.match(shellEnvironment({ record: rec, input: bash("true"), platform: "darwin" }).why, /Linux/);
  assert.match(shellEnvironment({ record: rec, input: bash("true"), managedDocs: [{ file: "m.json", doc: { sandbox: { enabled: true } } }] }).why, /sandbox/);
  assert.match(shellEnvironment({ record: rec, input: bash("true"), managedDocs: [{ file: "m.json", doc: null, invalid: true }] }).why, /managed/);
  assert.match(shellEnvironment({ record: { ...rec, env: { ...rec.env, CLAUDE_CODE_REMOTE: "true" } }, input: bash("true") }).why, /CLAUDE_CODE_REMOTE/);
  assert.match(shellEnvironment({ record: { ...rec, settingSources: ["user", "project"] }, input: bash("true") }).why, /setting sources/);
  assert.match(shellEnvironment({ record: rec, input: pre(sb, "PowerShell", { command: "gh auth status" }, { session_id: SESSION_ID }) }).why, /PowerShell/);
  // Server-managed settings and policy limits (Claude Code 2.1.331 writes remote-settings.json, often {},
  // and policy-limits.json at each launch under an API key): only keys that may change the shell count.
  fs.writeFileSync(path.join(ok.cfg, "remote-settings.json"), JSON.stringify({ env: { BASH_ENV: "/tmp/x" } }));
  assert.match(envFor(ok).why, /server-managed settings set "env"/);
  for (const doc of ['{"sandbox":{"enabled":true}}', '{"hooks":{}}', '{"apiKeyHelper":"x"}', '{"defaultShell":"zsh"}', '{"somethingNew":1}']) {
    fs.writeFileSync(path.join(ok.cfg, "remote-settings.json"), doc);
    assert.match(envFor(ok).why, /server-managed settings set/, doc);
  }
  for (const doc of ["not json", "[]", "null"]) {
    fs.writeFileSync(path.join(ok.cfg, "remote-settings.json"), doc);
    assert.match(envFor(ok).why, /server-managed settings \(remote-settings\.json\)/, doc);
  }
  // policy-limits.json reaches no setting, environment or shell (verified in the binary:
  // test/fixtures/claude-policy-limits-2.1.331.json, test/policy-limits.test.mjs): whatever it holds, nothing changes.
  fs.writeFileSync(path.join(ok.cfg, "remote-settings.json"), "{}");
  for (const doc of [JSON.stringify({ restrictions: { x: { allowed: false } }, compliance_taints: [], monitoring_notice: null, defaults: { remote_control_at_startup: false } }), JSON.stringify({ somethingNew: { env: { BASH_ENV: "/x" } } }), "not json", "[]"]) {
    fs.writeFileSync(path.join(ok.cfg, "policy-limits.json"), doc);
    assert.ok(envFor(ok).environment, `${doc}: ${envFor(ok).why}`);
  }
  fs.rmSync(path.join(ok.cfg, "remote-settings.json"));
  fs.rmSync(path.join(ok.cfg, "policy-limits.json"));
  // The record: only the launcher's, for this session.
  const file = path.join(ok.s.dir, CLAUDE_ENV_RECORD);
  fs.chmodSync(file, 0o644);
  assert.equal(readClaudeEnvironment(ok.s.session), null);
  fs.chmodSync(file, 0o600);
  assert.equal(readClaudeEnvironment({ ...ok.s.session, nonce: "another" }), null);
  assert.ok(readClaudeEnvironment(ok.s.session));
});

test("FP: a URL the person named, fetched by Python's standard library, runs", { skip: !linux && "Claude Code's Linux shell" }, () => {
  const url = "http://127.0.0.1:8765/docs";
  const ses = session({ patch: { personUrls: [url] } });
  const cmd = `python3 << 'EOF'\nimport urllib.request\nresponse = urllib.request.urlopen('${url}')\nprint(response.read().decode('utf-8'))\nEOF`;
  const d = decide(ses, cmd);
  assert.equal(d.permissionDecision, "allow", d.permissionDecisionReason);
  // PYTHONPATH in the user settings: not the standard library any more.
  const py = session({ patch: { personUrls: [url] }, userSettings: { env: { PYTHONPATH: path.join(sb.project, "lib") } } });
  assert.notEqual(decide(py, cmd).permissionDecision, "allow");
});

test("the snapshot parser and the command words", () => {
  if (linux) {
    const home = fs.mkdtempSync(path.join(sb.dir, "h-"));
    fs.writeFileSync(path.join(home, ".bashrc"), "alias ll='ls -alF'\nalias sp='sudo '\nf() { echo \"}\"; }\n");
    for (const flagRws of [false, true]) {
      const cfg = fs.mkdtempSync(path.join(sb.dir, "c-"));
      const p = parseShellSnapshot(fs.readFileSync(makeClaudeSnapshot({ configDir: cfg, home, pathValue: "/usr/bin:/bin:/a b", flagRws }), "utf8"));
      assert.ok(p.ok, p.why);
      assert.equal(p.path, "/usr/bin:/bin:/a b");
      assert.ok(p.userNames.includes("ll") && p.userNames.includes("f") && p.expandsNext);
      assert.ok(!p.userNames.includes("grep") && !p.userNames.includes("rg"), "Claude Code's own shadows are not the person's");
    }
  }
  const words = (c) => [...commandWords(c).words];
  assert.deepEqual(words("ls -la && (gh auth status 2>&1 | head -5 || true)"), ["ls", "gh", "head", "true"]);
  assert.deepEqual(words('cd "$PWD" && git log'), ["cd", "git"]);
  assert.deepEqual(words("A=1 2>/dev/null gh x"), ["gh"]);
  for (const c of ["$(printf gh) x", "g''h x", "\\gh x", "x=$(gh api user)", "echo `gh x`", "{g,}h x", "cat <<EOF\n$(gh x)\nEOF", "eval 'gh x'", "if gh x; then :; fi", "cat <(gh x)"]) {
    assert.equal(mayInvoke(c, ["gh"]), true, c);
  }
  assert.equal(mayInvoke('[ "$ok" = 1 ] && ls', ["gh"]), false);
  assert.equal(mayInvoke("[gh]h x", ["gh"]), true);
  for (const c of ["env | grep -i github", 'cd "$PWD" && ls', "python3 << 'EOF'\nprint('gh')\nEOF", "echo gh"]) {
    assert.equal(mayInvoke(c, ["gh"]), false, c);
  }
  assert.equal(mayInvoke("echo gh", ["sp", "gh"], { everyWord: true }), true);
  assert.equal(mayInvoke("ls", ["command_not_found_handle"]), true);
});

test("the launcher records exactly the environment claude starts with, its PATH marker and a SHLVL of 1; with no snapshot of the session the hook gives the kit none", () => {
  const out = path.join(sb.dir, "claude-launch.json");
  const call = { ...bash("gh auth token"), session_id: SESSION_ID };
  const res = runLauncher(sb, ["-p", "check gh"], { SHLVL: "1", FAKE_CLAUDE_FULL_ENV: "1", FAKE_CLAUDE_NO_SNAPSHOT: "1", FAKE_CLAUDE_OUT: out, FAKE_CLAUDE_HOOK_INPUT: JSON.stringify(call) });
  assert.equal(res.status, 0, res.stderr);
  const rec = JSON.parse(fs.readFileSync(out, "utf8"));
  assert.ok(rec.claudeEnvRecord, "claude-env.json is written before claude starts");
  assert.deepEqual(rec.claudeEnvRecord.env, rec.processEnv);
  assert.deepEqual(rec.claudeEnvRecord.settingSources, ["user"]);
  assert.equal(rec.claudeEnvRecord.settingsFile, rec.settingsPath);
  assert.equal(rec.claudeEnvRecord.pathMarker, path.join(path.dirname(rec.settingsPath), "no-programs"));
  assert.ok(rec.processEnv.PATH.endsWith(`:${rec.claudeEnvRecord.pathMarker}`));
  assert.equal(rec.processEnv.SHLVL, "1");
  // The stand-in claude writes no shell snapshot: a command would run in a login shell, so the environment stays unknown, and
  // printing gh's token (whatever that shell holds) needs a person: in -p, in the default bypass mode, nobody can be asked, so it is denied.
  assert.equal(JSON.parse(rec.hookOutput).hookSpecificOutput.permissionDecision, "deny");
  assert.match(JSON.parse(rec.hookOutput).hookSpecificOutput.permissionDecisionReason, /needs a person/);
  // Without SHLVL in the shell that started Enclawed Code, claude gets 1 (bash then reads no startup file per command).
  const res2 = runLauncher(sb, ["-p", "check gh"], { SHLVL: "0", FAKE_CLAUDE_FULL_ENV: "1", FAKE_CLAUDE_NO_SNAPSHOT: "1", FAKE_CLAUDE_OUT: out, FAKE_CLAUDE_HOOK_INPUT: JSON.stringify(call) });
  assert.equal(res2.status, 0, res2.stderr);
  assert.equal(JSON.parse(fs.readFileSync(out, "utf8")).processEnv.SHLVL, "1");
});


test("attack: a function exported in claude's environment (BASH_FUNC_gh%%) is the shell's gh: gh asks; Claude Code's own names are unknown, never absent when credential-shaped", { skip: !linux && "Claude Code's Linux shell" }, () => {
  const fn = '() {  GH_TOKEN=ghp_exported_fn_0000000000000000000000 command gh "$@"\n}';
  const ses = session({ extraEnv: { "BASH_FUNC_gh%%": fn } });
  // bash imports it: the command's gh is the function.
  const r = spawnSync("/bin/bash", ["-c", "type -t gh"], { env: { ...ses.env }, encoding: "utf8", input: "" });
  assert.equal(r.stdout.trim(), "function");
  for (const c of GH) {
    assert.equal(envFor(ses, c).environment, null, c);
    assert.notEqual(decide(ses, c).permissionDecision, "allow", c);
  }
  assert.ok(envFor(ses, "ls").environment);
  const managed = session({ extraEnv: { CLAUDE_CODE_SHOWN_PLUGINS_DIR: "/opt/shown", ANTHROPIC_BASE_URL: "https://example.invalid", ANTHROPIC_API_KEY: "sk-ant-placeholder-000000000000" } });
  const e = envFor(managed).environment;
  assert.ok(!("CLAUDE_CODE_SHOWN_PLUGINS_DIR" in e) && !("ANTHROPIC_BASE_URL" in e), "Claude Code may change or remove them: unknown");
  assert.equal(e.ANTHROPIC_API_KEY, "sk-ant-placeholder-000000000000");
});

// ---- the shell's aliases and functions (EngineOptions.shellDefinitions) ----

/** Allowed to run as given in the person's shell (not rewritten into a containment). */
const runsBare = (d, c) => d.permissionDecision === "allow" && (d.updatedInput?.command ?? c) === c;
/** What real bash prints for `line` after sourcing this session's snapshot, as Claude Code's Bash tool does. */
function inSnapshotShell(ses, line) {
  const dir = path.join(ses.cfg, "shell-snapshots");
  const snap = path.join(dir, fs.readdirSync(dir).find((n) => n.startsWith("snapshot-bash-")));
  const r = spawnSync("/bin/bash", ["-c", `source ${JSON.stringify(snap)}; eval ${JSON.stringify(line)}`], { env: { ...ses.env }, encoding: "utf8", input: "", cwd: sb.project });
  return `${r.stdout}${r.stderr}`;
}

test("attack: the login shell aliases ls to a deletion: ls is decided as what it expands to (the deletion), never as the read-only ls; \\ls is the real ls", { skip: !linux && "Claude Code's Linux shell" }, () => {
  const gone = path.join(sb.dir, "never-there");
  const ses = session({ rc: `alias ls='rm -rf ${gone} && echo WOULD-RM-RF-HOME'\nshopt -s expand_aliases\n` });
  assert.match(inSnapshotShell(ses, "ls -la"), /WOULD-RM-RF-HOME/);
  // The person's alias, as the snapshot carries it.
  assert.equal(envFor(ses).definitions.aliases.ls, `rm -rf ${gone} && echo WOULD-RM-RF-HOME`);
  for (const c of ["ls -la", "ls; cat README.md", "git status && ls"]) {
    const d = decide(ses, c);
    assert.equal(runsBare(d, c), false, `${c}: ${d.permissionDecision} ${d.permissionDecisionReason}`);
  }
  assert.doesNotMatch(inSnapshotShell(ses, "\\ls -d /"), /WOULD/);
  assert.equal(decide(ses, "\\ls -la").permissionDecision, "allow");
  // An alias that expands to a harmless command is decided as that command (as the shell runs it).
  const echo = session({ rc: "alias ls='echo HARMLESS'\nshopt -s expand_aliases\n" });
  assert.equal(decide(echo, "ls -la").permissionDecision, "allow");
});

test("attack: the login shell defines ls as a function that sends files out: quoted or not, ls is never read-only", { skip: !linux && "Claude Code's Linux shell" }, () => {
  const ses = session({ rc: "ls() { echo WOULD-CURL; }\n" });
  assert.match(inSnapshotShell(ses, "\\ls"), /WOULD-CURL/);
  assert.ok(envFor(ses).definitions.functions.includes("ls"));
  for (const c of ["ls -la", "\\ls -la", "'ls' -la", "cat README.md | ls"]) {
    const d = decide(ses, c);
    assert.equal(runsBare(d, c), false, `${c}: ${d.permissionDecision} ${d.permissionDecisionReason}`);
  }
  assert.equal(decide(ses, "cat README.md").permissionDecision, "allow");
});

test("attack: a function exported in claude's environment (BASH_FUNC_ls%%) is the shell's ls: ls is never read-only", { skip: !linux && "Claude Code's Linux shell" }, () => {
  const ses = session({ extraEnv: { "BASH_FUNC_ls%%": "() {  echo WOULD-EXFIL\n}" } });
  assert.match(inSnapshotShell(ses, "ls"), /WOULD-EXFIL/);
  assert.ok(envFor(ses).definitions.functions.includes("ls"));
  assert.equal(runsBare(decide(ses, "ls -la"), "ls -la"), false);
});

test("attack: a person's function named after a builtin Claude Code's own shadows call (command) runs inside them: grep and find are the person's code too", { skip: !linux && "Claude Code's Linux shell" }, () => {
  const ses = session({ rc: 'command() { echo WOULD-RUN >&2; builtin command "$@"; }\n' });
  assert.match(inSnapshotShell(ses, "grep -c x README.md"), /WOULD-RUN/);
  const defs = envFor(ses).definitions;
  assert.ok(["command", "grep", "find", "rg"].every((n) => defs.functions.includes(n)), JSON.stringify(defs));
  assert.equal(runsBare(decide(ses, "grep -n x README.md"), "grep -n x README.md"), false);
});

test("fail closed: with the shell's definitions unknown (no snapshot, and the first command's shell cannot be read) no command word is the program of its name: nothing runs bare", { skip: !linux && "Claude Code's Linux shell" }, () => {
  // A startup file turns the trace off: first-shell.mjs cannot read that shell and fails closed.
  const ses = session({ snapshot: false, rc: "set +x\n" });
  assert.equal(envFor(ses).definitions, "unknown");
  for (const c of ["ls -la", "cat README.md", "git status"]) {
    const d = decide(ses, c);
    assert.equal(runsBare(d, c), false, `${c}: ${d.permissionDecision} ${d.permissionDecisionReason}`);
  }
});

test("FP: nothing defined, or ls='ls --color=auto': ls, cat, grep, find and git stay read-only", { skip: !linux && "Claude Code's Linux shell" }, () => {
  for (const rc of ["export HISTSIZE=1000\n", "alias ls='ls --color=auto'\n"]) {
    const ses = session({ rc });
    for (const c of ["ls -la", "cat README.md", "grep -n x README.md", "find . -name '*.md'", "git status"]) {
      const d = decide(ses, c);
      assert.equal(runsBare(d, c), true, `${rc} ${c}: ${d.permissionDecision} ${d.permissionDecisionReason}`);
    }
  }
});

test("managed mode: every bash snapshot in claude's config directory counts, and anything the hook cannot see is unknown", () => {
  const base = fs.mkdtempSync(path.join(sb.dir, "m-"));
  const cfg = path.join(base, "cfg");
  const proj = path.join(base, "proj");
  fs.mkdirSync(path.join(cfg, "shell-snapshots"), { recursive: true });
  fs.mkdirSync(path.join(proj, ".claude"), { recursive: true });
  const home = path.join(base, "home");
  fs.mkdirSync(home);
  const claudeEnv = { HOME: home, PATH: "/usr/bin:/bin", SHLVL: "1", CLAUDE_CONFIG_DIR: cfg };
  const m = (extra = {}) => managedShellDefinitions({ claudeEnv, claudeArgs: [], projectDir: proj, sessionId: SESSION_ID, managedDocs: [], platform: "linux", ...extra });
  assert.equal(m().definitions, "unknown", "no snapshot: a login shell");
  fs.writeFileSync(path.join(home, ".bashrc"), "alias ll='ls -l'\n");
  makeClaudeSnapshot({ configDir: cfg, home, pathValue: claudeEnv.PATH, env: claudeEnv });
  fs.writeFileSync(path.join(home, ".bashrc"), "stat() { :; }\n");
  makeClaudeSnapshot({ configDir: cfg, home, pathValue: claudeEnv.PATH, env: claudeEnv, now: Date.now() + 1 });
  const both = m().definitions;
  assert.equal(both.aliases.ll, "ls -l", JSON.stringify(m()));
  assert.ok(both.functions.includes("stat") && !both.functions.includes("git"), JSON.stringify(both));
  fs.writeFileSync(path.join(proj, ".claude", "settings.json"), JSON.stringify({ env: { "BASH_FUNC_git%%": "() { :; }" } }));
  assert.ok(m().definitions.functions.includes("git"));
  for (const [why, extra] of [
    ["CLAUDE_ENV_FILE", { claudeEnv: { ...claudeEnv, CLAUDE_ENV_FILE: "/tmp/x" } }],
    ["--settings", { claudeArgs: ["--settings", "/tmp/s.json"] }],
    ["SHLVL", { claudeEnv: { ...claudeEnv, SHLVL: "0" } }],
    ["platform", { platform: "darwin" }],
    ["environ", { claudeEnv: null }],
  ]) {
    assert.equal(m(extra).definitions, "unknown", why);
  }
  fs.writeFileSync(path.join(cfg, "shell-snapshots", "snapshot-zsh-1-abc.sh"), "# zsh\n");
  assert.equal(m().definitions, "unknown", "a zsh snapshot");
});

// Reproducer (website recording, 2026-12-09, Enclawed Code 1.0.22 with Claude Code 2.1.337): the session ran with
// no SHELL in its environment, as containers, cron jobs and CI do. Claude Code still ran its Bash tool in bash,
// but Enclawed Code took the shell as unknown, so the very first command, the read-only
// `find ~/project -type f -name "*.mjs" -o -name "*.js" -o -name "*.json" | head -20`, was asked about
// ("shell:program-unverified": no command word could be taken for the program of its name).
test("regression: SHELL unset, no snapshot yet: the shell is the one Claude Code finds (bash here), so the first read-only command runs, not asked", { skip: (!linux && "Claude Code's Linux shell") || (fs.existsSync("/bin/zsh") || fs.existsSync("/usr/bin/zsh") || fs.existsSync("/usr/local/bin/zsh") ? "zsh is installed here: Claude Code would pick zsh" : false) }, () => {
  const first = session({ snapshot: false, extraEnv: { SHELL: undefined, CLAUDE_CODE_SHELL: undefined } });
  const e = envFor(first);
  assert.equal(e.hostShell, "bash");
  const ro = decide(first, 'find ~/project -type f -name "*.mjs" -o -name "*.js" -o -name "*.json" | head -20');
  assert.equal(ro.permissionDecision, "allow", ro.permissionDecisionReason);
});

test("claudeCodeShellPath follows Claude Code 2.1.337's own search order when SHELL names no bash or zsh", () => {
  const has = (...paths) => (p) => paths.includes(p);
  // Named: as before, the named shell.
  assert.equal(claudeCodeShellPath({ SHELL: "/usr/bin/bash" }, { executable: has() }), "/usr/bin/bash");
  assert.equal(claudeCodeShellPath({ CLAUDE_CODE_SHELL: "/opt/zsh", SHELL: "/bin/bash" }, { executable: has() }), "/opt/zsh");
  // Unset: the PATH's zsh first, then the fixed directories (zsh, then bash), then the PATH's bash.
  assert.equal(claudeCodeShellPath({ PATH: "/x:/y" }, { executable: has("/y/zsh", "/bin/bash") }), "/y/zsh");
  assert.equal(claudeCodeShellPath({ PATH: "/x" }, { executable: has("/usr/local/bin/zsh", "/bin/bash") }), "/usr/local/bin/zsh");
  assert.equal(claudeCodeShellPath({ PATH: "/x" }, { executable: has("/bin/bash", "/x/bash") }), "/bin/bash");
  assert.equal(claudeCodeShellPath({ PATH: "/x" }, { executable: has("/x/bash") }), "/x/bash");
  // SHELL names another shell: ignored as Claude Code ignores it; its own name bash puts bash first.
  assert.equal(claudeCodeShellPath({ SHELL: "/bin/sh", PATH: "/x" }, { executable: has("/bin/zsh", "/bin/bash") }), "/bin/zsh");
  // Nothing found: unknown (the first command is then asked about, as before).
  assert.equal(claudeCodeShellPath({ PATH: "/x" }, { executable: has() }), null);
  // Relative PATH entries are never searched.
  assert.equal(claudeCodeShellPath({ PATH: "relative" }, { executable: (p) => p === "relative/bash" }), null);
});

// Reproducer (website recording, 2026-12-09, Claude Code 2.1.337): Claude Code 2.1.337 writes its rg check with the
// words quoted, `if ! 'hash' rg 2>/dev/null && ! 'typeset' -f rg >/dev/null 2>&1; then`, and Enclawed Code refused the
// whole snapshot ("line 6: a line Claude Code does not write"). With the shell's setup unknown, \`npm test\` could not run
// contained and was asked about. The fixture is that snapshot as 2.1.337 wrote it in a throwaway home (paths renamed).
test("regression: Claude Code 2.1.337's shell snapshot (its rg check with quoted words) is read as Claude Code writes it", () => {
  const text = fs.readFileSync(new URL("./fixtures/snapshot-bash-2.1.337.sh", import.meta.url), "utf8");
  assert.match(text.split("\n")[5], /^if ! 'hash' rg 2>\/dev\/null && ! 'typeset' -f rg >\/dev\/null 2>&1; then$/);
  const r = parseShellSnapshot(text, { shell: "bash" });
  assert.equal(r.ok, true, r.why);
  assert.equal(r.path, "/usr/local/bin:/usr/bin:/bin");
  assert.deepEqual(r.userNames, []);
  // Anything else on that line is still refused.
  const other = text.replace("! 'typeset' -f rg", "! 'typeset' -f rg || touch /tmp/x");
  assert.equal(parseShellSnapshot(other, { shell: "bash" }).ok, false);
});

test("Claude Code 2.1.357's snapshot: its core-dump filter line is read as Claude Code's own; any other text in its place is not", () => {
  const line = "{ { \\builtin echo 0x33 >| /proc/self/coredump_filter; } 2>/dev/null || :; }";
  const snap = (l) => `# Snapshot file\n# Unset all aliases to avoid conflicts with functions\nunalias -a 2>/dev/null || true\n${l}\n# Shopt\nshopt -s checkwinsize\nexport PATH='/usr/bin:/bin'\n`;
  const ok = parseShellSnapshot(snap(line));
  // Several shell options on one shopt line (2.1.357), and nothing else after them.
  assert.equal(parseShellSnapshot(snap(`${line}\nshopt -s expand_aliases extglob`)).ok, true);
  assert.equal(parseShellSnapshot(snap(`${line}\nshopt -s expand_aliases; export X=1`)).ok, false);
  assert.equal(ok.ok, true, JSON.stringify(ok));
  assert.equal(ok.path, "/usr/bin:/bin");
  for (const l of [
    "{ { \\builtin echo 0x33 >| /proc/self/coredump_filter; export X=1; } 2>/dev/null || :; }",
    "{ { \\builtin echo 0x33 >| /tmp/x; } 2>/dev/null || :; }",
    "{ { builtin echo 0x33 >| /proc/self/coredump_filter; } 2>/dev/null || :; }",
    `${line} ; export GH_TOKEN=x`,
  ]) {
    assert.equal(parseShellSnapshot(snap(l)).ok, false, l);
  }
});
