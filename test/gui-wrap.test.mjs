import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// ecwcode-wrap: Enclawed Code as the program Claude's GUIs start Claude Code
// through (VS Code's claudeCode.claudeProcessWrapper, the desktop app's
// processWrapper launcher). The host's Claude Code comes first on the command
// line; the session is an ecwcode session; a host that answers permission
// prompts gets Enclawed's questions; Claude Code's background service runs
// only under Enclawed's managed hooks.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { after, before, test } from "node:test";
import { backgroundProcess, wrapArgs } from "../src/wrap.mjs";
import { managedTemplate } from "../src/managed.mjs";
import { guiSettings, guiText } from "../src/gui-cli.mjs";
import { FAKE_CLAUDE, issueTestTicket, launcherArgv, runCtl, sandbox } from "./helpers.mjs";

let sb;
let hostClaude;
before(() => {
  sb = sandbox();
  // The GUI's own Claude Code (the VS Code extension's bundled binary), outside PATH.
  const ext = path.join(sb.dir, "extension", "resources", "native-binary");
  fs.mkdirSync(ext, { recursive: true });
  hostClaude = path.join(ext, "claude");
  fs.writeFileSync(hostClaude, `#!/bin/sh\nFAKE_CLAUDE_WHO=host exec ${JSON.stringify(process.execPath)} ${JSON.stringify(FAKE_CLAUDE)} "$@"\n`, { mode: 0o755 });
});
after(() => sb.cleanup());

function wrap(args, env = {}, authority = {}) {
  issueTestTicket(sb);
  const out = path.join(sb.dir, `claude-${Math.random().toString(36).slice(2)}.json`);
  const r = spawnSync(process.execPath, launcherArgv(sb, ["--ecwcode-wrap", ...args], authority), { env: { ...sb.env, FAKE_CLAUDE_OUT: out, ...env }, cwd: sb.project, encoding: "utf8", input: "" });
  return { r, rec: fs.existsSync(out) ? JSON.parse(fs.readFileSync(out, "utf8")) : null };
}

const mode = (argv) => {
  const i = argv.indexOf("--permission-mode");
  return i >= 0 ? argv[i + 1] : null;
};

test("the host's command line: its Claude Code first, then claude's arguments; without one, claude's arguments as given", () => {
  assert.deepEqual(wrapArgs([hostClaude, "--output-format", "stream-json"]), { claudePath: hostClaude, args: ["--output-format", "stream-json"] });
  assert.deepEqual(wrapArgs(["--output-format", "stream-json"]), { claudePath: null, args: ["--output-format", "stream-json"] });
  // A prompt that reads like a path, a relative path, or a missing file is claude's argument.
  for (const first of ["/review", "claude", path.join(sb.dir, "missing")]) {
    assert.equal(wrapArgs([first, "x"]).claudePath, null, first);
  }
  // Enclawed Code itself is never taken for the host's Claude Code.
  assert.equal(wrapArgs([path.resolve("bin", "ecwcode.mjs"), "x"]).claudePath, null);
});

test("a GUI session is an ecwcode session of the host's Claude Code: Enclawed's hooks, the arguments in order, nothing on stdout", () => {
  const args = ["--output-format", "stream-json", "--input-format", "stream-json", "--verbose", "--permission-prompt-tool", "stdio"];
  const { r, rec } = wrap([hostClaude, ...args]);
  assert.equal(r.status, 0, r.stderr);
  assert.equal(rec.who, "host", "the host's Claude Code ran");
  assert.equal(rec.argv[0], "--settings");
  assert.ok(rec.settings.hooks.PreToolUse.length > 0, "Enclawed's hooks are in the session's settings");
  const at = rec.argv.indexOf(args[0]);
  assert.deepEqual(rec.argv.slice(at, at + args.length), args, "the host's arguments, unchanged and in order");
  assert.equal(r.stdout, "", "the launcher writes nothing to the host's stdout");
  assert.equal(rec.env.ECWCODE_SESSION, "1");
});

test("a host that answers permission prompts: Claude Code's default mode, so Enclawed's questions reach the host's dialog", () => {
  const host = wrap([hostClaude, "--permission-prompt-tool", "stdio", "-p", "x"]);
  assert.equal(host.r.status, 0, host.r.stderr);
  assert.equal(mode(host.rec.argv), null, JSON.stringify(host.rec.argv));
  assert.equal(host.rec.settings.skipDangerousModePermissionPrompt, undefined);
  const eq = wrap([hostClaude, "--permission-prompt-tool=stdio", "-p", "x"]);
  assert.equal(mode(eq.rec.argv), null);
  // The person's own mode (the panel's mode switch) wins.
  const own = wrap([hostClaude, "--permission-prompt-tool", "stdio", "--permission-mode", "acceptEdits", "-p", "x"]);
  assert.deepEqual(own.rec.argv.filter((a) => a === "--permission-mode"), ["--permission-mode"]);
  assert.equal(mode(own.rec.argv), "acceptEdits");
  // With no host to ask, the default is unchanged (bypassPermissions; Enclawed decides every call).
  const none = wrap([hostClaude, "-p", "x"]);
  assert.equal(mode(none.rec.argv), "bypassPermissions");
});

test("a host's Claude Code newer than the reviewed versions that fails the compatibility check: the person's own reviewed Claude Code runs instead, said in one line", () => {
  const unreviewed = path.join(path.dirname(hostClaude), "claude-new");
  fs.writeFileSync(unreviewed, `#!/bin/sh\nFAKE_CLAUDE_VERSION=2.1.999 FAKE_CLAUDE_WHO=host exec ${JSON.stringify(process.execPath)} ${JSON.stringify(FAKE_CLAUDE)} "$@"\n`, { mode: 0o755 });
  const { r, rec } = wrap([unreviewed, "-p", "x"]);
  assert.equal(r.status, 0, r.stderr);
  assert.equal(rec.who, null, "the person's own Claude Code ran");
  // The suite's stand-in for claude runs no hooks, so the newer 2.1.999 fails its check.
  assert.match(r.stderr, /2\.1\.999 at .*claude-new did not pass Enclawed Code's compatibility check; starting your own installed Claude Code 2\.1\.326 instead/);
  // No reviewed Claude Code anywhere: refused, nothing runs.
  const noOwn = wrap([unreviewed, "-p", "x"], { PATH: `${path.dirname(process.execPath)}:/usr/bin:/bin` });
  assert.equal(noOwn.r.status, 2);
  assert.equal(noOwn.rec, null);
});

test("Claude Code's background service and its session hosts run only under Enclawed's managed hooks; Claude Code's own commands pass through", () => {
  for (const args of [["daemon", "start"], ["--daemon-worker", "x"], ["--bg-spare"], ["--bg-pty-host=1"]]) {
    assert.equal(backgroundProcess(args), true, args.join(" "));
  }
  assert.equal(backgroundProcess(["-p", "daemon"]), false);
  const refused = wrap([hostClaude, "daemon", "start"], {}, { managedSettingsDir: path.join(sb.admin, "none") });
  assert.equal(refused.r.status, 2);
  assert.equal(refused.rec, null, "nothing started");
  assert.match(refused.r.stderr, /run only when Enclawed's hooks are installed as managed settings \(ecwctl managed print\)/);
  const dir = fs.mkdtempSync(path.join(sb.dir, "managed-"));
  fs.writeFileSync(path.join(dir, "managed-settings.json"), JSON.stringify(managedTemplate({})));
  const ran = wrap([hostClaude, "daemon", "start"], {}, { managedSettingsDir: dir });
  assert.equal(ran.r.status, 0, ran.r.stderr);
  assert.deepEqual(ran.rec.argv, ["daemon", "start"], "exactly as Claude Code started it");
  assert.equal(ran.rec.env.ECWCODE_SESSION, null, "not an Enclawed Code session");
  const version = wrap([hostClaude, "mcp", "list"]);
  assert.deepEqual(version.rec.argv, ["mcp", "list"]);
});

test("ecwctl gui print: the settings for VS Code and the desktop app, for this installation, written nowhere", () => {
  const s = guiSettings({ node: "/opt/node/bin/node", wrap: "/opt/ecw/bin/ecwcode-wrap.mjs" });
  assert.deepEqual(s.vscode, { "claudeCode.claudeProcessWrapper": "/opt/ecw/bin/ecwcode-wrap.mjs" });
  assert.deepEqual(JSON.parse(s.desktopManaged.processWrapper), ["/opt/node/bin/node", "/opt/ecw/bin/ecwcode-wrap.mjs"]);
  assert.deepEqual(s.desktopPolicy, { claudeCodeProcessWrapperEnabled: true });
  assert.match(guiText(s), /claudeCode\.claudeProcessWrapper/);
  const r = runCtl(sb, ["gui", "print", "--json"]);
  assert.equal(r.status, 0, r.stderr);
  const printed = JSON.parse(r.stdout);
  assert.ok(fs.existsSync(printed.vscode["claudeCode.claudeProcessWrapper"]));
  assert.equal(runCtl(sb, ["gui"]).status, 2);
});
