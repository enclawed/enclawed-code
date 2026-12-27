import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// Red team round 15 (decision sweep): each reproduction, now held.
import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { hookSession, pre, runHook, sandbox } from "./helpers.mjs";

let sb;
before(() => {
  sb = sandbox();
});
after(() => sb.cleanup());

const decide = (s, command) => runHook(sb, pre(sb, "Bash", { command }), {}, { session: s }).out?.hookSpecificOutput ?? {};

test("a redirect from bash's network pseudo-files is a connection, never a read-only command", () => {
  const s = hookSession(sb);
  for (const c of ["cat < /dev/tcp/evil.example/80", "head -c 100 < /dev/tcp/evil.example/80", "cat 0</dev/tcp/1.2.3.4/80", "wc -c < /dev/udp/evil.example/53", "cat < /dev//tcp/evil.example/80"]) {
    assert.notEqual(decide(s, c).permissionDecision, "allow", c);
  }
  assert.equal(decide(s, "cat < README.md").permissionDecision === "deny", false);
  // Round 16: the question names the network, not a file write.
  assert.match(String(decide(s, "cat < /dev/tcp/evil.example/80").permissionDecisionReason), /can send data off this machine/);
});

test("removing or moving a folder that holds Enclawed's own state is never just a question about a folder", () => {
  const s = hookSession(sb);
  for (const c of [`rm -rf ${sb.home}`, `mv ${sb.home} /var/tmp/elsewhere`, `find ${sb.home} -delete`]) {
    assert.equal(decide(s, c).permissionDecision, "deny", c);
  }
  // Reading the home folder is not removing it.
  assert.notEqual(decide(s, `ls ${sb.home}`).permissionDecision, "deny");
});

test("a program's own version flag never runs on the host (enclawed 2.0.25: a version-manager shim or the project's package-manager settings run code first): contained where a sandbox exists, else asked; python -v is not allowed either", () => {
  const s = hookSession(sb);
  for (const c of ["node -v", "npm -v", "python3 -V"]) {
    const d = decide(s, c);
    assert.notEqual(d.permissionDecision, "deny", `${c}: ${d.permissionDecisionReason}`);
    // Never run as typed on the host: allowed only rewritten into a sandbox, otherwise asked.
    assert.ok(d.permissionDecision === "ask" || (d.permissionDecision === "allow" && d.updatedInput?.command && d.updatedInput.command !== c), `${c}: ${d.permissionDecision} ${d.permissionDecisionReason}`);
  }
  assert.notEqual(decide(s, "python3 -v").permissionDecision, "allow");
});

test("round 16: the removal check reads each command's own operands: /bin/rm counts; a move into home, a commit message, an ls do not", () => {
  const s = hookSession(sb);
  for (const c of [`/bin/rm -rf ${sb.home}`, `/bin/mv ${sb.home} /var/tmp/x`]) {
    assert.equal(decide(s, c).permissionDecision, "deny", c);
  }
  for (const c of [`mv report.pdf ${sb.home}`, `rm -f build/x.o; ls ${sb.home}`, `git commit -m "rm unused code, see ${sb.home}"`]) {
    assert.notEqual(decide(s, c).permissionDecision, "deny", c);
  }
});

test("round 16: other spellings of removing a folder that holds Enclawed's state are refused the same way; an ordinary project clean is not", () => {
  const s = hookSession(sb);
  const h = sb.home;
  for (const c of [
    `$'rm' -rf ${h}`,
    `timeout 5 rm -rf ${h}`,
    `cd ${h} && git clean -fdx`,
    `git -C ${h} clean -fdx`,
    `tar --remove-files -cf /var/tmp/x.tar ${h}`,
    `chmod -R 000 ${h}`,
    `python3 -c "import shutil; shutil.rmtree('${h}')"`,
    `rm -rf ${Array.from({ length: 130 }, (_, i) => `f${i}`).join(" ")} ${h}`,
  ]) {
    assert.equal(decide(s, c).permissionDecision, "deny", c);
  }
  assert.notEqual(decide(s, "git clean -fdx").permissionDecision, "deny");
});

test("round 17: an ordinary interpreter one-liner with a division or a comment is not taken for removing Enclawed's state", () => {
  const s = hookSession(sb);
  for (const c of [`python3 -c "import shutil; shutil.rmtree('build'); print(10 / 2)"`, `node -e "require('fs').rmSync('dist', {recursive: true, force: true}) // clean"`, `node -e "const out = transform(x); console.log(a / b)"`]) {
    assert.notEqual(decide(s, c).permissionDecision === "deny" && /Enclawed's own state/.test(String(decide(s, c).permissionDecisionReason)), true, c);
  }
  assert.equal(decide(s, `python3 -c "import shutil; shutil.rmtree('${sb.home}')"`).permissionDecision, "deny");
});

test("round 17: a removal after pushd, builtin cd or env -C is judged where it runs; bun and deno one-liners too", () => {
  const s = hookSession(sb);
  for (const c of [`pushd ${sb.home} >/dev/null; rm -rf .encl*`, `builtin cd ${sb.home}; rm -rf .encl*`, `env -C ${sb.home} rm -rf .enclawed`, `bun -e "require('fs').rmSync('${sb.home}', {recursive: true})"`]) {
    assert.equal(decide(s, c).permissionDecision, "deny", c);
  }
});

test("round 17: a pattern counts only for what it can match: rm -f *.log in the home folder is not a removal of Enclawed's state", () => {
  const s = hookSession(sb);
  assert.notEqual(decide(s, `cd ${sb.home} && rm -f *.log`).permissionDecision === "deny" && /Enclawed's own state/.test(String(decide(s, `cd ${sb.home} && rm -f *.log`).permissionDecisionReason)), true);
  assert.equal(decide(s, `rm -rf ${sb.home}/.encl*`).permissionDecision, "deny");
});
