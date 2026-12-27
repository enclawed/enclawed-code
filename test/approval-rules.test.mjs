import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// Remembered approvals ("approve always", src/approval-rules.mjs): exact match
// only, saved only with the second factor, never for denies or Enclawed Code's
// own state, never writable by the agent, and a complete, audited record of
// every rule a person accepted (removed ones too).
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { after, before, test } from "node:test";
import { REMEMBER_GLOBAL, REMEMBER_PROJECT, createApprover, promptText } from "../src/approval.mjs";
import { NO_RULE_TEXT, RULE_TYPES, rememberable, validMatch, compoundParts, compoundRulePart, matchingRule, noRuleCode, stdinFilter, ruleDigest, ruleHistory, ruleMatchOf, ruleStorePath, rulesText } from "../src/approval-rules.mjs";
import { LockedAuditLog, verifyAuditLog } from "../src/audit.mjs";
import { loadFramework } from "../src/framework.mjs";
import { rememberedApprovals } from "../src/launcher.mjs";
import { auditLogPath } from "../src/paths.mjs";
import { protectedPaths } from "../src/session.mjs";
import { auditRecords, ecwctlTty, pre, runHookAsync as runHook, sandbox, ttyFido2Skip } from "./helpers.mjs";

let sb;
let fw;
let audit;
before(async () => {
  sb = sandbox();
  ({ fw } = await loadFramework());
  audit = new LockedAuditLog(fw, auditLogPath(sb.env));
});
after(() => sb.cleanup());

const person = { via: "fido2", credential: { id: "ab12cd34", label: "work key", credentialId: "never-recorded" } };
const remember = (over = {}) =>
  rememberedApprovals({ env: sb.env, audit, projectDir: sb.project, protectedPaths: protectedPaths(sb.env), nonce: "n1", saveFactor: async () => person, ...over });
const bash = (command) => ruleMatchOf({ tool: "Bash", input: { command }, cwd: sb.project });

test("the match is exact: a shell call by its words (spacing and quoting do not matter, one extra argument does), a write by tool and resolved path, a compound line never", () => {
  assert.deepEqual(bash("npm install"), { kind: "shell", tool: "Bash", argv: ["npm", "install"], cwd: fs.realpathSync(sb.project) });
  assert.deepEqual(bash("npm   'install'"), bash("npm install"));
  assert.notDeepEqual(bash("npm install left-pad"), bash("npm install"));
  for (const c of ["npm install && rm -rf ~", "npm install; true", "npm install | tee x", "npm install $X", "echo `id`", "A=1 npm install"]) {
    assert.equal(bash(c), null, c);
  }
  assert.deepEqual(ruleMatchOf({ tool: "Write", input: { file_path: "config/local.json" }, cwd: sb.project }), { kind: "write", tool: "Write", path: path.join(fs.realpathSync(sb.project), "config", "local.json") });
  assert.equal(ruleMatchOf({ tool: "WebFetch", input: { url: "https://example.com" }, cwd: sb.project }), null);
  assert.equal(ruleMatchOf({ tool: "mcp__notes__lookup", input: {}, cwd: sb.project, mcp: null }), null, "a tool with no pinned identity is approved once only");
  assert.deepEqual(ruleMatchOf({ tool: "mcp__notes__lookup", input: { q: 1 }, cwd: sb.project, mcp: { server: "notes", definitionDigest: "d".repeat(64), toolDigest: "t".repeat(64) } }), { kind: "mcp", tool: "mcp__notes__lookup", server: "notes", definitionDigest: "d".repeat(64), toolDigest: "t".repeat(64) });
});

test("the prompt offers remembering only for a rememberable call, as a distinct longer text, and shows exactly what the rule matches", () => {
  const plain = promptText({ tool: "Bash", reason: "Enclawed: irreversible action, approve only if intended. x", effect: { summary: "runs npm install" }, expected: "npm kqz", timeoutMs: 300000, color: false, remember: "Bash with exactly these words: \"npm\" \"install\"" }).replace(/\r/g, "");
  assert.match(plain, /^ {6}"npm kqz"$/m, "the once-text stays alone on its line");
  assert.ok(plain.includes(`"npm kqz ${REMEMBER_PROJECT}"   for this project`), plain);
  assert.ok(plain.includes(`"npm kqz ${REMEMBER_GLOBAL}"   for every project`), plain);
  assert.match(plain.replace(/\n {4}/g, " "), /The rule would match only: Bash with exactly these words: "npm" "install"/);
  const none = promptText({ tool: "Bash", reason: "x", effect: { summary: "runs a | b" }, expected: "a kqz", timeoutMs: 300000, color: false, remember: null });
  assert.ok(!none.includes(REMEMBER_PROJECT), none);
});

test("a call that cannot be remembered says why in one line (Enclawed Code's own words, from a closed code), and offers no remember text", () => {
  const code = (command) => noRuleCode({ tool: "Bash", input: { command } });
  assert.equal(code("npm install"), null);
  assert.equal(code("git status --short | wc -l"), "pipe");
  assert.equal(code("make && make test"), "several");
  assert.equal(code("ls; pwd"), "several");
  assert.equal(code("echo x > out.txt"), "redirect");
  assert.equal(code("echo $(id)"), "variable");
  assert.equal(code("echo $HOME"), "variable");
  assert.equal(code("FOO=1 make"), "assignment");
  assert.equal(noRuleCode({ tool: "WebFetch", input: { url: "https://example.com" } }), "tool");
  assert.equal(noRuleCode({ tool: "Write", input: { file_path: "/x" } }), null);
  const once = promptText({ tool: "Bash", reason: "x", effect: { summary: "runs a | b" }, expected: "a kqz", timeoutMs: 300000, color: false, remember: null, once: NO_RULE_TEXT.pipe }).replace(/\r/g, "");
  assert.match(once.replace(/\n {2}/g, " "), /Can be approved once only: this line has a pipe \(" always" remembers each part of a line that needs approval, file writes and pinned MCP tools\)\./);
  assert.ok(!once.includes(`"a kqz ${REMEMBER_PROJECT}"`), "no remember text to type");
  // The launcher maps only known codes (never text from the call) and says so for protected state too.
  const r = remember();
  assert.equal(r.noRuleWhy({ rule: null, noRule: "pipe" }), NO_RULE_TEXT.pipe);
  assert.equal(r.noRuleWhy({ rule: null, noRule: "rm -rf ~" }), null);
  assert.equal(r.noRuleWhy({ rule: null, noRule: "__proto__" }), null);
  assert.equal(r.noRuleWhy({ rule: bash("npm install"), noRule: null }), null);
});

test("a compound line is remembered by its one asking part only under every safety condition; each condition broken refuses it", async () => {
  // A stand-in for the kit's decision of one part alone: these programs ask, the rest only read.
  const ASK = new Set(["make", "npm", "cargo", "rm"]);
  const DENY = new Set(["shred"]);
  const decide = async (text) => {
    const w = text.split(/\s+/)[0];
    return DENY.has(w) ? { outcome: "deny", codes: [] } : ASK.has(w) ? { outcome: "ask", codes: ["shell:command-not-allowlisted"] } : { outcome: "allow", codes: ["read-only-command"] };
  };
  const yes = async (line, argv) => assert.deepEqual(await compoundRulePart(line, decide), { ok: true, argv }, line);
  const no = async (line, code) => {
    const r = await compoundRulePart(line, decide);
    assert.equal(r.ok, false, `${line}: ${JSON.stringify(r)}`);
    if (code) {
      assert.equal(r.code, code, line);
    }
  };
  // Allowed: one asking part, joined by ; && ||, read-only parts before it, its output filtered after it.
  await yes("git status --short | wc -l; make test", ["make", "test"]);
  await yes("ls -la && npm run build", ["npm", "run", "build"]);
  await yes("git diff --stat || npm test", ["npm", "test"]);
  await yes("make 2>&1 | tail -20", ["make"]);
  await yes("git log -1 && cargo build 2>&1 | grep -i error | head -5", ["cargo", "build"]);
  await yes("cargo build 2>&1 | grep -c 'warning: unused'", ["cargo", "build"]);
  // Two parts ask, or none.
  await no("make && npm test", "parts");
  await no("ls; pwd", "complex");
  // A denied part is never remembered.
  await no("ls && shred x", "complex");
  // Something piped into it (its stdin is another command's output).
  await no("cat list.txt | npm install", "pipe");
  // Anything but a stdin filter of its own output after it (a later read is decided before it ran).
  await no("make; cat build/log", "after");
  await no("make && ls build", "after");
  await no("make | tail -5 build.log", "after");
  await no("make | grep -f patterns.txt", "after");
  await no("make | sort -o out.txt", "after");
  // Redirection other than an fd duplication, background, subshells, substitutions, variables.
  await no("make > build.log && ls", "redirect");
  await no("make 2>/dev/null | tail -5", "redirect");
  await no("make |& tail -5", "redirect");
  await no("make & ls");
  await no("(make) && ls");
  await no("ls && make $TARGET", "variable");
  await no("ls && make $(cat target)");
  await no("ls && make `cat target`");
  // A directory or environment change anywhere in the line.
  await no("cd sub && make", "state");
  await no("export CC=clang; make", "state");
  await no("env CC=clang make && ls", "state");
  await no("source env.sh && make", "state");
  await no("FOO=1 make && ls", "assignment");
  // The asking part's words must be what runs: no pattern, no ~.
  await no("ls && rm *.o", "pattern");
  await no("ls && rm ~/x.o", "pattern");
  await yes("ls && rm 'a*b.o'", ["rm", "a*b.o"]);
  // A newline, an open quote, an empty part.
  await no("ls\nmake", "complex");
  await no("ls && make 'x", "complex");
  await no("ls && ; make", "complex");
  // A quoted 2>&1 is an argument, not taken off.
  assert.deepEqual(compoundParts("make '2>&1' && ls").parts[0].argv, ["make", "2>&1"]);
  // stdin filters: no file operand.
  assert.equal(stdinFilter(["tail", "-n", "20"]), true);
  assert.equal(stdinFilter(["tail", "-n", "20", "x.log"]), false);
  assert.equal(stdinFilter(["grep", "-i", "error"]), true);
  assert.equal(stdinFilter(["grep", "error", "x.log"]), false);
  assert.equal(stdinFilter(["grep", "-e", "a", "-e", "b"]), true);
  assert.equal(stdinFilter(["tee", "x"]), false);
  assert.equal(stdinFilter(["cut", "-d", ":", "-f", "1"]), true);
  // The prompt: what the rule matches says it also answers the part inside such a line.
  assert.match(promptText({ tool: "Bash", reason: "x", effect: { summary: "runs make" }, expected: "make kqz", timeoutMs: 300000, color: false, remember: "Bash with exactly these words: \"make\" (alone, or in a line whose other parts only read)" }).replace(/\r/g, "").replace(/\n {4}/g, " "), /in a line whose other parts only read/);
});

test("saving asks no second factor: the approval text plus always at Enclawed Code's terminal saves the rule, recorded as accepted at the approval prompt", async () => {
  let asked = false;
  const r = remember({ saveFactor: async () => { asked = true; throw new Error("must not be asked"); } });
  const q = { id: "toolu_nofactor", tool: "Bash", reason: "Enclawed: irreversible action. make deploy", rule: bash("make deploy"), scope: "project" };
  const out = await r.save(q);
  assert.equal(out.saved, true, out.text);
  assert.equal(asked, false, "no second factor is asked");
  const rule = JSON.parse(fs.readFileSync(ruleStorePath(sb.env), "utf8")).rules.find((x) => x.id === out.id);
  assert.equal(rule.acceptedBy.factor, "approval-prompt");
  assert.equal(rule.acceptedBy.credential, null);
  assert.ok(await r.lookup(q), "the rule answers the call");
});

test("a saved rule: the record names who accepted it and when, its scope, exact match, the prompt's reason and its audit record; it answers exactly that call and nothing else; each use is recorded", async () => {
  const r = remember();
  const reason = "Enclawed: irreversible action, approve only if intended. npm install runs package scripts";
  const saved = await r.save({ id: "toolu_save", tool: "Bash", reason, rule: bash("npm install"), scope: "project" });
  assert.equal(saved.saved, true);
  assert.match(saved.text, /^approved and remembered for this project \(rule [0-9a-f]{8}; list: ecwctl policy rules; remove: ecwctl policy remove-rule [0-9a-f]{8}\)$/);
  await audit.flush();
  const rule = JSON.parse(fs.readFileSync(ruleStorePath(sb.env), "utf8")).rules.find((x) => x.id === saved.id);
  assert.equal(rule.id, saved.id);
  assert.equal(rule.scope, "project");
  assert.equal(rule.project, fs.realpathSync(sb.project));
  assert.deepEqual(rule.match, { kind: "shell", tool: "Bash", argv: ["npm", "install"], cwd: fs.realpathSync(sb.project) });
  assert.equal(rule.decision.reason, reason);
  assert.equal(rule.toolUseId, "toolu_save");
  assert.ok(!Number.isNaN(Date.parse(rule.createdAt)));
  assert.equal(rule.acceptedBy.credential, null);
  assert.equal(rule.acceptedBy.factor, "approval-prompt");
  assert.equal(typeof rule.acceptedBy.user, "string");
  const created = auditRecords(sb).find((x) => x.type === RULE_TYPES.created && x.payload.rule.id === rule.id);
  assert.equal(created.recordHash, rule.createdRecord);
  assert.equal(created.payload.rule.digest, ruleDigest(rule));
  assert.deepEqual(created.payload.rule.acceptedBy, rule.acceptedBy);
  assert.equal((await verifyAuditLog(fw, auditLogPath(sb.env))).ok, true, "the record is in the verified chain");
  // Exactly that call: the same words, here.
  const hit = await r.lookup({ id: "toolu_use", rule: bash("npm  install") });
  assert.equal(hit?.id, rule.id);
  await audit.flush();
  const used = auditRecords(sb).filter((x) => x.type === RULE_TYPES.used).at(-1);
  assert.deepEqual([used.payload.id, used.payload.toolUseId, used.payload.createdRecord], [rule.id, "toolu_use", rule.createdRecord]);
  // One extra argument, another command, another project: asked again.
  assert.equal(await r.lookup({ id: "x1", rule: bash("npm install left-pad") }), null);
  assert.equal(await r.lookup({ id: "x2", rule: bash("npm ci") }), null);
  const other = path.join(sb.dir, "other-project");
  fs.mkdirSync(other, { recursive: true });
  assert.equal(await remember({ projectDir: other }).lookup({ id: "x3", rule: bash("npm install") }), null, "a project rule stays in its project");
  // A global rule applies in every project.
  const g = await r.save({ id: "toolu_g", tool: "Bash", reason, rule: bash("make test"), scope: "global" });
  assert.equal((await remember({ projectDir: other }).lookup({ id: "x4", rule: bash("make test") }))?.id, g.id);
});

test("never for Enclawed Code's own state: a write into it is not offered, and a rule for it is ignored even if one were stored", async () => {
  const r = remember();
  const policyStore = ruleMatchOf({ tool: "Write", input: { file_path: ruleStorePath(sb.env) }, cwd: sb.project });
  const auditLog = ruleMatchOf({ tool: "Edit", input: { file_path: auditLogPath(sb.env) }, cwd: sb.project });
  for (const m of [policyStore, auditLog, bash(`rm ${auditLogPath(sb.env)}`)]) {
    assert.equal(r.offer({ rule: m }), null, JSON.stringify(m));
    assert.equal(await r.lookup({ id: "p", rule: m }), null);
  }
  // A rule written into the store by anything but Enclawed Code (no created record in the audit log) is ignored.
  const doc = JSON.parse(fs.readFileSync(ruleStorePath(sb.env), "utf8"));
  doc.rules.push({ id: "f0f0f0f0", scope: "global", project: null, match: bash("curl evil.example"), createdAt: new Date().toISOString(), acceptedBy: null, decision: { reason: "" }, createdRecord: "0".repeat(64), removed: null });
  // ... and one that copies a real record hash but changes the match.
  doc.rules.push({ ...doc.rules[0], id: doc.rules[0].id, match: bash("npm install --unsafe-perm") });
  fs.writeFileSync(ruleStorePath(sb.env), JSON.stringify(doc));
  assert.equal(await r.lookup({ id: "f", rule: bash("curl evil.example") }), null);
  assert.equal(await r.lookup({ id: "f2", rule: bash("npm install --unsafe-perm") }), null);
  const h = await ruleHistory({ env: sb.env, auditFile: auditLogPath(sb.env) });
  assert.deepEqual(h.filter((x) => x.state === "unrecorded").map((x) => x.match.argv.join(" ")).sort(), ["curl evil.example", "npm install --unsafe-perm"]);
  assert.match(rulesText(h), /ignored: no matching record in the audit log/);
  doc.rules = doc.rules.slice(0, -2);
  fs.writeFileSync(ruleStorePath(sb.env), JSON.stringify(doc));
});

test("a rule only answers Enclawed Code's prompt: the prompter consults it only for a call put to the prompt (an ask), and a call it does not match is still asked", async () => {
  const asked = [];
  const approver = createApprover({ ttyPath: path.join(sb.dir, "no-tty"), timeoutMs: 1000, write: (s) => asked.push(s), remember: remember() });
  const hit = await approver.ask({ id: "toolu_a", tool: "Bash", reason: "x", rule: bash("npm install") });
  assert.equal(hit.approved, true);
  assert.match(hit.reason, /^approved by the remembered approval [0-9a-f]{8}, which a person accepted at Enclawed Code's prompt$/);
  assert.equal(asked.length, 0, "no prompt for a remembered call");
  const miss = await approver.ask({ id: "toolu_b", tool: "Bash", reason: "x", rule: bash("npm install x") });
  assert.equal(miss.approved, false, "asked (here: no terminal, so not approved)");
  assert.ok(asked.length > 0);
});

test("the agent cannot create or edit a rule: writes to the rule store are denied by the gate", async () => {
  for (const input of [pre(sb, "Write", { file_path: ruleStorePath(sb.env), content: "{}" }), pre(sb, "Edit", { file_path: ruleStorePath(sb.env), old_string: "a", new_string: "b" }), pre(sb, "Bash", { command: `echo '{}' > ${ruleStorePath(sb.env)}` })]) {
    const r = await runHook(sb, input);
    const out = JSON.parse(r.stdout);
    assert.equal(out.hookSpecificOutput.permissionDecision, "deny", `${input.tool_name}: ${r.stdout}`);
  }
});

test("removal keeps the history: ecwctl policy remove-rule takes the second factor, marks the rule removed with who and when, it stops matching, and policy rules lists it", { skip: ttyFido2Skip }, async () => {
  const r = remember();
  const s = await r.save({ id: "toolu_rm", tool: "Bash", reason: "y", rule: bash("cargo publish"), scope: "project" });
  await audit.flush();
  const rm = ecwctlTty(sb, ["policy", "remove-rule", s.id]);
  assert.equal(rm.status, 0, rm.stdout);
  assert.match(rm.stdout, new RegExp(`removed the remembered approval ${s.id}; it stays in the record`));
  assert.equal(await r.lookup({ id: "after", rule: bash("cargo publish") }), null);
  const h = await ruleHistory({ env: sb.env, auditFile: auditLogPath(sb.env) });
  const gone = h.find((x) => x.id === s.id);
  assert.equal(gone.state, "removed");
  assert.ok(gone.removed.at && gone.removed.by.factor, JSON.stringify(gone.removed));
  const rec = auditRecords(sb).find((x) => x.type === RULE_TYPES.removed && x.payload.id === s.id);
  assert.equal(rec.recordHash, gone.removedRecord);
  assert.ok(auditRecords(sb).some((x) => x.type === RULE_TYPES.created && x.payload.rule.id === s.id), "the creation stays");
  const list = ecwctlTty(sb, ["policy", "rules"]);
  assert.equal(list.status, 0, list.stdout);
  assert.ok(list.stdout.includes(`${s.id} REMOVED: Bash with exactly these words: "cargo" "publish"`), list.stdout);
  assert.match(list.stdout, /accepted by \S+ \(approval-prompt\) on \d{4}-/);
  assert.match(list.stdout, /removed on \d{4}-\S+ by \S+ \(/);
  assert.equal((await verifyAuditLog(fw, auditLogPath(sb.env))).ok, true);
  // Removing it twice is refused.
  assert.notEqual(ecwctlTty(sb, ["policy", "remove-rule", s.id]).status, 0);
  assert.ok(await matchingRule({ env: sb.env, auditFile: auditLogPath(sb.env), match: bash("npm install"), projectDir: sb.project }), "other rules stay active");
});

test("GPU grant: ecwctl gpu grant saves a project rule {kind: gpu} with the second factor and an audit record; only that project's contained builds get the GPU; revoke keeps it in the record", async () => {
  const { GPU_MATCH, NO_GPU_NOTICE, gpuCommand, gpuGranted } = await import("../src/gpu-grant.mjs");
  assert.equal(validMatch({ kind: "gpu" }), true);
  assert.equal(validMatch({ kind: "gpu", project: "/x" }), false, "nothing else in the match");
  assert.equal(rememberable({ kind: "gpu" }, protectedPaths(sb.env)), false, "a GPU grant answers no prompt");
  assert.match(NO_GPU_NOTICE, /ecwctl gpu grant/);
  const other = fs.mkdtempSync(path.join(sb.dir, "other-"));
  const io = () => {
    const o = { text: "", write: (t) => (o.text += t) };
    return o;
  };
  const log = (r) => audit.append(r);
  assert.equal(gpuGranted(sb.env, sb.project), false);
  // No second factor: nothing is granted.
  await assert.rejects(gpuCommand(["grant"], { out: io(), env: sb.env, cwd: sb.project, audit: log, verify: async () => { throw new Error("no security key answered"); } }), /no security key/);
  assert.equal(gpuGranted(sb.env, sb.project), false);
  const out = io();
  assert.equal(await gpuCommand(["grant"], { out, env: sb.env, cwd: sb.project, audit: log, verify: async () => person }), 0);
  assert.match(out.text, /may use the GPU from the next build on \(grant [0-9a-f]{8}/);
  await audit.flush();
  assert.equal(gpuGranted(sb.env, sb.project), true);
  assert.equal(gpuGranted(sb.env, other), false, "another project has no grant");
  const created = auditRecords(sb).filter((x) => x.type === RULE_TYPES.created).at(-1);
  assert.deepEqual(created.payload.rule.match, GPU_MATCH);
  assert.equal(created.payload.rule.scope, "project");
  // A prompt rule never matches it (it is no shell, write or MCP match).
  assert.equal(await remember().lookup({ id: "t", tool: "Bash", reason: "x", rule: { kind: "gpu" } }), null);
  const list = io();
  assert.equal(await gpuCommand(["list"], { out: list, env: sb.env, cwd: sb.project, audit: log }), 0);
  assert.match(list.text, /active +GPU use by contained builds/);
  const rev = io();
  assert.equal(await gpuCommand(["revoke"], { out: rev, env: sb.env, cwd: sb.project, audit: log, verify: async () => person }), 0);
  await audit.flush();
  assert.equal(gpuGranted(sb.env, sb.project), false);
  const after = io();
  await gpuCommand(["list"], { out: after, env: sb.env, cwd: sb.project, audit: log });
  assert.match(after.text, /removed/);
  await assert.rejects(gpuCommand(["frobnicate"], { out: io(), env: sb.env, cwd: sb.project, audit: log }), /usage: ecwctl gpu/);
  // The launcher's script container asks exactly this grant, and says how to grant it when a build ran without the GPU.
  const launcherSrc = fs.readFileSync(new URL("../src/launcher.mjs", import.meta.url), "utf8");
  assert.match(launcherSrc, /buildGpu: \(dir\) => gpuGranted\(env, dir\),\s*noGpuNotice: NO_GPU_NOTICE,/);
  assert.match(launcherSrc, /e\?\.code === "dependency-code-changed"[\s\S]{0,200}recordDependencyChange\(env,/);
});

test("venv trust: the engine options carry the kit's file store in the script container's state, so a person's approval of a not-yet-trusted environment records its fingerprint there", async () => {
  const { engineOptionsOf } = await import("../src/gate.mjs");
  const { kit } = await import("../src/kit.mjs");
  assert.equal(typeof kit.fileVenvTrustStore, "function");
  assert.equal(typeof kit.venvTrustFile, "function");
  const file = kit.venvTrustFile(path.join(sb.dir, "containment"));
  assert.equal(file, path.join(sb.dir, "containment", "venv-trust.json"));
  const store = kit.fileVenvTrustStore(file);
  const o = engineOptionsOf({ policy: (await loadFramework()).fw.defaultOpenPolicy(), projectDir: sb.project, historyStore: null, hardware: () => ({ allowed: true }), venvTrust: store });
  assert.equal(o.venvTrust, store);
  // The store the engine writes when a person approves (DecisionEngine.preAction's approval path).
  store.trust(path.join(sb.project, ".venv"), "f".repeat(64));
  assert.equal(store.trusted(path.join(sb.project, ".venv")), "f".repeat(64));
  // The hook passes that store over the user's file, kept across sessions (venv-trust-sync.mjs), which
  // the script container's per-session copy is merged into.
  const hookSrc = fs.readFileSync(new URL("../src/hook.mjs", import.meta.url), "utf8");
  assert.match(hookSrc, /venvTrust: typeof kit\.fileVenvTrustStore === "function" \? kit\.fileVenvTrustStore\(kit\.venvTrustFile\(persistentContainmentDir\(ctx\.env\)\)\)/);
});

test("secret walks: the engine options carry the kit's per-user file cache in Enclawed Code's own state, when the kit has one", async () => {
  const { engineOptionsOf } = await import("../src/gate.mjs");
  const cache = { walk: () => ({ dir: () => undefined, setDir: () => {}, flush: () => {} }) };
  const o = engineOptionsOf({ policy: (await loadFramework()).fw.defaultOpenPolicy(), projectDir: sb.project, historyStore: null, hardware: () => ({ allowed: true }), secretScanCache: cache });
  assert.equal(o.secretScanCache, cache);
  const hookSrc = fs.readFileSync(new URL("../src/hook.mjs", import.meta.url), "utf8");
  assert.match(hookSrc, /secretScanCache: typeof kit\.fileSecretScanCache === "function" \? kit\.fileSecretScanCache\(kit\.secretScanCacheDir\(path\.join\(stateDir\(ctx\.env\), "claude-code"\)\)\) : null/);
});
