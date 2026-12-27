import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// enclawed 2.0.9 prune notices (src/prune-offer.mjs): after a call ran, the engine's notice is put
// to the person at Enclawed Code's prompt; only on their confirmation are the kept versions let go
// (derived again first). A decline deletes nothing and is not asked again for the same push.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { after, before, test } from "node:test";
import { loadFramework } from "../src/framework.mjs";
import { kit } from "../src/kit.mjs";
import { pruneOffers } from "../src/prune-offer.mjs";
import { sandbox } from "./helpers.mjs";

let sb;
let fw;
before(async () => {
  sb = sandbox();
  ({ fw } = await loadFramework());
});
after(() => sb?.cleanup());

const git = (cwd, ...a) => spawnSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "init.defaultBranch=main", ...a], { cwd, encoding: "utf8", env: { ...process.env, GIT_CONFIG_NOSYSTEM: "1", HOME: sb.home } });

async function pushedProject() {
  const base = fs.mkdtempSync(path.join(sb.dir, "p-"));
  const remote = path.join(base, "remote.git");
  const dir = path.join(base, "work");
  git(base, "init", "-q", "--bare", remote);
  fs.mkdirSync(dir);
  git(dir, "init", "-q");
  fs.writeFileSync(path.join(dir, "a.txt"), "first\n");
  git(dir, "add", "-A");
  git(dir, "commit", "-qm", "1");
  git(dir, "remote", "add", "origin", remote);
  const store = new fw.HistoryStore({ dir: path.join(base, "history"), limits: { maxAgeDays: 30, maxTotalBytes: 1 << 30 } });
  // The agent's edit kept the prior version; then it committed and pushed.
  const abs = path.join(fs.realpathSync(dir), "a.txt");
  const prior = fs.readFileSync(abs);
  const put = await store.put(prior);
  await store.record({ path: abs, realPath: abs, op: "edit", hash: put.hash, size: prior.length, tool: "Edit", toolCallId: "e1", agentId: null });
  const old = new Date(Date.now() - 10 * 60 * 1000);
  fs.utimesSync(store.objectPath(put.hash), old, old);
  fs.writeFileSync(abs, "second\n");
  git(dir, "commit", "-qam", "2");
  const p = git(dir, "push", "-q", "origin", "main");
  assert.equal(p.status, 0, p.stderr);
  return { dir: fs.realpathSync(dir), store };
}

const recs = [];
const audit = { append: async (r) => recs.push(r) };
const call = { name: "Bash", input: { command: "git push origin main" } };

test("a push's notice is asked at the prompt; declined, nothing goes and it is not asked again; confirmed, the kept versions go", { skip: typeof kit.pruneNoticeAfterCall !== "function" && "the framework predates prune notices (enclawed 2.0.9)" }, async () => {
  for (const answer of [false, true]) {
    const { dir, store } = await pushedProject();
    const asked = [];
    const offer = pruneOffers({ kit, store: () => store, ask: async (q) => (asked.push(q), { approved: answer, reason: answer ? "approved" : "denied by the person" }), audit, nonce: "n", projectDir: dir, home: sb.home, cwd: dir });
    await offer({ id: "t1", tool: "Bash", call, cwd: dir });
    assert.equal(asked.length, 1);
    assert.match(asked[0].reason, /^Enclawed: The push put 1 file\(s\) on origin\/main/);
    assert.equal(asked[0].effect.irreversible, true);
    assert.equal(asked[0].rule, undefined, "never offered as a remembered rule");
    assert.equal((await store.list()).length, answer ? 0 : 1, answer ? "confirmed: let go" : "declined: kept");
    // The same push is not offered again in this session.
    await offer({ id: "t2", tool: "Bash", call, cwd: dir });
    assert.equal(asked.length, 1);
    assert.ok(recs.some((r) => r.type === (answer ? "claude-code.history.pruned" : "claude-code.history.prune-declined")));
  }
  // A call that pushed nothing offers nothing (no low storage here).
  const { dir, store } = await pushedProject();
  const asked = [];
  const offer = pruneOffers({ kit, store: () => store, ask: async (q) => (asked.push(q), { approved: true }), audit, nonce: "n", projectDir: dir, home: sb.home, cwd: dir });
  await offer({ id: "t3", tool: "Bash", call: { name: "Bash", input: { command: "git status" } }, cwd: dir });
  assert.equal(asked.length, 0);
  assert.equal((await store.list()).length, 1);
});

test("confirmed, the notice is derived again: a file changed since the question is not let go", { skip: typeof kit.pruneNoticeAfterCall !== "function" && "the framework predates prune notices (enclawed 2.0.9)" }, async () => {
  const { dir, store } = await pushedProject();
  const offer = pruneOffers({
    kit,
    store: () => store,
    ask: async () => {
      fs.writeFileSync(path.join(dir, "a.txt"), "third, not pushed\n");
      return { approved: true };
    },
    audit,
    nonce: "n",
    projectDir: dir,
    home: sb.home,
    cwd: dir,
  });
  await offer({ id: "t4", tool: "Bash", call, cwd: dir });
  assert.equal((await store.list()).length, 1, "kept: the file is no longer as pushed");
});
