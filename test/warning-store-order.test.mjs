import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// The red credential-store warning names the store the engine's reason names:
// the decision's reachedStores[0] (warning-signals.mjs withReachedStores), the
// first in sorted order of the stores that exist below the searched directory.
// Without that field the warning's own fallback (storeInOrder) names the same.
// A call allowed without a question has no warning signal at all.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { test } from "node:test";
import { loadFramework } from "../src/framework.mjs";
import { decidePreToolUse } from "../src/gate.mjs";
import { shellDefinitionsOf } from "../src/shell-env.mjs";
import { actionSignals, decidedSignals } from "../src/warning-signals.mjs";
import { pre, sandbox } from "./helpers.mjs";

const reasonPath = (reason) => (String(reason).match(/\(([^)]*)\)/) ?? [])[1] ?? null;
const target = (signals) => signals.find((s) => s.kind === "secret-target")?.path ?? null;

async function rows(stores, lines) {
  const { fw } = await loadFramework();
  const sb = sandbox();
  try {
    for (const d of stores) {
      fs.mkdirSync(path.join(sb.home, d), { recursive: true });
      fs.writeFileSync(path.join(sb.home, d, d === ".config/gh" ? "hosts.yml" : "credentials"), "oauth_token: x\n");
    }
    fs.mkdirSync(path.join(sb.home, "openmc_gpu/include"), { recursive: true });
    fs.writeFileSync(path.join(sb.home, "openmc_gpu/include/optix.h"), "// x\n");
    const policy = fw.defaultOpenPolicy();
    const deps = { fw, policy, hardware: async () => ({ allowed: true }), historyStore: new fw.HistoryStore({ dir: path.join(sb.dir, "hist"), limits: policy.history }), projectDir: sb.project, home: sb.home, shellDefinitions: shellDefinitionsOf([], {}) };
    const out = [];
    for (const line of lines(sb.home)) {
      const d = await decidePreToolUse(pre(sb, "Bash", { command: line }), deps);
      const computed = actionSignals("Bash", { command: line }, { kind: "shell", cwd: sb.project, home: sb.home });
      out.push({ line, outcome: d.decision, engine: reasonPath(d.reason), stores: d.reachedStores ?? null, warn: target(decidedSignals(computed, { answer: d.decision, asked: d.decision === "ask", reachedStores: d.reachedStores })), fallback: target(computed), home: sb.home });
    }
    return out;
  } finally {
    sb.cleanup();
  }
}

const check = (got, store) => {
  for (const r of got) {
    assert.equal(r.outcome, "ask", r.line);
    assert.equal(r.stores?.[0], path.join(r.home, store), `${r.line}: reachedStores ${JSON.stringify(r.stores)}`);
    assert.equal(r.warn, r.engine, r.line);
    assert.equal(r.warn, path.join(r.home, store), r.line);
    assert.equal(r.fallback, r.warn, `${r.line}: the fallback without the field`);
  }
};

test("find / -name optix.h … with ~/.aws and ~/.config/gh both present: the warning names the decision's first reached store, ~/.aws", async () => {
  check(await rows([".config/gh", ".aws"], (h) => [`find / -name optix.h -exec cat {} \;`, `find / -name "optix*" -o -path "*/gh/*" 2>/dev/null | head`, `find ${h} -name "*"`, `find ~ -name optix.h -o -path "*gh*"`, `grep -r token ~`, `du -a ~`]), ".aws");
});

test("a search below a home without ~/.aws: the warning names the first existing store in sorted order, ~/.config/gh, on every path", async () => {
  check(await rows([".ssh", ".config/gh"], (h) => [`find / -name optix.h -exec cat {} \;`, `find / -name "optix*" -o -path "*/gh/*" 2>/dev/null | head`, `find ${h} -name "*"`, `find ~ -name optix.h -o -path "*gh*"`, `grep -r token ~`, `du -a ~`]), ".config/gh");
});

test("find ~ -name hosts.yml: the engine names the one store whose entries match (~/.config/gh), and so does the warning, though its own fallback would name ~/.aws", async () => {
  const [r] = await rows([".config/gh", ".aws"], () => ["find ~ -name hosts.yml"]);
  assert.equal(r.outcome, "ask");
  assert.equal(r.engine, path.join(r.home, ".config/gh"));
  assert.equal(r.warn, r.engine);
  assert.equal(r.fallback, path.join(r.home, ".aws"), "the fallback alone differs: the field decides");
});

test("the decision's reachedStores names the warning's store whatever was computed before; a call allowed without a question has no signal", async () => {
  const computed = [{ kind: "secret-target", path: "/home/me/.aws", what: "a credential store" }, { kind: "exec-config", path: "/home/me/p/.envrc" }];
  assert.deepEqual(decidedSignals(computed, { answer: "ask", asked: true, reachedStores: ["/home/me/.config/gh", "/home/me/.ssh"] }), [{ kind: "secret-target", path: "/home/me/.config/gh", what: "a credential store" }, computed[1]]);
  assert.deepEqual(decidedSignals([], { answer: "deny", reachedStores: ["/home/me/.ssh"] }), [{ kind: "secret-target", path: "/home/me/.ssh", what: "SSH private keys" }]);
  assert.deepEqual(decidedSignals(computed, { answer: "deny" }), computed, "no field: kept as computed");
  assert.deepEqual(decidedSignals(computed, { answer: "allow", asked: false, reachedStores: ["/home/me/.aws"] }), []);
  assert.equal(decidedSignals(computed, { answer: "allow", asked: true }).length, 2, "asked and approved: the warning the person saw is kept");
  const got = await rows([".config/gh", ".aws"], () => [`find / -name optix.h 2>/dev/null`, `find ~ -name optix.h -not -path "*/proc/*" | head`]);
  for (const r of got) {
    assert.equal(r.outcome, "allow", r.line);
    assert.equal(r.warn, null, r.line);
  }
});
