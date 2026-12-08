// Checked shell calls that leave processes running after their PostToolUse
// (Bash with run_in_background, `cmd &`, a daemonizing build): their writes are
// the agent's, so their checked action (file-integrity.mjs, the kit's audited
// action) stays open until those processes are gone, and only then ends: what
// they changed inside the action's write scope becomes the recorded state.
//
// Which processes: the ones that appeared below claude's process tree while
// the call ran (between its PreToolUse and its PostToolUse), not Enclawed
// Code's own hook and MCP proxy processes. They are followed, with their
// descendants, by pid and start time (a reused pid is not theirs). A process
// outside the session tree is never followed, so its writes stay changes
// outside the agent. Orphans of the session reparent to claude's subreaper
// (containment.mjs), so they stay in the tree.

import { procTable } from "./containment.mjs";
import { processArgv } from "./peer.mjs";

// How often held actions are looked at (an internal constant).
export const BACKGROUND_POLL_MS = 1000;

function descendants(root, table) {
  const kids = new Map();
  for (const p of table) {
    if (!kids.has(p.ppid)) {
      kids.set(p.ppid, []);
    }
    kids.get(p.ppid).push(p);
  }
  const out = [];
  const stack = [...(kids.get(root) ?? [])];
  while (stack.length) {
    const p = stack.pop();
    out.push(p);
    stack.push(...(kids.get(p.pid) ?? []));
  }
  return out;
}

const key = (p) => `${p.pid}:${p.start}`;

/**
 * @param {{ root: () => number|null, endAction: (id: string, why: object) => void, own?: (pid: number) => boolean, table?: () => object[], pollMs?: number }} o
 *   root: claude's pid (or its wrapper's); endAction: end the checked action `id` (the ledger's endAuditedAction);
 *   own: Enclawed Code's own processes (hooks, MCP proxies), never followed.
 */
export function backgroundActions({ root, endAction, own = ownProcess, table = procTable, pollMs = BACKGROUND_POLL_MS }) {
  const before = new Map(); // call id -> keys of the session's processes at PreToolUse
  const held = new Map(); // call id -> keys followed
  let timer = null;
  const live = () => {
    const r = root();
    return r ? descendants(r, table()).filter((p) => p.state !== "Z" && p.state !== "X") : [];
  };
  const check = () => {
    if (held.size === 0) {
      return;
    }
    const now = live();
    const alive = new Set(now.map(key));
    for (const [id, keys] of [...held]) {
      // A followed process, or anything below one, still running holds the action.
      const t = table();
      const below = new Set();
      for (const k of keys) {
        const pid = Number(k.split(":")[0]);
        for (const d of descendants(pid, t)) {
          below.add(key(d));
        }
      }
      const running = [...keys].some((k) => alive.has(k)) || [...below].some((k) => alive.has(k));
      if (!running) {
        held.delete(id);
        endAction(id, { reason: "exited" });
      }
    }
    if (held.size === 0 && timer) {
      clearInterval(timer);
      timer = null;
    }
  };
  return {
    /** PreToolUse of a shell call: what of the session runs already. */
    pre(id) {
      before.set(id, new Set(live().map(key)));
    },
    /**
     * PostToolUse of that call: processes that appeared while it ran and still run. Returns
     * whether the action is held open (then the caller must not end it).
     */
    post(id) {
      const was = before.get(id);
      before.delete(id);
      if (!was) {
        return false;
      }
      const fresh = live().filter((p) => !was.has(key(p)) && !own(p.pid));
      if (fresh.length === 0) {
        return false;
      }
      held.set(id, new Set(fresh.map(key)));
      if (!timer) {
        timer = setInterval(check, pollMs);
        timer.unref?.();
      }
      return true;
    },
    held: () => [...held.keys()],
    check,
    /** Session end: every held action ends now (the session's processes are stopped). */
    endAll() {
      for (const id of [...held.keys()]) {
        held.delete(id);
        endAction(id, { reason: "session-end" });
      }
      if (timer) {
        clearInterval(timer);
        timer = null;
      }
    },
  };
}

/** Enclawed Code's own processes in claude's tree: the hook and the MCP proxy. */
export function ownProcess(pid) {
  const argv = processArgv(pid) ?? [];
  // Also a shell Claude Code runs the hook command through (the path is inside its -c argument).
  return argv.some((a) => /(^|[/\s'"])(ecwcode-hook|ecwcode-mcp-proxy)(\.mjs)?(['"\s]|$)/.test(a));
}
