// When Enclawed offers to let go of kept history (enclawed 2.0.9 prune notices).
//
// History is never pruned by a call. After a call ran (the hook's PostToolUse report to the
// launcher), the engine decides whether there is something to offer (kit.pruneNoticeAfterCall:
// the push of that call put files on the remote exactly as they are, or the history filesystem is
// low on space and files are as git's HEAD holds them). The launcher then puts the engine's question
// to the person at Enclawed Code's own prompt (the typed approval text; never remembered); only on
// the person's confirmation it derives the notice again, now, and lets go of the kept versions of
// the files both notices name (kit.applyPruneNotice), recorded up to the time of the question.
// A declined or ignored offer is not made again in this session for the same reason (the same
// pushed commit, or low storage at all). Every offer, answer and pruning is on the audit log.

const SHELL_TOOLS = new Set(["Bash"]);
const MAX_RECORDED_PATHS = 500;

/**
 * The launcher's post-call hook (control.mjs onRan). `ask(q)`: the session's prompt
 * (approval.mjs createApprover ask); `store()`: the history store; `kit`: the adapter kit.
 */
export function pruneOffers({ kit, store, ask, audit, nonce, projectDir, home, cwd }) {
  if (typeof kit?.pruneNoticeAfterCall !== "function" || typeof kit?.applyPruneNotice !== "function") {
    return null;
  }
  let queue = Promise.resolve();
  const offered = new Set();
  const record = (type, payload) => audit.append({ type, actor: "enclawed-code", level: null, payload: { nonce, ...payload } }).catch(() => {});
  const eventOf = (id, tool, call, at) => {
    const command = call?.input && typeof call.input.command === "string" ? call.input.command : null;
    return SHELL_TOOLS.has(tool) && command !== null
      ? { type: "pre-action", callId: id, tool, kind: "shell", cwd: at, command: { text: command, dialect: "posix" }, params: call.input }
      : { type: "pre-action", callId: id, tool: String(tool ?? ""), kind: "unknown", cwd: at, params: {} };
  };
  const keyOf = (n) => (n.reason === "pushed" ? `pushed:${n.pushed?.remote}:${n.pushed?.branch}:${n.pushed?.commit}` : "storage-low");
  const one = async ({ id, tool, call, cwd: reported }) => {
    const at = typeof reported === "string" && reported.startsWith("/") ? reported : cwd;
    const event = eventOf(id, tool, call, at);
    const s = store();
    const derive = () => kit.pruneNoticeAfterCall(event, { store: s, projectDir, home, ran: true });
    const notice = await derive();
    if (!notice || !Array.isArray(notice.paths) || notice.paths.length === 0 || offered.has(keyOf(notice))) {
      return;
    }
    offered.add(keyOf(notice));
    const facts = { toolUseId: id, reason: notice.reason, count: notice.paths.length, bytes: notice.bytes, upTo: notice.upTo, ...(notice.pushed ? { pushed: notice.pushed } : {}) };
    await record("claude-code.history.prune-offered", facts);
    const r = await ask({
      id: `history-prune:${id}`,
      tool: "Enclawed history",
      reason: `Enclawed: ${notice.question}`,
      effect: { summary: `deletes the earlier versions Enclawed kept of ${notice.paths.length} file(s)`, irreversible: true },
    }).catch((err) => ({ approved: false, reason: String(err?.message ?? err) }));
    if (!r?.approved) {
      await record("claude-code.history.prune-declined", { ...facts, why: typeof r?.reason === "string" ? r.reason.slice(0, 300) : null });
      return;
    }
    // Confirmed: derived again now; only files both notices name, versions up to the question's time.
    const fresh = await derive();
    const still = new Set(fresh?.reason === notice.reason ? fresh.paths : []);
    const paths = notice.paths.filter((p) => still.has(p));
    if (paths.length === 0) {
      await record("claude-code.history.prune-declined", { ...facts, why: "nothing to let go of any more (the files changed since the question)" });
      return;
    }
    const result = await kit.applyPruneNotice(s, { ...notice, paths });
    await record("claude-code.history.pruned", { projectDir, reason: notice.reason, paths: paths.slice(0, MAX_RECORDED_PATHS), count: paths.length, upTo: notice.upTo, confirmedBy: "the person at Enclawed Code's prompt", result });
  };
  return (report) => {
    queue = queue.then(() => one(report)).catch(() => {});
    return queue;
  };
}
