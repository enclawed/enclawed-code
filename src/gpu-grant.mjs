// GPU use by contained builds, per project: the person's own grant, saved as
// a project-scope remembered rule `{ kind: "gpu" }` (approval-rules.mjs
// saveRule: the second factor, an audit record). The launcher's script
// container asks gpuGranted for each contained build; nothing the agent
// writes (its environment, the project's files) grants it.
//
//   ecwctl gpu grant    let contained builds of this project use the GPU
//   ecwctl gpu revoke   stop it (kept in the record, marked removed)
//   ecwctl gpu list     this project's grant, active or removed

import { verifyUser } from "./auth.mjs";
import { UsageError, isInteractive, parseFlags } from "./cli-util.mjs";
import { acceptedBy, removeRule, ruleHistory, ruleHistorySync, saveRule } from "./approval-rules.mjs";
import { auditLogPath, realpathNearest } from "./paths.mjs";

/** What a contained build that failed on a host with a GPU says when the project has no grant. */
export const NO_GPU_NOTICE = "this build ran without the GPU; grant GPU use for this project with: ecwctl gpu grant (needs your second factor)";

export const GPU_MATCH = Object.freeze({ kind: "gpu" });

const isGpu = (r) => r?.match && typeof r.match === "object" && r.match.kind === "gpu" && Object.keys(r.match).length === 1;

/** Does the project `dir` have an active GPU grant (read now from the rule store and the audit log)? */
export function gpuGranted(env, dir) {
  try {
    const project = realpathNearest(dir);
    return ruleHistorySync({ env, auditFile: auditLogPath(env) }).some((r) => r.state === "active" && isGpu(r) && r.scope === "project" && r.project === project);
  } catch {
    return false;
  }
}

/** `ecwctl gpu grant|revoke|list` (in the project directory `cwd`). */
export async function gpuCommand(args, { out, env = process.env, cwd = process.cwd(), audit, verify = verifyUser }) {
  const [sub, ...rest] = args;
  const project = realpathNearest(cwd);
  const mine = async () => (await ruleHistory({ env, auditFile: auditLogPath(env) })).filter((r) => isGpu(r) && r.scope === "project" && r.project === project);
  if (sub === "list") {
    parseFlags(rest, { maxPositionals: 0 });
    const rules = await mine();
    if (!rules.length) {
      out.write(`no GPU grant for ${project}: contained builds run without the GPU (grant it: ecwctl gpu grant)\n`);
      return 0;
    }
    for (const r of rules) {
      out.write(`${r.id}  ${r.state}  GPU use by contained builds of ${project}  granted ${r.createdAt} by ${r.acceptedBy?.user ?? "?"}${r.removed ? `, removed ${r.removed.at}` : ""}\n`);
    }
    return 0;
  }
  if (sub !== "grant" && sub !== "revoke") {
    throw new UsageError("usage: ecwctl gpu grant | revoke | list   (contained builds of this project may use the GPU; grant and revoke need your second factor)");
  }
  const { flags } = parseFlags(rest, { value: ["--passphrase-fd"], maxPositionals: 0 });
  const active = (await mine()).filter((r) => r.state === "active");
  if (sub === "grant" && active.length) {
    out.write(`contained builds of ${project} may already use the GPU (grant ${active[0].id})\n`);
    return 0;
  }
  if (sub === "revoke" && !active.length) {
    out.write(`no active GPU grant for ${project}\n`);
    return 0;
  }
  // A grant is a policy change: the second factor, as for a remembered approval.
  const factor = await verify({ purpose: "policy-change", env, interactive: isInteractive(), passphraseFd: flags["--passphrase-fd"], audit, allowTicket: false });
  const log = { append: (r) => audit(r) };
  if (sub === "grant") {
    const rule = await saveRule({ env, audit: log, match: { ...GPU_MATCH }, scope: "project", projectDir: project, by: acceptedBy(factor), decision: { reason: "ecwctl gpu grant: contained builds of this project may use the GPU" }, toolUseId: null });
    out.write(`contained builds of ${project} may use the GPU from the next build on (grant ${rule.id}; stop it: ecwctl gpu revoke)\n`);
    return 0;
  }
  for (const r of active) {
    await removeRule({ env, audit: log, id: r.id, by: acceptedBy(factor) });
  }
  out.write(`contained builds of ${project} no longer use the GPU (the grant stays in the record: ecwctl gpu list)\n`);
  return 0;
}
