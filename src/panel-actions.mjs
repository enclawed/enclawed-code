// What the control panel (panel.mjs) shows and does: each action is
// ecwctl's own, run in this process with its output captured, or a read of
// the same state ecwctl doctor reads. Nothing here decides a tool call.

import path from "node:path";
import { VERSION } from "./version.mjs";
import { claudeVersion, locateClaude } from "./claude.mjs";
import { checkedGate, installedReviewedClaude } from "./claude-terms.mjs";
import { readAuthState } from "./auth.mjs";
import { managedHooksStatus, readManagedSettings } from "./managed.mjs";
import { WRAP_BIN } from "./gui-cli.mjs";
import { setWrapper, vscodeSettingsFiles, wrapperIn } from "./vscode-settings.mjs";

/** Run one ecwctl command in this process; its exit code and what it wrote. */
export async function runCtl(argv) {
  const { runCtlCommand } = await import("./admin.mjs");
  let out = "";
  let err = "";
  const code = await runCtlCommand(argv, { write: (s) => ((out += s), true) }, { write: (s) => ((err += s), true) });
  return { code, out, err };
}

const text = (r) => `${r.out}${r.err}`.replace(/^ecwctl: /gm, "").trim();

export function panelActions({ env = process.env, ctl = runCtl, verify = null, settingsFiles = null } = {}) {
  const files = () => settingsFiles?.() ?? vscodeSettingsFiles({ env });
  return {
    async status() {
      const claudePath = locateClaude(env);
      let claude = { found: false };
      if (claudePath) {
        const version = claudeVersion(claudePath, env, { cached: false });
        // A reviewed version, or a newer one that passed (or now passes) the compatibility check.
        const reviewed = checkedGate(version, claudePath, env).ok;
        const fallback = reviewed ? null : installedReviewedClaude(claudePath, { readVersion: (p) => claudeVersion(p, env, { cached: false }) });
        claude = { found: true, path: claudePath, version, reviewed, startsInstead: fallback ? fallback.version : null };
      }
      const auth = readAuthState(env);
      const vscode = files().map((f) => {
        const wrapper = wrapperIn(f.file);
        return { file: f.file, kind: f.kind, connected: wrapper === WRAP_BIN, other: wrapper !== null && wrapper !== WRAP_BIN ? wrapper : null };
      });
      const managed = readManagedSettings();
      const launcher = managed.some(({ doc }) => [doc?.processWrapper, doc?.env?.CLAUDE_CODE_PROCESS_WRAPPER].some((v) => typeof v === "string" && v.includes("ecwcode-wrap")));
      return {
        enclawedCode: { version: VERSION, wrap: WRAP_BIN },
        platform: process.platform,
        claude,
        twoFactor: auth ? { enrolled: true, passkeys: auth.passkeys, securityKeys: auth.securityKeys } : { enrolled: false },
        vscode,
        desktop: { managedHooks: managedHooksStatus().installed, launcher },
      };
    },

    async history() {
      const r = await ctl(["history", "list", "--json", "--limit", "200"]);
      if (r.code !== 0) {
        return { ok: false, text: text(r) };
      }
      const entries = JSON.parse(r.out).map((e) => ({ id: e.id, ts: e.ts, op: e.op, path: e.realPath ?? e.path ?? null, tool: e.tool ?? null, isNew: !e.hash }));
      return { ok: true, entries: entries.reverse() };
    },

    async audit() {
      const r = await ctl(["audit", "verify", "--json"]);
      let result = null;
      try {
        result = JSON.parse(r.out);
      } catch {
        /* the text says why */
      }
      return { ok: r.code === 0, result, text: result ? null : text(r) };
    },

    async enroll() {
      const r = await ctl(["auth", "enroll"]);
      return { ok: r.code === 0, text: text(r) };
    },

    async restore(id) {
      if (!/^[A-Za-z0-9_-]{1,64}$/.test(id)) {
        return { ok: false, text: "not a history entry id" };
      }
      const r = await ctl(["history", "restore", id]);
      return { ok: r.code === 0, text: text(r) };
    },

    /** Point every VS Code settings file on this machine at Enclawed Code, or (with your passkey) away from it. */
    async vscode(connect) {
      const targets = files();
      if (targets.length === 0) {
        return { ok: false, text: "VS Code is not installed for this account on this machine (no settings folder found)" };
      }
      if (!connect) {
        const ok = await (verify ?? verifyDisconnect)(env);
        if (!ok.ok) {
          return { ok: false, text: ok.text };
        }
      }
      const lines = [];
      let ok = true;
      for (const t of targets) {
        if (!connect && wrapperIn(t.file) !== WRAP_BIN) {
          continue; // only Enclawed Code's own setting is removed
        }
        const r = setWrapper(t.file, connect ? WRAP_BIN : null);
        ok &&= r.ok;
        lines.push(r.ok ? `${r.changed ? (connect ? "connected" : "disconnected") : "already set"}: ${t.file}${r.backup ? ` (copy before the change: ${path.basename(r.backup)})` : ""}` : r.reason);
      }
      if (connect && ok) {
        lines.push("Reload VS Code's window (or restart VS Code) for new Claude Code panels to start through Enclawed Code.");
      }
      return { ok, text: lines.join("\n") };
    },
  };
}

/** Disconnecting turns Enclawed Code off for VS Code: your passkey first, as for any change that weakens protection. */
async function verifyDisconnect(env) {
  const { verifyUser, AuthError } = await import("./auth.mjs");
  const { loadFramework } = await import("./framework.mjs");
  const { audit: openAudit } = await import("./admin.mjs");
  const { panelAsk } = await import("./cli-util.mjs");
  const { fw } = await loadFramework();
  const log = openAudit(fw, env);
  try {
    await verifyUser({ purpose: "gui-disconnect", env, interactive: true, ...(panelAsk() ? { readCode: panelAsk() } : {}), audit: (r) => log.append(r), allowTicket: false });
    await log.append({ type: "claude-code.gui.vscode-disconnect", actor: "enclawed-code", level: null, payload: {} });
    return { ok: true };
  } catch (err) {
    return { ok: false, text: err instanceof AuthError ? err.message : String(err?.message ?? err) };
  } finally {
    await log.close();
  }
}
