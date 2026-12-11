// `ecwctl auth enroll|set|status|test|unlock|lock|remove` and
// `ecwctl recover-root` / `recover-anchor`.
//
// The second factor is the framework's gate (see auth.mjs): a FIDO2 security
// key or this computer's device-bound passkey. Enclawed Code keeps the prompts
// and messages, the framework does every check (the passkey page is the
// framework's own loopback ceremony).

import { ecwctlWording } from "./program.mjs";
import fs from "node:fs";
import path from "node:path";
import { AuthError, ENROLL_STEPS, METHODS, RETIRED_METHODS, frameworkAuthContext, inSshSession, legacyMethod, readAuthState, toAuthError, verifyUser } from "./auth.mjs";
import { UsageError, argFile, ask, isInteractive, parseFlags, positiveInt } from "./cli-util.mjs";
import { loadFramework } from "./framework.mjs";
import { LAUNCH_KINDS, currentEffectivePolicy, launchJob, measureLaunch } from "./commitments.mjs";
import { deviceAuthRoot, deviceOnlyUnlock, deviceTotpSeam, revokeGrant, withAttachedDevice } from "./device-activation.mjs";
import { keyFileSigners, offlineSigners, operatorAuthorization } from "./operator-keys.mjs";
import { hardwareLatchPaths } from "./paths.mjs";
import { userNamespaceDeviceRisk } from "./userns.mjs";

export const AUTH_HELP = `usage:
  ecwctl auth enroll [--label NAME]                     register a passkey (Windows Hello, Touch ID or iCloud Keychain, Google
                                                         Password Manager, a phone; synced ones too) through a page in your browser (--passkey: the same)
  ecwctl auth enroll --security-key [--label NAME] [--alg es256|eddsa]
                                                         register a FIDO2 security key instead (PIN or on-key biometric; needs libfido2's tools)
  ecwctl auth enroll --tpm [--label NAME]               register a key in this computer's TPM, used with a PIN, in the terminal alone
                                                         (Linux with a TPM; stronger than --totp)
  ecwctl auth enroll --totp [--label NAME]              register an authenticator app's code, in the terminal alone: a QR code to scan,
                                                         then one code (for SSH; the default there; weaker: its secret is kept on this computer)
  ecwctl auth status [--json]
  ecwctl auth test                            one full check (touch + PIN, or the passkey's verification), audited
  ecwctl auth unlock [--minutes N] [--uses N] [--job NAME [--project DIR] [--kind headless:print|headless]]
                                                         a ticket, signed by your key or passkey, for headless launches (default 10 minutes, 1 use).
                                                         With an Enclaweder, more than 1 use or 10 minutes delegates ONE job: launches of
                                                         this Enclawed Code, under this policy, in this project, of this kind (--job names it)
  ecwctl auth lock                            revoke the unlock ticket now
  ecwctl auth remove ID                       unenroll a key, passkey or authenticator app (the last one cannot be removed)
Two-factor authentication is mandatory; the accepted factors are a passkey (device-bound or synced, with user verification), a FIDO2 security key (methods: ${METHODS.join(", ")}), and, for SSH, an authenticator app's code (--totp, the weakest).
`;

/** The two explicit enrollment commands, for messages. */
export const ENROLL_CHOICES = "ecwctl auth enroll (a passkey: Windows Hello, Touch ID or iCloud Keychain, Google Password Manager, a phone), or ecwctl auth enroll --security-key (a FIDO2 security key with a PIN); through SSH, ecwctl auth enroll --tpm (a key in this computer's TPM with a PIN) or --totp (an authenticator app's code)";

/**
 * @param {string[]} args after "auth"
 * @param {{ out, err, env, audit, options, fw? }} ctx
 */
export async function authCommand(args, { out, err, env, audit, options, fw: fwIn, readLine = null, interactive: interactiveIn, passkey }) {
  const sub = args[0];
  const rest = args.slice(1);
  const fw = async () => fwIn ?? (await loadFramework()).fw;
  // `interactive` and `passkey` replace the terminal check and the browser
  // ceremony for the test doubles only; the framework decides either way.
  const interactive = () => interactiveIn ?? isInteractive();
  // A typed code (an authenticator app's) is read from `readLine` when the caller gives one.
  const context = () => ({ ...frameworkAuthContext({ env, audit, interactive: interactive(), passkey }), ...(readLine ? { readCode: readLine } : {}) });
  // Verifying (not enrolling): the enrolled passkey first.
  const verifyContext = () => frameworkAuthContext({ env, audit, interactive: interactive(), passkey, preferPasskey: true });
  try {
    switch (sub) {
      case "status": {
        const { flags } = parseFlags(rest, { bool: ["--json"], maxPositionals: 0 });
        const s = await (await fw()).secondFactorStatus(context());
        const legacy = legacyMethod(env);
        if (flags["--json"]) {
          out.write(`${JSON.stringify({ ...s, configured: s.credentials.length + (s.totp ?? []).filter((t) => t.counted).length + (s.tpm ?? []).filter((t) => t.counted).length > 0, legacyMethod: legacy }, null, 2)}\n`);
          return 0;
        }
        const passkeys = s.credentials.filter((c) => c.kind === "passkey").length;
        const apps = s.totp ?? [];
        for (const t of s.tpm ?? []) {
          out.write(`  ${t.id}  ${t.label}  TPM key with a PIN${t.counted ? "" : "  not counted here"}\n`);
        }
        out.write(`activation auth (two-factor, mandatory): ${s.credentials.length - passkeys} security key(s) and ${passkeys} passkey(s)${apps.length ? `, ${apps.length} authenticator app(s)` : ""} enrolled\n`);
        for (const t of apps) {
          out.write(`  ${t.id}  ${t.label}  authenticator app (TOTP)${t.counted ? "" : "  not counted here"}\n`);
        }
        for (const c of s.credentials) {
          const counter = c.counterPolicy === "tpm-non-exportable" ? `counter ${c.signCount} (TPM key, non-exportable)` : `counter ${c.signCount}`;
          const what = c.kind !== "passkey" ? "security key" : c.attestation.fmt === "none" ? "passkey (synced)" : `passkey (${c.attestation.fmt})`;
          out.write(`  ${c.id}  ${c.label}  ${what}  ${counter}  ${c.attestation.certSubject}\n`);
        }
        out.write(`  unlock ticket: ${s.ticket ? `${s.ticket.valid ? "valid" : "not valid here"} until ${new Date(s.ticket.expiresAt).toLocaleTimeString()}, ${s.ticket.usesLeft} use(s) left` : "none"}\n`);
        if (s.failures) {
          out.write(`  consecutive failures: ${s.failures}${s.lockedUntil ? `, locked until ${new Date(s.lockedUntil).toLocaleTimeString()}` : ""}\n`);
        }
        if (legacy && s.credentials.length === 0) {
          out.write(`  note: this install was set up with "${legacy}", which no longer satisfies two-factor authentication\n`);
        }
        for (const w of s.warnings) {
          out.write(`  warning: ${ecwctlWording(w)}\n`);
        }
        return 0;
      }
      case "test": {
        parseFlags(rest, { maxPositionals: 0 });
        await verifyUser({ purpose: "test", env, interactive: interactive(), audit, allowTicket: false, passkey });
        out.write("verified\n");
        return 0;
      }
      case "unlock": {
        const { flags } = parseFlags(rest, { value: ["--minutes", "--uses", "--passphrase-fd", "--job", "--project", "--kind"], maxPositionals: 0 });
        if (flags["--passphrase-fd"] !== undefined) {
          throw new AuthError("passphrase-retired", "--passphrase-fd is no longer accepted; unlock with your security key or passkey at a terminal");
        }
        if (!interactive()) {
          throw new AuthError("headless", "unlock needs a person at the terminal with the security key or passkey");
        }
        const minutes = flags["--minutes"] !== undefined ? positiveInt(flags["--minutes"], "--minutes") : options?.auth?.unlockMinutes;
        const uses = flags["--uses"] !== undefined ? positiveInt(flags["--uses"], "--uses") : undefined;
        const f = await fw();
        const jobName = flags["--job"];
        if (jobName !== undefined && !/^[A-Za-z0-9._-]{1,64}$/.test(jobName)) {
          throw new UsageError("--job is a name of letters, digits, . _ - (at most 64)");
        }
        const kind = flags["--kind"] ?? "headless:print";
        if (!LAUNCH_KINDS.includes(kind)) {
          throw new UsageError(`--kind is one of ${LAUNCH_KINDS.join(", ")}`);
        }
        // The job: this Enclawed Code's measured code, the effective policy, the
        // project and the launch kind, under the name the person chose.
        const job = jobName === undefined ? null : launchJob({ name: jobName, measurementDigest: measureLaunch().digest, policyDigest: currentEffectivePolicy(f, env).digest, projectDir: flags["--project"] ?? process.cwd(), kind });
        // One factor: with an Enclaweder attached, only the code it verifies (its counted grant);
        // without one, only your passkey or security key (it signs the ticket).
        const dev = await withAttachedDevice(f, async (seam) => {
          const d = await deviceOnlyUnlock({ seam, readCode: readLine ?? ((q) => ask(q)), minutes: minutes ?? 10, uses: uses ?? 1, env, job, audit });
          out.write(`device unlock: ${d.grant.uses} headless launch(es) for ${d.grant.minutes} min from the code's time, this boot only, counted and signed by the Enclaweder\n`);
          return true;
        });
        if (dev) {
          return 0;
        }
        const t = await f.unlockForHeadlessStart(verifyContext(), { minutes, uses });
        out.write(`unlocked: ${t.usesLeft} headless launch(es) until ${new Date(t.expiresAt).toLocaleTimeString()}, this boot only (ticket signed by your passkey or security key)\n`);
        return 0;
      }
      case "lock": {
        parseFlags(rest, { maxPositionals: 0 });
        revokeGrant(env);
        fs.rmSync(path.join(deviceAuthRoot(env), "auth", "unlock-ticket.json"), { force: true });
        const had = await (await fw()).revokeUnlockTicket(context());
        out.write(had ? "unlock ticket revoked\n" : "no unlock ticket to revoke\n");
        return 0;
      }
      case "remove": {
        const { positionals } = parseFlags(rest, { maxPositionals: 1 });
        if (!positionals[0]) {
          throw new UsageError("auth remove needs the key's or passkey's id (see: ecwctl auth status)");
        }
        const r = await (await fw()).removeSecurityKey(context(), { id: positionals[0] });
        out.write(`removed ${positionals[0]}; ${r.remaining} second factor(s) remain enrolled\n`);
        return 0;
      }
      case "set":
      case "enroll": {
        const { flags } = parseFlags(rest, { value: ["--label", "--alg", "--method", "--passphrase-fd"], bool: ["--passkey", "--security-key", "--fido2", "--totp", "--tpm"], maxPositionals: 0 });
        const asKey = flags["--security-key"] === true || flags["--fido2"] === true;
        // A key in this computer's TPM, used with a PIN, in the terminal alone (Linux).
        if (flags["--tpm"] === true || flags["--method"] === "tpm") {
          if (asKey || flags["--passkey"] === true || flags["--totp"] === true || flags["--alg"] !== undefined) {
            throw new UsageError("--tpm enrolls a TPM key; it takes neither --passkey, --security-key, --totp nor --alg");
          }
          if (!interactive()) {
            throw new AuthError("headless", `enrolling a TPM key needs a person at the terminal: ${ENROLL_CHOICES}`);
          }
          if (readAuthState(env)) {
            out.write("First confirm with a second factor that is already enrolled.\n");
          }
          const r = await (await fw()).enrollTpm(context(), { label: flags["--label"] ?? "tpm" });
          out.write(`enrolled TPM key ${r.factor.label} (id ${r.factor.id}): kept in this computer's TPM, used with your PIN.\n`);
          if (r.total === 1) {
            out.write("Only one second factor is enrolled. Enroll a backup: an authenticator app (ecwctl auth enroll --totp --label backup), a passkey or a security key.\n");
          }
          return 0;
        }
        // An authenticator app: asked for, or the default through SSH (no browser here is the person's).
        const asApp =
          flags["--totp"] === true ||
          flags["--method"] === "totp" ||
          (inSshSession(env) && !asKey && flags["--passkey"] !== true && flags["--method"] === undefined && flags["--alg"] === undefined);
        if (asApp) {
          if (asKey || flags["--passkey"] === true || flags["--alg"] !== undefined) {
            throw new UsageError("--totp enrolls an authenticator app; it takes neither --passkey, --security-key nor --alg");
          }
          if (!interactive()) {
            throw new AuthError("headless", `enrolling an authenticator app needs a person at the terminal: ${ENROLL_CHOICES}`);
          }
          if (readAuthState(env)) {
            out.write("First confirm with a second factor that is already enrolled.\n");
          }
          if (flags["--totp"] !== true && flags["--method"] !== "totp") {
            out.write("You are connected through SSH, so Enclawed Code enrolls an authenticator app's code, in this terminal alone (for a passkey instead: ecwctl auth enroll --passkey, which prints how to open its page through SSH).\n");
          }
          const r = await (await fw()).enrollTotp(context(), { label: flags["--label"] ?? "phone" });
          out.write(`enrolled authenticator app ${r.factor.label} (id ${r.factor.id}). It is the weakest second factor: its secret is kept on this computer. Where you can, enroll a passkey or a security key too.\n`);
          if (r.total === 1) {
            out.write("Only one second factor is enrolled. Enroll a backup: another app or device (ecwctl auth enroll --totp --label backup), a passkey or a security key.\n");
          }
          return 0;
        }
        if (flags["--passkey"] && asKey) {
          throw new UsageError("--passkey enrolls a passkey; --security-key a security key: choose one");
        }
        let method = flags["--method"] ?? (asKey ? "fido2" : undefined);
        if (method !== undefined && !METHODS.includes(method) && method !== "auto") {
          throw new UsageError(
            method === "windows-hello"
              ? `the earlier windows-hello method (an unattested key on this computer) is retired. Windows Hello on a TPM is accepted as a device-bound passkey: ecwctl auth enroll --passkey`
              : RETIRED_METHODS.includes(method)
                ? `${method} no longer satisfies two-factor authentication: its secret or key lives on this computer. Enroll a FIDO2 security key or a device-bound passkey instead.\n${ENROLL_STEPS}`
                : `--method takes ${METHODS.join(" or ")}`,
          );
        }
        if (flags["--passphrase-fd"] !== undefined) {
          throw new AuthError("passphrase-retired", "--passphrase-fd is no longer accepted; a passphrase is not a second factor");
        }
        // No method named: a passkey, the default; a security key only when asked for.
        if (method === undefined || method === "auto") {
          method = "passkey";
        }
        const asPasskey = flags["--passkey"] === true || method === "passkey";
        if (asPasskey && method === "fido2") {
          throw new UsageError("--passkey enrolls a passkey; --method fido2 a security key: choose one");
        }
        if (asPasskey && flags["--alg"] !== undefined) {
          throw new UsageError("--alg applies to security keys; a passkey uses its device's algorithm");
        }
        if (flags["--alg"] !== undefined && flags["--alg"] !== "es256" && flags["--alg"] !== "eddsa") {
          throw new UsageError("--alg takes es256 or eddsa");
        }
        if (!interactive()) {
          throw new AuthError("headless", `enrolling a ${asPasskey ? "passkey" : "security key"} needs a person at the terminal: ${ENROLL_CHOICES}`);
        }
        const before = readAuthState(env);
        if (asPasskey) {
          // The framework's enrollment: it opens its loopback page, verifies
          // the attestation (tpm, apple, android-key or packed), UP, UV and
          // that the passkey is not synced, and audits the outcome.
          if (before) {
            out.write("First confirm with a second factor that is already enrolled.\n");
          }
          out.write("Enrolling this computer's passkey (for a FIDO2 security key instead: ecwctl auth enroll --security-key). A page opens in your browser: create the passkey (this computer's, your phone's, or your password manager's; synced passkeys work) and confirm it with your PIN, fingerprint or face.\n");
          const r = await (await fw()).enrollPasskey(context(), { label: flags["--label"] ?? "passkey" });
          const synced = r.credential.attestation.fmt === "none";
          out.write(`enrolled ${r.credential.label} (id ${r.credential.id}; ${synced ? "synced passkey: it is on your other devices signed in to the same account" : `device-bound passkey, ${r.credential.attestation.fmt} attestation; ${r.credential.attestation.certSubject}`})\n`);
          if (r.total === 1 && !synced) {
            out.write("Only one second factor is enrolled. Enroll a backup, since a passkey dies with this device: this account's passkey on another device you sign in from (ecwctl auth enroll there), or a FIDO2 security key here (ecwctl auth enroll --security-key --label backup)\n");
          }
          return 0;
        }
        out.write("Plug in the security key to enroll. Touch it when it blinks, and enter its PIN when asked.\n");
        const r = await (await fw()).enrollSecurityKey(context(), { label: flags["--label"] ?? (before ? "backup" : "primary"), alg: flags["--alg"] });
        out.write(`enrolled ${r.credential.label} (id ${r.credential.id}; ${r.credential.attestation.certSubject})\n`);
        if (r.total === 1) {
          out.write("Only one second factor is enrolled. Enroll a backup: this computer's passkey (ecwctl auth enroll), or a second security key kept somewhere safe (ecwctl auth enroll --security-key --label backup)\n");
        }
        return 0;
      }
      default:
        err.write(AUTH_HELP);
        return 2;
    }
  } catch (e) {
    if (e instanceof UsageError) {
      throw e;
    }
    throw toAuthError(e);
  }
}

/** Latch files the framework keeps (read only: the framework's recovery API is the only writer). */
export function latchCandidates(env = process.env) {
  const { file, dir } = hardwareLatchPaths(env);
  const seen = new Set();
  const out = [];
  const consider = (p) => {
    if (seen.has(p)) {
      return;
    }
    seen.add(p);
    try {
      out.push({ path: p, state: JSON.parse(fs.readFileSync(p, "utf8")) });
    } catch {
      /* unreadable or absent: nothing to recover from */
    }
  };
  consider(file);
  try {
    for (const f of fs.readdirSync(dir)) {
      if (/^\.enclawed-hw-root(\.\d+|\.[0-9a-f]{24})?\.state$/.test(f)) {
        consider(path.join(dir, f));
      }
    }
  } catch {
    /* no directory listing */
  }
  return out;
}

/**
 * Clear a DIRTY latch with the genuine bound device present, the same way the
 * open core's installer does: interactive terminal only, the operator types
 * the serial printed on the device, then the framework's recovery checks the
 * device identity and a fresh challenge-response before it clears anything.
 */
export async function recoverRoot(args, { out, err, env, fw, audit, options, readLine, policy = null }) {
  // Thin caller of the framework's `enclawed hardware-root recover` (device-held latch, N17/N18):
  // the Enclaweder holds the latch and clears it only with two factors it verifies itself (an
  // authenticator code AND a one-time recovery code) or with the operator quorum. The serial typed
  // back (ENCLW- or ECPRO- with the full 24-hex uid) and the factor prompts happen there.
  void readLine;
  const { flags } = parseFlags(args, { value: ["--passphrase-fd", "--fido", "--operator-offline"], multi: ["--operator-key"], maxPositionals: 0 });
  // Operator keys stay off this host (R5-L): no key file is accepted, and the
  // operator-quorum path refuses while one is found here.
  const keyOnHost = policy?.hardwareRoot?.operatorKeyOnHost === "allow" ? "allow" : "refuse";
  const opRefusal = await operatorPathRefusal("recover-root", { flags, env, err, keyOnHost, audit: (ev) => audit({ type: "claude-code.hardware.recover", actor: "enclawed-code", level: null, payload: ev }) });
  if (opRefusal !== null) {
    return opRefusal;
  }
  const candidates = latchCandidates(env);
  const dirty = candidates.filter((c) => c.state?.status === "DIRTY");
  if (dirty.length === 0 && !isInteractive()) {
    out.write("No DIRTY hardware-root latch to clear on this host. The Enclaweder holds its own latch: run this at a terminal to check and recover the device.\n");
    for (const c of candidates) {
      out.write(`  ${c.path}: ${c.state?.status ?? "unknown"}\n`);
    }
    return 0;
  }
  if (dirty.length > 1) {
    err.write(`ecwctl: more than one DIRTY latch; recover them one at a time:\n${dirty.map((c) => `  ${c.path}`).join("\n")}\n`);
    return 1;
  }
  const nsRiskRoot = userNamespaceDeviceRisk();
  if (nsRiskRoot) {
    err.write(`ecwctl: ${nsRiskRoot}\n`);
    return 1;
  }
  const target = dirty[0] ?? candidates[0];
  if (!isInteractive()) {
    err.write("ecwctl: recovery requires an interactive terminal; run this yourself at a console, with the device plugged in\n");
    await audit({ type: "claude-code.hardware.recover", actor: "enclawed-code", level: null, payload: { statePath: target?.path ?? null, outcome: "refused", code: "no-tty" } });
    return 1;
  }
  if (typeof fw.hardwareRootRecoverCli !== "function") {
    err.write("ecwctl: this framework build predates the device-held latch; rebuild it (npm run build:framework) after the Enclaweder firmware update\n");
    return 1;
  }
  // One factor per verification: the device's own rule decides (the authenticator code and a one-time recovery code it verifies itself, or the operator quorum); no passkey on top.
  if (flags["--passphrase-fd"] !== undefined) {
    throw new AuthError("passphrase-retired", "--passphrase-fd is no longer accepted; a passphrase is not a second factor");
  }
  return fw.hardwareRootRecoverCli({
    statePath: target?.path,
    fido: flags["--fido"],
    operatorOffline: flags["--operator-offline"] ? Number(flags["--operator-offline"]) : undefined,
    // Only under hardwareRoot.operatorKeyOnHost "allow" (operatorPathRefusal refused them otherwise): the keys sign the live challenge.
    ...(keyOnHost === "allow" && (flags["--operator-key"] ?? []).length ? { operatorKeys: flags["--operator-key"] } : {}),
    audit: (ev) => audit({ type: "claude-code.hardware.recover", actor: "enclawed-code", level: null, payload: { statePath: target?.path ?? null, ...ev } }),
  });
}

/**
 * R5-L: refuse an operator-quorum operation that would rest on a key on this
 * host. Whether it may run is the kit's decision (decideOperatorAuthorization:
 * an --operator-key file is never accepted, and the operator path is refused
 * while an operator private key is found on this host). Null: go on.
 */
async function operatorPathRefusal(command, { flags, env, err, audit, keyOnHost = "refuse" }) {
  const keyFiles = flags["--operator-key"] ?? [];
  if (keyFiles.length === 0 && flags["--operator-offline"] === undefined) {
    return null;
  }
  const { policyCandidates } = await import("./session.mjs");
  const policyFiles = policyCandidates(env).map((c) => c.path).filter((p) => fs.existsSync(p));
  const d = operatorAuthorization(command, { env, policyFiles, keyFiles, keyOnHost });
  if (d.ok) {
    for (const w of d.warnings ?? []) {
      err.write(`ecwctl: warning: ${w}\n`);
    }
    if (keyFiles.length || d.warnings?.length) {
      await audit({ outcome: "operator-key-on-host-allowed", keys: keyFiles.length, found: (d.warnings ?? []).length });
    }
    return null;
  }
  err.write(d.message);
  await audit({ outcome: "refused", code: d.code, keys: keyFiles.length || d.found.length });
  return 1;
}

/**
 * `ecwctl recovery-codes reissue [--codes N] [--signatures FILE] [--operator-key FILE]...`: a fresh set
 * of one-time recovery codes for this machine's Enclaweder, authorized by its operator quorum. A thin
 * call of the framework's `hardwareRootReissueRecoveryCli` (enclawed 2.0.9): it shows the codes once,
 * on this terminal only, and sends the device only their verifiers. Key files follow the policy's
 * hardwareRoot.operatorKeyOnHost exactly as recover-root and recover-anchor do (refused unless "allow").
 */
export async function reissueRecoveryCodes(args, { err, env, fw, audit, policy = null, io = null }) {
  const { flags } = parseFlags(args, { value: ["--codes", "--signatures"], multi: ["--operator-key"], maxPositionals: 0 });
  if (typeof fw.hardwareRootReissueRecoveryCli !== "function") {
    err.write("ecwctl: this framework build has no recovery-code reissue (enclawed 2.0.9 or later); rebuild it\n");
    return 1;
  }
  const keyOnHost = policy?.hardwareRoot?.operatorKeyOnHost === "allow" ? "allow" : "refuse";
  const record = (ev) => audit({ type: "claude-code.hardware.recovery-reissue", actor: "enclawed-code", level: null, payload: ev });
  const refused = await operatorPathRefusal("recovery-codes reissue", { flags: { ...flags, "--operator-offline": flags["--operator-key"]?.length ? undefined : "1" }, env, err, keyOnHost, audit: record });
  if (refused !== null) {
    return refused;
  }
  const nsRisk = userNamespaceDeviceRisk();
  if (nsRisk) {
    err.write(`ecwctl: ${nsRisk}\n`);
    return 1;
  }
  const keys = flags["--operator-key"] ?? [];
  return fw.hardwareRootReissueRecoveryCli(
    {
      statePath: latchCandidates(env).find((c) => c.state?.status)?.path,
      ...(flags["--codes"] !== undefined ? { count: positiveInt(flags["--codes"], "--codes") } : {}),
      ...(flags["--signatures"] ? { signaturesFile: argFile(flags["--signatures"], "--signatures") } : {}),
      ...(keyOnHost === "allow" && keys.length ? { operatorKeys: keys } : {}),
      operatorKeyOnHost: keyOnHost,
      env,
      audit: (ev) => record(ev),
    },
    io ?? { out: process.stdout, err: process.stderr, stdin: process.stdin, stdoutIsTTY: Boolean(process.stdout.isTTY) },
  );
}

/** What to do about a BUSY anchor channel without operator keys on this host (round 4, N15). */
export const RECOVER_ANCHOR_PROCEDURE = `The Enclaweder's anchor channel is BUSY: another process holds its one anchor session, or one exited without closing it.
Without operator keys on this machine, recover it like this:
  1. Stop every Enclawed Code session on this machine (and anything else that drives the Enclaweder).
  2. Firmware 0.2 or later: wait for the holder's lease to run out (at most 120 s after its last renewal; the BUSY alarm prints the time left), then start Enclawed Code again.
     Firmware 0.1 (no lease): unplug the Enclaweder and plug it back in; the device ends an anchor session only when it is re-enumerated.
  3. If the channel is BUSY again right away, something on this machine is opening it: investigate before you continue (ecwctl audit verify).
With firmware 0.2 and the operators of the device's quorum (their keys never on this machine), take the channel over at once:
  ecwctl recover-anchor --operator-offline N
  (N operators; each signs the printed message on their own device and pastes the signature)
`;

/**
 * `ecwctl recover-anchor --operator-offline N`: an operator-quorum
 * takeover of the anchor channel (firmware 0.2, PROTOCOL.md "Operator
 * takeover"), gated like recover-root: an interactive terminal, activation
 * auth, and the word TAKEOVER typed in (no serial to type). The host-side gates are
 * a convenience, not a control (round 5, R5-L): the device's operator-signature
 * quorum is the control, so no operator key may be on this host. Each operator
 * signs the printed message on their own device and pastes the signature;
 * `--operator-key FILE` is refused, and so is the whole command while an
 * operator private key is found on this host (operator-keys.mjs).
 */
export async function recoverAnchor(args, { out, err, env, fw, audit, options, readLine, policy = null }) {
  const { flags } = parseFlags(args, { value: ["--passphrase-fd", "--operator-offline"], multi: ["--operator-key"], maxPositionals: 0 });
  const keyFiles = flags["--operator-key"] ?? [];
  if (keyFiles.length === 0 && flags["--operator-offline"] === undefined) {
    out.write(RECOVER_ANCHOR_PROCEDURE);
    return 1;
  }
  const keyOnHost = policy?.hardwareRoot?.operatorKeyOnHost === "allow" ? "allow" : "refuse";
  const refused = await operatorPathRefusal("recover-anchor", { flags, env, err, keyOnHost, audit: (ev) => audit({ type: "claude-code.hardware.anchor-takeover", actor: "enclawed-code", level: null, payload: ev }) });
  if (refused !== null) {
    return refused;
  }
  // Key files (allowed by the policy) sign the device's message themselves; otherwise each operator signs elsewhere and pastes.
  const fromKeys = keyOnHost === "allow" && keyFiles.length > 0;
  const count = fromKeys ? keyFiles.length : positiveInt(flags["--operator-offline"], "--operator-offline");
  if (count > 8) {
    throw new UsageError("--operator-offline: at most 8 operators");
  }
  const nsRisk = userNamespaceDeviceRisk();
  if (nsRisk) {
    err.write(`ecwctl: ${nsRisk}\n`);
    return 1;
  }
  if (!isInteractive()) {
    err.write("ecwctl: recover-anchor requires an interactive terminal; run it yourself at a console, with the device plugged in\n");
    await audit({ type: "claude-code.hardware.anchor-takeover", actor: "enclawed-code", level: null, payload: { outcome: "refused", code: "no-tty" } });
    return 1;
  }
  const signers = fromKeys ? await keyFileSigners(keyFiles) : offlineSigners(count, { out, readLine });
  // One factor per verification: the device's own rule decides (the operator quorum, or the factors it verifies itself); no passkey on top.
  if (flags["--passphrase-fd"] !== undefined) {
    throw new AuthError("passphrase-retired", "--passphrase-fd is no longer accepted; a passphrase is not a second factor");
  }
  const { boundDevice, takeoverAnchor } = await import("./device.mjs");
  try {
    await fw.bootHardwareRoot();
    const device = await boundDevice(fw);
    if (!device) {
      err.write("ecwctl: no Enclaweder is bound to this process (none attached, or another process owns it)\n");
      return 1;
    }
    // No serial to type: the device is named here, and the operators' signatures are what the device checks.
    out.write(`Operator takeover of the anchor channel of ${device.serial ?? device.uid}: whatever session holds it now is ended.\n`);
    const typed = (await readLine("Type TAKEOVER to proceed (anything else aborts): ")).trim();
    if (typed !== "TAKEOVER") {
      out.write("Aborted. Nothing was changed.\n");
      await audit({ type: "claude-code.hardware.anchor-takeover", actor: "enclawed-code", level: null, payload: { outcome: "aborted", code: "not-confirmed" } });
      return 1;
    }
    const r = await takeoverAnchor(fw, device, signers);
    await audit({ type: "claude-code.hardware.anchor-takeover", actor: "enclawed-code", level: null, payload: { outcome: "taken-over", serial: device.serial, sid: String(r.sid), operators: signers.length } });
    out.write(`Taken over and closed (session ${r.sid}). The anchor channel is free: start Enclawed Code again. The takeover is counted on the device as an open by another session, so the next launch refuses to start until you accept the log as the new baseline: ecwctl audit accept\n`);
    return 0;
  } catch (e) {
    await audit({ type: "claude-code.hardware.anchor-takeover", actor: "enclawed-code", level: null, payload: { outcome: "refused", detail: String(e?.message ?? e).slice(0, 500) } });
    err.write(`ecwctl: takeover REFUSED: ${e?.message ?? e}\n${/auth/i.test(String(e?.code ?? e?.message)) ? "The operator signatures did not make the device's quorum, or the device has no operator key installed.\n" : ""}`);
    return 1;
  } finally {
    try {
      fw.closeHardwareRootSession();
    } catch {
      /* nothing to close */
    }
  }
}
