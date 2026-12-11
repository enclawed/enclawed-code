import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// A fresh install: the second factor is enrolled before the policy is saved
// (saving a policy takes it), and Enclawed Code's own commands do not print
// the framework's software-only banner (doctor reports the hardware root).
import assert from "node:assert/strict";
import fs from "node:fs";
import { after, before, test } from "node:test";
import { authDir } from "../src/auth.mjs";
import { runCtl, sandbox } from "./helpers.mjs";

let sb;
before(() => {
  sb = sandbox();
  fs.rmSync(authDir(sb.env), { recursive: true, force: true });
  sb.autoUnlock = false; // nothing enrolled: no ticket to issue
});
after(() => sb.cleanup());

test("policy init before auth enroll: nothing saved, one line saying to enroll first, no software-only banner", () => {
  const r = runCtl(sb, ["policy", "init", "--yes"]);
  assert.equal(r.status, 1, r.stderr);
  const lines = r.stderr.split("\n").filter(Boolean);
  assert.deepEqual(lines, ["ecwctl: enroll your second factor first: ecwctl auth enroll (then run this again); nothing was saved"]);
  assert.doesNotMatch(r.stderr + r.stdout, /no enclaweder detected|ENCLAWEDER_ROOT/);
});

test("doctor reports the software-only state in its own line, without the framework's banner", () => {
  const r = runCtl(sb, ["doctor"]);
  assert.match(r.stdout, /hardware root: software-only/);
  assert.doesNotMatch(r.stdout + r.stderr, /no enclaweder detected|Set ENCLAWEDER_ROOT/);
});

test("auth status with one factor: doctor's wording (second factor, ecwctl commands), never the framework's `enclawed auth ...`", async () => {
  const { ONE_FACTOR_WARNING, ecwctlWording } = await import("../src/program.mjs");
  const one = sandbox();
  try {
    const r = runCtl(one, ["auth", "status"]);
    assert.equal(r.status, 0, r.stderr);
    assert.ok(r.stdout.includes(`  warning: ${ONE_FACTOR_WARNING}\n`), r.stdout);
    assert.doesNotMatch(r.stdout + r.stderr, /enclawed auth|only one security key/);
  } finally {
    one.cleanup();
  }
  assert.equal(ecwctlWording("only one security key is enrolled: enroll a backup key (enclawed auth enroll --label backup)"), ONE_FACTOR_WARNING);
  assert.equal(ecwctlWording("only one second factor is enrolled: enroll a backup (enclawed auth enroll --label backup, or --passkey, or --totp)"), ONE_FACTOR_WARNING);
  assert.equal(ecwctlWording("refusing to remove the last enrolled second factor; enroll a replacement first (enclawed auth enroll)"), "refusing to remove the last enrolled second factor; enroll a replacement first (ecwctl auth enroll)");
  assert.equal(ecwctlWording("every gated command is refused until you run `enclawed auth enroll`"), "every gated command is refused until you run ecwctl auth enroll");
  assert.equal(ecwctlWording("Run `enclawed hardware-root recover` with the unit plugged in"), "Run ecwctl recover-root with the unit plugged in");
});

test("doctor's containment line: ok; Ubuntu's AppArmor restriction (DGX OS) named; install hint only for a missing program", async () => {
  const { containmentDoctorLine } = await import("../src/admin.mjs");
  const fwWith = (r) => ({ containment: { containmentSupport: () => r } });
  assert.deepEqual(containmentDoctorLine(fwWith({ ok: true }), { platform: "linux" }), [true, "containment: builds, tests and scripts run contained here"]);
  const [ok, text] = containmentDoctorLine(fwWith({ ok: false, reason: "unprivileged (nested) user namespaces are disabled on this host" }), { platform: "linux", read: () => "1\n" });
  assert.equal(ok, false);
  assert.match(text, /AppArmor restricts unprivileged user namespaces.*DGX OS/);
  const [, missing] = containmentDoctorLine(fwWith({ ok: false, reason: "bubblewrap (bwrap) is not installed" }), { platform: "linux", read: () => "0\n" });
  assert.match(missing, /installs bubblewrap/);
  const [, wsl] = containmentDoctorLine(fwWith({ ok: false, reason: "the kernel refuses the name guard's seccomp listener" }), { platform: "linux", read: () => "0\n" });
  assert.doesNotMatch(wsl, /installs bubblewrap|AppArmor/);
});
