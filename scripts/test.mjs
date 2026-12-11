#!/usr/bin/env node
// `npm test`: run the unit suite where no Enclaweder can be reached.
//
// Unit tests use simulated devices only; a real Enclaweder attached to this
// machine must never be bound, challenged or latched by a test, and the
// machine's real broker socket and session bus must not be reachable either.
// On Linux the suite therefore always runs in a private user and mount
// namespace (`unshare -r -m`) in which /sys/class/hidraw is an empty tmpfs,
// every /dev/hidraw* node is bind-mounted over by /dev/null (so nothing can
// open the device even by path, round 5 N16), and /run/user is an empty tmpfs.
//
// "Already isolated" is read from the kernel, never from the environment
// (red-team H14 T1: a caller-exported ECWCODE_TEST_NO_DEVICE=1 used to turn
// the hiding off): a non-initial user namespace (/proc/self/uid_map), an empty
// /sys/class/hidraw, and every hidraw node masked by /dev/null. If the
// namespace cannot be made while a device could be reached, the suite refuses.
// The framework itself also refuses a real device under node --test unless
// ENCLAWEDER_LIVE_DEVICE_TEST=I_UNDERSTAND, which is stripped here.
import { spawnSync } from "node:child_process";
import fs from "node:fs";

import os from "node:os";
import path from "node:path";

const files = fs.readdirSync(new URL("../test/", import.meta.url)).filter((f) => f.endsWith(".test.mjs")).map((f) => `test/${f}`).sort();
const userArgs = process.argv.slice(2);
const explicit = userArgs.some((a) => a.endsWith(".mjs"));

// Speed: the test files run side by side (each in its own process and sandboxes), then the files
// that measure time, drive a real terminal or depend on the machine being quiet run one at a time.
// TEST_CONCURRENCY (a test-runner knob, not a product setting) overrides the parallel width.
const SERIAL = new Set([
  "test/interactive-parity.test.mjs", // a real pseudo-terminal, timed steps
  "test/preview-enter.test.mjs", // a real pseudo-terminal, timed steps (failed under the parallel pass's load)
  "test/hardware.test.mjs", // halt timing, in-process launches
  "test/hook-latency.test.mjs", // a latency budget
  "test/round3.test.mjs", // 200 ms cleaning budgets
  "test/round4.test.mjs", // 200 ms cleaning budgets
  "test/control-peer.test.mjs", // accept timing of a busy server
  "test/audit-lock.test.mjs", // lock waits and timing
  "test/background-actions.test.mjs", // process timing
  "test/race-window.test.mjs", // races between decision and read
]);
const width = Math.max(1, Number(process.env.TEST_CONCURRENCY) || Math.min(12, Math.max(2, Math.floor(os.cpus().length / 2))));
const runnerArgs = explicit
  ? [new URL("./test-run.mjs", import.meta.url).pathname, JSON.stringify({ passes: [{ concurrency: 1, args: userArgs }] })]
  : [
      new URL("./test-run.mjs", import.meta.url).pathname,
      JSON.stringify({
        passes: [
          { concurrency: width, args: [...userArgs, ...files.filter((f) => !SERIAL.has(f))] },
          { concurrency: 1, args: [...userArgs, ...files.filter((f) => SERIAL.has(f))] },
        ],
      }),
    ];
const testArgs = runnerArgs;

function hidrawNodes() {
  try {
    return fs.readdirSync("/dev").filter((n) => /^hidraw\d+$/.test(n)).map((n) => `/dev/${n}`);
  } catch {
    return [];
  }
}

function sysfsListed() {
  try {
    return fs.readdirSync("/sys/class/hidraw");
  } catch {
    return [];
  }
}

/** Every hidraw node here is the /dev/null mask (or not a character device at all). */
function nodesMasked() {
  const nul = fs.statSync("/dev/null").rdev;
  return hidrawNodes().every((p) => {
    try {
      const st = fs.statSync(p);
      return !st.isCharacterDevice() || st.rdev === nul;
    } catch {
      return true;
    }
  });
}

function inUserNamespace() {
  try {
    return !/^0\s+0\s+4294967295$/.test(fs.readFileSync("/proc/self/uid_map", "utf8").trim());
  } catch {
    return false;
  }
}

let scratch = null;
function scratchState() {
  if (!scratch) {
    scratch = fs.mkdtempSync(path.join(os.tmpdir(), "ecw-test-state-"));
    process.on("exit", () => fs.rmSync(scratch, { recursive: true, force: true }));
  }
  return scratch;
}

/** The child's environment: no host runtime dir or session bus, and no live-device opt-in. */
function childEnv() {
  const env = { ...process.env };
  // The run's test processes get a scratch Enclawed state and history folder: a store or key a
  // test leaves at its default lands there, never in the person's real ~/.enclawed (a test with no
  // history store recorded its writes in the real history index on every run, and made a history
  // key there; found 2026-12-10). One per run, removed when the run ends; test/isolation-guard.mjs
  // refuses to start a test without it.
  env.ENCLAWED_STATE_DIR = scratchState();
  env.ENCLAWED_HISTORY_DIR = path.join(scratchState(), "history");
  delete env.XDG_RUNTIME_DIR;
  delete env.DBUS_SESSION_BUS_ADDRESS;
  delete env.ENCLAWEDER_LIVE_DEVICE_TEST;
  return env;
}

if (process.platform !== "linux" || (inUserNamespace() && sysfsListed().length === 0 && nodesMasked())) {
  const r = spawnSync(process.execPath, testArgs, { stdio: "inherit", env: childEnv() });
  process.exit(r.status ?? 1);
}

const quoted = [process.execPath, ...testArgs].map((a) => `'${a.replaceAll("'", `'\\''`)}'`).join(" ");
const script =
  // No hidraw class at all (no HID driver loaded): nothing to hide there.
  "{ [ ! -d /sys/class/hidraw ] || mount -t tmpfs none /sys/class/hidraw; }" +
  ' && for d in /dev/hidraw*; do if [ -e "$d" ]; then mount --bind /dev/null "$d" || exit 32; fi; done' +
  " && { [ ! -d /run/user ] || mount -t tmpfs none /run/user; }" +
  ` && exec ${quoted}`;
const r = spawnSync("unshare", ["-r", "-m", "sh", "-c", script], { stdio: "inherit", env: childEnv() });
if (r.error || r.status === 32 || r.status === null) {
  if (sysfsListed().length > 0 || !nodesMasked()) {
    console.error("test: an Enclaweder could be reached and could not be hidden from the tests (unshare -r -m failed); detach it or run in a container");
    process.exit(1);
  }
  console.error("test: warning: no private namespace (unshare -r -m failed); no Enclaweder is reachable here, running anyway");
  const d = spawnSync(process.execPath, testArgs, { stdio: "inherit", env: childEnv() });
  process.exit(d.status ?? 1);
}
process.exit(r.status ?? 1);
