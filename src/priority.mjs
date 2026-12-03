// CPU and I/O priority: the hardware root's heartbeat out-ranks the session's work.
//
// The heartbeat runs in the launcher (the held root). Under a CPU-heavy job started from the session
// (a build, a simulation, a background replica) it must still answer in time, or every tool call is
// held. So claude, and with it everything the session starts (every Bash call, build and background
// job inherits it), runs at nice SESSION_NICE and, where supported, in the best-effort I/O class at
// its lowest level; the launcher keeps nice 0, and raises itself to LAUNCHER_NICE only when this
// user may (RLIMIT_NICE or CAP_SYS_NICE), silently otherwise. Internal constants, never settings.

import { spawnSync } from "node:child_process";
import os from "node:os";

export const SESSION_NICE = 5;
export const LAUNCHER_NICE = -5;

/** Lower the session's priority (claude's process, before it starts anything). Never fails the launch. */
export function lowerSessionPriority(pid, { setPriority = os.setPriority, getPriority = os.getPriority, run = spawnSync, platform = process.platform } = {}) {
  const out = { nice: null, ionice: false };
  try {
    // Never raise it: a session already started at a lower priority keeps it.
    setPriority(pid, Math.max(SESSION_NICE, getPriority(pid)));
    out.nice = getPriority(pid);
  } catch {
    /* the process may be gone */
  }
  if (platform === "linux") {
    try {
      const r = run("ionice", ["-c", "2", "-n", "7", "-p", String(pid)], { stdio: "ignore", timeout: 2000 });
      out.ionice = r.status === 0;
    } catch {
      /* no ionice here */
    }
  }
  return out;
}

/** Keep the launcher (the heartbeat) at nice 0, or above when this user may raise it. Never fails. */
export function raiseLauncherPriority({ setPriority = os.setPriority, getPriority = os.getPriority } = {}) {
  try {
    if (getPriority(0) > 0) {
      setPriority(0, 0);
    }
  } catch {
    /* lowering by someone else stays */
  }
  try {
    setPriority(0, LAUNCHER_NICE);
  } catch {
    /* not permitted (no RLIMIT_NICE / CAP_SYS_NICE): stays at 0 */
  }
  try {
    return getPriority(0);
  } catch {
    return null;
  }
}
