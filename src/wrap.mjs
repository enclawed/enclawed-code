// ecwcode-wrap: Enclawed Code as the program a GUI starts Claude Code through.
//
//   VS Code:  "claudeCode.claudeProcessWrapper": "<install>/bin/ecwcode-wrap.mjs"
//             (the extension passes its bundled Claude Code's path first)
//   Desktop:  Claude Code's managed setting processWrapper, with the desktop
//             app's claudeCodeProcessWrapperEnabled (macOS and Linux, and SSH
//             hosts; the full Claude Code command line follows)
//
// The host's command line is `<claude executable> <claude's arguments...>`. The
// session is the one `ecwcode` starts (launcher.mjs main): the host's Claude Code
// stands in for the one on PATH, and the same reviewed-version rule decides which
// Claude Code runs. Claude Code talks to the host over stdin and stdout as it
// would unwrapped: the launcher never reads stdin and writes only to stderr, and
// with no terminal it has no prompt of its own, so Enclawed's questions go to the
// host's permission dialog (permission-mode.mjs). Without a leading executable
// path (an extension build with no bundled binary), the person's own `claude` on
// PATH runs, as with `ecwcode`.

import { spawn } from "node:child_process";
import { hostClaude, locateClaude } from "./claude.mjs";
import { managedHooksStatus } from "./managed.mjs";

// Claude Code's background service and the processes it hosts sessions in, as
// Claude Code starts them through its processWrapper (checked on 2.1.334): not a
// session ecwcode can start, so they run as Claude Code started them, and only
// when Enclawed's managed hooks check every session they host.
const BACKGROUND_COMMANDS = Object.freeze(["daemon"]);
const BACKGROUND_FLAGS = Object.freeze(["--daemon-worker", "--bg-spare", "--bg-pty-host"]);

/** Is this command line Claude Code's background service or one of its session hosts? */
export function backgroundProcess(args) {
  return BACKGROUND_COMMANDS.includes(args[0]) || args.some((a) => BACKGROUND_FLAGS.some((f) => a === f || a.startsWith(`${f}=`)));
}

export const BACKGROUND_REFUSAL =
  "Claude Code's background service and the sessions it hosts are started through Enclawed Code, which cannot start them as its own sessions; " +
  "they run only when Enclawed's hooks are installed as managed settings (ecwctl managed print), so every session they host is checked. Not starting";

/** @returns {{ claudePath: string|null, args: string[] }} */
export function wrapArgs(argv) {
  const claudePath = hostClaude(argv[0]);
  return claudePath ? { claudePath, args: argv.slice(1) } : { claudePath: null, args: [...argv] };
}

export async function wrapMain(argv = process.argv.slice(2), env = { ...process.env }, { managedInstalled = () => managedHooksStatus().installed } = {}) {
  const { claudePath, args } = wrapArgs(argv);
  if (backgroundProcess(args)) {
    const claude = claudePath ?? locateClaude(env);
    if (!claude || !managedInstalled()) {
      process.stderr.write(`ecwcode: ${claude ? BACKGROUND_REFUSAL : "cannot find your Claude Code installation"}\n`);
      process.exit(2);
    }
    process.exit(await passThrough(claude, args, env));
  }
  const { main } = await import("./launcher.mjs");
  await main(args, env, { claudePath });
}

/** Run claude as given, same stdio and environment, forwarding the usual signals; its exit status. */
function passThrough(claude, args, env) {
  return new Promise((resolve) => {
    const child = spawn(claude, args, { stdio: "inherit", env });
    const forward = (sig) => () => child.kill(sig);
    for (const sig of ["SIGINT", "SIGTERM", "SIGHUP"]) {
      process.on(sig, forward(sig));
    }
    child.on("error", () => resolve(127));
    child.on("close", (code, signal) => resolve(signal ? 128 + ({ SIGHUP: 1, SIGINT: 2, SIGTERM: 15, SIGKILL: 9 }[signal] ?? 1) : (code ?? 1)));
  });
}
