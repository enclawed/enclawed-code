// npm's postinstall of this package. A global install (`npm install -g
// enclawed-code`, the decided install) records the manifest of what it
// installed (program-pins.mjs): Enclawed Code's own programs are then
// trusted by that content. Any other install (a development checkout) does
// nothing. A failure says how to record it later and never fails the install.
//
// npm (7 and later) hides what an install script prints unless it fails, so
// the result is also written to the person's terminal directly, when there is
// one (none in CI: then only npm's log has it).
import fs from "node:fs";
import { markWith } from "./logo.mjs";

function tell(lines) {
  process.stderr.write(`${lines.join("\n")}\n`);
  let fd = null;
  try {
    fd = fs.openSync("/dev/tty", "w");
    fs.writeSync(fd, `\n${markWith(lines, { color: !process.env.NO_COLOR })}\n\n`);
  } catch {
    /* no terminal */
  } finally {
    if (fd !== null) {
      fs.closeSync(fd);
    }
  }
}

// Too old a Node.js: fail the install (npm then installs nothing) and say how to go on.
if (Number(process.versions.node.split(".")[0]) < 22) {
  tell([
    `Enclawed Code was NOT installed: this Node.js is ${process.versions.node} (${process.execPath}), and Enclawed Code needs Node.js 22 or newer.`,
    "Install Node.js 22. Without administrator rights (Linux, DGX OS, WSL, macOS), in your home folder:",
    "  curl -fsSL https://raw.githubusercontent.com/nvm-sh/nvm/v0.41.0/install.sh | bash",
    "  . ~/.nvm/nvm.sh && nvm install 22",
    "Or from https://nodejs.org (Windows: its installer).",
    "Then install Enclawed Code again:  npm install -g enclawed-code",
    "(On Linux, the enclawed-code .deb brings its own Node.js instead.)",
  ]);
  process.exit(1);
}
if (process.env.npm_config_global === "true") {
  const version = process.env.npm_package_version ?? "";
  try {
    const { writeProgramPins } = await import("./program-pins.mjs");
    const r = writeProgramPins(process.env);
    tell([`Enclawed Code ${version} installed successfully.`, `Fingerprinted Enclawed Code's ${r.entries} program files, so Claude can run its read-only commands (ecwctl stats, why, question) without asking; if any of those files change, they ask again.`, "Start it with:     ecwcode", "Check the setup:   ecwctl doctor"]);
  } catch (err) {
    tell([`Enclawed Code ${version} installed, but it could not record the installed files`, `(${String(err?.message ?? err).slice(0, 200)}).`, "Record them with:  ecwctl pin-install"]);
  }
}
