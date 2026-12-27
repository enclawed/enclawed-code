// `ecwctl gui print`: how Claude's GUIs start Claude Code through Enclawed Code
// (wrap.mjs). It prints the settings to add, for this installation's paths, and
// writes nothing: VS Code's settings are the person's, and managed settings and
// the desktop app's policy are an administrator's.

import fs from "node:fs";
import path from "node:path";
import { APP_ROOT } from "./paths.mjs";

// An OS package (scripts/package-linux.sh) installs Enclawed Code with its own
// Node: there the GUIs start the package's launcher, which runs that Node, since
// the machine may have none on PATH. An npm install names the program itself.
const PACKAGED_WRAP = path.join(APP_ROOT, "..", "bin", "ecwcode-wrap");
export const WRAP_BIN = fs.existsSync(path.join(APP_ROOT, "..", ".enclawed-code-package")) && fs.existsSync(PACKAGED_WRAP) ? PACKAGED_WRAP : path.join(APP_ROOT, "bin", "ecwcode-wrap.mjs");

export const GUI_HELP = `usage: ecwctl gui print [--json]

Prints the settings that make Claude's GUIs start Claude Code through Enclawed Code
(ecwcode-wrap). Writes nothing.
`;

/** The settings, for this installation. */
export function guiSettings({ node = process.execPath, wrap = WRAP_BIN } = {}) {
  return {
    vscode: { "claudeCode.claudeProcessWrapper": wrap },
    desktopManaged: { processWrapper: JSON.stringify([node, wrap]) },
    desktopPolicy: { claudeCodeProcessWrapperEnabled: true },
  };
}

export function guiText(s = guiSettings()) {
  const json = (o) => JSON.stringify(o, null, 2);
  return `Claude's GUIs and Enclawed Code

VS Code extension (also Remote - WSL and Remote - SSH: in the settings of the machine Claude Code runs on)
  Add to your VS Code settings.json, then reload the window:
${indent(json(s.vscode), 4)}
  Each Claude Code panel then starts as an ecwcode session: every tool call is checked
  as in the terminal, and Enclawed's questions appear in the panel's permission dialog
  with Enclawed's reason. The panel's sign-in is used as is.

Claude desktop app, Code tab (macOS and Linux, and SSH sessions to a macOS or Linux host)
  An administrator adds to Claude Code's managed settings, for example as
  managed-settings.d/50-enclawed-code.json:
${indent(json(s.desktopManaged), 4)}
  and sets the desktop app's policy (configuration profile or admin console):
${indent(json(s.desktopPolicy), 4)}
  The app then starts each Code tab session through Enclawed Code. The app gives the
  launcher none of its own sign-in: Claude Code's managed settings must supply the
  credential (apiKeyHelper, or a Bedrock, Vertex or Foundry provider); Enclawed Code
  never supplies or reads one.

Windows, and the desktop app's WSL sessions
  The app ignores a launcher there. Install Enclawed's hooks as managed settings on the
  machine Claude Code runs on (ecwctl managed print): every Code tab call is checked, and
  Enclawed's questions appear in the app's permission dialog. Containment of project
  scripts and Enclawed Code's own prompt need a session Enclawed Code starts.

Cowork and the desktop app's chat run outside Claude Code's hooks; Enclawed Code does
not cover them.
`;
}

function indent(text, n) {
  return text
    .split("\n")
    .map((l) => " ".repeat(n) + l)
    .join("\n");
}

export async function guiCommand(args, out, err) {
  if (args[0] !== "print" || args.slice(1).some((a) => a !== "--json")) {
    err.write(GUI_HELP);
    return 2;
  }
  out.write(args.includes("--json") ? `${JSON.stringify(guiSettings(), null, 2)}\n` : guiText());
  return 0;
}
