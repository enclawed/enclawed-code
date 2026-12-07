#!/usr/bin/env node
// @enclawed-code-launcher: the program a GUI (the VS Code extension, the desktop app's Code tab) starts Claude Code through.
import { wrapMain } from "../src/wrap.mjs";

await wrapMain();
