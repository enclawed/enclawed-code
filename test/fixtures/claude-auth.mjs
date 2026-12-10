#!/usr/bin/env node
// Stands in for `claude auth login|status` as Claude Code 2.1.337 behaves with no terminal:
// login prints the sign-in link, then reads the code the sign-in page showed from stdin.
import fs from "node:fs";
import readline from "node:readline";
const [cmd, sub] = process.argv.slice(2);
const marker = process.env.FAKE_CLAUDE_LOGIN_FILE;
if (cmd === "auth" && sub === "status") {
  process.stdout.write(JSON.stringify({ loggedIn: fs.existsSync(marker), authMethod: "claude.ai" }));
  process.exit(0);
}
if (cmd === "auth" && sub === "login") {
  process.stdout.write(`Opening browser to sign in…\nIf the browser didn't open, visit:\nhttps://claude.ai/oauth/authorize?abc${process.argv.includes("--console") ? "-console" : ""}\nPaste code here if prompted > `);
  const rl = readline.createInterface({ input: process.stdin });
  rl.once("line", (line) => {
    if (line === "good-code") {
      fs.writeFileSync(marker, "x");
      process.stdout.write("Login successful.\n");
      process.exit(0);
    }
    process.stdout.write("Couldn't log in: That code wasn't accepted.\n");
    process.exit(1);
  });
} else {
  process.exit(2);
}
