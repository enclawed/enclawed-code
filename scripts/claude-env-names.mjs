#!/usr/bin/env node
// The environment variables a Claude Code binary reads, each with its class
// (src/claude-env.mjs), pinned in test/fixtures/claude-env-names-<version>.json.
//
// Claude Code is a Bun single-file executable whose JavaScript is embedded as
// text. The names are every `process.env.NAME` / `process.env["NAME"]` read,
// every quoted all-caps name with a prefix Claude Code or its SDKs read
// (ANTHROPIC_, CLAUDE_, AWS_, GOOGLE_, OTEL_, NODE_, ...), and every name in
// Claude Code's own lists of sensitive variables (the provider, proxy,
// certificate, credential and settings-source lists it strips from remote
// settings, and its loader-injection list). test/claude-env.test.mjs checks
// that each pinned name still classifies the same way, and that every name of
// Claude Code's own sensitive lists is refused from a repository.
//
//   node scripts/claude-env-names.mjs [path-to-claude]          print JSON
//   node scripts/claude-env-names.mjs [path] --write            write the fixture
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { classifyEnv } from "../src/claude-env.mjs";
import { claudeVersion } from "./claude-settings-schema.mjs";

const PREFIXES =
  /^(ANTHROPIC_|_?CLAUDE_|CLAUDECODE|AWS_|AZURE_|GOOGLE_|GCLOUD_|GCE_|CLOUDSDK_|CLOUD_ML_|VERTEX_|OTEL_|NODE_|BUN_|HTTPS?_PROXY$|ALL_PROXY$|NO_PROXY$|SSL_CERT|LD_|DYLD_|GIT_|GH_|MCP_|DISABLE_|ENABLE_|BASH_|MAX_|SANDBOX_|USE_)/;
// Quoted constants with an env-like prefix that are not variables.
const NOT_ENV = /^(SSL_OP_|HTTP_PARSER|NODE_API_MODULE|NODE_[A-Z0-9_]+_CONFIG_OPTIONS$|MCP_REQUIRED|CLAUDE_AI_PROJECTS_)/;
// Claude Code's own sensitive-variable lists, found by what they hold, never by their minified
// names (those change with every release): each is the array literal that begins with the name
// below (the provider, base-URL, API-key, OAuth, cloud-credential, certificate, proxy, loader and
// settings-source lists the 2.1.326 review recorded). A list that is no longer there fails the
// extraction, so a version review re-reads how that version strips sensitive variables.
const MAX_LIST = 24;
const LIST_FIRSTS = [
  "CLAUDE_CODE_USE_BEDROCK",
  "CLAUDE_CODE_ARTIFACTS_API_BASE_URL",
  "ANTHROPIC_BASE_URL",
  "ANTHROPIC_API_KEY",
  "CLAUDE_CODE_OAUTH_TOKEN",
  "CLAUDE_CODE_OAUTH_REFRESH_TOKEN",
  "AWS_ACCESS_KEY_ID",
  "AWS_PROFILE",
  "AWS_CONTAINER_CREDENTIALS_FULL_URI",
  "GCE_METADATA_HOST",
  "CLAUDE_CODE_CERT_STORE",
  "HTTPS_PROXY",
  "CLAUDE_CODE_PROXY_RESOLVES_HOSTS",
  "LD_PRELOAD",
  "CLAUDE_CODE_MANAGED_SETTINGS_PATH",
];

export function extractEnvNames(binaryPath) {
  const js = fs.readFileSync(binaryPath).toString("latin1");
  const names = new Set();
  for (const m of js.matchAll(/process\.env(?:\.([A-Za-z_][A-Za-z0-9_]*)|\[["']([A-Za-z_][A-Za-z0-9_]*)["']\])/g)) {
    names.add(m[1] ?? m[2]);
  }
  for (const m of js.matchAll(/["'`](_?[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)["'`]/g)) {
    if (PREFIXES.test(m[1]) && !NOT_ENV.test(m[1])) {
      names.add(m[1]);
    }
  }
  const sensitive = new Set();
  for (const first of LIST_FIRSTS) {
    // (its literal names may follow spreads of other lists: `[...l, "CLAUDE_CODE_PROXY_RESOLVES_HOSTS", ...]`)
    // Every list that begins so (one module's list can repeat in another).
    const found = [...js.matchAll(new RegExp(`(?:^|[,\\s;(])[A-Za-z_$][\\w$]*=\\[((?:\\.\\.\\.[A-Za-z_$][\\w$]*,)*"${first}"[^\\]]*)\\]`, "g"))];
    if (found.length === 0) {
      throw new Error(`Claude Code's sensitive-variable list beginning with ${first} was not found in this binary`);
    }
    for (const m of found) {
      const items = [...m[1].matchAll(/"(_?[A-Z][A-Z0-9_]{2,})"/g)];
      // The strip lists are short families (at most a couple of dozen names); a long list that begins
      // the same way is another of Claude Code's lists (provider settings, a CI secret scrubber).
      if (items.length > MAX_LIST) {
        continue;
      }
      for (const n of items) {
        sensitive.add(n[1]);
        names.add(n[1]);
      }
    }
  }
  const table = {};
  for (const n of [...names].sort()) {
    table[n] = classifyEnv(n).class;
  }
  return { names: table, claudeSensitive: [...sensitive].sort() };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const bin = fs.realpathSync(process.argv.slice(2).find((a) => !a.startsWith("--")) ?? path.join(os.homedir(), ".local", "bin", "claude"));
  const version = claudeVersion(bin);
  const doc = { claudeCode: version, ...extractEnvNames(bin) };
  const text = `${JSON.stringify(doc, null, 2)}\n`;
  if (process.argv.includes("--write")) {
    fs.writeFileSync(new URL(`../test/fixtures/claude-env-names-${version}.json`, import.meta.url), text);
  } else {
    process.stdout.write(text);
  }
}
