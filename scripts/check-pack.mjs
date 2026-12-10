#!/usr/bin/env node
// prepack: refuse to pack Enclawed Code for npm unless the package is complete
// and consistent.
//
// An npm install of Enclawed Code loads the framework from the build it ships
// in ./framework (src/framework.mjs; made by build-dev-framework.mjs --shipped
// just before this check) and the skill analyzer from the vendored enclawed-oss
// sources the package ships (src/formal.mjs reads vendor/enclawed-oss/enclawed/src).
// Both must come from the same enclawed-oss commit:
//   - the vendored checkout is the commit vendor/enclawed-oss pins, unmodified;
//   - ./framework was built from that commit, from a clean tree;
//   - the package depends on no `enclawed` npm package (its bundled shrinkwrap makes
//     npm unpack every platform's native binaries, 4 GB), and every dependency it
//     has is an exact version;
//   - the skill analyzer is present (the submodule is checked out);
//   - the version is a release version (0.0.0 is the placeholder of the source tree);
//   - every legal page reviewed in docs/legal-review.md is unchanged since the review.

import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const problems = [];
const pkg = JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8"));

if (pkg.private === true) {
  problems.push('package.json is "private": true');
}
if (!/^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/.test(pkg.version ?? "") || pkg.version === "0.0.0") {
  problems.push(`package.json version ${JSON.stringify(pkg.version)} is not a release version`);
}
if (pkg.dependencies?.enclawed !== undefined || pkg.optionalDependencies?.enclawed !== undefined) {
  problems.push("package.json must not depend on the enclawed npm package (the framework is shipped in ./framework)");
}
for (const [name, spec] of Object.entries({ ...pkg.dependencies, ...pkg.optionalDependencies })) {
  if (!/^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/.test(String(spec))) {
    problems.push(`dependency ${name} must be an exact version (found ${JSON.stringify(spec)})`);
  }
}

const vendor = path.join(root, "vendor", "enclawed-oss");
const git = (args, cwd = root) => spawnSync("git", ["-C", cwd, ...args], { encoding: "utf8" });
const link = /^160000 ([0-9a-f]{40}) 0\tvendor\/enclawed-oss$/m.exec(git(["ls-files", "-s", "--", "vendor/enclawed-oss"]).stdout ?? "");
if (!link) {
  problems.push("vendor/enclawed-oss is not a gitlink");
} else {
  const head = git(["rev-parse", "HEAD"], vendor);
  if (head.status !== 0 || head.stdout.trim() !== link[1]) {
    problems.push(`vendor/enclawed-oss is not checked out at the pinned ${link[1].slice(0, 12)} (git submodule update --init vendor/enclawed-oss)`);
  } else if (git(["status", "--porcelain", "--untracked-files=no"], vendor).stdout.trim() !== "") {
    problems.push("vendor/enclawed-oss has local changes");
  }
}
if (!fs.existsSync(path.join(vendor, "enclawed", "src", "skill-formal-static.mjs"))) {
  problems.push("the vendored skill analyzer (vendor/enclawed-oss/enclawed/src) is missing");
}
let fw = "unknown";
try {
  fw = JSON.parse(fs.readFileSync(path.join(vendor, "package.json"), "utf8")).version;
} catch {
  problems.push("vendor/enclawed-oss/package.json is unreadable");
}
if (pkg.bundleDependencies || pkg.bundledDependencies) {
  problems.push("package.json must bundle nothing");
}
// Every package the shipped framework loads from outside itself is a dependency of this package: an
// import the package does not declare would fail only at run time, in the person's install. (ws's
// optional native speedups, bufferutil and utf-8-validate, are loaded only when present.)
try {
  const { builtinModules } = await import("node:module");
  const builtin = new Set(builtinModules);
  const optional = new Set(["bufferutil", "utf-8-validate"]);
  const declared = new Set(Object.keys({ ...pkg.dependencies, ...pkg.optionalDependencies }));
  const missing = new Set();
  const dir = path.join(root, "framework");
  for (const f of fs.readdirSync(dir).filter((n) => n.endsWith(".js"))) {
    const text = fs.readFileSync(path.join(dir, f), "utf8");
    for (const m of text.matchAll(/^import\s[^;]*?\sfrom\s"([^".][^"]*)";|^import\s"([^".][^"]*)";|\b__require\(\s*"([^".][^"]*)"\s*\)/gm)) {
      const spec = m[1] ?? m[2] ?? m[3];
      const name = spec.startsWith("@") ? spec.split("/").slice(0, 2).join("/") : spec.split("/")[0];
      if (spec.startsWith("node:") || builtin.has(name) || optional.has(name) || declared.has(name)) {
        continue;
      }
      missing.add(`${name} (${f})`);
    }
  }
  if (missing.size > 0) {
    problems.push(`./framework loads packages this package does not depend on: ${[...missing].join(", ")}`);
  }
} catch (err) {
  problems.push(`./framework's imports could not be read: ${err.message}`);
}

// Every package of the tree pinned with its integrity, shipped in the tarball (npm honors a
// published package's npm-shrinkwrap.json, never its package-lock.json).
try {
  const sw = JSON.parse(fs.readFileSync(path.join(root, "npm-shrinkwrap.json"), "utf8"));
  if (JSON.stringify(sw.packages?.[""]?.dependencies ?? {}) !== JSON.stringify(pkg.dependencies ?? {}) || sw.packages?.[""]?.version !== pkg.version) {
    problems.push("npm-shrinkwrap.json does not match package.json (dependencies or version)");
  }
  for (const [k, v] of Object.entries(sw.packages ?? {})) {
    if (k && !/^sha512-/.test(v.integrity ?? "")) {
      problems.push(`npm-shrinkwrap.json: ${k} has no sha512 integrity`);
    }
  }
  if (!pkg.files?.includes("npm-shrinkwrap.json")) {
    problems.push('package.json "files" must list npm-shrinkwrap.json (npm does not pack it otherwise)');
  }
} catch {
  problems.push("npm-shrinkwrap.json is missing or unreadable");
}

// The shipped framework: built from the pinned commit, from a clean tree.
try {
  const src = JSON.parse(fs.readFileSync(path.join(root, "framework", "source.json"), "utf8"));
  if (!fs.existsSync(path.join(root, "framework", "framework.js")) || !fs.existsSync(path.join(root, "framework", "contain-init.js"))) {
    problems.push("./framework is incomplete (build it: node scripts/build-dev-framework.mjs --shipped)");
  } else if (!link || src.commit !== link[1] || src.dirty !== false) {
    problems.push(`./framework was built from ${String(src.commit).slice(0, 12)}${src.dirty ? " (dirty)" : ""}, not the pinned ${link ? link[1].slice(0, 12) : "commit"}`);
  }
} catch {
  problems.push("./framework has no source record (build it: node scripts/build-dev-framework.mjs --shipped)");
}

// The legal pages Enclawed Code was reviewed against (docs/legal-review.md): a publish is refused
// until the review is redone when any of them changed (scripts/check-legal-terms.mjs).
const legal = spawnSync(process.execPath, [path.join(root, "scripts", "check-legal-terms.mjs")], { encoding: "utf8" });
if (legal.status !== 0) {
  problems.push(`the legal review is out of date:\n${(legal.stderr || legal.stdout).trim()}`);
}

if (problems.length > 0) {
  console.error(`check-pack: refusing to pack Enclawed Code:\n${problems.map((p) => `  - ${p}`).join("\n")}`);
  process.exit(1);
}
console.log(`check-pack: ${pkg.name} ${pkg.version} with its framework built from enclawed-oss ${fw} (${link[1].slice(0, 12)})`);
