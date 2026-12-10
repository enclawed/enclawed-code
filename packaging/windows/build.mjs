#!/usr/bin/env node
// Builds Enclawed Code's Windows installers (GUI only: double-click, and the page opens
// in the browser), on Linux:
//
//   dist/windows/EnclawedCode-Setup-<version>-windows-x64.exe    (+ .sha256)
//   dist/windows/EnclawedCode-Setup-<version>-windows-arm64.exe  (+ .sha256)
//
// Usage: node packaging/windows/build.mjs [x64] [arm64]    (default: both)
//
// Each is Node.js's own node.exe for Windows (the release pinned in packaging/linux/build.sh,
// checked against nodejs.org's SHA-256 sums, its signature removed, Enclawed Code's icon in)
// made a single executable application (postject) whose program is setup.cjs, with the
// window subsystem (no console). Inside, as SEA assets:
//   config.json         versions and the SHA-256 of what setup downloads (Node.js's zip,
//                       Ubuntu base 24.04's rootfs) and of what it carries;
//   enclawed-code.deb   the Linux package for the WSL mode (dist/linux, packaging/linux/build.sh);
//   app.tgz             the npm package with its dependencies, for the native mode.
//
// Needs: node, npm, dpkg-deb, tar, curl (for the .deb build), inkscape (the icon; without it
// the exe keeps Node's). ECW_PACK_TARBALL: the `npm pack` to use (default
// dist/pack/enclawed-code-<version>.tgz; this script never runs npm pack in the checkout).
// Downloads are cached in .node-cache (ECW_NODE_CACHE).

import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { getSubsystem, iconGroup, peLayout, replaceIcon, setSubsystem, stripSignature } from "./pe.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, "..", "..");
const CACHE = process.env.ECW_NODE_CACHE || path.join(ROOT, ".node-cache");
const OUT = path.join(ROOT, "dist", "windows");
const POSTJECT = "1.0.0-alpha.6";
const SEA_FUSE = "NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2";
const NODE_DIST = "https://nodejs.org/dist";
const UBUNTU = "https://cdimage.ubuntu.com/ubuntu-base/releases";
const UBUNTU_SERIES = "24.04";
const MACHINE = { x64: 0x8664, arm64: 0xaa64 };
const DEB_ARCH = { x64: "amd64", arm64: "arm64" };
const ICON_SIZES = [16, 24, 32, 48, 64, 256];

const sha256 = (data) => createHash("sha256").update(data).digest("hex");
const say = (s) => process.stdout.write(`${s}\n`);

async function fetchTo(url, file) {
  const r = await fetch(url);
  if (!r.ok) {
    throw new Error(`${url}: ${r.status}`);
  }
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(`${file}.part`, Buffer.from(await r.arrayBuffer()));
  fs.renameSync(`${file}.part`, file);
}

async function fetchText(url) {
  const r = await fetch(url);
  if (!r.ok) {
    throw new Error(`${url}: ${r.status}`);
  }
  return r.text();
}

const parseSums = (text) => Object.fromEntries([...text.matchAll(/^([0-9a-f]{64})\s+\*?(\S+)$/gm)].map((m) => [m[2], m[1]]));

/** The Node.js release packaging/linux/build.sh pins: one Node for every OS's package. */
function pinnedNode() {
  const m = /^NODE_VERSION="([0-9.]+)"/m.exec(fs.readFileSync(path.join(ROOT, "packaging", "linux", "build.sh"), "utf8"));
  if (!m) {
    throw new Error("no NODE_VERSION in packaging/linux/build.sh");
  }
  return `v${m[1]}`;
}

/** A file of the Node.js release, cached, checked against its SHASUMS256.txt. */
async function nodeFile(version, name, sums) {
  const want = sums[name];
  if (!want) {
    throw new Error(`${name} is not in Node.js ${version}'s SHASUMS256.txt`);
  }
  // linux/build.sh caches its tarballs flat in the same folder: reuse them.
  const file = path.join(CACHE, name.includes("/") ? path.join(`${version}`, name) : name);
  if (!fs.existsSync(file) || sha256(fs.readFileSync(file)) !== want) {
    say(`  downloading ${name}`);
    await fetchTo(`${NODE_DIST}/${version}/${name}`, file);
  }
  const got = sha256(fs.readFileSync(file));
  if (got !== want) {
    fs.rmSync(file, { force: true });
    throw new Error(`${name}: SHA-256 ${got} is not the published ${want}`);
  }
  return file;
}

/** postject (MIT), fetched once with `npm pack` into the cache (not in the checkout). */
function postject() {
  const dir = path.join(CACHE, `postject-${POSTJECT}`);
  const api = path.join(dir, "package", "dist", "api.js");
  if (!fs.existsSync(api)) {
    fs.mkdirSync(dir, { recursive: true });
    const tgz = execFileSync("npm", ["pack", `postject@${POSTJECT}`, "--silent"], { cwd: dir, encoding: "utf8" }).trim().split("\n").pop();
    execFileSync("tar", ["-xzf", path.join(dir, tgz), "-C", dir]);
  }
  return createRequire(import.meta.url)(api);
}

/** The newest Ubuntu base 24.04.N rootfs for each architecture, from its release folder's SHA256SUMS. */
async function ubuntuBase() {
  const latest = parseSums(await fetchText(`${UBUNTU}/${UBUNTU_SERIES}/release/SHA256SUMS`));
  const points = Object.keys(latest)
    .map((n) => /^ubuntu-base-(24\.04(?:\.\d+)?)-base-amd64\.tar\.gz$/.exec(n)?.[1])
    .filter(Boolean)
    .sort((a, b) => Number(a.split(".")[2] ?? 0) - Number(b.split(".")[2] ?? 0));
  const release = points.at(-1);
  if (!release) {
    throw new Error("no Ubuntu base 24.04 in SHA256SUMS");
  }
  // The point release's own folder stays when a newer point release replaces it in 24.04/release.
  const base = `${UBUNTU}/${release}/release`;
  const sums = parseSums(await fetchText(`${base}/SHA256SUMS`));
  const out = {};
  for (const arch of ["x64", "arm64"]) {
    const name = `ubuntu-base-${release}-base-${DEB_ARCH[arch]}.tar.gz`;
    if (!sums[name] || sums[name] !== latest[name]) {
      throw new Error(`${name}: the SHA-256 sums of ${base} and ${UBUNTU_SERIES}/release disagree`);
    }
    const head = await fetch(`${base}/${name}`, { method: "HEAD" });
    if (!head.ok) {
      throw new Error(`${base}/${name}: ${head.status}`);
    }
    out[arch] = { release, name, url: `${base}/${name}`, sha256: sums[name], size: Number(head.headers.get("content-length")) || 30e6 };
  }
  return out;
}

/** The Linux package for the WSL mode: dist/linux's, built from the same tarball when missing. */
function linuxDeb(version, arch, tarball) {
  const file = path.join(ROOT, "dist", "linux", `enclawed-code_${version}_${DEB_ARCH[arch]}.deb`);
  if (!fs.existsSync(file)) {
    say(`  building ${path.basename(file)} (packaging/linux/build.sh ${arch})`);
    // build.sh's last step (the managed .deb) runs the bundled node; for arm64 on x64 it
    // fails after the program's .deb is written, which is all this needs.
    spawnSync(path.join(ROOT, "packaging", "linux", "build.sh"), [arch], { stdio: "inherit", env: { ...process.env, ECW_PACK_TARBALL: tarball } });
  }
  if (!fs.existsSync(file)) {
    throw new Error(`no ${file}`);
  }
  const a = execFileSync("dpkg-deb", ["-f", file, "Architecture"], { encoding: "utf8" }).trim();
  const v = execFileSync("dpkg-deb", ["-f", file, "Version"], { encoding: "utf8" }).trim();
  if (a !== DEB_ARCH[arch] || v !== version) {
    throw new Error(`${file} is ${v} ${a}, not ${version} ${DEB_ARCH[arch]}`);
  }
  return file;
}

/** The app for the native mode: the npm package with its production dependencies, as a .tgz. */
function appPayload(tarball, work) {
  const app = path.join(work, "app");
  fs.rmSync(app, { recursive: true, force: true });
  fs.mkdirSync(app, { recursive: true });
  execFileSync("tar", ["-xzf", tarball, "-C", app, "--strip-components=1"]);
  // No bin links: Windows' tar cannot make symbolic links without privileges.
  execFileSync("npm", ["ci", "--omit=dev", "--omit=optional", "--ignore-scripts", "--no-bin-links", "--no-audit", "--no-fund", "--silent"], { cwd: app, stdio: "inherit" });
  const links = execFileSync("find", [app, "-type", "l"], { encoding: "utf8" }).trim();
  if (links) {
    throw new Error(`the app has symbolic links, which Windows' tar cannot make:\n${links}`);
  }
  const out = path.join(work, "app.tgz");
  execFileSync("tar", ["--owner=0", "--group=0", "--numeric-owner", "--sort=name", "-czf", out, "-C", app, "."]);
  return out;
}

/** The icon's images, from the brand mark (inkscape), or null without inkscape. */
function iconImages(work) {
  if (spawnSync("inkscape", ["--version"], { stdio: "ignore" }).status !== 0) {
    say("  no inkscape: the exe keeps Node.js's icon");
    return null;
  }
  const mark = fs.readFileSync(path.join(ROOT, "assets", "brand", "enclawed-code-mark.svg"), "utf8");
  const inner = mark.replace(/^[\s\S]*?<svg[^>]*>/, "").replace(/<\/svg>\s*$/, "");
  // Square, the mark centered (it is 259.47 x 296.32).
  const square = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 296.32 296.32"><g transform="translate(18.425 0)">${inner}</g></svg>`;
  const src = path.join(work, "icon.svg");
  fs.writeFileSync(src, square);
  return ICON_SIZES.map((size) => {
    const png = path.join(work, `icon-${size}.png`);
    execFileSync("inkscape", ["--export-type=png", `--export-width=${size}`, `--export-height=${size}`, `--export-filename=${png}`, src], { stdio: "ignore" });
    return { size, png: fs.readFileSync(png) };
  });
}

/** The host's node of the pinned version: it makes the SEA blob (no snapshot or code cache, so any OS's works). */
async function hostNode(version, sums, work) {
  const arch = process.arch === "arm64" ? "arm64" : "x64";
  const name = `node-${version}-linux-${arch}.tar.xz`;
  const tar = await nodeFile(version, name, sums);
  const dir = path.join(work, "host-node");
  fs.rmSync(dir, { recursive: true, force: true });
  fs.mkdirSync(dir, { recursive: true });
  execFileSync("tar", ["-xJf", tar, "-C", dir, "--strip-components=2", `node-${version}-linux-${arch}/bin/node`]);
  return path.join(dir, "node");
}

/** What the build checks, and the report prints, of a finished exe. */
export function inspectExe(buf) {
  const { pe } = peLayout(buf);
  return {
    machine: buf.readUInt16LE(pe + 4),
    subsystem: getSubsystem(buf),
    fuse: buf.includes(Buffer.from(`${SEA_FUSE}:1`)),
    icons: iconGroup(buf).length,
    size: buf.length,
  };
}

async function main(argv) {
  const arches = argv.filter((a) => a === "x64" || a === "arm64");
  const targets = arches.length ? arches : ["x64", "arm64"];
  const version = JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8")).version;
  const tarball = path.resolve(process.env.ECW_PACK_TARBALL || path.join(ROOT, "dist", "pack", `enclawed-code-${version}.tgz`));
  if (!fs.existsSync(tarball)) {
    throw new Error(`no ${tarball}: make it with npm pack --pack-destination dist/pack (or set ECW_PACK_TARBALL)`);
  }
  const packed = JSON.parse(execFileSync("tar", ["-xzOf", tarball, "package/package.json"], { encoding: "utf8" })).version;
  if (packed !== version) {
    throw new Error(`${tarball} is version ${packed}, the checkout ${version}`);
  }
  const nodeVersion = pinnedNode();
  const work = fs.mkdtempSync(path.join(os.tmpdir(), "ecw-windows-pkg-"));
  try {
    fs.mkdirSync(OUT, { recursive: true });
    say(`Enclawed Code ${version} for Windows (${targets.join(", ")}), Node.js ${nodeVersion}`);
    const sumsFile = path.join(CACHE, `node-${nodeVersion}-SHASUMS256.txt`);
    await fetchTo(`${NODE_DIST}/${nodeVersion}/SHASUMS256.txt`, sumsFile);
    const sums = parseSums(fs.readFileSync(sumsFile, "utf8"));
    const node = await hostNode(nodeVersion, sums, work);
    say("  Ubuntu base rootfs (for the WSL mode)");
    const ubuntu = await ubuntuBase();
    say(`    ${ubuntu.x64.release}`);
    say("  app payload (for the native mode)");
    const app = appPayload(tarball, work);
    const icons = iconImages(work);
    const pj = postject();
    for (const arch of targets) {
      say(`  ${arch}`);
      const deb = linuxDeb(version, arch, tarball);
      const zip = `node-${nodeVersion}-win-${arch}.zip`;
      if (!sums[zip]) {
        throw new Error(`${zip} is not in SHASUMS256.txt`);
      }
      const a = path.join(work, arch);
      fs.mkdirSync(a, { recursive: true });
      fs.copyFileSync(path.join(HERE, "setup.cjs"), path.join(a, "setup.cjs"));
      fs.copyFileSync(deb, path.join(a, "enclawed-code.deb"));
      fs.copyFileSync(app, path.join(a, "app.tgz"));
      const manifest = {
        version,
        arch,
        node: { version: nodeVersion, zip, sha256: sums[zip], mirror: NODE_DIST },
        ubuntu: ubuntu[arch],
        deb: { name: path.basename(deb), sha256: sha256(fs.readFileSync(deb)) },
        app: { sha256: sha256(fs.readFileSync(app)) },
      };
      fs.writeFileSync(path.join(a, "config.json"), JSON.stringify(manifest, null, 2));
      fs.writeFileSync(
        path.join(a, "sea-config.json"),
        JSON.stringify({ main: "setup.cjs", output: "sea-prep.blob", disableExperimentalSEAWarning: true, useSnapshot: false, useCodeCache: false, assets: { "config.json": "config.json", "enclawed-code.deb": "enclawed-code.deb", "app.tgz": "app.tgz" } }, null, 2),
      );
      execFileSync(node, ["--experimental-sea-config", "sea-config.json"], { cwd: a, stdio: "inherit" });
      const exe = await nodeFile(nodeVersion, `win-${arch}/node.exe`, sums);
      let buf = stripSignature(Buffer.from(fs.readFileSync(exe)));
      if (icons) {
        replaceIcon(buf, icons);
      }
      const name = `EnclawedCode-Setup-${version}-windows-${arch}.exe`;
      const target = path.join(a, name);
      fs.writeFileSync(target, buf);
      await pj.inject(target, "NODE_SEA_BLOB", fs.readFileSync(path.join(a, "sea-prep.blob")), { sentinelFuse: SEA_FUSE, overwrite: true });
      buf = fs.readFileSync(target);
      setSubsystem(buf, 2); // a window program: Windows opens no console for it
      const info = inspectExe(buf);
      if (info.machine !== MACHINE[arch] || info.subsystem !== 2 || !info.fuse || (icons && info.icons !== icons.length)) {
        throw new Error(`${name}: ${JSON.stringify(info)}`);
      }
      fs.writeFileSync(path.join(OUT, name), buf);
      const hash = sha256(buf);
      fs.writeFileSync(path.join(OUT, `${name}.sha256`), `${hash}  ${name}\n`);
      say(`    ${name}  ${(buf.length / 1048576).toFixed(1)} MB  machine 0x${info.machine.toString(16)}  subsystem ${info.subsystem}\n    sha256 ${hash}`);
    }
  } finally {
    fs.rmSync(work, { recursive: true, force: true });
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).catch((err) => {
    process.stderr.write(`build: ${err?.stack ?? err}\n`);
    process.exit(1);
  });
}
