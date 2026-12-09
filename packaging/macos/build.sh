#!/usr/bin/env bash
# Build Enclawed Code's macOS disk image, for people who never open a terminal:
# they drag "Enclawed Code" to Applications and open it, and Enclawed Code opens
# in their browser (ecwctl web: Claude Code sessions, Enclawed's questions and the
# control panel).
#
#   dist/macos/EnclawedCode-<version>-macos.dmg         Enclawed Code.app (Apple silicon and Intel),
#                                                       a shortcut to Applications, "Read me first.txt"
#   dist/macos/EnclawedCode-<version>-macos.dmg.sha256
#
# The app holds the npm package with its production dependencies (pure JavaScript)
# and a bash launcher (packaging/macos/launcher.sh): nothing to sign, nothing built for
# one processor. The launcher downloads the Node.js release pinned in
# packaging/linux/build.sh on first run, checked against the SHA-256 nodejs.org
# publishes for it (fetched here, written into the launcher).
#
# Usage: packaging/macos/build.sh
#   ECW_PACK_TARBALL  the `npm pack` of this checkout (default dist/pack/enclawed-code-<version>.tgz)
# Needs: node, npm, curl, inkscape (the icon), xorrisofs (apt install xorriso) and dmg
# (libdmg-hfsplus, github.com/fanquake/libdmg-hfsplus), on PATH or in ~/.local/bin.
# Runs on Linux; the image is made as Bitcoin Core makes its own (ISO 9660 with Rock
# Ridge, compressed into a .dmg).
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
VERSION="$(node -p 'require(process.argv[1]).version' "$ROOT/package.json")"
NODE_VERSION="$(sed -n 's/^NODE_VERSION="\([0-9.]*\)"$/\1/p' "$ROOT/packaging/linux/build.sh")"
[ -n "$NODE_VERSION" ] || { echo "no NODE_VERSION in packaging/linux/build.sh" >&2; exit 1; }
TARBALL="${ECW_PACK_TARBALL:-$ROOT/dist/pack/enclawed-code-$VERSION.tgz}"
[ -s "$TARBALL" ] || { echo "no package tarball at $TARBALL (npm pack, or set ECW_PACK_TARBALL)" >&2; exit 1; }
OUT="$ROOT/dist/macos"
NAME="EnclawedCode-$VERSION-macos.dmg"
VOLUME="Enclawed Code"
BUNDLE="Enclawed Code.app"
EXE="EnclawedCode"

tool() {
  local d
  for d in $(printf '%s' "${PATH:-}" | tr ':' ' ') "$HOME/.local/bin"; do
    if [ -x "$d/$1" ]; then echo "$d/$1"; return 0; fi
  done
  echo "needs $1: $2" >&2
  exit 1
}
XORRISOFS="$(tool xorrisofs 'apt install xorriso')"
DMG="$(tool dmg 'libdmg-hfsplus, github.com/fanquake/libdmg-hfsplus')"
INKSCAPE="$(tool inkscape 'apt install inkscape')"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/ecw-macos-pkg-XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
STAGE="$WORK/dmg"
CONTENTS="$STAGE/$BUNDLE/Contents"
mkdir -p "$OUT" "$CONTENTS/MacOS" "$CONTENTS/Resources/app"

# 1. The SHA-256 of Node.js for each Mac, as nodejs.org publishes them.
curl -fsSL -o "$WORK/SHASUMS256.txt" "https://nodejs.org/dist/v${NODE_VERSION}/SHASUMS256.txt"
sum() { awk -v f="node-v${NODE_VERSION}-darwin-$1.tar.gz" '$2==f{print $1}' "$WORK/SHASUMS256.txt"; }
SHA_X64="$(sum x64)"
SHA_ARM64="$(sum arm64)"
for s in "$SHA_X64" "$SHA_ARM64"; do
  [[ "$s" =~ ^[0-9a-f]{64}$ ]] || { echo "no SHA-256 for Node.js v$NODE_VERSION darwin in SHASUMS256.txt" >&2; exit 1; }
done

# 2. Enclawed Code itself: the npm package, with its pinned production dependencies.
tar -xzf "$TARBALL" -C "$CONTENTS/Resources/app" --strip-components=1
( cd "$CONTENTS/Resources/app" && npm ci --omit=dev --omit=optional --ignore-scripts --no-audit --no-fund --silent )
# As in the Linux package: programs that run the app's own Node (the one the launcher
# downloads), and the marker that makes the GUIs name them (src/gui-cli.mjs): VS Code's
# and the Claude desktop app's process wrapper then work on a Mac without Node on PATH.
mkdir -p "$CONTENTS/Resources/bin"
for prog in ecwcode ecwctl ecwcode-wrap ecwcode-hook; do
  cat >"$CONTENTS/Resources/bin/$prog" <<SH
#!/bin/sh
exec "\$HOME/Library/Application Support/Enclawed Code/node/bin/node" "\$(cd "\$(dirname "\$0")/../app/bin" && pwd)/$prog.mjs" "\$@"
SH
  chmod 0755 "$CONTENTS/Resources/bin/$prog"
done
touch "$CONTENTS/Resources/.enclawed-code-package"

# 3. The launcher, with this build's values.
sed -e "s/@APP_VERSION@/$VERSION/g" -e "s/@NODE_VERSION@/$NODE_VERSION/g" \
  -e "s/@SHA_X64@/$SHA_X64/g" -e "s/@SHA_ARM64@/$SHA_ARM64/g" \
  "$HERE/launcher.sh" >"$CONTENTS/MacOS/$EXE"
chmod 0755 "$CONTENTS/MacOS/$EXE"
if grep -q '@[A-Z_0-9]*@' "$CONTENTS/MacOS/$EXE"; then
  echo "launcher still has a @...@ value" >&2
  exit 1
fi
bash -n "$CONTENTS/MacOS/$EXE"

# 4. The icon: the Enclawed Code mark on Apple's icon grid (a shape 824 of 1024, rounded 185).
# shellcheck disable=SC2016 # JavaScript, not shell
node --input-type=module -e '
  import fs from "node:fs";
  const [mark, out] = process.argv.slice(1);
  const src = fs.readFileSync(mark, "utf8");
  const inner = src.replace(/^[\s\S]*?<svg[^>]*>/, "").replace(/<\/svg>\s*$/, "").replace(/<!--[\s\S]*?-->/g, "");
  const vb = /viewBox="([^"]+)"/.exec(src)[1].split(/\s+/).map(Number);
  const m = 100, body = 1024 - 2 * m, r = 185;
  const mh = body * 0.64, mw = mh * (vb[2] / vb[3]);
  fs.writeFileSync(out, `<svg xmlns="http://www.w3.org/2000/svg" width="1024" height="1024" viewBox="0 0 1024 1024">
<defs><linearGradient id="g" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#ffffff"/><stop offset="1" stop-color="#e3eef7"/></linearGradient></defs>
<rect x="${m}" y="${m}" width="${body}" height="${body}" rx="${r}" fill="url(#g)"/>
<rect x="${m + 2}" y="${m + 2}" width="${body - 4}" height="${body - 4}" rx="${r - 2}" fill="none" stroke="#0284C7" stroke-opacity=".18" stroke-width="4"/>
<svg x="${(1024 - mw) / 2}" y="${(1024 - mh) / 2}" width="${mw}" height="${mh}" viewBox="${vb.join(" ")}">${inner}</svg>
</svg>
`);
' "$ROOT/assets/brand/enclawed-code-mark.svg" "$WORK/icon.svg"
SIZES="16 32 64 128 256 512 1024"
for size in $SIZES; do
  "$INKSCAPE" --export-type=png --export-filename="$WORK/icon-$size.png" -w "$size" -h "$size" "$WORK/icon.svg" >/dev/null 2>&1
done
# An .icns file: PNG images under their type codes (as installer/pe.mjs's icnsFile in crowdcode).
# shellcheck disable=SC2016 # JavaScript, not shell
node --input-type=module -e '
  import fs from "node:fs";
  const [dir, out] = process.argv.slice(1);
  const types = [["icp4", 16], ["icp5", 32], ["icp6", 64], ["ic07", 128], ["ic08", 256], ["ic09", 512], ["ic10", 1024], ["ic11", 32], ["ic12", 64], ["ic13", 256], ["ic14", 512]];
  const parts = [];
  for (const [type, size] of types) {
    const png = fs.readFileSync(`${dir}/icon-${size}.png`);
    const h = Buffer.alloc(8);
    h.write(type, 0, "latin1");
    h.writeUInt32BE(png.length + 8, 4);
    parts.push(h, png);
  }
  const body = Buffer.concat(parts);
  const h = Buffer.alloc(8);
  h.write("icns", 0, "latin1");
  h.writeUInt32BE(body.length + 8, 4);
  fs.writeFileSync(out, Buffer.concat([h, body]));
' "$WORK" "$CONTENTS/Resources/$EXE.icns"

# 5. Info.plist.
cat >"$CONTENTS/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleDevelopmentRegion</key>
	<string>en</string>
	<key>CFBundleExecutable</key>
	<string>$EXE</string>
	<key>CFBundleIconFile</key>
	<string>$EXE</string>
	<key>CFBundleIdentifier</key>
	<string>com.enclawed.code</string>
	<key>CFBundleInfoDictionaryVersion</key>
	<string>6.0</string>
	<key>CFBundleName</key>
	<string>Enclawed Code</string>
	<key>CFBundleDisplayName</key>
	<string>Enclawed Code</string>
	<key>CFBundlePackageType</key>
	<string>APPL</string>
	<key>CFBundleShortVersionString</key>
	<string>$VERSION</string>
	<key>CFBundleVersion</key>
	<string>$VERSION</string>
	<key>LSMinimumSystemVersion</key>
	<string>12.0</string>
	<key>LSApplicationCategoryType</key>
	<string>public.app-category.developer-tools</string>
	<key>NSHumanReadableCopyright</key>
	<string>Copyright © Enclawed, Inc. MIT License.</string>
	<key>NSHighResolutionCapable</key>
	<true/>
</dict>
</plist>
PLIST
printf 'APPL????' >"$CONTENTS/PkgInfo"

# 6. The disk image: the app, a shortcut to Applications to drag it onto, and a note.
ln -s /Applications "$STAGE/Applications"
cat >"$STAGE/Read me first.txt" <<TXT
Enclawed Code $VERSION for macOS (12 Monterey and later; Apple silicon and Intel)

INSTALL
Drag "Enclawed Code" onto "Applications", then open it from your Applications
folder (or Launchpad).

THE FIRST TIME YOU OPEN IT
Enclawed Code is not signed by Apple yet, so macOS asks before it opens it:
  - Right-click (or Control-click) "Enclawed Code" in Applications, choose Open,
    then Open again.
  - If macOS only offers "Done" or "Move to Trash" (macOS 15 Sequoia and later):
    choose Done, open System Settings > Privacy & Security, scroll down to
    "Enclawed Code was blocked", click "Open Anyway", and confirm.
You only do this once. The first launch also downloads Node.js (about 50 MB)
from nodejs.org and checks its fingerprint; that takes a minute.

WHAT IT DOES
Enclawed Code opens in your web browser, on this Mac only (an address on
127.0.0.1 that no other computer can reach). There you run Claude Code in any
project folder, and Enclawed checks every action before it runs: file changes
keep the version before them, so you can restore them; actions with lasting
effects ask you first, on the page; every decision is recorded in a
tamper-evident log. Claude Code itself is your own installation; the page helps
you install it if it is missing.

Opening the app again while Enclawed Code is running brings you back to the
same page. To stop it, use "Quit" on the page.

UPDATING
Drag the new version onto Applications and replace the old one. The next time
you open it, the old version still running is stopped first.

UNINSTALLING
Quit Enclawed Code on the page, move "Enclawed Code" from Applications to the
Trash, and, if you like, delete the folder
  ~/Library/Application Support/Enclawed Code
(Node.js and launch logs). Enclawed Code's settings, file history and audit log
stay in the hidden folder .enclawed in your home folder (delete it too to
remove them; the audit log is the record of what Claude Code did).

More: https://enclawed.com/enclawed-code
TXT

rm -f "$OUT/$NAME" "$OUT/$NAME.sha256"
"$XORRISOFS" -D -l -V "$VOLUME" -no-pad -r -dir-mode 0755 -o "$WORK/image.iso" "$STAGE" 2>"$WORK/xorrisofs.log" \
  || { cat "$WORK/xorrisofs.log" >&2; exit 1; }
"$DMG" "$WORK/image.iso" "$OUT/$NAME" >/dev/null
( cd "$OUT" && sha256sum "$NAME" | tee "$NAME.sha256" )
