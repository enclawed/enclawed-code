#!/usr/bin/env bash
# Build Enclawed Code's Linux packages, with their own Node (no Node needed on
# the machine) and a menu entry that opens Enclawed Code in the browser (ecwctl web:
# Claude Code sessions, Enclawed's questions and the control panel, no terminal):
#
#   dist/linux/enclawed-code_<version>_<arch>.deb      the program, in /opt/enclawed-code
#   dist/linux/enclawed-code-managed_<version>_all.deb  Enclawed's hooks for every Claude Code
#                                                      session on the machine (organization
#                                                      settings: an administrator's choice)
#
# Usage: packaging/linux/build.sh [x64|arm64]   (default: this machine's)
# Needs: node, npm, dpkg-deb, curl, xz. Run from a clean checkout of the release.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
NODE_VERSION="22.23.5"
ARCH="${1:-$(uname -m | sed 's/x86_64/x64/;s/aarch64/arm64/')}"
case "$ARCH" in
  x64) DEB_ARCH=amd64 ;;
  arm64) DEB_ARCH=arm64 ;;
  *) echo "unsupported architecture: $ARCH (x64 or arm64)" >&2; exit 2 ;;
esac
VERSION="$(node -p 'require(process.argv[1]).version' "$ROOT/package.json")"
OUT="$ROOT/dist/linux"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/ecw-linux-pkg-XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
PREFIX=/opt/enclawed-code
STAGE="$WORK/root"
mkdir -p "$OUT" "$STAGE$PREFIX/bin" "$STAGE/usr/bin" "$STAGE/usr/share/applications" "$STAGE/usr/share/icons/hicolor/scalable/apps" "$STAGE/DEBIAN"

# 1. Node, checked against the release's published SHA-256 sums.
NODE_DIR="node-v${NODE_VERSION}-linux-${ARCH}"
CACHE="${ECW_NODE_CACHE:-$ROOT/.node-cache}"
mkdir -p "$CACHE"
if [ ! -s "$CACHE/$NODE_DIR.tar.xz" ]; then
  curl -fsSL -o "$CACHE/$NODE_DIR.tar.xz.part" "https://nodejs.org/dist/v${NODE_VERSION}/${NODE_DIR}.tar.xz"
  mv "$CACHE/$NODE_DIR.tar.xz.part" "$CACHE/$NODE_DIR.tar.xz"
fi
curl -fsSL -o "$WORK/SHASUMS256.txt" "https://nodejs.org/dist/v${NODE_VERSION}/SHASUMS256.txt"
want="$(awk -v f="$NODE_DIR.tar.xz" '$2==f{print $1}' "$WORK/SHASUMS256.txt")"
have="$(sha256sum "$CACHE/$NODE_DIR.tar.xz" | cut -d' ' -f1)"
if [ -z "$want" ] || [ "$want" != "$have" ]; then
  echo "Node $NODE_DIR.tar.xz does not match its published SHA-256 ($have, expected $want)" >&2
  exit 1
fi
mkdir -p "$STAGE$PREFIX/node"
tar -xJf "$CACHE/$NODE_DIR.tar.xz" -C "$STAGE$PREFIX/node" --strip-components=1 "$NODE_DIR/bin/node" "$NODE_DIR/LICENSE"

# 2. Enclawed Code itself: the npm package as published (npm pack runs the same
#    build and checks), with its pinned dependencies (npm-shrinkwrap.json).
# ECW_PACK_TARBALL: an `npm pack` of this same checkout made earlier (one pack for every OS's package).
if [ -n "${ECW_PACK_TARBALL:-}" ]; then
  cp "$ECW_PACK_TARBALL" "$WORK/enclawed-code-$VERSION.tgz"
else
  ( cd "$ROOT" && npm pack --silent --pack-destination "$WORK" >/dev/null )
fi
mkdir -p "$STAGE$PREFIX/app"
tar -xzf "$WORK/enclawed-code-$VERSION.tgz" -C "$STAGE$PREFIX/app" --strip-components=1
( cd "$STAGE$PREFIX/app" && npm ci --omit=dev --omit=optional --ignore-scripts --no-audit --no-fund --silent )
touch "$STAGE$PREFIX/.enclawed-code-package"

# 3. Launchers that run the package's own Node.
for prog in ecwcode ecwctl ecwcode-wrap ecwcode-hook; do
  cat >"$STAGE$PREFIX/bin/$prog" <<SH
#!/bin/sh
exec "$PREFIX/node/bin/node" "$PREFIX/app/bin/$prog.mjs" "\$@"
SH
  chmod 0755 "$STAGE$PREFIX/bin/$prog"
done
for prog in ecwcode ecwctl ecwcode-wrap; do
  ln -s "$PREFIX/bin/$prog" "$STAGE/usr/bin/$prog"
done

# 4. The menu entry: Enclawed Code in the browser (sessions and the control panel), no terminal.
cp "$ROOT/assets/brand/enclawed-code-mark.svg" "$STAGE/usr/share/icons/hicolor/scalable/apps/enclawed-code.svg"
cat >"$STAGE/usr/share/applications/enclawed-code.desktop" <<DESKTOP
[Desktop Entry]
Type=Application
Name=Enclawed Code
GenericName=Claude Code, checked by Enclawed
Comment=Work with Claude Code in your browser; Enclawed checks every action and asks you here
Exec=$PREFIX/bin/ecwctl web
Icon=enclawed-code
Terminal=false
Categories=Development;Security;
Keywords=claude;ai;agent;security;
DESKTOP

INSTALLED_KB="$(du -sk "$STAGE$PREFIX" | cut -f1)"
cat >"$STAGE/DEBIAN/control" <<CONTROL
Package: enclawed-code
Version: $VERSION
Architecture: $DEB_ARCH
Maintainer: Alfredo Metere <alfredo.metere@enclawed.com>
Homepage: https://enclawed.com/enclawed-code
Section: devel
Priority: optional
Installed-Size: $INSTALLED_KB
Description: Every action Claude Code takes, checked before it runs
 Enclawed Code runs your own Claude Code with Enclawed's checks: file
 changes keep the version before them, actions with lasting effects ask
 you first, and every decision is recorded in a tamper-evident log.
 Open "Enclawed Code" from your applications menu to set it up and to
 connect VS Code; the terminal command is ecwcode. Includes Node.js.
CONTROL
dpkg-deb --root-owner-group -Zxz --build "$STAGE" "$OUT/enclawed-code_${VERSION}_${DEB_ARCH}.deb" >/dev/null

# 5. Organization settings: Enclawed's hooks for every Claude Code session on
#    the machine (the desktop app's Code tab, plain claude), locked.
MSTAGE="$WORK/managed"
mkdir -p "$MSTAGE/etc/claude-code/managed-settings.d" "$MSTAGE/DEBIAN"
# The build machine's own node writes it (the packaged node may be another architecture's).
node --input-type=module -e '
  const app = process.argv[1];
  const { hookCommand } = await import(app + "/src/settings.mjs");
  const { managedTemplate } = await import(app + "/src/managed.mjs");
  const command = hookCommand({ node: process.argv[2] + "/node/bin/node", hookBin: process.argv[2] + "/app/bin/ecwcode-hook.mjs", origin: "managed" });
  process.stdout.write(JSON.stringify(managedTemplate({ command }), null, 2) + "\n");
' "$STAGE$PREFIX/app" "$PREFIX" >"$MSTAGE/etc/claude-code/managed-settings.d/50-enclawed-code.json"
cat >"$MSTAGE/DEBIAN/conffiles" <<CONF
/etc/claude-code/managed-settings.d/50-enclawed-code.json
CONF
cat >"$MSTAGE/DEBIAN/control" <<CONTROL
Package: enclawed-code-managed
Version: $VERSION
Architecture: all
Depends: enclawed-code (= $VERSION)
Maintainer: Alfredo Metere <alfredo.metere@enclawed.com>
Homepage: https://enclawed.com/enclawed-code
Section: devel
Priority: optional
Description: Enclawed's checks for every Claude Code session on this machine
 Installs Enclawed's hooks as Claude Code's organization (managed) settings,
 so every Claude Code session on this machine is checked: the Claude desktop
 app's Code tab, VS Code, and plain claude in a terminal, for every user.
 The settings are locked: users' own hooks do not run. Install this only as
 the machine's administrator, deliberately.
CONTROL
dpkg-deb --root-owner-group -Zxz --build "$MSTAGE" "$OUT/enclawed-code-managed_${VERSION}_all.deb" >/dev/null

( cd "$OUT" && sha256sum "enclawed-code_${VERSION}_${DEB_ARCH}.deb" "enclawed-code-managed_${VERSION}_all.deb" )
