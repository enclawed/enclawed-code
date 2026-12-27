#!/bin/bash
# Enclawed Code.app's program (Contents/MacOS/EnclawedCode): opens Enclawed Code in the
# browser. A bash script, not a binary, so there is nothing to sign.
#
#  1. Node.js @NODE_VERSION@ for this Mac (Apple silicon or Intel), downloaded from nodejs.org
#     the first time into ~/Library/Application Support/Enclawed Code/node, and used only
#     when its SHA-256 is the one written here when the app was built.
#  2. If the app was replaced by another version, the Enclawed Code it started before is
#     stopped first (its pid and version are kept in the Application Support folder).
#  3. `ecwctl web --no-open` from Contents/Resources/app, in the background: it prints
#     "Enclawed Code: <address>", either its own or that of the one already running.
#  4. That address opens in the default browser.
#
# Made from packaging/macos/launcher.sh by packaging/macos/build.sh (the @...@ values).
# bash 3.2 (macOS's own): no bash 4 features.
set -u

APP_VERSION="@APP_VERSION@"
NODE_VERSION="v@NODE_VERSION@"
SHA_X64="@SHA_X64@"
SHA_ARM64="@SHA_ARM64@"

RES="$(cd "$(dirname "$0")/../Resources" && pwd)"
APP="${ECWCODE_APP_DIR:-$HOME/Library/Application Support/Enclawed Code}"
MIRROR="${ECWCODE_NODE_MIRROR:-https://nodejs.org/dist}"
OPEN="${ECWCODE_OPEN:-/usr/bin/open}"
CLI="$RES/app/bin/ecwctl.mjs"
TITLE="Enclawed Code"

# The person's claude: Claude Code's installer (~/.local/bin), Homebrew (Apple silicon, Intel).
export PATH="$HOME/.local/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:${PATH:-}"

log() { echo "$(date -u +%FT%TZ) $1" >>"$APP/launcher.log" 2>/dev/null; }
osa() { /usr/bin/osascript - "$@" >/dev/null 2>&1; }
note() {
  [ -n "${ECWCODE_QUIET:-}" ] || osa "$1" "$TITLE" <<'EOF'
on run argv
  display notification (item 1 of argv) with title (item 2 of argv)
end run
EOF
}
fail() {
  echo "enclawed-code: $1" >&2
  log "launch failed: $1"
  [ -n "${ECWCODE_QUIET:-}" ] || osa "$1" "$TITLE" <<'EOF'
on run argv
  display dialog (item 1 of argv) buttons {"OK"} default button "OK" with icon stop with title (item 2 of argv)
end run
EOF
  exit 1
}
sha256() { /usr/bin/shasum -a 256 "$1" | cut -d' ' -f1; }
if [ "$(sysctl -n hw.optional.arm64 2>/dev/null)" = "1" ]; then ARCH=arm64; else ARCH=x64; fi
if [ "$ARCH" = arm64 ]; then SHA="$SHA_ARM64"; else SHA="$SHA_X64"; fi

mkdir -p "$APP" || fail "Could not create Enclawed Code's folder $APP."
log "launch: Enclawed Code $APP_VERSION from $RES ($ARCH)"
# Opened from the disk image (its volume, or a second copy of it, "Enclawed Code 1"): the paths Enclawed Code writes into Claude Code's settings
# (VS Code's process wrapper, hooks) would vanish with it. From a copy macOS runs from a
# temporary place (App Translocation, a downloaded app not moved by Finder), the same:
# say so, but go on.
case "$RES" in
  "/Volumes/Enclawed Code/"* | "/Volumes/Enclawed Code "[0-9]*/*)
    [ -n "${ECWCODE_ANY_PLACE:-}" ] || fail "Drag Enclawed Code onto Applications first, then open it from your Applications folder." ;;
  */AppTranslocation/*)
    log "running translocated from $RES"
    note "Move Enclawed Code into your Applications folder (drag it there in Finder), then open it again." ;;
esac
[ -f "$CLI" ] || fail "Enclawed Code is incomplete ($CLI is missing). Drag Enclawed Code from its disk image to Applications again."

# 1. Node.js, checked.
NODE="$APP/node/bin/node"
WANT="$NODE_VERSION darwin-$ARCH $SHA"
if [ ! -x "$NODE" ] || [ "$(cat "$APP/node/enclawed-code-node.txt" 2>/dev/null)" != "$WANT" ]; then
  note "Getting Node.js for Enclawed Code (about 50 MB), the first time only …"
  NAME="node-$NODE_VERSION-darwin-$ARCH.tar.gz"
  DL="$APP/download"
  rm -rf "$DL"
  mkdir -p "$DL" || fail "Could not write to $APP."
  log "downloading $MIRROR/$NODE_VERSION/$NAME"
  /usr/bin/curl -fsSL --retry 3 -o "$DL/$NAME" "$MIRROR/$NODE_VERSION/$NAME" \
    || fail "Could not download Node.js from $MIRROR. Check this Mac's internet connection and open Enclawed Code again."
  GOT="$(sha256 "$DL/$NAME")"
  if [ "$GOT" != "$SHA" ]; then
    rm -rf "$DL"
    fail "The Node.js download does not match its expected fingerprint, so it was not used (SHA-256 $GOT, expected $SHA). Try again later."
  fi
  rm -rf "$APP/node.partial" && mkdir -p "$APP/node.partial"
  tar -xzf "$DL/$NAME" -C "$APP/node.partial" --strip-components=1 || fail "Could not unpack Node.js into $APP."
  [ -x "$APP/node.partial/bin/node" ] || fail "The Node.js download has no node program."
  echo "$WANT" >"$APP/node.partial/enclawed-code-node.txt"
  rm -rf "$APP/node.old"
  [ -d "$APP/node" ] && mv "$APP/node" "$APP/node.old"
  mv "$APP/node.partial" "$APP/node" || fail "Could not put Node.js in place in $APP."
  rm -rf "$APP/node.old" "$DL"
  log "Node.js $NODE_VERSION darwin-$ARCH installed"
fi

# 2. Another version of the app started the Enclawed Code that is running: stop it first.
OLD_PID="$(cat "$APP/server.pid" 2>/dev/null)"
OLD_VERSION="$(cat "$APP/server.version" 2>/dev/null)"
case "$OLD_PID" in
  '' | *[!0-9]*) OLD_PID="" ;;
esac
if [ -n "$OLD_PID" ] && [ "$OLD_VERSION" != "$APP_VERSION" ] && kill -0 "$OLD_PID" 2>/dev/null \
  && ps -p "$OLD_PID" -o command= 2>/dev/null | grep -q 'ecwctl\.mjs web'; then
  log "stopping Enclawed Code $OLD_VERSION (pid $OLD_PID) for $APP_VERSION"
  kill -TERM "$OLD_PID" 2>/dev/null
  i=0
  while kill -0 "$OLD_PID" 2>/dev/null && [ "$i" -lt 50 ]; do
    sleep 0.1
    i=$((i + 1))
  done
  kill -0 "$OLD_PID" 2>/dev/null && kill -KILL "$OLD_PID" 2>/dev/null
  rm -f "$APP/server.pid" "$APP/server.version"
fi

# 3. Start Enclawed Code (or find the one running): it prints its address.
OUT="$APP/launch-$$.out"
cd "$HOME" 2>/dev/null || cd / || exit 1
unset ECWCODE_SESSION
ECWCODE_DESKTOP=macos nohup "$NODE" "$CLI" web --no-open >"$OUT" 2>&1 </dev/null &
PID=$!
URL=""
i=0
while [ "$i" -lt 600 ]; do
  URL="$(sed -n 's/^Enclawed Code: \(http:\/\/127\.0\.0\.1:[0-9][0-9]*\/[^ ]*\)$/\1/p' "$OUT" 2>/dev/null | head -n 1)"
  [ -n "$URL" ] && break
  kill -0 "$PID" 2>/dev/null || break
  sleep 0.1
  i=$((i + 1))
done
if [ -z "$URL" ]; then
  # One more look: the program may have printed the address and exited (one already running).
  URL="$(sed -n 's/^Enclawed Code: \(http:\/\/127\.0\.0\.1:[0-9][0-9]*\/[^ ]*\)$/\1/p' "$OUT" 2>/dev/null | head -n 1)"
fi
if [ -z "$URL" ]; then
  WHY="$(tail -n 5 "$OUT" 2>/dev/null)"
  log "no address from ecwctl web (pid $PID): $WHY"
  kill -0 "$PID" 2>/dev/null && kill -TERM "$PID" 2>/dev/null
  rm -f "$OUT"
  fail "Enclawed Code did not start. ${WHY:-It printed nothing.} (Details: $APP/launcher.log)"
fi
# One that found Enclawed Code already running exits right after printing its address.
i=0
while kill -0 "$PID" 2>/dev/null && [ "$i" -lt 10 ]; do
  sleep 0.1
  i=$((i + 1))
done
if kill -0 "$PID" 2>/dev/null; then
  # This one is the server: keep its output as its log, and its pid and version.
  mv -f "$OUT" "$APP/server.log"
  echo "$PID" >"$APP/server.pid"
  echo "$APP_VERSION" >"$APP/server.version"
  log "started Enclawed Code $APP_VERSION (pid $PID)"
else
  rm -f "$OUT"
  log "Enclawed Code is already running"
fi

# 4. The browser.
"$OPEN" "$URL" >/dev/null 2>&1 || fail "Could not open your browser. Open this address in it: $URL"
exit 0
