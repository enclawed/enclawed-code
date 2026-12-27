#!/usr/bin/env bash
# Builds the Enclawed Code Android app: tests, signed release APK, checks.
#
#   scripts/build-android.sh            build with this machine's JAVA_HOME (JDK 17) and
#   scripts/build-android.sh --local    ANDROID_HOME (platform 35, build-tools 35.0.0); the default
#   scripts/build-android.sh --docker   build in Docker (android/docker/Dockerfile; the image is
#                                       built the first time)
#
# Writes dist/android/EnclawedCode-<version>.apk and its .sha256 (version from package.json).
# Signs with the release key in ~/.config/enclawed-code-release/ (made on first use; back it up:
# without it, updates cannot install over the app). Copies the APK to the Windows user's
# Downloads folder on WSL (or to $ECW_APK_COPY_TO when set).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
KEYDIR="${ECW_ANDROID_KEYDIR:-$HOME/.config/enclawed-code-release}"
KEY="$KEYDIR/android-release.jks"
PASS="$KEYDIR/android-release.pass"
IMAGE="enclawed-code-android-build"
VOLUME="enclawed-code-android-gradle"
MODE="local"
case "${1:-}" in
  "" | --local) MODE="local" ;;
  --docker) MODE="docker" ;;
  *) echo "usage: scripts/build-android.sh [--local | --docker]" >&2; exit 2 ;;
esac

VERSION="$(node -p "require('$ROOT/package.json').version")"
echo "Enclawed Code for Android ${VERSION} (${MODE} build)"

# --- the release key (never in the repository) ---
if [ ! -f "$KEY" ]; then
  echo "No release key yet: making one in $KEYDIR"
  mkdir -p "$KEYDIR"
  chmod 700 "$KEYDIR"
  ( umask 077; head -c 48 /dev/urandom | base64 | tr -d '/+=\n' > "$PASS" )
  chmod 600 "$PASS"
  "${JAVA_HOME:+$JAVA_HOME/bin/}keytool" -genkeypair -keystore "$KEY" -storetype PKCS12 -alias enclawedcode \
    -keyalg RSA -keysize 4096 -validity 10958 \
    -dname "CN=Enclawed Code, O=Enclawed Inc." \
    -storepass:file "$PASS" -keypass:file "$PASS" > /dev/null
  chmod 600 "$KEY"
  echo "Made $KEY. Back it up (and $PASS): without it, updates cannot install over the app."
fi
[ -f "$PASS" ] || { echo "missing $PASS (the key's password)" >&2; exit 1; }

# --- build ---
rm -rf "$ROOT/android/app/build/outputs/apk/release" "$ROOT/android/app/build/verify"
if [ "$MODE" = "docker" ]; then
  HASH="$(sha256sum "$ROOT/android/docker/Dockerfile" | cut -c1-12)"
  if ! docker image inspect "$IMAGE:$HASH" > /dev/null 2>&1; then
    docker build -t "$IMAGE:$HASH" "$ROOT/android/docker"
  fi
  docker volume create "$VOLUME" > /dev/null
  docker run --rm \
    --user "$(id -u):$(id -g)" \
    -v "$ROOT:/work" \
    -v "$VOLUME:/gradle" \
    -v "$KEYDIR:/keys:ro" \
    -e ECW_KEYSTORE=/keys/android-release.jks \
    -e ECW_KEYSTORE_PASS_FILE=/keys/android-release.pass \
    -w /work/android \
    "$IMAGE:$HASH" ./docker/build-in-container.sh
else
  : "${JAVA_HOME:?set JAVA_HOME to a JDK 17}" "${ANDROID_HOME:?set ANDROID_HOME to the Android SDK}"
  ( cd "$ROOT/android" && ECW_KEYSTORE="$KEY" ECW_KEYSTORE_PASS_FILE="$PASS" ./docker/build-in-container.sh )
fi

# --- results ---
DIST="$ROOT/dist/android"
APK="$DIST/EnclawedCode-${VERSION}.apk"
mkdir -p "$DIST"
cp "$ROOT/android/app/build/outputs/apk/release/app-release.apk" "$APK"
( cd "$DIST" && sha256sum "EnclawedCode-${VERSION}.apk" > "EnclawedCode-${VERSION}.apk.sha256" )
echo
grep -E "^Signer #1 certificate (DN|SHA-256)|^Verified using" "$ROOT/android/app/build/verify/apksigner.txt" || true
grep -E "^package:|^(min|target)SdkVersion|^application-label:" "$ROOT/android/app/build/verify/badging.txt" || true
echo "APK:    $APK ($(stat -c %s "$APK") bytes)"
echo "SHA256: $(cut -d' ' -f1 "$APK.sha256")"

# --- a copy for the Windows side (WSL) ---
DEST="${ECW_APK_COPY_TO:-}"
CMD="$(command -v cmd.exe || true)"
# WSL without the Windows PATH appended: cmd.exe is still at its usual place.
[ -z "$CMD" ] && [ -x /mnt/c/Windows/System32/cmd.exe ] && CMD=/mnt/c/Windows/System32/cmd.exe
if [ -z "$DEST" ] && [ -n "$CMD" ] && command -v wslpath > /dev/null 2>&1; then
  WINPROFILE="$(cd /mnt/c 2>/dev/null && "$CMD" /c 'echo %USERPROFILE%' 2>/dev/null | tr -d '\r' || true)"
  [ -n "$WINPROFILE" ] && DEST="$(wslpath "$WINPROFILE" 2>/dev/null)/Downloads"
fi
if [ -n "$DEST" ] && [ -d "$DEST" ]; then
  cp "$APK" "$APK.sha256" "$DEST/"
  echo "Copied to $DEST"
fi
