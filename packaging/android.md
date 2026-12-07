# Enclawed Code for Android

The Android app is a client of a computer running Enclawed Code with phone access on
(`ecwctl web --lan`). It finds or pairs with that computer and shows its Enclawed Code web
UI in a WebView. It never runs Enclawed Code itself: every tool call is still decided by
Enclawed on the computer.

- Package `com.enclawed.code`, Android 8.0 (API 26) and later, targets API 35.
- Java, no AndroidX. One library: ZXing Android Embedded (Apache-2.0) for the QR scanner.
  No analytics, no Firebase, no Play Services; WebView Safe Browsing and metrics are off.
- No cleartext traffic. Every connection to a computer is pinned to the SHA-256 of the
  certificate it was paired with (the certificate is self-signed and named after an IP).
  The WebView stays on the paired computer's origin; other links open in the browser.
- The saved sign-in tokens stay in the app's private storage and are excluded from backups
  and device transfers.

## Pairing

- **Scan the code** on the computer's screen, or open it with the phone's camera app: the
  QR code holds `enclawedcode://pair?u=<https base URL>&t=<token>&fp=<cert SHA-256>&n=<name>`.
- **Type the link**: paste the same `enclawedcode://pair?…` link.
- **Find computers on this network**: DNS-SD `_enclawedcode._tcp` (TXT `v`, `n`, `fp`, `p`).
  Tapping one asks the computer to pair (`POST /api/pair/request {device}` returns
  `{rid, name, check}`); type the 6-digit code it shows and check that it shows the same
  `XXXX-XXXX` (computed by the app from the fingerprint), then `POST /api/pair/confirm
  {rid, code}` returns `{token}`. Both requests carry the header `X-Enclawed-Code: 1`.
- The WebView then opens `<url>/?t=<token>`; the computer trades the token for an HttpOnly
  cookie and redirects to `/`.

Long-press a computer on the home screen to forget it.

## Build

```sh
scripts/build-android.sh            # with this machine's JAVA_HOME (JDK 17) and ANDROID_HOME (default)
scripts/build-android.sh --docker   # in Docker (builds android/docker/Dockerfile the first time)
```

A local build needs platform android-35 and build-tools 35.0.0 in `ANDROID_HOME`. The Docker
image (Temurin JDK 17, Android command-line tools checked by SHA-256) accepts Google's Android
SDK license when it is built. Gradle is the pinned wrapper (8.9, distribution checked by
SHA-256) with Android Gradle Plugin 8.7.3.

The build runs the unit tests (pairing links, check strings, fingerprints), builds the
signed release APK and checks it (`apksigner verify`, `aapt2 dump badging`, `zipalign -c`),
then writes:

- `dist/android/EnclawedCode-<version>.apk` and `EnclawedCode-<version>.apk.sha256`
  (version from `package.json`; versionCode = major·10000 + minor·100 + patch)
- a copy in the Windows user's Downloads folder when run in WSL (or in `$ECW_APK_COPY_TO`).

## The release key

The APK is signed with `~/.config/enclawed-code-release/android-release.jks` (alias
`enclawedcode`, RSA 4096, PKCS12, valid 30 years); its password is in
`android-release.pass` next to it. The build script makes both the first time if they are
missing (`ECW_ANDROID_KEYDIR` chooses another directory). They are never in the repository.

**Back up both files.** Android installs an update only when it is signed with the same key:
without it, a new version cannot install over the app, and every phone would have to
uninstall it (losing its pairings) first.

## Install

Copy `EnclawedCode-<version>.apk` to the phone and open it (Android asks to allow installs
from that source the first time); its SHA-256 is in the `.sha256` file. Or, with USB debugging
on: `adb install -r dist/android/EnclawedCode-<version>.apk`.

A computer running Enclawed Code in WSL needs `networkingMode=mirrored` in `.wslconfig` so
phones on the Wi-Fi can reach it.
