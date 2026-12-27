# Enclawed Code for macOS

A disk image for people who never open a terminal: they open
`EnclawedCode-<version>-macos.dmg`, drag "Enclawed Code" onto "Applications", and
open it; Enclawed Code (`ecwctl web`) opens in their default browser.

- macOS 12 Monterey and later, Apple silicon and Intel: one app for both.
- Bundle id `com.enclawed.code`, version from `package.json`, icon rendered from
  `assets/brand/enclawed-code-mark.svg`.
- Not signed or notarized: the app's program is a bash script, so there is no binary to
  sign, but Gatekeeper still asks the first time (right-click > Open, or on macOS 15 and
  later System Settings > Privacy & Security > Open Anyway). The disk image's
  `Read me first.txt` says so.

## Build

```sh
packaging/macos/build.sh
```

Runs on Linux. Needs node, npm, curl, inkscape (the icon), `xorrisofs` (`apt install
xorriso`) and `dmg` from libdmg-hfsplus (github.com/fanquake/libdmg-hfsplus), on PATH or
in `~/.local/bin`. It uses the `npm pack` of the checkout at
`dist/pack/enclawed-code-<version>.tgz`, or the file named by `ECW_PACK_TARBALL`; it never
packs itself. Output: `dist/macos/EnclawedCode-<version>-macos.dmg` and its `.sha256`.

The image is ISO 9660 with Rock Ridge (it keeps the launcher executable and the
Applications shortcut a link), compressed into a UDIF `.dmg` by libdmg-hfsplus, as
Bitcoin Core builds its own on Linux.

## Layout

```
Enclawed Code (volume)
├── Enclawed Code.app/Contents/
│   ├── Info.plist, PkgInfo
│   ├── MacOS/EnclawedCode            the launcher (packaging/macos/launcher.sh)
│   └── Resources/
│       ├── EnclawedCode.icns
│       ├── app/                      the npm package, with its production dependencies
│       ├── bin/ecwcode, ecwctl,      sh programs that run app/bin/*.mjs with the app's Node
│       │   ecwcode-wrap, ecwcode-hook
│       └── .enclawed-code-package    so the GUIs name bin/ecwcode-wrap (src/gui-cli.mjs)
├── Applications -> /Applications
└── Read me first.txt
```

`app/` is the tarball extracted, then `npm ci --omit=dev --omit=optional --ignore-scripts`
(the dependencies are pure JavaScript, so installing them on Linux is fine).

## The launcher

`Contents/MacOS/EnclawedCode`, bash 3.2 (macOS's own). Its folder is
`~/Library/Application Support/Enclawed Code` (`launcher.log`, `server.log`,
`server.pid`, `server.version`, `node/`).

1. **Node.js**: the release pinned in `packaging/linux/build.sh`, for this Mac's processor
   (`node-v<V>-darwin-arm64.tar.gz` or `-darwin-x64.tar.gz`), downloaded from nodejs.org on
   the first launch into `node/`. The build fetches nodejs.org's `SHASUMS256.txt` and writes
   both archives' SHA-256 into the launcher; a download that does not match is refused and
   deleted. Notifications and error dialogs use `osascript`.
2. **Updates**: if `server.version` names another version than this app's and
   `server.pid` is still an `ecwctl.mjs web`, that process is stopped (TERM, then KILL
   after 5 s) before anything starts.
3. **Start**: `ECWCODE_DESKTOP=macos nohup node app/bin/ecwctl.mjs web --no-open` in the
   background, from the home folder, with `~/.local/bin`, `/opt/homebrew/bin` and
   `/usr/local/bin` first on PATH so the person's `claude` is found. The launcher waits
   (up to 60 s) for the line `Enclawed Code: http://127.0.0.1:<port>/?t=<token>`. If that
   process keeps running, it is the server: its output becomes `server.log` and its pid
   and version are written down. If it exits, it found the Enclawed Code already running
   (one per person) and printed that one's address.
4. **Open**: `open <address>`, the default browser.

The launcher refuses to run from the mounted disk image (the paths Enclawed Code writes
into Claude Code's settings would vanish with it) and, from a translocated copy, notifies
the person to move the app to Applications.

For testing on another system: `ECWCODE_APP_DIR` (the Application Support folder),
`ECWCODE_NODE_MIRROR`, `ECWCODE_OPEN` (the program that opens the address),
`ECWCODE_QUIET` (no notifications or dialogs), `ECWCODE_ANY_PLACE` (allow the disk
image).

## Uninstall

Quit on the page, move the app to the Trash, and delete
`~/Library/Application Support/Enclawed Code`.
