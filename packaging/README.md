# Enclawed Code's OS packages

Packages that install Enclawed Code with its own Node, and an applications-menu
entry, "Enclawed Code", that opens Enclawed Code in the browser (`ecwctl web`):
Claude Code sessions in any project folder, Enclawed's questions answered on the
page, phone access for the Android app, and the control panel. No terminal is
needed to work, set it up, connect VS Code, or restore a file. Claude Code
itself is the person's own installation, as with `npm i -g enclawed-code`.

| Platform | Build | Output |
|---|---|---|
| Linux (x64, arm64) | `packaging/linux/build.sh [x64\|arm64]` | `dist/linux/enclawed-code_<version>_<arch>.deb`, `dist/linux/enclawed-code-managed_<version>_all.deb` |
| macOS (12 and later; Apple silicon and Intel; a disk image to drag to Applications, see [macos.md](macos.md)) | `packaging/macos/build.sh` (runs on Linux) | `dist/macos/EnclawedCode-<version>-macos.dmg` (unsigned), `.sha256` |
| Windows 10 and 11 (x64, arm64; one program to double-click, WSL 2 when the PC has it, see [windows.md](windows.md)) | `node packaging/windows/build.mjs [x64] [arm64]` (runs on Linux) | `dist/windows/EnclawedCode-Setup-<version>-windows-<arch>.exe` (unsigned), `.sha256` |
| Android (8.0 and later; a client of `ecwctl web --lan`, see [android.md](android.md)) | `scripts/build-android.sh` | `dist/android/EnclawedCode-<version>.apk` (signed) |

`enclawed-code-managed` installs Enclawed's hooks as Claude Code's organization
(managed) settings in `/etc/claude-code/managed-settings.d/50-enclawed-code.json`,
so every Claude Code session on the machine is checked, the desktop app's Code
tab included. It is a separate package because it changes Claude Code for every
user of the machine and locks their own hooks off: installing it is the
administrator's decision.

The bundled Node is the release named in each build script, checked against the
SHA-256 sums Node.js publishes for it. The packages are not signed yet.
