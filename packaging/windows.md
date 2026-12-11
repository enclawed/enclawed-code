# Enclawed Code for Windows

One program to double-click, for people who never open a terminal:
`EnclawedCode-Setup-<version>-windows-x64.exe` (Intel and AMD PCs) or `…-arm64.exe`
(Windows on Arm: Snapdragon laptops, NVIDIA RTX Spark). It installs Enclawed Code for the
person who runs it (no administrator), and Enclawed Code's page (`ecwctl web`) opens in
the default browser. Windows 10 and 11.

## What it does

The first run installs:

- the program in `%LOCALAPPDATA%\Programs\Enclawed Code\EnclawedCode.exe`;
- a Start menu entry, "Enclawed Code";
- an entry in Settings > Apps (`HKCU\…\Uninstall\EnclawedCode`) that runs `EnclawedCode.exe --uninstall`.

Every start then picks a mode, starts the page hidden, and opens it in the browser:

| Mode | When | What runs | `ECWCODE_DESKTOP` |
|---|---|---|---|
| WSL (full protection, sandboxed builds and scripts included) | `wsl.exe --status` works and WSL 2 can create a distribution | `/opt/enclawed-code/bin/ecwctl web --no-open` in a private WSL distribution, `EnclawedCode` | `windows-wsl` |
| Native (reduced protection: nothing is sandboxed; Enclawed Code on native Windows is untested) | otherwise | `node.exe app\bin\ecwctl.mjs web --no-open` | `windows-native` |

**Mirrored networking.** WSL 2 with `networkingMode=mirrored` in `.wslconfig` installs a
seccomp listener for every process in the WSL VM; Linux allows one per process, so the name
guard every sandboxed run starts under cannot install its own. The framework's containment check
finds this (the name guard's `probe`), Enclawed Code then asks about builds and scripts instead
of sandboxing them, and the page says so and how to change it. This is a property of the whole
WSL VM, not of the `EnclawedCode` distribution.

**WSL mode.** The first start takes about a minute on a fast connection and a few minutes on
a slow one. A small window says so and shows each step:

1. Download Ubuntu base 24.04 (the newest point release when the installer was built,
   `cdimage.ubuntu.com/ubuntu-base/releases/24.04.N/release/`, about 30 MB). The installer
   refuses a file whose SHA-256 differs from the one written into it at build time.
2. Run `wsl --import EnclawedCode "%LOCALAPPDATA%\Enclawed Code\wsl\EnclawedCode" <rootfs> --version 2`.
   This avoids Ubuntu's first-run questions.
3. As root, run `apt-get install ca-certificates curl` (Claude Code's installer needs curl).
   Then run `dpkg -i` on the `enclawed-code` `.deb` carried inside the installer (the same
   package as `packaging/linux/build.sh` builds).
4. Create a normal user named after the Windows user (lowercase, `[a-z0-9_-]`). Write
   `/etc/wsl.conf` with `[user] default=<name>` and `[interop] appendWindowsPath=false`, so
   Windows programs on the Windows PATH (a Windows `claude.exe` or `node.exe`) never stand in
   for the Linux ones.

After that, the page starts as that user. Its environment carries
`ECWCODE_DESKTOP=windows-wsl` and `ECWCODE_WINDOWS_USER=<the folder name under C:\Users>`,
both passed through `WSLENV`. WSL 2 forwards `127.0.0.1`, so Windows' browser opens the
page's own address. The installer checks that the page answers from Windows before it
opens the browser. If it does not, it says that `localhostForwarding` may be off. When a
newer installer has a different `.deb`, the next start installs it with `dpkg -i`.

**Native mode.** The first start downloads Node.js's `node-<v>-win-<arch>.zip` (the release
pinned in `packaging/linux/build.sh`, about 35 MB). The installer checks its SHA-256
against the value written into it, then unpacks it with `%SystemRoot%\System32\tar.exe`
into `%LOCALAPPDATA%\Enclawed Code\node`. It also unpacks the app carried inside it
(the npm package with its production dependencies) into `%LOCALAPPDATA%\Enclawed Code\app`.
The page's `PATH` starts with that Node and `%USERPROFILE%\.local\bin`, where Claude Code's
Windows installer puts `claude.exe`.

**Starting again.** The installer keeps the running page's address, pid, mode and version in
`%LOCALAPPDATA%\Enclawed Code\server.json`. Starting again while that page answers just
opens it again. A newer installer installs over the older copy: it quits the older page
(`POST /api/quit`, then `taskkill` if needed), replaces the files, and starts the new one.
If the installed program is running at that moment, it is renamed aside and deleted at the
next start.

**Progress and errors.** No console window opens at any point. A small window shows setup
progress. Failures appear in a message box that names the log,
`%LOCALAPPDATA%\Enclawed Code\setup.log`. The page's own output goes to `server.log` and,
in WSL mode, `server.err.log` in the same folder.

**Uninstall** (Settings > Apps, or `EnclawedCode.exe --uninstall`) asks first. It quits the
page and removes the program, the Start menu entry, the Apps entry and
`%LOCALAPPDATA%\Enclawed Code`. If the `EnclawedCode` distribution exists, a second Yes/No
box asks before `wsl --unregister EnclawedCode`, because that deletes every file in it.
Choosing No keeps the distribution and its disk in `%LOCALAPPDATA%\Enclawed Code\wsl`.
`--uninstall --yes` asks nothing and keeps the distribution unless `--remove-wsl` is also
given.

## How it is made

`node packaging/windows/build.mjs [x64] [arm64]` runs on Linux and builds both by default.
Each exe is Node.js's own `node.exe` for Windows: the pinned release, checked against
nodejs.org's `SHASUMS256.txt`, with its Authenticode signature removed (injecting the
program would break it) and Enclawed Code's icon put in (rendered from
`assets/brand/enclawed-code-mark.svg` with inkscape). The build then makes it a
[single executable application](https://nodejs.org/api/single-executable-applications.html)
with postject (fetched once with `npm pack postject@1.0.0-alpha.6` into `.node-cache`, never
in the checkout). Its program is `setup.cjs`, and its subsystem is set to Windows GUI (2),
so Windows opens no console. The SEA blob is made by the Linux `node` of the same pinned
release, with no snapshot and no code cache, so the blob works in the Windows `node.exe`.
Its assets:

- `config.json`: the version, and the name, URL and SHA-256 of the Node.js zip and the
  Ubuntu base rootfs for the architecture, read from their `SHA256SUMS` at build time, plus
  the SHA-256 of the two payloads below;
- `enclawed-code.deb`: `dist/linux/enclawed-code_<version>_<amd64|arm64>.deb`. If it is
  missing, the build runs `packaging/linux/build.sh <arch>` with `ECW_PACK_TARBALL`;
- `app.tgz`: the `npm pack` tarball, `dist/pack/enclawed-code-<version>.tgz` (or
  `ECW_PACK_TARBALL`), unpacked, with `npm ci --omit=dev --omit=optional --ignore-scripts
  --no-bin-links`. It contains no symbolic links, because Windows' tar cannot make them
  without privileges.

The build checks each exe's PE machine (0x8664 or 0xAA64), the subsystem, the SEA fuse and
the icon. It writes `dist/windows/EnclawedCode-Setup-<version>-windows-<arch>.exe` and a
`.sha256` file next to it. The exes are not code-signed yet, so SmartScreen warns on first
run ("More info" > "Run anyway").

`pe.mjs` (PE subsystem, signature and icon edits) and much of `setup.cjs` come from Enclawed
CrowdCode's installer.

## Testing without touching the real install

Variables for tests (pass them through `WSLENV` when you start the exe from WSL):

- `ECWCODE_SETUP_INSTALL_DIR`, `ECWCODE_SETUP_DATA_DIR`, `ECWCODE_SETUP_START_MENU`: other folders;
- `ECWCODE_SETUP_REG_NAME`: another Apps entry;
- `ECWCODE_SETUP_DISTRO`: another distribution name;
- `ECWCODE_SETUP_MODE=wsl|native`, or `--mode`: forces the mode;
- `ECWCODE_SETUP_HOME`: the home folder the native page gets;
- `ECWCODE_SETUP_NO_BROWSER=1`: the browser is not opened;
- `ECWCODE_SETUP_QUIET=1`: no message boxes or progress window.
