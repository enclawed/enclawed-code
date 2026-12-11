// Enclawed Code for Windows: the main script of EnclawedCode-Setup-<v>-windows-<arch>.exe,
// a Node.js single executable application (built by packaging/windows/build.mjs) with
// the window subsystem, so Windows never opens a console for it. Double-clicked, it:
//
//   1. installs itself for this person, without an administrator: a copy in
//      %LOCALAPPDATA%\Programs\Enclawed Code\EnclawedCode.exe, a Start menu entry
//      "Enclawed Code", and an entry in Settings > Apps that runs it with --uninstall;
//   2. picks the mode, at every start:
//        WSL (full protection): when WSL 2 works on this PC. A private distribution,
//          EnclawedCode, made with `wsl --import` from Ubuntu base 24.04 (downloaded,
//          SHA-256 written in here at build time), with curl, the enclawed-code .deb
//          carried inside this program, and a normal user named after the Windows user;
//        native (reduced protection: nothing sandboxed): otherwise. The official
//          Node.js zip (SHA-256 written in here) and the app carried inside this program;
//   3. starts `ecwctl web --no-open` hidden (ECWCODE_DESKTOP=windows-wsl or windows-native),
//      reads the page's address from it and opens it in the default browser. Then it exits;
//      the page keeps running.
//
// `EnclawedCode.exe --uninstall` removes the program, the Start menu and Apps entries,
// and the folder %LOCALAPPDATA%\Enclawed Code; it asks before deleting the WSL distribution.
//
// For tests (environment): ECWCODE_SETUP_MODE=wsl|native (or --mode), ECWCODE_SETUP_DISTRO,
// ECWCODE_SETUP_INSTALL_DIR, ECWCODE_SETUP_DATA_DIR, ECWCODE_SETUP_START_MENU,
// ECWCODE_SETUP_REG_NAME, ECWCODE_SETUP_HOME (native: the home folder Enclawed Code gets),
// ECWCODE_SETUP_NO_BROWSER=1, ECWCODE_SETUP_QUIET=1 (no message boxes or progress window;
// the log only). `--uninstall --yes` asks nothing and keeps the distribution unless
// --remove-wsl is given too.
"use strict";

const { execFileSync, spawn, spawnSync } = require("node:child_process");
const crypto = require("node:crypto");
const fs = require("node:fs");
const https = require("node:https");
const os = require("node:os");
const path = require("node:path");
const zlib = require("node:zlib");
const { pipeline } = require("node:stream/promises");

const APP_NAME = "Enclawed Code";
const EXE_NAME = "EnclawedCode.exe";
const URL_LINE = /^Enclawed Code: (http:\/\/127\.0\.0\.1:\d+\/\?t=\S+)/m;

function seaApi() {
  try {
    const sea = require("node:sea");
    return sea.isSea() ? sea : null;
  } catch {
    return null;
  }
}

const sea = seaApi();
const asset = (name) => (sea ? Buffer.from(sea.getAsset(name)) : fs.readFileSync(path.join(__dirname, name)));

// ---------------------------------------------------------------------------
// Settings

function settings(argv, env) {
  const local = env.LOCALAPPDATA || path.join(os.homedir(), "AppData", "Local");
  const flag = (name) => {
    const i = argv.indexOf(name);
    return i >= 0 ? argv[i + 1] : undefined;
  };
  const sys = env.SystemRoot || "C:\\Windows";
  const regName = env.ECWCODE_SETUP_REG_NAME || "EnclawedCode";
  return {
    installDir: path.resolve(env.ECWCODE_SETUP_INSTALL_DIR || path.join(local, "Programs", APP_NAME)),
    dataDir: path.resolve(env.ECWCODE_SETUP_DATA_DIR || path.join(local, APP_NAME)),
    startMenu: path.resolve(env.ECWCODE_SETUP_START_MENU || path.join(env.APPDATA || path.join(os.homedir(), "AppData", "Roaming"), "Microsoft", "Windows", "Start Menu", "Programs")),
    regKey: `HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\${regName}`,
    distro: env.ECWCODE_SETUP_DISTRO || "EnclawedCode",
    mode: flag("--mode") || env.ECWCODE_SETUP_MODE || "auto",
    home: env.ECWCODE_SETUP_HOME || "",
    noBrowser: argv.includes("--no-browser") || Boolean(env.ECWCODE_SETUP_NO_BROWSER),
    quiet: Boolean(env.ECWCODE_SETUP_QUIET),
    wsl: path.join(sys, "System32", "wsl.exe"),
    tar: path.join(sys, "System32", "tar.exe"),
    sys,
  };
}

// ---------------------------------------------------------------------------
// Small helpers

function sha256File(file) {
  const h = crypto.createHash("sha256");
  const fd = fs.openSync(file, "r");
  try {
    const buf = Buffer.alloc(1 << 20);
    for (let n; (n = fs.readSync(fd, buf, 0, buf.length, null)) > 0; ) {
      h.update(buf.subarray(0, n));
    }
  } finally {
    fs.closeSync(fd);
  }
  return h.digest("hex");
}

/** Refuses (throws) a download whose SHA-256 is not the one written in at build time. */
function verifyFile(file, expected) {
  if (!/^[0-9a-f]{64}$/.test(String(expected))) {
    throw new Error("no expected fingerprint for this download");
  }
  const actual = sha256File(file);
  if (actual !== expected) {
    fs.rmSync(file, { force: true });
    throw new Error(`the download ${path.basename(file)} does not match its expected fingerprint (SHA-256 ${actual}, expected ${expected}), so it was not used`);
  }
}

function download(url, dest, redirects = 5) {
  return new Promise((resolve, reject) => {
    if (!url.startsWith("https://")) {
      reject(new Error(`refusing a download that is not HTTPS: ${url}`));
      return;
    }
    const req = https.get(url, { headers: { "User-Agent": "EnclawedCode-setup" }, timeout: 60_000 }, (res) => {
      if ([301, 302, 303, 307, 308].includes(res.statusCode) && res.headers.location && redirects > 0) {
        res.resume();
        resolve(download(new URL(res.headers.location, url).href, dest, redirects - 1));
        return;
      }
      if (res.statusCode !== 200) {
        res.resume();
        reject(new Error(`${url} answered ${res.statusCode}`));
        return;
      }
      const part = `${dest}.part`;
      const out = fs.createWriteStream(part);
      res.pipe(out);
      out.on("finish", () =>
        out.close(() => {
          fs.renameSync(part, dest);
          resolve(dest);
        }),
      );
      out.on("error", reject);
      res.on("error", reject);
    });
    req.on("timeout", () => req.destroy(new Error(`${url}: no answer`)));
    req.on("error", reject);
  });
}

/** A file from the internet, checked; reused when a checked copy is already there. */
async function fetchChecked(url, dest, sha, log) {
  if (fs.existsSync(dest)) {
    if (sha256File(dest) === sha) {
      return dest;
    }
    fs.rmSync(dest, { force: true });
  }
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  log(`download ${url}`);
  await download(url, dest);
  verifyFile(dest, sha);
  return dest;
}

function powershell(script, { capture = false, background = false, env = process.env } = {}) {
  const args = ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-EncodedCommand", Buffer.from(script, "utf16le").toString("base64")];
  if (background) {
    // Not detached in Node's sense: a PowerShell without a console does nothing. It ends with this program.
    const child = spawn("powershell.exe", args, { windowsHide: true, stdio: "ignore", env });
    child.unref();
    return child;
  }
  const r = spawnSync("powershell.exe", args, { windowsHide: true, encoding: "utf8" });
  return capture ? String(r.stdout ?? "").trim() : r.status === 0;
}

/** A PowerShell string literal of any text (it travels as base64: no quoting problems). */
const psText = (s) => `([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${Buffer.from(String(s), "utf8").toString("base64")}')))`;

function messageBox(cfg, text, { yesNo = false, error = false, warning = false } = {}) {
  if (cfg.quiet) {
    return false;
  }
  const buttons = yesNo ? "YesNo" : "OK";
  const icon = error ? "Error" : warning ? "Warning" : yesNo ? "Question" : "Information";
  const out = powershell(`Add-Type -AssemblyName System.Windows.Forms\n[Console]::Out.Write([System.Windows.Forms.MessageBox]::Show(${psText(text)}, ${psText(APP_NAME)}, '${buttons}', '${icon}'))`, { capture: true });
  return out === "Yes" || out === "OK";
}

/**
 * A small window that shows what setup is doing (WinForms, from a hidden PowerShell): it
 * reads the status file twice a second and closes when the file goes away or setup exits.
 */
function progressWindow(cfg) {
  const file = path.join(cfg.dataDir, "setup-status.txt");
  let shown = false;
  const show = () => {
    if (shown || cfg.quiet) {
      return;
    }
    shown = true;
    powershell(
      `Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$file = ${psText(file)}
$parent = ${process.pid}
$f = New-Object Windows.Forms.Form
$f.Text = ${psText(APP_NAME)}
$f.ClientSize = New-Object Drawing.Size(480, 150)
$f.StartPosition = 'CenterScreen'
$f.FormBorderStyle = 'FixedDialog'
$f.MaximizeBox = $false
$l = New-Object Windows.Forms.Label
$l.Location = New-Object Drawing.Point(16, 14)
$l.Size = New-Object Drawing.Size(448, 90)
$l.Font = New-Object Drawing.Font('Segoe UI', 9.5)
$f.Controls.Add($l)
$p = New-Object Windows.Forms.ProgressBar
$p.Style = 'Marquee'
$p.MarqueeAnimationSpeed = 30
$p.Location = New-Object Drawing.Point(16, 112)
$p.Size = New-Object Drawing.Size(448, 18)
$f.Controls.Add($p)
$t = New-Object Windows.Forms.Timer
$t.Interval = 500
$t.Add_Tick({
  if (-not (Test-Path -LiteralPath $file) -or -not (Get-Process -Id $parent -ErrorAction SilentlyContinue)) { $f.Close(); return }
  try { $l.Text = [IO.File]::ReadAllText($file, [Text.Encoding]::UTF8) } catch {}
})
$f.Add_Shown({ $t.Start(); $f.Activate() })
try { $l.Text = [IO.File]::ReadAllText($file, [Text.Encoding]::UTF8) } catch {}
# Started hidden (SW_HIDE), the first window shown stays hidden: spend that on a Show and Hide.
$f.Show(); $f.Hide()
[Windows.Forms.Application]::Run($f)`,
      { background: true },
    );
  };
  return {
    say(text) {
      try {
        fs.writeFileSync(file, text);
      } catch {
        // no status: setup goes on
      }
      show();
    },
    close() {
      fs.rmSync(file, { force: true });
    },
  };
}

function reg(args) {
  try {
    execFileSync("reg.exe", args, { windowsHide: true, stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

function alive(pid) {
  if (!pid) {
    return false;
  }
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err.code === "EPERM";
  }
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const readJson = (file) => {
  try {
    return JSON.parse(fs.readFileSync(file, "utf8"));
  } catch {
    return null;
  }
};

/** The environment with one variable set, whatever the case of its name (Windows has Path). */
function setEnv(env, name, value) {
  for (const k of Object.keys(env)) {
    if (k.toUpperCase() === name.toUpperCase() && k !== name) {
      delete env[k];
    }
  }
  env[name] = value;
  return env;
}
const getEnv = (env, name) => env[Object.keys(env).find((k) => k.toUpperCase() === name.toUpperCase()) ?? name];

// ---------------------------------------------------------------------------
// The page: is it there, open it, close it

/** The page answers its own address (303 to set its cookie): the cookie, or null. */
async function probe(url, timeoutMs = 3000) {
  try {
    const r = await fetch(url, { redirect: "manual", signal: AbortSignal.timeout(timeoutMs) });
    if (r.status !== 303) {
      return null;
    }
    return String(r.headers.get("set-cookie") ?? "").split(";")[0] || null;
  } catch {
    return null;
  }
}

function openBrowser(cfg, url, log) {
  if (cfg.noBrowser) {
    log(`browser not opened (test): ${url.replace(/t=\S+/, "t=…")}`);
    return;
  }
  const child = spawn(path.join(cfg.sys, "System32", "rundll32.exe"), ["url.dll,FileProtocolHandler", url], { windowsHide: true, detached: true, stdio: "ignore" });
  child.unref();
}

/** Stops the page this setup started earlier (its address and pid are in server.json). */
async function stopServer(cfg, log) {
  const file = path.join(cfg.dataDir, "server.json");
  const s = readJson(file);
  if (!s) {
    return;
  }
  log(`stopping the running page (${s.mode}, version ${s.version}, pid ${s.pid})`);
  const cookie = s.url ? await probe(s.url) : null;
  if (cookie) {
    try {
      const base = new URL(s.url);
      await fetch(`${base.origin}/api/quit`, { method: "POST", headers: { "Content-Type": "application/json", Cookie: cookie }, body: "{}", signal: AbortSignal.timeout(5000) });
    } catch {
      // gone already
    }
    for (let i = 0; i < 20 && (await probe(s.url, 1000)); i++) {
      await sleep(500);
    }
  }
  for (let i = 0; i < 20 && alive(s.pid); i++) {
    await sleep(500);
  }
  if (alive(s.pid)) {
    spawnSync("taskkill.exe", ["/PID", String(s.pid), "/T", "/F"], { windowsHide: true, stdio: "ignore" });
  }
  if (s.mode === "wsl" && s.distro && s.url && (await probe(s.url, 1000))) {
    wsl(cfg, ["-d", s.distro, "-u", "root", "--exec", "pkill", "-f", "ecwctl.mjs web"]);
  }
  fs.rmSync(file, { force: true });
}

/**
 * Starts the page (args: the program and its arguments), hidden and kept running, and
 * waits for its address. With the page already running (ecwctl web is one per person),
 * the new one prints the same address and exits: that is fine.
 *
 * node.exe starts detached (no console at all). wsl.exe cannot: without a console it
 * passes on none of the Linux program's output, and a child that is not detached is
 * ended with this program (libuv's job object). So a keeper starts it (keep(): this
 * program again with --keep, detached), in a console of its own that is never shown
 * (CREATE_NO_WINDOW), and waits for it.
 */
async function startServer(cfg, { command, args, env, mode, version, distro, log }) {
  const out = path.join(cfg.dataDir, "server.log");
  const errOut = path.join(cfg.dataDir, "server.err.log");
  for (const f of [out, errOut]) {
    fs.rmSync(f, { force: true });
  }
  log(`start (${mode}): ${command} ${args.join(" ")}`);
  let pid = null;
  let exited = null;
  if (mode === "wsl") {
    // The keeper: this program again, detached, which starts wsl.exe and waits for it.
    const job = Buffer.from(JSON.stringify({ command, args, out, err: errOut, cwd: cfg.dataDir }), "utf8").toString("base64");
    // The installed copy, so the downloaded setup file can be deleted while the page runs.
    const installed = path.join(cfg.installDir, EXE_NAME);
    const self = sea && fs.existsSync(installed) ? installed : process.execPath;
    const child = spawn(self, ["--keep", job], { cwd: cfg.dataDir, env, detached: true, windowsHide: true, stdio: "ignore" });
    pid = child.pid;
    child.on("exit", (code) => {
      exited = `exit ${code}`;
    });
    child.unref();
  } else {
    const fd = fs.openSync(out, "w");
    const child = spawn(command, args, { cwd: cfg.dataDir, env, detached: true, windowsHide: true, stdio: ["ignore", fd, fd] });
    fs.closeSync(fd);
    pid = child.pid;
    child.on("exit", (code) => {
      exited = `exit ${code}`;
    });
    child.unref();
  }
  const output = () => [out, errOut].map(readText).filter(Boolean).join("\n");
  let url = null;
  for (let i = 0; i < 360 && !url; i++) {
    url = URL_LINE.exec(readText(out))?.[1] ?? null;
    if (!url) {
      url = exited === null ? null : (URL_LINE.exec(readText(out))?.[1] ?? null);
      if (exited !== null && !url) {
        throw new Error(`Enclawed Code stopped as it started (${exited}):\n${output().split("\n").slice(-6).join("\n")}`);
      }
      if (!url) {
        await sleep(500);
      }
    }
  }
  if (!url) {
    throw new Error("Enclawed Code did not start within 3 minutes");
  }
  fs.writeFileSync(path.join(cfg.dataDir, "server.json"), JSON.stringify({ pid: exited === null ? pid : null, url, mode, version, distro: distro ?? null, started: new Date().toISOString() }, null, 2));
  // From Windows: in WSL mode this is WSL 2's forwarding of 127.0.0.1 to Windows.
  let ok = null;
  for (let i = 0; i < 30 && !ok; i++) {
    ok = await probe(url, 2000);
    if (!ok) {
      await sleep(500);
    }
  }
  if (!ok) {
    throw new Error(
      mode === "wsl"
        ? `Enclawed Code started in WSL, but Windows cannot reach its page at ${new URL(url).origin}. WSL's forwarding of 127.0.0.1 to Windows may be turned off (localhostForwarding in %USERPROFILE%\\.wslconfig).`
        : `Enclawed Code started, but its page at ${new URL(url).origin} does not answer.`,
    );
  }
  log(`page answers from Windows at ${new URL(url).origin}`);
  return url;
}

// ---------------------------------------------------------------------------
// Install, update, uninstall

function createShortcut(cfg, exe) {
  fs.mkdirSync(cfg.startMenu, { recursive: true });
  const lnk = path.join(cfg.startMenu, `${APP_NAME}.lnk`);
  return powershell(
    `$s = (New-Object -ComObject WScript.Shell).CreateShortcut(${psText(lnk)})\n$s.TargetPath = ${psText(exe)}\n$s.WorkingDirectory = ${psText(cfg.installDir)}\n$s.IconLocation = ${psText(`${exe},0`)}\n$s.Description = ${psText("Claude Code in your browser, every action checked by Enclawed")}\n$s.Save()`,
  );
}

function registerApp(cfg, exe, version) {
  const add = (name, type, data) => reg(["add", cfg.regKey, "/v", name, "/t", type, "/d", String(data), "/f"]);
  add("DisplayName", "REG_SZ", APP_NAME);
  add("Publisher", "REG_SZ", "Enclawed, Inc.");
  add("DisplayVersion", "REG_SZ", version);
  add("DisplayIcon", "REG_SZ", `${exe},0`);
  add("UninstallString", "REG_SZ", `"${exe}" --uninstall`);
  add("QuietUninstallString", "REG_SZ", `"${exe}" --uninstall --yes`);
  add("InstallLocation", "REG_SZ", cfg.installDir);
  add("URLInfoAbout", "REG_SZ", "https://enclawed.com/enclawed-code");
  add("NoModify", "REG_DWORD", 1);
  add("NoRepair", "REG_DWORD", 1);
  add("EstimatedSize", "REG_DWORD", 400_000);
}

/** This program into the install folder (a newer setup replaces an older copy), with its entries. */
function install(cfg, manifest, log) {
  const exe = path.join(cfg.installDir, EXE_NAME);
  const installed = path.resolve(process.execPath).toLowerCase() === exe.toLowerCase();
  if (sea && !installed) {
    fs.mkdirSync(cfg.installDir, { recursive: true });
    let before = "";
    try {
      before = fs.readFileSync(path.join(cfg.installDir, "version.txt"), "utf8").trim();
    } catch {
      before = "";
    }
    if (before === manifest.version && fs.existsSync(exe)) {
      // The same version is installed (the downloaded setup opened again): nothing to copy; the
      // installed copy may be running (it keeps WSL's page alive) and stays as it is.
      log(`${manifest.version} is installed in ${cfg.installDir}`);
    } else {
      log(before ? `updating ${before} -> ${manifest.version} in ${cfg.installDir}` : `installing ${manifest.version} in ${cfg.installDir}`);
      try {
        fs.copyFileSync(process.execPath, exe);
      } catch {
        // The installed copy is running: move it aside (Windows allows that), then copy.
        fs.renameSync(exe, path.join(cfg.installDir, `EnclawedCode.old-${Date.now()}.exe`));
        fs.copyFileSync(process.execPath, exe);
      }
    }
    fs.writeFileSync(path.join(cfg.installDir, "version.txt"), `${manifest.version}\n`);
    createShortcut(cfg, exe);
    registerApp(cfg, exe, manifest.version);
  }
  for (const e of fs.existsSync(cfg.installDir) ? fs.readdirSync(cfg.installDir) : []) {
    if (/^EnclawedCode\.old-\d+\.exe$/.test(e)) {
      try {
        fs.rmSync(path.join(cfg.installDir, e), { force: true });
      } catch {
        // Still running (it keeps WSL's page alive): removed at a later start.
      }
    }
  }
}

async function uninstall(cfg, argv, log) {
  const yes = argv.includes("--yes");
  if (!yes && !messageBox(cfg, `Remove ${APP_NAME} from this computer?\n\nThis closes ${APP_NAME} and removes the program, its Start menu entry and its folder:\n${cfg.dataDir}\n\nYour projects and Claude Code stay.`, { yesNo: true })) {
    return 0;
  }
  log("uninstall");
  await stopServer(cfg, log);
  let keptWsl = false;
  if (fs.existsSync(cfg.wsl) && distroExists(cfg, cfg.distro)) {
    const remove = yes
      ? argv.includes("--remove-wsl")
      : messageBox(
          cfg,
          `Also delete ${APP_NAME}'s Linux system (the WSL distribution "${cfg.distro}")?\n\nThis deletes every file in it: projects you keep in its home folder, and Claude Code's sign-in there. Files on your Windows drives stay.\n\nChoose No to keep it; it stays in ${path.join(cfg.dataDir, "wsl")}.`,
          { yesNo: true, warning: true },
        );
    if (remove) {
      log(`wsl --unregister ${cfg.distro}`);
      const r = wsl(cfg, ["--unregister", cfg.distro]);
      log(`  exit ${r.status}: ${r.out.trim()}`);
    } else {
      keptWsl = true;
      log(`kept the WSL distribution ${cfg.distro}`);
    }
  }
  fs.rmSync(path.join(cfg.startMenu, `${APP_NAME}.lnk`), { force: true });
  reg(["delete", cfg.regKey, "/f"]);
  // The data folder (the distribution's disk stays when it was kept).
  if (fs.existsSync(cfg.dataDir)) {
    for (const e of fs.readdirSync(cfg.dataDir)) {
      if (!(keptWsl && e === "wsl")) {
        fs.rmSync(path.join(cfg.dataDir, e), { recursive: true, force: true });
      }
    }
    if (!keptWsl) {
      fs.rmSync(cfg.dataDir, { recursive: true, force: true });
    }
  }
  if (!yes) {
    messageBox(cfg, `${APP_NAME} was removed.`);
  }
  // This program may run from the install folder: a hidden cmd.exe removes it once this has exited.
  const runningInside = path.resolve(process.execPath).toLowerCase().startsWith(`${cfg.installDir.toLowerCase()}\\`);
  if (runningInside) {
    // Started by WMI: outside this program's job, in a console that is never shown.
    const cmd = `"${path.join(cfg.sys, "System32", "cmd.exe")}" /d /s /c "ping -n 4 127.0.0.1 >nul & rmdir /s /q "${cfg.installDir}""`;
    powershell(`$su = New-CimInstance -ClassName Win32_ProcessStartup -ClientOnly -Property @{ ShowWindow = [uint16]0 }\nInvoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = ${psText(cmd)}; CurrentDirectory = ${psText(os.tmpdir())}; ProcessStartupInformation = $su } | Out-Null`);
  } else {
    fs.rmSync(cfg.installDir, { recursive: true, force: true });
  }
  return 0;
}

// ---------------------------------------------------------------------------
// WSL mode

function wsl(cfg, args, { input, cwd, timeout = 30 * 60_000 } = {}) {
  const r = spawnSync(cfg.wsl, args, { windowsHide: true, input, cwd, timeout, env: { ...process.env, WSL_UTF8: "1" }, maxBuffer: 64 << 20 });
  const text = (b) => {
    const buf = Buffer.isBuffer(b) ? b : Buffer.from(String(b ?? ""));
    // Without WSL_UTF8 (older WSL), wsl.exe's own messages are UTF-16.
    return (buf.length > 1 && buf[1] === 0 ? buf.toString("utf16le") : buf.toString("utf8")).replace(/\0/g, "");
  };
  return { status: r.error ? -1 : r.status, out: `${text(r.stdout)}${text(r.stderr)}${r.error ? String(r.error.message) : ""}` };
}

function distroExists(cfg, name) {
  const r = wsl(cfg, ["--list", "--quiet"], { timeout: 60_000 });
  return r.status === 0 && r.out.split(/\r?\n/).some((l) => l.trim().toLowerCase() === name.toLowerCase());
}

function wslAvailable(cfg) {
  if (!fs.existsSync(cfg.wsl)) {
    return false;
  }
  return wsl(cfg, ["--status"], { timeout: 60_000 }).status === 0;
}

class WslUnusable extends Error {}

/** A Linux user name from the Windows one. */
function linuxUser(env) {
  const raw = String(env.USERNAME || path.basename(getEnv(env, "USERPROFILE") || "") || "user").toLowerCase();
  let n = raw.replace(/[^a-z0-9_-]/g, "");
  if (!/^[a-z_]/.test(n)) {
    n = `u${n}`;
  }
  n = n.slice(0, 31);
  return n.length > 1 ? n : "user";
}

const USER_SCRIPT = `set -e
n="$1"
if id -u "$n" >/dev/null 2>&1 && [ "$(id -u "$n")" -lt 1000 ]; then n="$n-user"; fi
id -u "$n" >/dev/null 2>&1 || useradd -m -s /bin/bash "$n"
printf '[user]\\ndefault=%s\\n\\n[interop]\\nappendWindowsPath=false\\n' "$n" >/etc/wsl.conf
echo "ECW_USER=$n"
`;

async function ensureWsl(cfg, manifest, progress, log) {
  const name = cfg.distro;
  const stateFile = path.join(cfg.dataDir, `wsl-${name}.json`);
  let state = readJson(stateFile) ?? {};
  const save = () => fs.writeFileSync(stateFile, JSON.stringify(state, null, 2));
  const step = (text) => {
    log(`wsl: ${text}`);
    progress.say(`${state.ready ? `Updating ${APP_NAME}.` : `Setting up ${APP_NAME} for the first time, with its own Linux system (WSL) for full protection.\nThis takes a few minutes; your browser opens when it is ready.`}\n\n${text}`);
  };
  const root = (what, args, opts) => {
    const r = wsl(cfg, ["-d", name, "-u", "root", ...args], opts);
    log(`  ${args.join(" ")} -> exit ${r.status}\n${r.out.trim().split("\n").slice(-40).join("\n")}`);
    if (r.status !== 0) {
      throw new Error(`${what} failed in WSL (exit ${r.status})`);
    }
    return r.out;
  };
  if (!distroExists(cfg, name)) {
    state = {};
    const u = manifest.ubuntu;
    step(`Downloading Ubuntu ${u.release} (about ${Math.round(u.size / 1e6)} MB) …`);
    const dl = path.join(cfg.dataDir, "download");
    const gz = await fetchChecked(u.url, path.join(dl, u.name), u.sha256, log);
    step("Unpacking Ubuntu …");
    const tar = path.join(dl, "rootfs.tar");
    await pipeline(fs.createReadStream(gz), zlib.createGunzip(), fs.createWriteStream(tar));
    step("Creating the Linux system …");
    const where = path.join(cfg.dataDir, "wsl", name);
    fs.mkdirSync(where, { recursive: true });
    const r = wsl(cfg, ["--import", name, where, tar, "--version", "2"]);
    fs.rmSync(tar, { force: true });
    log(`  wsl --import -> exit ${r.status}: ${r.out.trim()}`);
    if (r.status !== 0) {
      throw new WslUnusable(`WSL 2 could not create ${name}: ${r.out.trim() || `exit ${r.status}`}`);
    }
    fs.rmSync(gz, { force: true });
  }
  if (!state.base) {
    step("Installing the system's packages (curl, certificates) …");
    root("Installing packages", ["--exec", "/bin/sh", "-c", "export DEBIAN_FRONTEND=noninteractive; apt-get update && apt-get install -y --no-install-recommends ca-certificates curl"]);
    state.base = true;
    save();
  }
  if (state.deb !== manifest.deb.sha256) {
    step(`Installing ${APP_NAME} ${manifest.version} …`);
    const dl = path.join(cfg.dataDir, "download");
    fs.mkdirSync(dl, { recursive: true });
    fs.writeFileSync(path.join(dl, manifest.deb.name), asset("enclawed-code.deb"));
    verifyFile(path.join(dl, manifest.deb.name), manifest.deb.sha256);
    root("Installing Enclawed Code", ["--cd", dl, "--exec", "dpkg", "-i", manifest.deb.name]);
    fs.rmSync(path.join(dl, manifest.deb.name), { force: true });
    state.deb = manifest.deb.sha256;
    save();
  }
  if (!state.user) {
    step("Creating your user …");
    const out = root("Creating the user", ["--exec", "/bin/sh", "-s", linuxUser(process.env)], { input: USER_SCRIPT });
    const user = /ECW_USER=(\S+)/.exec(out)?.[1];
    if (!user) {
      throw new Error("could not create the Linux user");
    }
    // /etc/wsl.conf (default user, no Windows PATH) counts from the next start.
    wsl(cfg, ["--terminate", name]);
    state.user = user;
    save();
  }
  state.ready = true;
  save();
  return state.user;
}

// ---------------------------------------------------------------------------
// Native mode

async function ensureNode(cfg, manifest, progress, log) {
  const nodeDir = path.join(cfg.dataDir, "node");
  const exe = path.join(nodeDir, "node.exe");
  const marker = path.join(nodeDir, "enclawed-node.txt");
  const want = `${manifest.node.version} ${manifest.arch} ${manifest.node.sha256}`;
  if (fs.existsSync(exe) && readText(marker) === want) {
    return exe;
  }
  progress.say(`Setting up ${APP_NAME}.\n\nDownloading Node.js ${manifest.node.version} (about 35 MB) …`);
  const dl = path.join(cfg.dataDir, "download");
  const zip = await fetchChecked(`${manifest.node.mirror}/${manifest.node.version}/${manifest.node.zip}`, path.join(dl, manifest.node.zip), manifest.node.sha256, log);
  const partial = path.join(cfg.dataDir, "node.partial");
  fs.rmSync(partial, { recursive: true, force: true });
  fs.mkdirSync(partial, { recursive: true });
  untar(cfg, zip, partial, ["--strip-components=1"]);
  if (!fs.existsSync(path.join(partial, "node.exe"))) {
    throw new Error("the Node.js download has no node.exe");
  }
  fs.writeFileSync(path.join(partial, "enclawed-node.txt"), want);
  fs.rmSync(nodeDir, { recursive: true, force: true });
  fs.renameSync(partial, nodeDir);
  fs.rmSync(zip, { force: true });
  return exe;
}

async function ensureApp(cfg, manifest, progress, log) {
  const appDir = path.join(cfg.dataDir, "app");
  const marker = path.join(appDir, "enclawed-app.txt");
  if (fs.existsSync(path.join(appDir, "bin", "ecwctl.mjs")) && readText(marker) === manifest.app.sha256) {
    return appDir;
  }
  progress.say(`Setting up ${APP_NAME}.\n\nUnpacking ${APP_NAME} ${manifest.version} …`);
  log(`app: unpacking ${manifest.version}`);
  const dl = path.join(cfg.dataDir, "download");
  fs.mkdirSync(dl, { recursive: true });
  const tgz = path.join(dl, "app.tgz");
  fs.writeFileSync(tgz, asset("app.tgz"));
  verifyFile(tgz, manifest.app.sha256);
  const partial = path.join(cfg.dataDir, "app.partial");
  fs.rmSync(partial, { recursive: true, force: true });
  fs.mkdirSync(partial, { recursive: true });
  untar(cfg, tgz, partial, []);
  fs.rmSync(tgz, { force: true });
  if (!fs.existsSync(path.join(partial, "bin", "ecwctl.mjs"))) {
    throw new Error("the app has no bin\\ecwctl.mjs");
  }
  fs.writeFileSync(path.join(partial, "enclawed-app.txt"), manifest.app.sha256);
  fs.rmSync(appDir, { recursive: true, force: true });
  fs.renameSync(partial, appDir);
  return appDir;
}

function readText(file) {
  try {
    return fs.readFileSync(file, "utf8").trim();
  } catch {
    return "";
  }
}

/** Windows' own tar.exe (bsdtar: zip and tar.gz). */
function untar(cfg, archive, dest, extra) {
  const r = spawnSync(cfg.tar, ["-xf", archive, ...extra, "-C", dest], { windowsHide: true, encoding: "utf8" });
  if (r.status !== 0) {
    throw new Error(`could not unpack ${path.basename(archive)}: ${(r.stderr || r.error?.message || "").trim()}`);
  }
}

// ---------------------------------------------------------------------------

async function run(cfg, manifest, argv, log) {
  install(cfg, manifest, log);
  const running = readJson(path.join(cfg.dataDir, "server.json"));
  if (running?.url && running.version === manifest.version && (await probe(running.url))) {
    log(`already running (${running.mode}): opening the page`);
    openBrowser(cfg, running.url, log);
    return 0;
  }
  if (running) {
    await stopServer(cfg, log);
  }
  const progress = progressWindow(cfg);
  try {
    let mode = cfg.mode;
    if (mode === "auto") {
      mode = wslAvailable(cfg) ? "wsl" : "native";
      log(`mode: ${mode} (wsl --status ${mode === "wsl" ? "works" : "does not work"})`);
    }
    const windowsUser = path.basename(getEnv(process.env, "USERPROFILE") || os.homedir());
    let url;
    if (mode === "wsl") {
      let user = null;
      try {
        user = await ensureWsl(cfg, manifest, progress, log);
      } catch (err) {
        if (!(err instanceof WslUnusable) || cfg.mode === "wsl") {
          throw err;
        }
        log(`WSL 2 does not work here, so native mode: ${err.message}`);
        mode = "native";
      }
      if (user) {
        progress.say(`Starting ${APP_NAME} …`);
        const env = { ...process.env, ECWCODE_DESKTOP: "windows-wsl", ECWCODE_WINDOWS_USER: windowsUser };
        const pass = ["ECWCODE_DESKTOP", "ECWCODE_WINDOWS_USER"];
        const had = String(getEnv(env, "WSLENV") || "").split(":").filter((v) => v && !pass.includes(v.split("/")[0]) && !v.startsWith("ECWCODE_SETUP_"));
        setEnv(env, "WSLENV", [...had, ...pass].join(":"));
        url = await startServer(cfg, { command: cfg.wsl, args: ["-d", cfg.distro, "-u", user, "--cd", "~", "--exec", "/opt/enclawed-code/bin/ecwctl", "web", "--no-open"], env, mode, version: manifest.version, distro: cfg.distro, log });
      }
    }
    if (mode === "native") {
      const node = await ensureNode(cfg, manifest, progress, log);
      const app = await ensureApp(cfg, manifest, progress, log);
      progress.say(`Starting ${APP_NAME} …`);
      const env = { ...process.env, ECWCODE_DESKTOP: "windows-native" };
      if (cfg.home) {
        setEnv(env, "USERPROFILE", cfg.home);
        setEnv(env, "HOME", cfg.home);
      }
      const home = getEnv(env, "USERPROFILE") || os.homedir();
      setEnv(env, "PATH", [path.dirname(node), path.join(home, ".local", "bin"), getEnv(env, "PATH") || ""].filter(Boolean).join(";"));
      url = await startServer(cfg, { command: node, args: [path.join(app, "bin", "ecwctl.mjs"), "web", "--no-open"], env, mode, version: manifest.version, log });
    }
    progress.close();
    openBrowser(cfg, url, log);
    return 0;
  } finally {
    progress.close();
  }
}

/** --keep <job>: start the page's program in a hidden console, its output to files, and wait for it. */
async function keep(job) {
  const { command, args, out, err, cwd } = JSON.parse(Buffer.from(job, "base64").toString("utf8"));
  const o = fs.openSync(out, "w");
  const e = fs.openSync(err, "w");
  const child = spawn(command, args, { cwd, windowsHide: true, stdio: ["ignore", o, e] });
  fs.closeSync(o);
  fs.closeSync(e);
  return await new Promise((resolve) => {
    child.on("error", () => resolve(1));
    child.on("exit", (code) => resolve(code ?? 1));
  });
}

async function main(argv = process.argv.slice(2), env = process.env) {
  if (argv[0] === "--keep") {
    return await keep(argv[1]);
  }
  const cfg = settings(argv, env);
  const manifest = JSON.parse(asset("config.json").toString("utf8"));
  fs.mkdirSync(cfg.dataDir, { recursive: true });
  const logFile = path.join(cfg.dataDir, "setup.log");
  const log = (line) => {
    try {
      fs.appendFileSync(logFile, `${new Date().toISOString()} ${line}\n`);
    } catch {
      // nowhere to log
    }
  };
  try {
    if (argv.includes("--uninstall")) {
      return await uninstall(cfg, argv, log);
    }
    log(`setup ${manifest.version} (${manifest.arch}) from ${process.execPath}`);
    // Double-clicked again while the first setup works: that one opens the page.
    const busy = path.join(cfg.dataDir, "setup.busy");
    const other = Number(readText(busy));
    if (other && other !== process.pid && alive(other)) {
      log(`setup ${other} is still working`);
      messageBox(cfg, `${APP_NAME} is still starting. Its page opens in your browser when it is ready.`);
      return 0;
    }
    fs.writeFileSync(busy, String(process.pid));
    try {
      return await run(cfg, manifest, argv, log);
    } finally {
      fs.rmSync(busy, { force: true });
    }
  } catch (err) {
    log(`failed: ${err?.stack ?? err}`);
    messageBox(cfg, `${APP_NAME} could not start:\n\n${err?.message ?? err}\n\nDetails are in ${logFile}`, { error: true });
    return 1;
  }
}

if (require.main === module || sea) {
  main().then(
    (code) => process.exit(code),
    () => process.exit(1),
  );
} else {
  module.exports = { sha256File, verifyFile, linuxUser, settings };
}
