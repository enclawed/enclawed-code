# Changelog

## 1.0.29 (2026-12-26)

Built on enclawed 2.0.25, a security release of 2.0.24 (its changelog has every case).

- Security: a command that only looked read-only could print an SSH key or another credential file without asking (`grep -e. ~/.ssh/id_ed25519`), and git could print a committed secret (`git show HEAD:.env`); both are asked about now.
- Security: commands that ran code on the host while passing as read-only or harmless are refused or contained: version probes of programs that load the project's code, shell builtins that run a substitution (`jobs -x`, `test -v 'a[$(cmd)]'`, `printf -v`), `sed -i` scripts that run their pattern as a command, file names that look like options, a `for` loop variable that changes PATH or HOME, and `git clone` into any folder outside the project.
- Security: a read-only command on the same line as a git operation or a scratch-folder change is asked about (except `cd`, `echo`, `pwd`, `true`, `false`, and `head`, `tail` or `wc` on that operation's output); it could otherwise ride along with the host run.
- Version checks (`node --version`, `python3 -V`, `npm -v`, `git --version`) run in the sandbox where there is one: a version manager's shim or the project's package-manager settings can run code first. Where there is no sandbox (macOS and Windows until the next enclawed, Linux machines without one), they are asked about.
- The dependency audit is clean again (Enclawed's own forks of linkedom, html-to-text and mailparser).

## 1.0.28 (2026-12-24)

Built on enclawed 2.0.24.

- Claude Code 2.1.357: everyday commands (`git status`, `ls`, `npm test`) after a session's first one were asked about, or refused in a session that cannot ask (`-p`, bypass mode), because Enclawed Code no longer recognized Claude Code's shell snapshot. 2.1.357 names it `snapshot-bash-<random>.sh` (no timestamp), writes a core-dump filter line, and may set several shell options on one line; all three are read again, and anything else in a snapshot is still refused.
- The compatibility check Enclawed Code runs on a new Claude Code also reads the session's shell snapshot and says whether Enclawed Code can read it (`ecwctl claude check`).
- Claude Code 2.1.341 to 2.1.356: arguments a host passes with `--args-from-env` are checked like any others, and a repository may not set the new undocumented switches (the marketplace login guard and protocol, 2.1.348's eight, uploading to the cloud without asking, two MCP-serve switches, 2.1.355's three).
- Ready for enclawed 2.0.25's read-only sandbox (the hook asks for its per-call form; an older enclawed ignores this).

## 1.0.27 (2026-12-11)

Built on enclawed 2.0.24.

- The approval prompt answers with a key: Enter approves once, `a` and Enter approves always, `d` and Enter denies, `r` and Enter approves and marks it as a wrong question, `rd` and Enter denies and marks it. Nothing to type or paste (copy and paste do not work at the prompt on a Mac). Keys pressed before the question appeared never count.
- macOS: scripts, tests, builds and the agent's own programs run in macOS's sandbox with no question (no network but localhost, writes only to the project, scratchpad and caches, no file that configures what runs later, no credential store). Check it with `ecwctl doctor --sandbox`. Installs still ask.
- macOS: Claude Code's scratchpad is recognized, so deleting or rewriting files Claude made there asks nothing.
- Fewer false blocks: an interpreter one-liner with a division or a comment is no longer refused as touching Enclawed's state; a pattern counts only for what it can match.
- Security fixes: secrets in git objects and in encoded output; removals of Enclawed's state in more spellings; network redirects asked about as the network.

## 1.0.26 (2026-12-11)

Built on enclawed 2.0.23.

- History you can keep anywhere, encrypted post-quantum: every kept version is sealed with ML-KEM-768 and X25519 into AES-256-GCM, and the key stays on this computer. `ecwctl policy history-dir FOLDER` puts the history on another disk (a launch with that disk unplugged does not start, rather than keeping nothing); `ecwctl history key export|import` moves the key with your second factor.
- A TPM key with a PIN as a second factor at the terminal: `ecwctl auth enroll --tpm` (Linux).
- Changes to settings in your home folder keep their prior content first, so an approved change can be undone.
- The whole conversation is kept in the history before every compaction and at the session's end.
- `ecwctl stats --page`: a page of what Enclawed did for you (what it blocked, kept and asked).
- Enclawed's own commands run without a question when they only read or refuse without your second factor; only a command that would leak your settings unasked is stopped.
- Agent undo (off unless you turn it on: `ecwctl policy agent-undo on`): the agent may undo its own newest change to a file, untouched since; anything else is yours to restore.
- Restores never write through a link, say where they write before your key is asked for, and keep what they replace or change nothing.
- Security fixes from sixteen rounds of red-team review: the history store (locks, planted files, keys, upgrades), git commands run on your machine (hooks anywhere git looks, repositories git itself picks, files git replaces), network redirects through /dev/tcp, folders holding Enclawed's state, and the text a block shows you.

## 1.0.25 (2026-12-10)

Built on enclawed 2.0.21 with one engine fix.

- No question whose yes could never take effect. On a machine without containment (on WSL 2: networkingMode=mirrored), a project script or install, which Enclawed runs only contained, was asked about and then refused after you approved it. It is refused at once now, saying why and how to get the sandbox (the default NAT networking). Ordinary commands there are asked about as before.

## 1.0.24 (2026-12-09)

Built on enclawed 2.0.21 (with its README's acknowledgements).

- Installing needs no administrator rights: when Node.js is too old, the install and every command say how to install Node.js 22 in your home folder with nvm (no `sudo`); the README leads with that too. The Linux packages (amd64 and arm64: DGX Spark) bring their own Node.js.

## 1.0.23 (2026-12-09)

Built on enclawed 2.0.21.

- The second factor through SSH, in the terminal alone (a DGX Spark, a server): `ecwctl auth enroll --totp` enrolls an authenticator app's code (Google or Microsoft Authenticator, 1Password, Authy …): it draws a QR code in the terminal to scan with the phone, prints the key to type by hand, and checks one code. Through SSH it is what `ecwctl auth enroll` and the first `ecwcode` enroll, since no browser on that computer is yours; launches then ask for the app's code. It is the weakest second factor (its secret is kept on that computer), and `ecwctl auth status` says so: enroll a passkey or a security key too where you can. It cannot sign an unlock ticket, so headless launches still need a passkey or a key.
- Over SSH, the passkey prompt prints the `ssh -L` command that opens its page in the browser of the computer you are at.
- Too old a Node.js is refused with what to do: `npm install -g enclawed-code` under Node.js older than 22 now fails the install (npm installs nothing) and prints how to install Node.js 22 and go on, and every command (`ecwcode`, `ecwctl` …) says the same before loading anything. Before, the install succeeded and the first command failed deep inside with `toSorted is not a function`.
- enclawed 2.0.21: also its dependency advisories of 2026-12-09 (linkedom 0.18.15, css-what 8.1.0).

## 1.0.22 (2026-12-09)

Built on enclawed 2.0.20.

- One command from install to your first session: run `ecwcode` in your project. When no second factor is enrolled yet, the first start enrolls this computer's passkey right there (a page opens in your browser), then starts Claude Code. `ecwctl auth enroll` still works for a security key or a backup. `ecwctl policy init` is optional: without a policy, Enclawed Code runs on its defaults.

## 1.0.21 (2026-12-08)

Built on enclawed 2.0.20. Includes everything in 1.0.20 (synced passkeys), which was not published on its own.

- Enclawed Code runs with the latest Claude Code. A Claude Code newer than the reviewed versions runs once it passes Enclawed Code's compatibility check on your computer: one scripted session, with nothing of yours and no network, proving that Enclawed Code's hooks run, that a hook's deny and a failing hook stop the call, and that an allowed call runs with no prompt. `ecwcode` runs it once per Claude Code binary before its first session (a few seconds); `ecwctl claude check` runs it on demand. The page no longer warns that your Claude Code is newer, and "Install Claude Code" installs the latest release.
- Claude Code 2.1.334 and 2.1.337 reviewed. Six more names from Claude Code's own sensitive list, and the variables whose effect is not documented, cannot be set by a repository.
- Security: a repository could set `GIT_SSH` (the program git runs for SSH) through Claude Code's settings; it is refused now, for every Claude Code version.

## 1.0.20 (2026-12-08)

Built on enclawed 2.0.20.

- Passkeys everywhere: a synced passkey is accepted as the second factor (Touch ID with iCloud Keychain on a personal Mac, Google Password Manager in Chrome or on Android, a password manager's, or a passkey on your phone). Before, only a device-bound passkey or a FIDO2 security key was, and a personal Mac can make no device-bound passkey, so Mac users without a security key could not start Enclawed Code. Your PIN, fingerprint or face is still required every time. A FIDO2 security key keeps working and is optional.
- `ecwctl auth status` shows a synced passkey as `passkey (synced)`; enrolling one says it is on your other devices signed in to the same account.

## 1.0.19 (2026-12-06)

Built on enclawed 2.0.19.

- Security: the framework's dependency advisories of this week are fixed (dompurify 3.5.1, minimatch 11.0.10). The file-transfer plugin matches its path rules with its own matcher instead of minimatch; a deny rule never matches less than before.
- Where the sandbox for builds, tests and scripts cannot run, Enclawed Code says so and asks about each one, instead of starting it contained and having it fail. This is so under WSL with mirrored networking (`networkingMode=mirrored` in `.wslconfig`), which holds the kernel feature the sandbox needs: the page says so there and how to change it.
- The page's note says what protection this machine actually has, from the framework's own check, instead of from the kind of machine alone.
- Tests: none reads the machine's own Claude Code setup (its shell snapshots, its installed version) any more.
- The installers for every platform are rebuilt on this version.

## 1.0.18 (2026-12-05)

Built on enclawed 2.0.17 (unchanged).

- Windows and macOS installers, with no terminal. Windows (x64 and arm64): `EnclawedCode-Setup-<version>-windows-<arch>.exe` installs for your user, adds a Start menu entry and opens Enclawed Code in the browser; with WSL on the PC it runs in its own WSL environment with full protection, otherwise on Windows itself with reduced protection (said on the page). macOS: `EnclawedCode-<version>-macos.dmg` (Apple silicon and Intel), drag to Applications. Both get Node.js on first start, checked against the SHA-256 recorded when the installer was built.
- Opening Enclawed Code again opens the page already running instead of a second one; after an update, the old one is quit first.
- The page says where it runs and what protection that gives, and offers your Windows user folder as a place to start from in WSL.
- Fixed: on Windows, programs Enclawed Code starts from the page no longer open console windows.

## 1.0.17 (2026-12-05)

Built on enclawed 2.0.17 (unchanged).

- The web interface needs no terminal at all: it signs you in to Claude (Claude Code's own sign-in, the code typed on the page), sets up two-factor, and starts each session with a one-use unlock ticket confirmed with your passkey in the browser (or the Enclaweder's code on the page). Before, a session started from the page had no way to pass the launch's two-factor check, and signing in needed `claude` in a terminal. Ended sessions can be resumed from the page.

## 1.0.16 (2026-12-05)

Built on enclawed 2.0.17 (unchanged).

- Enclawed Code in the browser, with no terminal: `ecwctl web` (the Linux package's menu entry) opens a page where you start Claude Code sessions in your project folders, talk to Claude Code, and answer Enclawed's questions with Allow or Deny, Enclawed's reason shown. Each session is an ecwcode session, checked as in a terminal. The control panel is inside.
- Enclawed Code for Android: an app (`EnclawedCode-<version>.apk`) that pairs with your computer (`ecwctl web --lan`, or Phone access on the page) by QR code or a 6-digit code, and shows the same page on your phone over HTTPS pinned to the computer's certificate. It never runs Claude Code itself.
- Claude's GUIs: the VS Code extension and the desktop app's Code tab can start Claude Code through Enclawed Code (`ecwcode-wrap`), so their sessions are checked like `ecwcode` in a terminal, and Enclawed's questions appear in the app's own permission dialog with Enclawed's reason. `ecwctl gui print` prints the settings to add.
- A control panel for working without a terminal: `ecwctl panel` opens a page in your browser that shows whether Claude Code and two-factor are ready, connects VS Code to Enclawed Code (and disconnects it with your passkey), shows whether the desktop app is checked, lists the file history with restore, and checks the audit log. On Windows and in the desktop app's WSL sessions, Enclawed's managed hooks check the Code tab.

## 1.0.15 (2026-12-03)

Built on enclawed 2.0.17 (unchanged).

- Several project folders in one session: `ecwcode --add-dir DIR` (any number of folders) makes each one a project folder like the one the session started in. Writes there keep history and run without asking, contained runs work there, and changes made outside the agent are recorded and reported for each folder. Each call is decided for one folder: the file it names, or the folder its shell line `cd`s into or runs in. Your home folder, system folders and Enclawed Code's own files are never project folders.
- Fixed: with `history.whenFull: "ask"` and an Enclaweder, answering `erase` or `extend` to the history-full question would stop the session (the call was decided a second time, and the Enclaweder had signed the first decision). The call now keeps the decision you approved, and its copy is taken before it runs.

## 1.0.14 (2026-12-03)

Built on enclawed 2.0.17 (unchanged).

- Installs in 17 MB instead of 4 GB: Enclawed Code ships the Enclawed framework it is built and tested with, instead of installing the whole `enclawed` package. npm unpacked that package's native programs for every operating system (Codex, LanceDB, canvas, image libraries), which Enclawed Code never uses; on an Android tablet in Termux the install ran out of memory and aborted. Its only other dependency is `ajv`, pinned with its integrity like the rest.
- Updating Enclawed Code while a session runs no longer ends the session. The session holds instead: Enclawed Code says once that it was updated, and every tool call is blocked with the reason to restart (`ecwcode --resume <id>`) until you do. A change to a skill or to Enclawed Code's files that is not an update still stops the session, as before.

## 1.0.13 (2026-12-03)

Built on enclawed 2.0.17.

- History: 10 GiB by default (was 1 GiB), and any size you set is used as given, with no ceiling. When the history is full, `history.whenFull` decides: `extend` (the default) lets it grow while its filesystem stays at or under 80% used; `erase` erases the oldest history; `ask` asks you once: write without a copy while the history is full, or erase or extend for the rest of the session, after which the asked write keeps its copy. `ecwctl policy show` shows the setting.
- Fewer questions (enclawed 2.0.17): shell scripts with loops over several lines, variables set earlier in the script, background jobs and `wait` (a run of replicas such as `run_all.sh`) run contained; so do lines that end with `echo "exit ${PIPESTATUS[0]}"`.
- The question for an edit that keeps no copy says it changes files with no copy kept, instead of "runs code Enclawed can't check".
- The history can live on a cluster's shared filesystem: start with `ENCLAWED_HISTORY_DIR=/path ecwcode`.

## 1.0.12 (2026-12-02)

Built on enclawed 2.0.16.

- Android (Termux): git and Termux's other programs are trusted, so an edit of a file in your repository no longer asks (enclawed 2.0.16).
- Fewer questions (enclawed 2.0.16): `node --test` on Node.js 24, `git status` and `git diff` with git-lfs installed, `package.json` edits that change only its name, version, description or dependency versions, route strings such as `"/api/users"` in code, and Python's `dataclasses` and `inspect` (signatures and source) run without asking.
- The question for replacing a file no history keeps says it changes a file with no copy kept; the question for a tool Enclawed does not know shows what the tool was given.

## 1.0.11 (2026-12-02)

Built on enclawed 2.0.15.

- Fixed: sessions were stopped with "a decision was reported for a different call than the one that runs" when Claude Code put its scratchpad in its newer, shorter folder (`claude-<uid>/s/<12 digits>/scratchpad`). Claude Code switches to that folder on its own, without an update, so it could start happening in any session at any time. Enclawed Code now accepts both of Claude Code's scratchpad folders for the session, each worked out from the session's own id; any other folder still stops the session.

## 1.0.10 (2026-12-02)

Built on enclawed 2.0.15.

- Fixed: with two Enclawed Code sessions running at once on one Enclaweder, starting or resuming the second could stop it at once as audit-log tampering, because the first session had just anchored the shared log. Another session's anchor is now accepted when the device signed it, its counter moved forward and it anchors a record of the log; anything else still stops the session. When a session is stopped, the reason is printed again after Claude Code's screen clears, with the command to continue it.
- A stopped session can always be continued: when a launch or `ecwcode --resume <id>` finds that the audit log no longer matches the Enclaweder, it says what did not match and, at a terminal, lets you continue if you know nothing harmful happened. Type ACCEPT and confirm with your authenticator code; the log as it is now becomes the new baseline (the old anchor files are kept), and both steps are recorded. Same as `ecwctl audit accept`, without leaving the launch.
- Fewer questions on real work (enclawed 2.0.15): `PATH=DIR:$PATH` prefixes, wrappers such as `timeout`, busy machines, standard-library modules, loops over one script, `cp` of a script then running it, `exec(open('FILE').read())`, XML data files, full-path system programs such as `/usr/local/cuda/bin/ncu`, `cd` into run folders and `ps -eo` run contained instead of asking.
- Fixed: a command of the session that the kernel killed for using too much memory (a run that needed 50 GB) ended the whole session: systemd stopped Enclawed Code's session scope and Claude Code exited. Now only that command ends; the session goes on.
- The question describes a remembered rule exactly: "any arguments" only for a program inside the project; a program outside it (a virtual environment's python) is matched by its exact words.
- The install message says what the fingerprinted files are for.

## 1.0.9 (2026-12-02)

Built on enclawed 2.0.14.

- Fewer questions on real work: a file the snapshot cannot keep (a large library, an unreadable file, a folder it cannot list) that a command does not name is read-only in the sandbox instead of making every command in the project ask; "always" for the project's own program (`./warmref`, `build/bin/tool`) covers it with any arguments from any folder of the project (enclawed 2.0.14).
- A session is resumed only under Enclawed Code: at its end its own files leave Claude Code's directory, so `claude --resume <id>` and `claude -c` cannot continue it outside Enclawed; `ecwcode --resume <id>`, `-r` and `-c` put it back. Sessions from before this release are kept apart once, at the first launch.
- The question fits your terminal: long parts are shortened (the whole question: `ecwctl question`), many runs of one program read as one line, the parts are listed once, and text can be selected with the mouse while it is shown.
- `ecwctl stats`: how often Enclawed Code asked you and why, for this session, today, or by session (`--days N`, `--json`).
- `ecwctl` read-only commands no longer ask after an update or a moved installation: the launch records the installation it runs from.

## 1.0.8 (2026-12-01)

Built on enclawed 2.0.13.

- Security: tar 8.0.2 (the tar advisories of 2026-12-01 and 2026-12-02, which affect every tar release before 8, among them GHSA-25mm-r35j-6hgm and GHSA-3wwj-8j6r-q339) and minimatch 11.0.8 (GHSA-hqmv-qgp3-jx75, GHSA-cf2h-pxjq-68xw), through enclawed 2.0.13.
- `always` no longer asks for your authenticator code, passkey or security key: the approval text plus `always`, typed at Enclawed Code's own prompt, saves the rule. Every rule is still recorded in the audit log.
- Fixed: an approval given near the end of the five minutes could be refused afterwards as expired ("not approved at Enclawed Code's prompt (approved at Enclawed Code's prompt)"). The prompt now closes before the approval window does, so an approval it takes always runs.
- Fixed: a file an earlier version flagged as changed outside the agent only because the project grew past the record's size bound, with its content unchanged, made every command that may load project code ask. It is now read again and cleared (enclawed 2.0.11).

## 1.0.7 (2026-11-30)

Built on enclawed 2.0.10. Everything since 0.666.5; the 0.666.6 previews were not published.

**Fewer questions**

- The first command of a new or resumed session no longer asks about everything: Enclawed Code reads your shell's setup itself the way Claude Code will run that command (bash and zsh), and gives it the session's environment when your startup files add nothing to it.
- An ordinary `git commit` runs without a question of its own; it accepts nothing and deletes no kept history. Changes made outside the agent are accepted only with `ecwctl files accept`.
- A line you wrote out in your own prompt (in backticks, a code block or a line of its own), or an operation your prompt names (commit, push, force push, reset ...), runs without asking for the calls of that turn. Only your typed prompt counts, never tool output.
- `always` on inline Python or a Python script from a trusted environment remembers its shape instead of the exact words; later code of that shape runs contained. A trusted virtual environment stays trusted across restarts (still by content).
- Scripts and commit-message files in Claude Code's scratchpad, edits to Claude Code's own memory notes for the project, `ecwctl history list` with `--path`, `--limit` or `--json`, and `ecwctl why` / `ecwctl status` run without asking.
- In zsh, words with `^` or `#` (`git diff HEAD^ HEAD`) run without a question unless your shell turns on EXTENDED_GLOB.
- A tool your enforced allowlist does not list is asked about instead of refused: allow it once, or add it to your policy with one authenticator code. `ecwctl policy init` offers Claude Code's read-only and bookkeeping tools (ToolSearch, TaskOutput, LSP, Monitor ...) by default.

**Hardware root (Enclaweder)**

- Fixed: under heavy CPU load a late heartbeat ran the full tamper response (claude stopped, the session login erased, every process of the session killed, long jobs included). No answer in time now only holds tool calls; claude and its processes keep running, nothing is erased, and the session resumes by itself.
- A halt with evidence of tampering still ends claude and erases the session login, but holds (pauses) the session's other processes instead of killing them and names them with their pids; the message says what to check for the reported cause.
- The session's work runs at nice 5 so the heartbeat keeps up; every graceful end closes the device session cleanly before Enclawed Code exits, and the device's owner process is never killed outright.
- `ecwctl status` shows the hardware root as each running session sees it (OK, CHECKING or HALT, the last heartbeat's age, a short device id).
- Fixed: a policy change asked for the authenticator code twice; one code now authorizes it and has the Enclaweder approve the new policy. A running session is never stopped by a policy change (it applies from the next session). Saving an "always" rule asks for a policy-change code, waits for a real code, and shows nothing you type.

**Audit log**

- Fixed: `ecwctl audit verify` reported false gaps ("tail-does-not-match-head ... found unparseable") after any record longer than 64 KiB, and every later call wrote another. The last record is now read whole, a call stopped mid-write leaves no false gap (and always ends when stopped: a stop that came just as a record was written was sometimes lost, and the hook kept running; also while the device session closes), and a call's record stays a few KB however many files changed outside the agent.
- New policy setting `hardwareRoot.operatorKeyOnHost` (`ecwctl policy operator-key-on-host allow|refuse`, a device-approved change; default refuse): with allow, `recover-root` and `recover-anchor` take `--operator-key FILE` and sign the device's challenge in one command, and an operator key on this host is a warning instead of a refusal.
- New: `ecwctl recovery-codes reissue`: a fresh set of the Enclaweder's one-time recovery codes, authorized by its operator quorum (shown once, on the terminal only).
- New: `ecwctl audit review-gap <gap>` marks a gap whose cause you know as reviewed (your second factor; recorded; the gap record stays).

**Files changed outside the agent**

- `ecwctl files accept|diff|restore` take directories, and with several paths do everything flagged under any of them with one second factor (a path that matched nothing is named).
- After a push that put files on the remote exactly as they are, or when the disk holding history runs low, Enclawed Code offers to let go of the kept earlier versions; nothing is deleted unless you confirm.

**At the prompt**

- Each part of a line is shown exactly as Claude wrote it, not re-quoted.
- The red warning for a search that reaches a credential store names the same store as the question's reason; a call that runs without a question carries no warning.
- Claude knows Enclawed Code in an `ecwcode` session (a session-only `enclawed` skill and note): it can explain a question, `ecwctl why` a decision, and tell you the command to run, but never approve, change the policy or enter a code for you.

**Claude Code**

- When Claude Code has updated itself to a version Enclawed Code has not reviewed yet, `ecwcode` starts the newest reviewed version still installed beside it (Claude Code's native install keeps them) and says so in one line, instead of refusing; with none installed it refuses as before.
- Claude Code 2.1.333 is a reviewed version (with 2.1.326, 2.1.331 and 2.1.332): the terms it runs under are unchanged, and its settings schema, hook events and permission modes are the same as 2.1.332's.

**Other fixes**

- Fixed: the second session in a fresh home asked at launch about the hooks of plugins Claude Code had only listed from its official marketplace (not installed). Only installed plugins are asked about.
- No `ecwctl` device command asks you to type the device's serial any more (`audit accept` asks for ACCEPT, `recover-anchor` for TAKEOVER); the device's own check is what authorizes.
- `ecwctl --help` and other read-only `ecwctl` forms no longer ask after another global npm install; the first launch after installing no longer pauses about 17 seconds.
- After the agent ran `ecwctl files`, the next prompts no longer warn about "hidden text".

## 0.666.5 (2026-11-29)

- enclawed 2.0.8: far fewer approval questions in everyday development work.
  - What a line you approved or a contained run wrote (a build's output, pytest's `__pycache__`) is the agent's own, so it is no longer "changed outside the agent" at its next use; a file such a run created can be removed without asking.
  - Lines with variables they set (`L=dir && ... > $L/log`) and `export PATH=dir:$PATH` are read instead of asked about.
  - Compilers (gcc, g++, clang, gfortran, nvcc, the MPI wrappers), programs built in the project or the scratchpad, and their GPU work run contained; so do `python -m venv` into a new directory (the new environment is then trusted) and `pip install` of named packages from PyPI or `pip install -e .`.
  - Without asking: `ps` and `pgrep` (secret-shaped arguments masked in their output), `git switch -c`, `git clone` into a new directory, appending to `.git/info/exclude`, and `ecwctl` help forms.
  - "Approve always" works for a line of several commands: each part that needed approval is remembered on its own, and a later line made of remembered and harmless parts runs. A push that keeps history can be approved always for its remote.
  - Fixed: a new file in a directory created during the session could be refused as "a hard link to Enclawed's state".
- Claude Code 2.1.332 is a reviewed version (with 2.1.326 and 2.1.331).
- `npm install -g enclawed-code` now says that the installation succeeded, with how to start (`ecwcode`) and check the setup (`ecwctl doctor`); npm hides an install script's output, so it is written to your terminal directly, beside the Enclawed Code mark.
- The Enclawed Code logo (assets/brand: the mark, and the logo for light and dark backgrounds).

## 0.666.4 (2026-11-29)

- Fixed: on systems with a private runtime directory (most Linux desktops and WSL), Enclawed Code stopped Claude Code the first time it reported its scratchpad, saying it was "not this session's scratchpad". Claude Code runs with the session's own temporary directory, and that directory's scratchpad now counts as the session's.
- `ecwctl --help`, `ecwctl help <command>` and `ecwctl version` run without asking when the agent uses them (they only print text).
- Fixed: when Enclawed Code stops Claude Code, your terminal is put back to normal (mouse reporting, bracketed paste and keyboard modes off, cursor shown), so moving the mouse no longer fills the prompt with codes.

## 0.666.3 (2026-11-29)

- The approval prompt shows the whole command from the call itself, with its length and digest, and every destination it names; a URL that hides its real host behind `name@` is named with a warning, and the word you type is the real destination's. A command too long to show whole is not put to you (it is refused).
- A remembered "always" for a shell command now names the directory it runs in: the same words run in another directory ask again. Approvals remembered before this version for shell commands no longer apply.
- A subagent that would run in a remote environment, or start outside the project, is no longer treated as one whose tool calls Enclawed checks: it asks, saying why, and is refused where nobody can be asked.
- Fixed: with common shell setups (nvm, conda, git's prompt and completion, fzf, z, starship, oh-my-bash), Enclawed Code could not read the shell snapshot Claude Code writes, so it took no command word as the program of its name: nearly every command needed you, and none could run contained. Functions with here-documents, a `{)` case pattern or a parameter expansion with a blank (`${x#*: }`) are now read; only the words your shell defines are treated as its own. Each decision's audit record now says why the shell was not known when it was not.
- zsh (macOS's default shell): the shell snapshot Claude Code writes for zsh is now read (functions as zsh prints them, its options and aliases), so the words your zsh defines are known and every other word is the program of its name. A line that names one of your aliases anywhere waits for you, since zsh can expand an alias at any word.
- Fixed: a hook that sets environment variables for the session (Claude Code's session-env files, `CLAUDE_ENV_FILE`) no longer makes Enclawed Code treat your whole shell as unknown. Variables there are part of the session's environment, which Enclawed's rules then check (code-loading variables and PATH keep host runs off); variables that change how the shell itself reads commands (BASH_ENV, PROMPT_COMMAND, IFS and the like), HOME, git's variables, non-UTF-8 locales, and anything that is not a plain variable still make the shell unknown.
- The approval prompt: its headline and the word you type come from the part of the line that needs approval; it no longer shows internal codes, the engine's repeated quotes or a bare "cannot be undone"; advice about `--ignore-scripts` appears only for package managers that have it; and when Enclawed could not read your shell's setup, the prompt says why.
- When a session ends, Enclawed Code says what the agent touched in it, and names first the executables, build files, test and tool configuration and package entries, which run when you test, build or load outside Enclawed (their earlier versions are in history). `ecwctl files` lists every file the agent touched the same way, with what it did, when, by which call, the file as it is now and its kept versions (with the matching Enclawed framework).
- Claude Code gets a temporary directory of its own for each session (TMPDIR, TMP, TEMP), removed at the end; Claude Code's own per-user temporary folder counts as scratch when it is yours alone.
- Enclawed Code's own commands are trusted by their content: a global install records exactly the files `ecwctl` can load (`ecwctl pin-install` records them again after an update), and when the agent runs one of its read-only forms, `ecwctl` refuses to load any other file; your own `ecwctl` is never affected.
- The prompt says what a call does that needs you (it installs code from the network, changes settings that decide what runs, can send data off this machine, ...) instead of only that it cannot be undone (with enclawed 2.0.7).
- A line of several commands: the prompt names every part that needs approval. When only one does (the rest only read), it is the headline and its program the word you type; the word for a destination (a host the command sends to) is never replaced by a program's name.
- Session-env files are read exactly as Claude Code sources them (only its `<event>-hook-<n>.sh` files, in its order); two of them setting the same variable to different values make your shell count as unknown, so nothing runs on the guess.
- With enclawed 2.0.7, some calls now ask that used to run:
  - Changing, replacing or deleting a secret file (`.env`, `.env.local`, keys, credentials files) asks every time, even when the path is in `enclawedCode.overwritablePaths`: destroying a secret is consequential, and its old content would otherwise sit in history.
  - `git checkout` or `git switch` to a branch that would add, change or remove a file that configures what runs later (`.claude/settings.json`, `.vscode/settings.json`, `.envrc`, `.mcp.json`, git or editor settings), one of Enclawed's own, or an agent instruction file such as `CLAUDE.md` asks, and lists those files; with nobody to ask it is refused. Switching to a branch with only ordinary files runs as before.
  - Builds and scripts that Enclawed runs contained see the repository's `.git` read-only, so a git command that writes inside such a run fails; run the git step directly instead.
- Inline shell commands in skills and custom commands (`` !`cmd` `` and ```` ```! ```` blocks) are always switched off, in every session including managed installs: Claude Code runs them when the skill or command loads, through its own permission check only, so Enclawed's checks never see them. A skill or command the project brings with one is refused at launch (signed or not; custom commands, nested and namespaced ones included); your own and your plugins' are only switched off, with a notice. Previously only launcher sessions switched them off, and custom commands were not checked at launch.
- A project whose `.claude` (or something inside it, `.mcp.json` or `CLAUDE.md`) is a symbolic link does not start: a change made through the link's target would not be checked as configuration. Settings or skills that change during a session are admitted again before Claude Code reloads them; one that is not admissible is not reloaded.
- macOS: there is no sandbox for contained runs on a Mac yet (it comes in the next release). Instead of refusing a line Enclawed Code would run sandboxed elsewhere, it asks you, saying it runs on your Mac without a sandbox and with your full access; you approve it each time (never remembered), and with nobody to ask it is refused as before.
- zsh (macOS's default shell) is supported in full: the shell snapshot Claude Code writes for zsh is read exactly (checked against a real zsh, including oh-my-zsh-style setups), so your `.zshrc` aliases and functions are known; lines with zsh-only syntax (glob qualifiers, `=command`, parameter flags, `**/`) ask in a zsh session.
- Fixed: a contained command (a project script, a build, python) failed to start with enclawed 2.0.7 ("the Enclawed Code launcher closed the connection").
- Fixed: with subagents working in parallel, an Edit or Write could be taken for a change made outside the agent when another subagent's command finished while Claude Code was writing the file, and from then on every Edit, `sed` or `grep` of that file was refused (an edit of `CMakeLists.txt` asked instead). A Write or Edit is now the agent's from the moment it is allowed until Claude Code reports it done; changes made outside the agent are still recorded and run only contained until you accept them.
- Uses enclawed 2.0.7.

## 0.666.2 (2026-11-28)

- Your edits are no longer blocked. A file changed outside the agent (by you in an editor, or by another program) is still detected and recorded, but the agent may now read it, edit it and build it: reads and edits need no prompt, a build that runs contained needs no prompt, and only running its code outside containment asks (as do git commands over a changed git hook or configuration). Every such change stays reversible until you approve a commit: `ecwctl files` lists them with where the earlier version is kept, `ecwctl files diff` shows them, and `ecwctl files restore` puts one back (with your second factor; what it replaces is kept in history). A `git commit` always asks at Enclawed Code's prompt, says how many files the agent changed and which files changed outside the agent, and, once you approve it and it runs, accepts every change it includes and deletes their kept history, so storage does not grow with committed work. In a project outside git, `ecwctl files accept` (with your second factor) is the acceptance point; `--all` also deletes the history of every file the agent changed.
- The agent may edit build files (`Makefile`, `CMakeLists.txt`, `*.cmake`, `pyproject.toml`, `setup.py`, `Cargo.toml`, Gradle, Bazel, meson and similar) without a question: the edit is kept in history, `ecwctl files` lists the build files the agent changed, and a `git commit`'s question names them so you review them before building outside Enclawed. Git hooks, `.envrc`, `.claude/`, `.mcp.json`, editor task files and `package.json` still ask.
- Large projects no longer slow every tool call down, and parallel subagents no longer make one another's edits look like changes outside the agent (with the matching Enclawed framework): the record of the project's files is read and written only where a call reaches, and Enclawed Code's launcher never waits on that record from its event loop.
- Report a problem or give feedback with `ecwctl report`: take a screenshot, run it, describe what went wrong or what could be better, and see every part of the report before it is included (versions always; the `ecwctl doctor` summary, your last session's questions and denials as command shapes only, your tmux pane and the screenshot from your clipboard or `--screenshot FILE` only when you say yes). It writes the report to a folder only you can read and opens a mail draft to security@enclawed.com and that folder; you attach the files and send it. Enclawed Code sends nothing itself, and never includes credentials, transcripts, prompts, file contents or environment variables; a text line that matches a secret pattern is withheld. `ecwctl doctor`, `ecwctl help`, the first launch's welcome, a refused launch and a hardware halt point to it in one line.
- The first command of a session no longer needs a person just because Claude Code had not yet captured your shell's aliases and functions (it does so only when its Bash tool first runs a command): with bash, a read-only line now runs right away, with none of your shell's aliases or functions and the PATH Claude Code starts with, and other lines run contained as later ones do (with the matching Enclawed framework). Before, in a headless or bypass session no shell command could run at all for that reason.
- `nvcc --version` and other toolchain version probes of installed programs you cannot change run without a question (with the matching Enclawed framework).
- When an approval cannot be remembered, the prompt says why in one line (for example, the line has a pipe or runs several commands), where it otherwise offers "always".
- Prompts and reasons say "quoted from the command" and "quoted as the agent gave it" instead of "untrusted" for the values they quote.
- "Always" now works for most compound lines: in a line whose other parts only read (`git status | wc -l; make test`, `cargo build 2>&1 | tail -20`), the one part that needs approval can be remembered, and the rule answers that part alone or in such a line from then on. It is never offered when something is piped into that part, when anything but a filter of its output follows it, for a redirection to a file, a substitution, a variable, a file pattern, or a directory or environment change in the line.
- The welcome line, the session briefing and the docs say what Enclawed Code asks about by its consequence (files changed with no copy kept, data sent off the machine, changes to what runs) instead of "cannot be undone".
- Contained builds may use the GPU when you grant it for the project: `ecwctl gpu grant` (your second factor; `revoke` and `list` too). A build that failed without the GPU says how to grant it (with the matching Enclawed framework).
- A project's virtual environment runs contained once an install you decided, or your approval at the prompt, trusted its packages; a new or changed one asks once (with the matching Enclawed framework).
- `ecwctl files` lists installed dependency code a contained run changed (`node_modules`, a virtual environment's packages), with the kept version to restore each file.
- Declining hooks without a grant at the launch question now ends with a one-line refusal that names how many hooks were declined and points to `ecwctl hooks` for each hook in full. Before, it repeated the hook's command, which the question itself leaves out.
- The agent can no longer read any of Enclawed's or Enclawed Code's own state: the history store (which keeps the earlier content of files the agent replaced), the audit log, remembered approvals and grants, virtual-environment trust, dependency-change records, the file-integrity record and its kept copies, and session directories. Every read, search and shell read of them is refused, not asked.
- Fixed: under an API key, every shell command was refused, because Claude Code writes server-managed settings (often empty) and the organization's policy limits at each launch. These are now read: they count only when they set something that can change how the shell runs; empty or display-only settings and feature restrictions change nothing. A file that cannot be read still counts.
- Fixed: the organization's policy limits that Claude Code writes under an API key (feature restrictions, compliance notices, feature defaults) no longer make every shell command wait. They never reach Claude Code's settings or its shell; a test checks this against each reviewed Claude Code version.
