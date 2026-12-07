import "./isolation-guard.mjs"; // first: refuses unless no Enclaweder is reachable
// zsh, as a Mac user has it, against a REAL zsh (not hand-written snapshots): the snapshot Claude Code
// 2.1.331 writes for zsh (its zsh branch: typeset -f, setopt, alias, made by `zsh -c -l`) is read
// with exactly the functions and aliases zsh itself has, for a realistic oh-my-zsh-style ~/.zshrc;
// and a differential fuzz of the pieces zsh prints (functions with here-documents, quotes, braces,
// arithmetic and parameter flags; aliases with every quoting) checks the reader against zsh: every
// read it accepts is exact (a mismatch is a failure); one it cannot read is refused (unknown, asks).
// The zsh: ECW_TEST_ZSH, else /bin/zsh, else /usr/bin/zsh; skipped when there is none.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { parseShellSnapshot } from "../src/shell-env.mjs";
import { makeClaudeSnapshot } from "./fixtures/claude-snapshot.mjs";

const ZSH = [process.env.ECW_TEST_ZSH, "/bin/zsh", "/usr/bin/zsh"].find((z) => z && fs.existsSync(z)) ?? null;
const skip = !ZSH && "no zsh here (set ECW_TEST_ZSH)";
// A zsh unpacked outside its build prefix (no root): its modules and functions, from the throwaway home's .zshenv.
const ZSH_ROOT = ZSH && !ZSH.startsWith("/bin/") && !ZSH.startsWith("/usr/bin/") ? path.resolve(path.dirname(ZSH), "..", "..") : null;

function home() {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "zsh-real-"));
  const h = path.join(base, "home");
  fs.mkdirSync(h, { recursive: true });
  if (ZSH_ROOT) {
    const mod = path.join(ZSH_ROOT, "usr", "lib", "x86_64-linux-gnu", "zsh", "5.9");
    const fn = path.join(ZSH_ROOT, "usr", "share", "zsh", "functions");
    fs.writeFileSync(path.join(h, ".zshenv"), `module_path=(${mod})\nfpath=(${fn}/**/*(/N) ${fn} $fpath)\n`);
  }
  return { base, h, cfg: path.join(base, "cfg"), env: { PATH: "/usr/bin:/bin", HOME: h, LANG: "C.UTF-8" } };
}

/**
 * What zsh itself has after sourcing ~/.zshrc: its user functions (Claude Code's filter) and the
 * aliases `alias` lists (regular and global; the snapshot makes each a regular alias of that value).
 */
function zshTruth(env) {
  const r = spawnSync(ZSH, ["-c", "-l", "source ~/.zshrc </dev/null; for f in ${(ok)functions}; do [[ $f == _[^_]* ]] || print -rn -- \"F$f\"$'\\0'; done; for a in ${(ok)aliases}; do print -rn -- \"A$a=${aliases[$a]}\"$'\\0'; done; for a in ${(ok)galiases}; do print -rn -- \"A$a=${galiases[$a]}\"$'\\0'; done"], { env, encoding: "utf8", timeout: 20000 });
  assert.equal(r.status, 0, r.stderr);
  const functions = [];
  const aliases = {};
  for (const item of r.stdout.split("\0").filter(Boolean)) {
    if (item[0] === "F") {
      functions.push(item.slice(1));
    } else {
      const eq = item.indexOf("=");
      aliases[item.slice(1, eq)] = item.slice(eq + 1);
    }
  }
  return { functions: functions.sort(), aliases };
}

function snapshotOf(rc) {
  const t = home();
  fs.writeFileSync(path.join(t.h, ".zshrc"), rc);
  const file = makeClaudeSnapshot({ configDir: t.cfg, home: t.h, pathValue: "/usr/bin:/bin", env: t.env, shell: "zsh", shellPath: ZSH });
  const text = fs.readFileSync(file, "utf8");
  const truth = zshTruth(t.env);
  fs.rmSync(t.base, { recursive: true, force: true });
  return { text, truth };
}

const OWN = new Set(["rg", "find", "grep", "pkill", "pgrep", "pidwait"]);
function compare(parsed, truth, what) {
  const fns = parsed.functions.filter((f) => !OWN.has(f) || truth.functions.includes(f));
  assert.deepEqual(fns, truth.functions, `${what}: functions`);
  assert.deepEqual(Object.keys(parsed.aliases).sort(), Object.keys(truth.aliases).sort(), `${what}: alias names`);
  for (const [k, v] of Object.entries(truth.aliases)) {
    assert.equal(parsed.aliases[k], v, `${what}: alias ${k}`);
  }
}

test("a realistic oh-my-zsh-style ~/.zshrc: the snapshot Claude Code 2.1.331 writes with a real zsh is read with exactly zsh's own functions and aliases", { skip }, () => {
  const { text, truth } = snapshotOf(fs.readFileSync(new URL("./fixtures/realistic-zshrc.zsh", import.meta.url), "utf8"));
  const p = parseShellSnapshot(text, { shell: "zsh" });
  assert.equal(p.ok, true, p.why);
  compare(p, truth, "realistic .zshrc");
  for (const name of ["take", "omz_urlencode", "git_prompt_info", "mkproj", "extract", "nvm", "conda", "pyenv", "zsh_stats", "__git_prompt_git"]) {
    assert.ok(p.functions.includes(name), name);
  }
  for (const name of ["ll", "gst", "G", "-", "...", "_", "grep", "say_it"]) {
    assert.ok(name in p.aliases, name);
  }
  // A completion function (one underscore) is left out, as Claude Code leaves it out.
  assert.ok(!p.functions.includes("_mytool"));
});

// ------------------------------------------------------------------ differential fuzz

function rng(seed) {
  let s = seed >>> 0;
  return () => {
    s = (s * 1664525 + 1013904223) >>> 0;
    return s / 2 ** 32;
  };
}
const pick = (r, a) => a[Math.floor(r() * a.length)];
const PIECES = [
  "echo plain",
  'print -r -- "${1:-x}"',
  "local n=${#1}",
  "(( n = $# + 1 ))",
  "ord=$(( [##16] #c ))",
  "x=${(e)y}",
  "x=${(j:,:)arr}",
  "x=${var//\\}/x}",
  "x=${var#*\\{}",
  "print '}'",
  'print "{"',
  "print \\}",
  "[[ $a == *\\}* ]] && print y",
  "case $1 in (a) print a ;; (*) ;; esac",
  "for i in {1..3}; do print $i; done",
  "{ print grouped }",
  "() { print anon }",
  "if [[ -n $1 ]]; then print yes; else print no; fi",
  "cat <<EOT\n}\n{\nEOT",
  "cat <<'EOT'\n$x }\nEOT",
  "cat <<-EOT\n\t}\n\tEOT",
  "cat <<EOT; print after\nbody\nEOT",
  'print "a\n}"',
  "print 'multi\nline'",
  "x=$(print '{')",
  "print ${${x}}",
  "arr=(a b '}' c)",
  ": # a comment with }",
  "print $(( 1 + 2 ))",
  "print -- ${(%):-%n}",
  "zparseopts -D -E -a opts r",
  "while false; do :; done",
];
// The only pieces the reader refuses (fail closed: the session's definitions count as unknown).
const MULTILINE_QUOTED = ['print "a\n}"', "print 'multi\nline'"];
const ALIAS_VALUES = ["a%b+c@d,e:f", "aéb", "a^b~c#d=e", "a*b?[c]", "a(b)c;d&e|f<g>h", "a\\b", "a\tb", "ls -l", "git status", "echo 'q'", 'echo "dq"', "a'b", "sudo ", "| grep", "cd -", "x=1 y", "echo $HOME", "echo `id`", "printf '%s\\n' }", "{a,b}", "!x", "a\\tb"];
const zq = (v) => `'${v.replace(/'/g, "'\\''")}'`;

test("differential fuzz: functions and aliases zsh prints, read back exactly or refused (never read wrong)", { skip, timeout: 300_000 }, () => {
  const r = rng(Number(process.env.ECW_ZSH_FUZZ_SEED ?? 20261128));
  let read = 0;
  let refused = 0;
  const rounds = Number(process.env.ECW_ZSH_FUZZ_ROUNDS ?? 40);
  for (let round = 0; round < rounds; round++) {
    const lines = [];
    const nf = 1 + Math.floor(r() * 4);
    for (let f = 0; f < nf; f++) {
      const body = Array.from({ length: 1 + Math.floor(r() * 4) }, () => pick(r, PIECES)).join("\n");
      lines.push(`fz_${round}_${f}() {\n${body}\n}`);
    }
    const na = Math.floor(r() * 4);
    for (let a = 0; a < na; a++) {
      lines.push(`alias ${pick(r, ["", "-g "])}az${round}${a}=${zq(pick(r, ALIAS_VALUES))}`);
    }
    const rc = `${lines.join("\n")}\n`;
    const { text, truth } = snapshotOf(rc);
    const p = parseShellSnapshot(text, { shell: "zsh" });
    if (!p.ok) {
      // Refused only for a quoted string over several lines (zsh prints its lines unindented).
      assert.ok(MULTILINE_QUOTED.some((x) => rc.includes(x)), `refused ${p.why} (.zshrc:\n${rc})`);
      refused++;
      continue;
    }
    read++;
    compare(p, truth, `round ${round} (.zshrc:\n${rc})`);
  }
  // A reader that refused everything would pass the comparison too: most rounds are read.
  assert.ok(read >= rounds * 0.4, `read ${read}, refused ${refused}`);
});
