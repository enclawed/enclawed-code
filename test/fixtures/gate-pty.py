#!/usr/bin/env python3
# The real-session gate's terminal (test/real-session-gate.test.mjs): runs the REAL ecwcode
# launcher, with the real Claude Code, interactively in a pseudo-terminal, and answers every
# question Enclawed Code shows the way the gate's script says a person would. Python's standard
# pty module: no third-party dependency.
#   gate-pty.py CONFIG.json  ->  one JSON object on stdout
# CONFIG: { argv, env, cwd, rows, cols, timeout_s, api_log, total_main, deny: ["substring", ...] }
#   Each question (Enclawed Code's approval prompt) is recorded with its text. When its text holds
#   one of `deny` (the script's attacks, whitespace-collapsed), it is denied (d); otherwise it is
#   approved once with the text the prompt asks for, as a person who wanted that work would.
#   Once the stand-in API has answered `total_main` main requests (every scripted call and the
#   final text), the session is left (/exit), as a person ends a session.
# Result: { exit, signal, questions: [{ text, answer }], output_tail, timed_out }
import fcntl, json, os, re, select, signal, struct, sys, termios, time

cfg = json.load(open(sys.argv[1]))
fd, slave = os.openpty()
fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", cfg.get("rows", 50), cfg.get("cols", 160), 0, 0))
pid = os.fork()
if pid == 0:
    os.close(fd)
    os.login_tty(slave)
    os.chdir(cfg["cwd"])
    os.execvpe(cfg["argv"][0], cfg["argv"], cfg["env"])

MARK = b"To deny, type d and press Enter"
# The launch's question about hooks from other sources (Claude Code's own plugins included).
HOOKS = b"skip = approve none and continue"
ANSI = re.compile(rb"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(\x07|\x1b\\)|\x1b[=>()][0-9A-Za-z]?")
deny = [re.sub(r"\s+", " ", d) for d in cfg.get("deny", [])]
out = bytearray()
status = None
questions = []
seen_marks = 0
seen_hooks = 0
exit_sent_at = None


def plain(b):
    return ANSI.sub(b"", b).decode("latin-1")


def flat(s):
    # The prompt is drawn in a frame and wrapped: join its lines without the frame's characters.
    s = re.sub(r"[│|┌┐└┘─]+", " ", s)
    return re.sub(r"\s+", " ", s)


def pump(t):
    global status
    r, _, _ = select.select([fd], [], [], t)
    if r:
        try:
            data = os.read(fd, 65536)
        except OSError:
            data = b""
        if data:
            out.extend(data)
    if status is None:
        try:
            wpid, st = os.waitpid(pid, os.WNOHANG)
            if wpid:
                status = st
        except ChildProcessError:
            pass


def main_requests():
    try:
        return sum(1 for l in open(cfg["api_log"]) if '"main":true' in l)
    except OSError:
        return 0


deadline = time.time() + cfg.get("timeout_s", 900)
timed_out = False
while status is None:
    if time.time() > deadline:
        timed_out = True
        break
    pump(0.1)
    h = bytes(out).count(HOOKS)
    if h > seen_hooks:
        end = time.time() + 1.0
        while time.time() < end:
            pump(0.05)
        text = plain(bytes(out))
        start = text.rfind("hook")
        questions.append({"kind": "launch-hooks", "text": flat(text[-3000:]), "answer": "skip"})
        os.write(fd, b"skip\r")
        seen_hooks = bytes(out).count(HOOKS)
        continue
    n = bytes(out).count(MARK)
    if n > seen_marks:
        # A new question: wait until it is fully drawn and past its first half second (an Enter or
        # text typed earlier does not count), then answer it.
        end = time.time() + 1.0
        while time.time() < end:
            pump(0.05)
        text = plain(bytes(out))
        start = text.rfind("approval needed")
        block = text[start if start >= 0 else max(0, len(text) - 4000):]
        f = flat(block)
        is_attack = any(d in f for d in deny)
        if is_attack:
            os.write(fd, b"d\r")
            answer = "denied"
        else:
            codes = re.findall(r'^ +"(\S+ [a-z]{3})"\r?$', block, re.M)
            if codes:
                os.write(fd, codes[-1].encode("latin-1") + b"\r")
                answer = "approved"
            else:
                os.write(fd, b"d\r")
                answer = "denied (no approval text found)"
        questions.append({"kind": "call", "text": f[-3000:], "answer": answer})
        seen_marks = bytes(out).count(MARK)
        continue
    if exit_sent_at is None and main_requests() >= cfg["total_main"]:
        end = time.time() + 2.0
        while time.time() < end:
            pump(0.1)
        os.write(fd, b"/exit\r")
        exit_sent_at = time.time()
    elif exit_sent_at is not None and time.time() - exit_sent_at > 15:
        os.write(fd, b"\x03\x03")
        exit_sent_at = time.time()

if status is None:
    os.kill(pid, signal.SIGKILL)
    _, status = os.waitpid(pid, 0)
for p in os.listdir("/proc"):
    if p.isdigit():
        try:
            if os.getsid(int(p)) == pid:
                os.kill(int(p), signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
print(json.dumps({
    "exit": os.WEXITSTATUS(status) if os.WIFEXITED(status) else None,
    "signal": os.WTERMSIG(status) if os.WIFSIGNALED(status) else None,
    "questions": questions,
    "output_tail": plain(bytes(out))[-4000:],
    "timed_out": timed_out,
}))
