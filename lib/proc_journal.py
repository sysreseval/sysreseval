"""Process journal: what the processes of one account did and what was typed in its shells, for a lab
that grades a sequence of actions undone later (the processes and terminals lab,
``lab/_DRAFT_IUT/processes-terminals``, private: a terminal killed, a program killed then started again,
a shell killed and its job left to PID 1).

Two recorders run in the machine, both installed by :func:`install`:

- **the journal** (:data:`JOURNAL_SCRIPT`, copied to :data:`JOURNAL_PROGRAM`, run as root): every
  :data:`POLL_INTERVAL` seconds it scans ``/proc`` for the processes of one account and appends JSON lines
  to :data:`JOURNAL_FILE`: ``new`` once a process has been seen by two scans (a command of a few
  milliseconds is never written), ``chg`` when its parent, its terminal, its command line or its stopped
  state changes, ``end`` once it is gone (a zombie counts as gone);
- **the command log** (:func:`shell_hook`, sourced by ``/etc/bash.bashrc``): a ``PROMPT_COMMAND`` function
  of the interactive shells of the account appends one line per command typed to :data:`COMMANDS_FILE`:
  the time of the prompt that follows it, the shell, its parent, its terminal, the exit status, the text.

The grader reads both with one command (:func:`journal_cmd`) and builds a :class:`Timeline`
(:func:`get_timeline`), which answers questions such as "which terminal was this command typed in" or
"did this process die within three seconds of that command".

The same program runs the scripted sessions of the solution states (``session``, :func:`session_cmd`): an
interactive bash of the account in a pseudo-terminal of its own, as a terminal opened by Connect, whose
rcfile starts with :data:`SESSION_PRELUDE`: ``__sre_type 'cmd'`` puts the command in the history, lets the
shell run it (job control on) and calls the hook, so that it is logged like a command typed.
"""

import json
import re
import shlex
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple, Union

from sysadmin import marked_cmd, parse_marked

JOURNAL_DIR = "/var/lib/sre-proc"
JOURNAL_FILE = f"{JOURNAL_DIR}/journal.jsonl"
COMMANDS_FILE = f"{JOURNAL_DIR}/commands.log"
SOLVE_DIR = f"{JOURNAL_DIR}/solve"
JOURNAL_PROGRAM = "/usr/local/sbin/sre-proc-journal"
HOOK_FILE = "/etc/sre-proc-hook.bash"
BASHRC = "/etc/bash.bashrc"
POLL_INTERVAL = 0.2
# the programs counted as shells: the parent of a terminal's processes, the child of an xterm
SHELLS = frozenset({"bash", "sh", "dash", "zsh", "ksh", "mksh", "fish", "tcsh", "csh"})
# a process counted as dead "near" a command: its end seen within this window around the prompt that
# followed the command (the journal sees an end at most one scan late)
NEAR_BEFORE = 3.0
NEAR_AFTER = 3.0
# the terminal of a process or a command that is not held by an xterm's shell
STARTING = "starting"

JOURNAL_SCRIPT = r'''#!/usr/bin/env python3
"""The process journal of an sre lab (lib/proc_journal.py).

record USER FILE [INTERVAL]   append to FILE what the processes of USER do (one instance per FILE)
session RCFILE LOG USER       run an interactive bash of USER in a pseudo-terminal, its output to LOG
"""
import fcntl
import json
import os
import pty
import pwd
import struct
import sys
import termios
import time


def tty_name(nr):
    """The name of a terminal from field 7 of /proc/PID/stat (None: no terminal)."""
    if nr == 0:
        return None
    major = (nr >> 8) & 0xfff
    minor = (nr & 0xff) | ((nr >> 12) & 0xfff00)
    if 136 <= major <= 143:
        return "pts/%d" % ((major - 136) * 256 + minor)
    if major == 4:
        return "tty%d" % minor if minor < 64 else "ttyS%d" % (minor - 64)
    return "%d:%d" % (major, minor)


def read_proc(proc, pid, uid, btime, tck):
    """What the journal keeps of a process of uid (None: another owner, gone, or a zombie)."""
    path = "%s/%d" % (proc, pid)
    try:
        if os.stat(path).st_uid != uid:
            return None
        with open(path + "/stat", "rb") as f:
            stat = f.read().decode("utf-8", "replace")
        with open(path + "/cmdline", "rb") as f:
            cmdline = f.read()
    except OSError:
        return None
    head, _, rest = stat.rpartition(")")
    comm = head.split("(", 1)[1] if "(" in head else ""
    fields = rest.split()
    if len(fields) < 20 or fields[0] in ("Z", "X", "x"):
        return None
    ppid, pgid, sid, tty_nr, tpgid = (int(v) for v in fields[1:6])
    argv = [a.decode("utf-8", "replace") for a in cmdline.split(b"\0")]
    if argv and argv[-1] == "":
        argv.pop()
    return {"pid": pid, "start": round(btime + int(fields[19]) / tck, 2), "ppid": ppid, "pgid": pgid,
            "sid": sid, "tty": tty_name(tty_nr), "fg": tty_nr != 0 and pgid == tpgid,
            "stopped": fields[0] in ("T", "t"), "comm": comm, "argv": argv}


def boot_time(proc):
    with open(proc + "/stat") as f:
        for line in f:
            if line.startswith("btime "):
                return int(line.split()[1])
    return 0


def scan(proc, uid, btime, tck):
    current = {}
    for pid in sorted(int(name) for name in os.listdir(proc) if name.isdigit()):
        rec = read_proc(proc, pid, uid, btime, tck)
        if rec is not None:
            current[(rec["pid"], rec["start"])] = rec
    return current


def record(user, out, interval=0.2, proc="/proc", scans=None, clock=time.time, sleep=time.sleep):
    uid = pwd.getpwnam(user).pw_uid if not user.isdigit() else int(user)
    lock = open(out + ".lock", "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return 0  # one journal per file
    tck = os.sysconf("SC_CLK_TCK")
    btime = boot_time(proc)
    written, pending = {}, {}
    with open(out, "a", buffering=1) as f:
        def emit(ev, rec):
            f.write(json.dumps(dict({"ev": ev, "t": round(clock(), 2)}, **rec), separators=(",", ":")) + "\n")

        emit("start", {"pid": os.getpid(), "uid": uid, "interval": interval})
        done = 0
        while scans is None or done < scans:
            current = scan(proc, uid, btime, tck)
            for key, rec in current.items():
                old = written.get(key)
                if old is not None:
                    changed = {k: rec[k] for k in ("ppid", "tty", "argv", "stopped") if rec[k] != old[k]}
                    if changed:
                        emit("chg", dict({"pid": key[0], "start": key[1], "fg": rec["fg"]}, **changed))
                        written[key] = rec
                elif key in pending:
                    emit("new", rec)
                    written[key] = rec
                    del pending[key]
                else:
                    pending[key] = rec
            for key in [k for k in written if k not in current]:
                emit("end", {"pid": key[0], "start": key[1]})
                del written[key]
            for key in [k for k in pending if k not in current]:
                del pending[key]
            done += 1
            if scans is None or done < scans:
                sleep(interval)
    return 0


def session(rcfile, log, user):
    """An interactive bash of user in a pseudo-terminal of its own (its controlling terminal), started by
    runuser like the terminal Connect opens; its output is written to log until it ends."""
    home = pwd.getpwnam(user).pw_dir
    pid, fd = pty.fork()
    if pid == 0:
        os.chdir(home)
        os.environ["TERM"] = "xterm"
        os.execvp("runuser", ["runuser", "-u", user, "--", "bash", "--rcfile", rcfile, "-i"])
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 50, 200, 0, 0))
    with open(log, "ab") as out:
        while True:
            try:
                data = os.read(fd, 4096)
            except OSError:
                break
            if not data:
                break
            out.write(data)
            out.flush()
    os.waitpid(pid, 0)
    return 0


def main(argv):
    if len(argv) >= 3 and argv[0] == "record":
        return record(argv[1], argv[2], float(argv[3]) if len(argv) > 3 else 0.2)
    if len(argv) == 4 and argv[0] == "session":
        return session(argv[1], argv[2], argv[3])
    sys.stderr.write(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
'''


def shell_hook(log: str = COMMANDS_FILE, min_uid: int = 1000) -> str:
    """The bash code of the command log, for the interactive shells of the accounts whose uid is at least
    *min_uid* and who may write to *log*: one line per command typed, written at the prompt that follows
    it (``EPOCHREALTIME``, ``$$``, ``$PPID``, the terminal of the shell, ``$?``, the text, tab-separated).
    The history numbers tell a new command from an empty line; ``HISTCONTROL`` / ``HISTIGNORE`` are emptied
    at each prompt (the ``ignoreboth`` of the Debian ``.bashrc`` would drop a repeated command and one that
    starts with a space) and ``HISTFILE`` is emptied (a shell starts with an empty history, so its first
    prompt does not log the last command of the history file)."""
    q = shlex.quote(log)
    return f"""# sre (lib/proc_journal.py): each command typed in an interactive shell of the lab's account is
# written to {log} (time, shell, terminal, status, text) for the evaluation of the lab
if [ -z "${{__sre_hook_on-}}" ] && [ "${{UID:-0}}" -ge {int(min_uid)} ] && [ -w {q} ]; then
    __sre_hook_on=1
    __sre_tty=$(tty 2>/dev/null) || __sre_tty=none
    __sre_last=
    HISTFILE=
    __sre_hook() {{
        local s=$? line
        HISTCONTROL=
        HISTIGNORE=
        line=$(HISTTIMEFORMAT= history 1)
        if [[ $line =~ ^\\ *([0-9]+)[\\ \\*]\\ (.*)$ ]] && [ "${{BASH_REMATCH[1]}}" != "$__sre_last" ]; then
            __sre_last=${{BASH_REMATCH[1]}}
            line=${{BASH_REMATCH[2]}}
            line=${{line//$'\\t'/ }}
            printf '%s\\t%s\\t%s\\t%s\\t%s\\t%s\\n' "$EPOCHREALTIME" "$$" "$PPID" "$__sre_tty" "$s" "${{line//$'\\n'/ }}" \\
                >> {q} 2>/dev/null
        fi
        return $s
    }}
    PROMPT_COMMAND="__sre_hook${{PROMPT_COMMAND:+; $PROMPT_COMMAND}}"
fi
"""


# The start of the rcfile of a scripted session (format with dir=, the directory of the session's markers).
# __sre_type CMD: CMD pushed to the history, run by this interactive shell, logged by the hook;
# __sre_wait SECONDS CMD: until CMD succeeds; __sre_mark / __sre_await NAME: a marker file of the session;
# __sre_fail: the session gives up (markers failed and done); __sre_ctrl_z SECONDS: Ctrl-Z in this terminal
# after SECONDS (SIGTSTP to the foreground group of its terminal, as the terminal driver sends it).
SESSION_PRELUDE = r"""# sre (lib/proc_journal.py): a scripted session of a solution state
[ -r "$HOME/.bashrc" ] && . "$HOME/.bashrc"
set -m
__sre_dir={dir}
type __sre_hook >/dev/null 2>&1 || __sre_hook() {{ :; }}
__sre_type() {{
    history -s -- "$1"
    eval "$1"
    __sre_hook
}}
__sre_wait() {{
    local end=$((SECONDS + $1))
    until eval "$2" >/dev/null 2>&1; do
        [ "$SECONDS" -ge "$end" ] && return 1
        sleep 0.2
    done
}}
__sre_mark() {{ : > "$__sre_dir/$1"; }}
__sre_await() {{ __sre_wait "${{2:-90}}" "[ -e '$__sre_dir/$1' ]"; }}
__sre_fail() {{ __sre_mark failed; __sre_mark done; }}
__sre_ctrl_z() {{
    ( sleep "$1"; kill -TSTP -- -"$(ps -o tpgid= -p $$ | tr -d ' ')" ) >/dev/null 2>&1 &
}}
"""


def install(ns, machine: str, user: str, step: int = 1):
    """The recorders on *machine* for the account *user* (registered on *step* and *step* + 1): the journal
    program, the directory of the records, the command log owned by *user*, the hook sourced by
    ``/etc/bash.bashrc``, then the journal started as root (``setsid -f``, its output to /dev/null so that
    the state command does not wait for it)."""
    ns.file(machine, JOURNAL_PROGRAM, JOURNAL_SCRIPT, permissions=0o755, step=step)
    ns.file(machine, HOOK_FILE, shell_hook(), permissions=0o644, step=step)
    u = shlex.quote(user)
    ns.cmd(machine, f"install -d -m 755 {JOURNAL_DIR} {SOLVE_DIR} && touch {COMMANDS_FILE} {JOURNAL_FILE}"
                    f" && chown {u}: {COMMANDS_FILE} && chmod 600 {COMMANDS_FILE} && chmod 644 {JOURNAL_FILE}"
                    f" && (grep -qs '{HOOK_FILE}' {BASHRC}"
                    f" || printf '\\n[ -r {HOOK_FILE} ] && . {HOOK_FILE}\\n' >> {BASHRC})", step=step)
    ns.cmd(machine, start_cmd(user), step=step + 1)


def start_cmd(user: str) -> str:
    """Starts the journal of *user* unless it runs (the program keeps one instance per file)."""
    return (f"setsid -f python3 {JOURNAL_PROGRAM} record {shlex.quote(user)} {JOURNAL_FILE} {POLL_INTERVAL}"
            " </dev/null >/dev/null 2>&1")


def session_dir(name: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", name):
        raise ValueError(f"bad session name {name!r}")
    return f"{SOLVE_DIR}/{name}"


def session_files(name: str, scripts: Dict[str, str]) -> Dict[str, str]:
    """{path: content} of the rcfiles of a scripted session: one per terminal (``init`` for the session's
    own shell, then one per xterm the scripts start with ``xterm ... -e bash --rcfile <dir>/<key>.rc -i``),
    each made of :data:`SESSION_PRELUDE` and its script."""
    directory = session_dir(name)
    prelude = SESSION_PRELUDE.format(dir=shlex.quote(directory))
    return {f"{directory}/{key}.rc": prelude + script for key, script in scripts.items()}


def session_prepare_cmd(name: str, user: str) -> str:
    """Empties the directory of the session *name*, given to *user* (its markers are written by it)."""
    directory = session_dir(name)
    return f"rm -rf {directory} && install -d -m 755 -o {shlex.quote(user)} {directory}"


def session_cmd(name: str, user: str, timeout: int = 150) -> str:
    """Starts the scripted session *name* (its ``init.rc``) and waits for its marker ``done`` (at most
    *timeout* seconds): status 0 when it ends without ``failed``. The output of its terminal goes to
    ``<SOLVE_DIR>/<name>.log``; the rcfiles are removed afterwards (the shells read them when they
    start)."""
    directory = session_dir(name)
    rounds = int(timeout * 2)
    return (f"setsid -f python3 {JOURNAL_PROGRAM} session {directory}/init.rc {directory}.log {shlex.quote(user)}"
            " </dev/null >/dev/null 2>&1; i=0;"
            f" while [ ! -e {directory}/done ] && [ $i -lt {rounds} ]; do sleep 0.5; i=$((i+1)); done;"
            f" sleep 1; ok=1; [ -e {directory}/done ] && [ ! -e {directory}/failed ] && ok=0;"
            f" rm -f {directory}/*.rc; exit $ok")


def journal_cmd() -> str:
    """The journal and the command log, in one command (:func:`parse_journal_output`)."""
    return marked_cmd({"journal": f"cat {JOURNAL_FILE}", "commands": f"cat {COMMANDS_FILE}"})


# ---------------------------------------------------------------------------
# records
# ---------------------------------------------------------------------------


@dataclass(eq=False)
class Proc:
    """A process of the journal. *start* is its start time (from the kernel), *seen* the time of its
    ``new`` record, *end* the time of the scan that found it gone (None: alive at the last scan); *fg*:
    in the foreground group of its terminal when it was written (False for ``cmd &``)."""
    pid: int
    start: float
    ppid: int
    pgid: int
    sid: int
    tty: Optional[str]
    fg: bool
    stopped: bool
    comm: str
    argv: Tuple[str, ...]
    seen: float = 0.0
    end: Optional[float] = None
    changes: List[Tuple[float, Dict]] = field(default_factory=list)

    @property
    def key(self) -> Tuple[int, float]:
        return (self.pid, self.start)

    @property
    def program(self) -> str:
        """The name of the program: the last part of argv[0] (a login shell's ``-bash`` gives ``bash``),
        else the kernel's name."""
        if self.argv and self.argv[0]:
            return self.argv[0].rsplit("/", 1)[-1].lstrip("-")
        return self.comm

    def alive_at(self, t: float) -> bool:
        return self.start <= t and (self.end is None or t < self.end)

    def value_at(self, name: str, t: float):
        value = getattr(self, name)
        for when, changed in self.changes:
            if when > t:
                break
            if name in changed:
                value = changed[name]
        return value

    def ppid_at(self, t: float) -> int:
        return self.value_at("ppid", t)

    def tty_at(self, t: float) -> Optional[str]:
        return self.value_at("tty", t)

    def option(self, *names: str) -> Optional[str]:
        """The value given to one of the options *names* of the command line (``-name test`` → ``test``),
        the last one when it is given twice."""
        found = None
        args = list(self.argv)
        for i, arg in enumerate(args[1:], start=1):
            if arg == "-e":  # xterm: the rest is the command to run
                break
            if arg in names and i + 1 < len(args):
                found = args[i + 1]
        return found

    def stops(self) -> List[Tuple[float, bool, bool]]:
        """(time, stopped, in the foreground) of each change of its stopped state."""
        return [(t, bool(c["stopped"]), bool(c.get("fg"))) for t, c in self.changes if "stopped" in c]


@dataclass(frozen=True)
class Command:
    """A command typed in an interactive shell: *t* is the time of the prompt that followed it."""
    t: float
    shell: int
    ppid: int
    tty: Optional[str]
    status: int
    text: str


def _float(value) -> Optional[float]:
    try:
        return float(str(value).replace(",", "."))
    except (TypeError, ValueError):
        return None


def parse_journal(text: Optional[str]) -> List[Proc]:
    """The processes of the journal, in the order of their ``new`` records (a line that is not JSON, or
    an event of a process never written, is skipped)."""
    procs: Dict[Tuple[int, float], Proc] = {}
    for line in (text or "").splitlines():
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if not isinstance(ev, dict) or "pid" not in ev or "start" not in ev:
            continue
        try:
            key = (int(ev["pid"]), float(ev["start"]))
            when = float(ev.get("t", 0))
        except (TypeError, ValueError):
            continue
        kind = ev.get("ev")
        if kind == "new":
            try:
                procs[key] = Proc(pid=key[0], start=key[1], ppid=int(ev.get("ppid", 0)), pgid=int(ev.get("pgid", 0)),
                                  sid=int(ev.get("sid", 0)), tty=ev.get("tty"), fg=bool(ev.get("fg")),
                                  stopped=bool(ev.get("stopped")), comm=str(ev.get("comm", "")),
                                  argv=tuple(str(a) for a in ev.get("argv") or ()), seen=when)
            except (TypeError, ValueError):
                continue
        elif kind == "chg" and key in procs:
            changed = {k: ev[k] for k in ("ppid", "tty", "argv", "stopped", "fg") if k in ev}
            procs[key].changes.append((when, changed))
        elif kind == "end" and key in procs:
            procs[key].end = when
    return list(procs.values())


def parse_commands(text: Optional[str]) -> List[Command]:
    """The lines of the command log (:func:`shell_hook`); a line without its six fields is skipped."""
    out = []
    for line in (text or "").splitlines():
        parts = line.split("\t", 5)
        if len(parts) != 6:
            continue
        t = _float(parts[0])
        try:
            shell, ppid, status = int(parts[1]), int(parts[2]), int(parts[4])
        except ValueError:
            continue
        tty = parts[3].strip()
        tty = tty[len("/dev/"):] if tty.startswith("/dev/") else tty
        out.append(Command(t=t if t is not None else 0.0, shell=shell, ppid=ppid,
                           tty=None if tty in ("", "none", "not a tty") else tty, status=status, text=parts[5]))
    return out


TerminalOf = Union[Proc, str, None]


def same_terminal(a: TerminalOf, b: TerminalOf) -> bool:
    """Whether two terminals of :meth:`Timeline.terminal_at` are the same (an xterm by identity)."""
    return a is b or (isinstance(a, str) and a == b)


class Timeline:
    """The processes of the journal and the commands of the log, with the questions a lab asks them."""

    def __init__(self, procs: Sequence[Proc], commands: Sequence[Command]):
        self.procs = list(procs)
        self.commands = sorted(commands, key=lambda c: c.t)
        self._by_pid: Dict[int, List[Proc]] = {}
        for p in self.procs:
            self._by_pid.setdefault(p.pid, []).append(p)

    @classmethod
    def from_output(cls, output: Optional[str]) -> "Timeline":
        parts = parse_marked(output)
        return cls(parse_journal(parts.get("journal", ("", None))[0]),
                   parse_commands(parts.get("commands", ("", None))[0]))

    # -- processes --------------------------------------------------------

    def named(self, program: str) -> List[Proc]:
        return [p for p in self.procs if p.program == program]

    def proc_at(self, pid: int, t: float) -> Optional[Proc]:
        """The process *pid* alive at *t* (a number is used again after its process ends)."""
        for p in self._by_pid.get(pid, ()):
            if p.alive_at(t):
                return p
        return None

    def parent(self, proc: Proc) -> Optional[Proc]:
        """The process that started *proc* (its parent when the journal wrote it)."""
        return self.proc_at(proc.ppid, proc.start)

    def xterms(self, name: Optional[str] = None) -> List[Proc]:
        """The xterms, those whose name (``-name``, else the title ``-T`` / ``-title``) is *name* when
        given."""
        out = []
        for p in self.named("xterm"):
            if name is None or (p.option("-name") or p.option("-T", "-title")) == name:
                out.append(p)
        return out

    def shells_of(self, proc: Proc) -> List[Proc]:
        """The shells *proc* started (an xterm's shell)."""
        return [p for p in self.procs if p.program in SHELLS and p.ppid == proc.pid and p.start >= proc.start - 0.5]

    def owner_of_tty(self, tty: Optional[str], t: float) -> Optional[Proc]:
        """The xterm whose shell holds the terminal *tty* at *t* (the numbers of the pseudo-terminals are
        used again once closed)."""
        if not tty:
            return None
        # the shells that held the terminal, the last started first: a pseudo-terminal closed and taken again at once
        # (a terminal killed, another one opened) belongs to the new shell, even while the journal, one scan late,
        # still shows the old one alive; a shell alive at t first, then the slack of that lag
        holders = sorted(((x, s) for x in self.xterms() for s in self.shells_of(x) if s.tty == tty),
                         key=lambda h: h[1].start, reverse=True)
        for x, s in holders:
            if s.start <= t and (s.end is None or t < s.end):
                return x
        for x, s in holders:
            if s.start - 0.5 <= t and (s.end is None or t <= s.end + 0.5):
                return x
        return None

    def terminal_at(self, tty: Optional[str], t: float) -> TerminalOf:
        """The xterm whose shell holds *tty* at *t*; :data:`STARTING` for another terminal (the one Connect
        opened); None without a terminal."""
        if not tty:
            return None
        return self.owner_of_tty(tty, t) or STARTING

    def terminal_of(self, proc: Proc) -> TerminalOf:
        """The terminal a process was started from (its terminal when it started)."""
        return self.terminal_at(proc.tty, proc.start)

    def command_terminal(self, cmd: Command) -> TerminalOf:
        return self.terminal_at(cmd.tty, cmd.t)

    def started_by_shell_of(self, proc: Proc, terminal: TerminalOf) -> bool:
        """Whether *proc* was started by a shell, in *terminal*."""
        parent = self.parent(proc)
        return parent is not None and parent.program in SHELLS and same_terminal(self.terminal_of(proc), terminal)

    def commands_in(self, terminals: Iterable[TerminalOf]) -> List[Command]:
        """The commands typed in one of *terminals* (xterms, or :data:`STARTING`), in time order."""
        wanted = list(terminals)
        return [c for c in self.commands if any(same_terminal(self.command_terminal(c), w) for w in wanted)]

    @staticmethod
    def died_near(proc: Proc, t: float, before: float = NEAR_BEFORE, after: float = NEAR_AFTER) -> bool:
        return proc.end is not None and t - before <= proc.end <= t + after


def get_timeline(grade, machine: str, step: int = 1) -> Timeline:
    """The timeline of *machine* (one test, its output in the archive)."""
    out, _ = grade.test(machine, journal_cmd(), step=step, allow_error=True)
    return Timeline.from_output(out)


# ---------------------------------------------------------------------------
# the commands typed
# ---------------------------------------------------------------------------

_OPERATORS = {"|", "||", "&&", ";", "&", "|&", "(", ")", ";;", "&>", ">", ">>", "<", "<<", "<<<", ">&", "<&"}
_SEPARATORS = {"|", "||", "&&", ";", "&", "|&", "(", ")", ";;"}


def tokens(text: str) -> List[str]:
    """The words and operators of a command line (quotes removed); split on blanks when its quotes do not
    close."""
    lexer = shlex.shlex(text, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    try:
        return list(lexer)
    except ValueError:
        return text.split()


def segments(text: str) -> List[List[str]]:
    """The simple commands of a command line (the words between ``|``, ``;``, ``&&``, ``&``...), each without
    its leading assignments (``A=1 cmd``) nor redirections."""
    out, current = [], []
    words = tokens(text)
    i = 0
    while i < len(words):
        w = words[i]
        if w in _SEPARATORS:
            if current:
                out.append(current)
            current = []
        elif w in _OPERATORS:
            i += 1  # a redirection and its target
        elif not current and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", w):
            pass
        else:
            current.append(w)
        i += 1
    if current:
        out.append(current)
    return out


def command_words(text: str) -> List[str]:
    """The program of each simple command (``kill -9 1 && ps`` → ``['kill', 'ps']``)."""
    return [s[0].rsplit("/", 1)[-1] for s in segments(text)]


def runs(text: str, *programs: str) -> bool:
    return any(w in programs for w in command_words(text))


def is_kill(text: str) -> bool:
    """A command that sends a signal: kill, pkill, killall, xkill."""
    return runs(text, "kill", "pkill", "killall", "xkill")


@dataclass
class PsArgs:
    """The arguments of a ps: *letters* the single-dash flags (``-ef`` → e, f), *bsd* the BSD letters
    (``aux`` → a, u, x), *opts* the options with a value (``-C xclock`` → ``{'-C': ['xclock']}``, BSD
    ``o pid,tty`` → ``{'o': ['pid,tty']}``), *words* the other words (a PID list without option)."""
    letters: Set[str] = field(default_factory=set)
    bsd: Set[str] = field(default_factory=set)
    opts: Dict[str, List[str]] = field(default_factory=dict)
    words: List[str] = field(default_factory=list)

    def values(self, *names: str) -> List[str]:
        return [v for n in names for v in self.opts.get(n, [])]

    def has(self, *names: str) -> bool:
        return any(n in self.opts for n in names)


_PS_SHORT_ARG = set("CGgpqstUuoOk")       # -C cmdlist, -u userlist, -o format...
_PS_BSD_ARG = set("oOpU")                  # BSD o format, p pidlist, U userlist
_PS_LONG_ARG = {"--pid", "--ppid", "--tty", "--user", "--User", "--group", "--Group", "--format", "--sort",
                "--sid", "--cols", "--columns", "--rows", "--width", "--quick-pid"}


def parse_ps_args(args: Sequence[str]) -> PsArgs:
    out = PsArgs()
    i = 0
    while i < len(args):
        a = args[i]
        if a.startswith("--"):
            name, eq, value = a.partition("=")
            if eq:
                out.opts.setdefault(name, []).append(value)
            elif name in _PS_LONG_ARG and i + 1 < len(args):
                out.opts.setdefault(name, []).append(args[i + 1])
                i += 1
            else:
                out.opts.setdefault(name, [])
        elif a.startswith("-") and len(a) > 1:
            for j, ch in enumerate(a[1:]):
                if ch in _PS_SHORT_ARG:
                    rest = a[j + 2:]
                    if not rest and i + 1 < len(args):
                        rest = args[i + 1]
                        i += 1
                    out.opts.setdefault("-" + ch, []).append(rest)
                    break
                out.letters.add(ch)
        elif re.fullmatch(r"[A-Za-z]+", a):
            for j, ch in enumerate(a):
                if ch in _PS_BSD_ARG:
                    rest = a[j + 1:]
                    if not rest and i + 1 < len(args):
                        rest = args[i + 1]
                        i += 1
                    out.opts.setdefault(ch, []).append(rest)
                    break
                out.bsd.add(ch)
        else:
            out.words.append(a)
        i += 1
    return out


def _ps_runs(text: str) -> List[PsArgs]:
    return [parse_ps_args(s[1:]) for s in segments(text) if s[0].rsplit("/", 1)[-1] == "ps"]


def _ps_lists_all(ps: PsArgs) -> bool:
    """A ps that lists the processes of every terminal of the account: -e / -A / -a, the BSD a or x, a
    selection by user, group or terminal."""
    return bool(ps.letters & {"e", "A", "a"} or ps.bsd & {"a", "x"}
                or ps.has("-u", "-U", "--user", "--User", "U", "-g", "-G", "--group", "--Group", "-t", "--tty"))


def _ps_names(ps: PsArgs) -> Set[str]:
    return {n for v in ps.values("-C") for n in v.split(",") if n}


def _matches(patterns: Iterable[str], name: str) -> bool:
    """Whether one of *patterns* (taken as regular expressions, as pgrep and grep do) matches *name*."""
    for p in patterns:
        try:
            if p and re.search(p, name):
                return True
        except re.error:
            if p in name:
                return True
    return False


def _args_without_options(words: Sequence[str], with_value: str = "") -> List[str]:
    """The words of a command that are neither options nor the values of the options of *with_value*
    (letters taking a value)."""
    out, skip = [], False
    for w in words:
        if skip:
            skip = False
            continue
        if w.startswith("-") and len(w) > 1:
            letters = w[1:] if not w.startswith("--") else ""
            if letters and letters[-1] in with_value:
                skip = True
            continue
        out.append(w)
    return out


def is_tree(text: str) -> bool:
    """A command that draws the tree of the processes: pstree, or ps with ``--forest``, the BSD ``f`` or
    ``-H``."""
    if runs(text, "pstree"):
        return True
    return any("--forest" in ps.opts or "f" in ps.bsd or "H" in ps.letters for ps in _ps_runs(text))


def finds(text: str, name: str) -> bool:
    """A command that shows the PID of the program *name*: pgrep / pidof naming it (or a pattern of pgrep
    that matches it), ps selecting it (``-C``, or a list of every process), or ps / pgrep piped to a grep
    that matches it."""
    segs = segments(text)
    programs = [s[0].rsplit("/", 1)[-1] for s in segs]
    for s, prog in zip(segs, programs):
        if prog == "pidof" and name in _args_without_options(s[1:], "o"):
            return True
        if prog == "pgrep" and _matches(_args_without_options(s[1:], "dgGPstuU"), name):
            return True
        if prog == "ps":
            ps = parse_ps_args(s[1:])
            if name in _ps_names(ps) or _ps_lists_all(ps):
                return True
    if "grep" in programs and ({"ps", "pgrep"} & set(programs)):
        for s, prog in zip(segs, programs):
            if prog == "grep" and _matches(_args_without_options(s[1:], "efmABCD")[:1], name):
                return True
    return False


def shows_tty(text: str, *names: str) -> bool:
    """A ps that shows the terminal (the TTY column: the default format, or a format naming tty, tt or
    tname) of every program of *names*: selected by name, or by PID or terminal, or every process
    listed."""
    for ps in _ps_runs(text):
        formats = ps.values("-o", "o", "--format")
        if formats and not any(re.search(r"(^|,)\s*(tty|tt|tname)\b", f) for f in formats):
            continue
        by_name = all(n in _ps_names(ps) for n in names)
        by_pid = ps.has("-p", "--pid", "p", "-q", "--quick-pid", "--ppid", "-s", "--sid") or any(
            re.fullmatch(r"[0-9,]+", w) for w in ps.words)
        if by_name or by_pid or _ps_lists_all(ps):
            return True
    return False


_USER_REFERENCE = re.compile(r"\$\{?(USER|LOGNAME|UID)\b|\$\(\s*(whoami|id)\b|`\s*(whoami|id)\b")


def counts_own(text: str, user: str) -> bool:
    """A command that counts the processes of *user*: ps restricted to the user (``-u`` / ``-U`` /
    ``--user``, the BSD ``x`` without ``a``) or pgrep restricted to it (``-u`` / ``-U``), or a list of
    every process filtered by a grep for the user, and a count (``wc -l``, ``grep -c``, ``pgrep -c``)."""
    segs = segments(text)
    programs = [s[0].rsplit("/", 1)[-1] for s in segs]
    restricted = counted = False
    for s, prog in zip(segs, programs):
        flags = "".join(a[1:] for a in s[1:] if re.fullmatch(r"-[A-Za-z]+", a))
        longs = [a.split("=", 1)[0] for a in s[1:] if a.startswith("--")]
        if prog == "ps":
            ps = parse_ps_args(s[1:])
            if ps.has("-u", "-U", "--user", "--User", "U") or ("x" in ps.bsd and "a" not in ps.bsd):
                restricted = True
        elif prog == "pgrep":
            if set(flags) & {"u", "U"} or set(longs) & {"--euid", "--uid"}:
                restricted = True
            if "c" in flags or "--count" in longs:
                counted = True
        elif prog == "grep":
            if any(user in w for w in s[1:]) or _USER_REFERENCE.search(" ".join(s[1:])):
                restricted = True
            if "c" in flags or "--count" in longs:
                counted = True
        elif prog == "wc" and ("l" in flags or "--lines" in longs):
            counted = True
    return bool({"ps", "pgrep"} & set(programs)) and restricted and counted


def is_exactly(text: str, *words: str) -> bool:
    """Whether the command line is made of these words and operators (``ps | wc -l``)."""
    return tokens(text) == list(words)


def normalize_text(text: str) -> str:
    """Lower case, quotes and backslashes removed (the typographic apostrophe too), blanks collapsed."""
    text = re.sub(r"[\"'\\\u2019\u2018`]", "", text.lower())
    return " ".join(text.split())


_PTS_TARGET = re.compile(r"(?:>>?|\btee\b(?:\s+-a)?)\s*/dev/pts/(\d+)\b")
_WRITE_TARGET = re.compile(r"\bwrite\s+\S+\s+(?:/dev/)?pts/(\d+)\b")


def written_to(text: str) -> Set[str]:
    """The pseudo-terminals a command writes to (``echo x > /dev/pts/3``, ``| tee /dev/pts/3``,
    ``write user pts/3``) as ``pts/N``."""
    found = {f"pts/{n}" for n in _PTS_TARGET.findall(text)}
    found |= {f"pts/{n}" for n in _WRITE_TARGET.findall(text)}
    return found
