"""Running a student's program on inputs the grader writes, and comparing what it prints with a reference.

A lab that grades programs (awk programs, shell scripts) cannot read the answer in a file: it runs the program on
**hidden inputs** of the format the question describes and compares the output with what a Python reference
computes from the same inputs.  A copied output never passes, and a program written only for the sample of the
machine fails the edge cases the question announces.

- :class:`ProgramCase`: one run (a shell command in the work directory, the expected output, any order or not,
  the expected exit status); an **exact** case (sed: the whole text transformed) is compared as printed, its empty
  lines and the blanks at the end of its lines included: its output is followed by :data:`EXACT_END`, so that the
  lines read back keep a trailing empty line; a **terminal** case runs on a terminal of its own (``script`` of
  util-linux), where a program writes line by line: its lines and those of the commands it starts come in the order
  a student sees, which a file can hide (awk writes the end of its report after the output of a ``sort`` that was
  never closed);
- :func:`check_cmd`: one shell command that writes the input files into a new temporary directory of the
  machine (base64 on one line: a test command must hold no newline and no ``@@@``), runs every case there with a
  timeout, a size limit and its standard input, prints each output behind markers and removes the directory;
  :func:`parse_runs` reads its output back (``{key: Run}``), :func:`case_ok` judges one case;
- :func:`check_script`: the text of a self-check command for the students (``awk-check`` in the awk labs): it
  runs their programs on the sample data of the machine and prints ``OK`` or the difference with the expected
  output written beside them;
- for programs that are commands (shell scripts): *odd_files* of :func:`check_cmd` (input files whose names hold
  blanks, a newline, a leading dash: the name travels in base64 too), its *setup* commands (run in the work
  directory before the cases: ``chmod +x``, ``ln -s``, ``mkfifo``), and :func:`steps_cmd`: one case made of several
  runs, each shown after a line ``== label`` and followed by its exit status (:class:`Step`,
  :func:`steps_expected` for the expected text).

The command is a pure function of its arguments (no compression: the bytes of zlib may differ from one host
to another, and a re-evaluation finds a test of the archive by its command).  The inputs never stay on the
machine.
"""
import base64
import re
import shlex
from dataclasses import dataclass
from typing import Dict, List, Mapping, Optional, Sequence, Tuple

from sysadmin import marked_cmd, parse_marked

WORK_TEMPLATE = "/tmp/sre-check.XXXXXX"
DEFAULT_TIMEOUT = 5          # seconds per run
DEFAULT_OUTPUT_LIMIT = 20000  # bytes of standard output kept per run
DEFAULT_ERROR_LIMIT = 600     # bytes of error output kept per run (diagnostics, never compared)
FILE_SIZE_LIMIT = 4096        # ulimit -f of a run (blocks): a program that floods /tmp is stopped
_KEY_RE = re.compile(r"[A-Za-z0-9_.:-]+")
_NAME_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.+-]*")
_PATH_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.+-]*(/[A-Za-z0-9_][A-Za-z0-9_.+-]*)*")
_PLAIN_RE = re.compile(r"[A-Za-z0-9_./=+:, -]+")
ERR_SUFFIX = ".err"
EXACT_END = "[end of output]"  # printed after the output of an exact case (no newline of its own before it)


@dataclass(frozen=True)
class ProgramCase:
    """One run of a program: *command* runs in the work directory, where the input files are."""
    key: str                       # marker key, unique in a check: letters, digits, ``_ . : -``
    command: str                   # e.g. "awk -f /home/admin/awk/humans.awk passwd.1"
    expected: str                  # the expected standard output
    ordered: bool = True           # False: the lines may come in any order
    status: Optional[int] = 0      # the expected exit status (None: any)
    stdin: Optional[str] = None    # a file of the work directory read as standard input (else /dev/null)
    exact: bool = False            # compared as printed: empty lines and blanks at the end of a line count
    terminal: bool = False         # run on a terminal (a pseudo-terminal), its lines in the order seen there


@dataclass(frozen=True)
class Run:
    out: str
    err: str
    status: Optional[int]          # None when the run left no status (the check was cut short)


def _check_key(key: str) -> str:
    if not _KEY_RE.fullmatch(key) or key.endswith(ERR_SUFFIX):
        raise ValueError(f"bad key {key!r}")
    return key


def _check_name(name: str) -> str:
    """A file of the work directory: a relative path whose components start with a letter, a digit or ``_``
    (no ``..``, no hidden file, nothing the shell would expand)."""
    if not _PATH_RE.fullmatch(name):
        raise ValueError(f"bad file name {name!r}")
    return name


def write_file_cmd(name: str, text: str) -> str:
    """The shell command that writes *text* into the file *name* of the current directory (base64, one line;
    the directories of a name such as ``df/web1.txt`` are made first)."""
    data = base64.b64encode(text.encode()).decode()
    directory = _check_name(name).rpartition("/")[0]
    mkdir = f"mkdir -p {directory} && " if directory else ""
    return f"{mkdir}printf %s {data} | base64 -d > {name}"


def _check_odd_name(name: str) -> str:
    """A file of the work directory whose name may hold any character but NUL: a relative path without ``.``
    or ``..`` component; no component ends with a newline (a command substitution would drop it)."""
    parts = name.split("/")
    if not name or "\0" in name or any(p in ("", ".", "..") or p.endswith("\n") for p in parts):
        raise ValueError(f"bad file name {name!r}")
    return name


def _b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def write_odd_file_cmd(name: str, text: str) -> str:
    """The shell command that writes *text* into the file *name* of the current directory, whatever the name
    holds (blanks, a newline, quotes, a leading dash, ``*``): the name travels in base64 like the text, so the
    command stays one line of plain characters."""
    directory = _check_odd_name(name).rpartition("/")[0]
    mkdir = f'mkdir -p "./$(printf %s {_b64(directory)} | base64 -d)" && ' if directory else ""
    return f'{mkdir}printf %s {_b64(text)} | base64 -d > "./$(printf %s {_b64(name)} | base64 -d)"'


def _check_setup(command: str) -> str:
    """A command run in the work directory before the cases: one line, like every part of a test command."""
    if not command.strip() or "\n" in command or "@@@" in command:
        raise ValueError(f"bad setup command {command!r}")
    return command


def on_terminal(command: str) -> str:
    """*command* run on a terminal of its own by ``script`` (util-linux), which prints what it writes there and
    ends with its exit status; ``stty -opost``: the ends of line stay plain newlines; ``SHELL``: the shell ``script``
    starts, the same whoever asks."""
    return f"env SHELL=/bin/sh script -qec {shlex.quote('stty -opost; ' + command)} /dev/null"


def run_cmd(case: ProgramCase, timeout: int = DEFAULT_TIMEOUT, output_limit: int = DEFAULT_OUTPUT_LIMIT) -> str:
    """The shell command of one case, run from the work directory: its standard output limited to
    *output_limit* bytes (an exact case: followed by :data:`EXACT_END`), its error output kept in
    ``.<key>.err`` (a terminal case too: only its standard output goes to the terminal), its exit status (124:
    timeout) as the status of the command."""
    key = _check_key(case.key)
    stdin = _check_name(case.stdin) if case.stdin else "/dev/null"
    end = f"; printf '%s\\n' '{EXACT_END}'" if case.exact else ""
    command = case.command
    if case.terminal:
        command, stdin = on_terminal(f"{command} < {stdin} 2>> .{key}.err"), "/dev/null"
    return (f"ulimit -f {FILE_SIZE_LIMIT}; timeout {int(timeout)} {command} < {stdin} > .{key}.out "
            f"2> .{key}.err; s=$?; head -c {int(output_limit)} .{key}.out{end}; exit $s")


def check_cmd(files: Mapping[str, str], cases: Sequence[ProgramCase], timeout: int = DEFAULT_TIMEOUT,
              output_limit: int = DEFAULT_OUTPUT_LIMIT, error_limit: int = DEFAULT_ERROR_LIMIT,
              odd_files: Optional[Mapping[str, str]] = None, setup: Sequence[str] = ()) -> str:
    """One shell command: a new work directory with *files* ({name: text}), every case run there (its output
    behind the markers of :func:`sysadmin.marked_cmd`, its error output under ``<key>.err``), the directory
    removed.  Read the output with :func:`parse_runs`.

    *odd_files*: more files, whose names may hold any character (:func:`write_odd_file_cmd`); *setup*: shell
    commands run in the work directory once the files are written and before the first case (a stand-in command
    made executable, a link, a named pipe).  Without them the command is the one of before, character for
    character: a re-evaluation finds the tests of an archive by their command."""
    keys = [_check_key(c.key) for c in cases]
    if len(set(keys)) != len(keys):
        raise ValueError("two cases share a key")
    setup = " && ".join([f'd=$(mktemp -d {WORK_TEMPLATE})', 'cd "$d"']
                        + [write_file_cmd(name, text) for name, text in files.items()]
                        + [write_odd_file_cmd(name, text) for name, text in (odd_files or {}).items()]
                        + [_check_setup(command) for command in setup])
    runs: Dict[str, str] = {}
    for case in cases:
        runs[case.key] = run_cmd(case, timeout, output_limit)
        runs[case.key + ERR_SUFFIX] = f"head -c {int(error_limit)} .{case.key}.err"
    return f'{setup} && {{ {marked_cmd(runs)}; }}; cd / && rm -rf "$d"'


def parse_runs(output: Optional[str]) -> Dict[str, Run]:
    """``{key: Run}`` from the output of :func:`check_cmd` (a case that did not run is missing)."""
    marked = parse_marked(output)
    runs = {}
    for key, (out, status) in marked.items():
        if key.endswith(ERR_SUFFIX):
            continue
        err = marked.get(key + ERR_SUFFIX, ("", None))[0]
        runs[key] = Run(out=out, err=err, status=status)
    return runs


def normalize(text: Optional[str]) -> List[str]:
    """The lines of *text* as compared: the blanks at the end of each line and the empty lines left out."""
    return [line.rstrip() for line in (text or "").splitlines() if line.strip()]


def exact_text(out: Optional[str]) -> Optional[str]:
    """The output of an exact case as it was printed, from its :class:`Run` ``out`` (``None`` when the mark of
    its end is missing: the check was cut short)."""
    if out is None or not out.endswith(EXACT_END):
        return None
    return out[:-len(EXACT_END)]


def same_output(actual: Optional[str], expected: str, ordered: bool = True, exact: bool = False) -> bool:
    """*actual* is what the program printed.  By default the lines are compared without the blanks at their
    end and without the empty lines (in any order when not *ordered*); *exact*: the text as it is, only a
    missing newline at the very end tolerated."""
    if exact:
        return actual is not None and (actual == expected
                                       or (not actual.endswith("\n") and actual + "\n" == expected))
    got, want = normalize(actual), normalize(expected)
    if not ordered:
        got, want = sorted(got), sorted(want)
    return got == want


def case_ok(runs: Mapping[str, Run], case: ProgramCase) -> bool:
    """The case ran, ended with its expected status and printed its expected output."""
    run = runs.get(case.key)
    if run is None or run.status is None:
        return False
    if case.status is not None and run.status != case.status:
        return False
    actual = exact_text(run.out) if case.exact else run.out
    return same_output(actual, case.expected, case.ordered, case.exact)


def cases_passed(runs: Mapping[str, Run], cases: Sequence[ProgramCase]) -> int:
    return sum(1 for c in cases if case_ok(runs, c))


# ---------------------------------------------------------------------------
# a case made of several runs
# ---------------------------------------------------------------------------

STEP_HEAD = "== "               # before the label of a step
STEP_STATUS = "exit status "    # before its exit status
STEP_STDERR = "stderr: "        # before each line of its error output, when it is compared


@dataclass(frozen=True)
class Step:
    """One run of a case made of several (:func:`steps_cmd`)."""
    label: str                     # what the output calls it: "== label" (one line)
    command: str                   # a shell command, run where the case runs
    stderr: bool = False           # its error output is compared too: shown after the standard output


@dataclass(frozen=True)
class StepResult:
    """What a step is expected to print and to return (:func:`steps_expected`)."""
    out: str = ""
    status: int = 0
    err: str = ""                  # only for a step whose error output is compared


def _step_script(step: Step) -> str:
    if "\n" in step.label or "\n" in step.command or not step.label.strip():
        raise ValueError(f"bad step {step.label!r}")
    head = f"printf '%s\\n' {shlex.quote(STEP_HEAD + step.label)}"
    last_newline = '[ -z "$(tail -c 1 "$t")" ] || echo'   # a last line without its newline still ends here
    if step.stderr:
        run = f'( {step.command} ) > "$t" 2> "$t.err"; s=$?; cat "$t"; {last_newline}; ' \
              f"sed 's/^/{STEP_STDERR}/' \"$t.err\"; " + '[ -z "$(tail -c 1 "$t.err")" ] || echo'
    else:
        run = f'( {step.command} ) > "$t"; s=$?; cat "$t"; {last_newline}'
    return f'{head}; {run}; echo "{STEP_STATUS}$s"'


def steps_cmd(steps: Sequence[Step]) -> str:
    """One command (``sh -c '...'``) that runs the *steps* in turn, in the directory it is run from, and prints
    for each of them a line ``== label``, what it wrote on its standard output, the lines of its error output
    behind ``stderr: `` when the step compares them (else they go to the error output of the whole command),
    and a line ``exit status N``.  Its own status is 0: the statuses are in the text, and
    :func:`steps_expected` writes the text to compare with."""
    if not steps or len({s.label for s in steps}) != len(steps):
        raise ValueError("no step, or two steps share a label")
    script = 't=$(mktemp) || exit 2; ' + "; ".join(_step_script(s) for s in steps) + '; rm -f "$t" "$t.err"'
    return f"sh -c {shlex.quote(script)}"


def _lines(text: str) -> str:
    return text if not text or text.endswith("\n") else text + "\n"


def steps_expected(results: Sequence[Tuple[Step, StepResult]]) -> str:
    """The text :func:`steps_cmd` prints when each step behaves as its :class:`StepResult` says."""
    parts = []
    for step, result in results:
        err = "".join(STEP_STDERR + line + "\n" for line in result.err.splitlines()) if step.stderr else ""
        parts.append(f"{STEP_HEAD}{step.label}\n{_lines(result.out)}{err}{STEP_STATUS}{result.status}\n")
    return "".join(parts)


# ---------------------------------------------------------------------------
# the self-check command of the students
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CheckEntry:
    """One program of a machine for :func:`check_script`: *command* is run as written (from ``/``), its output
    compared with the file *expected*."""
    name: str                      # what the student types: awk-check humans
    program: str                   # the file the student writes (its absence is told as such)
    command: str                   # e.g. "awk -f /home/admin/awk/humans.awk /etc/passwd"
    expected: str                  # the file of the expected output
    ordered: bool = True
    status: int = 0
    exact: bool = False            # compared as printed (empty lines and blanks at the end of a line count)
    terminal: bool = False         # run on a terminal, as when the student types it (its output is not in a file)


_CHECK_SCRIPT = r'''#!/bin/sh
# {command_name} [NAME...]: run your programs of this machine on its sample data and compare what they
# print with the expected output written beside them ({expected_dir}).
# The evaluation runs them on other data of the same format, with the cases each question names.
# {comparison}
tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT
failed=0
wanted=" $* "
{on_terminal}check() {{
    name=$1 program=$2 expected=$3 compare=$4 status=$5
    shift 5
    case "$wanted" in "  "|*" $name "*) ;; *) return ;; esac
    if [ ! -f "$program" ]; then
        echo "$name: missing (write $program)"
        failed=1
        return
    fi
    (cd / && "$@") < /dev/null > "$tmp/out" 2> "$tmp/err"
    got=$?
    if [ "$compare" = exact ]; then
        cp "$tmp/out" "$tmp/yours"
        cp "$expected" "$tmp/expected"
    else
        sed 's/[[:space:]]*$//; /^$/d' "$tmp/out" > "$tmp/yours"
        sed 's/[[:space:]]*$//; /^$/d' "$expected" > "$tmp/expected"
    fi
    if [ "$compare" = yes ]; then
        LC_ALL=C sort -o "$tmp/yours" "$tmp/yours"
        LC_ALL=C sort -o "$tmp/expected" "$tmp/expected"
    fi
    if [ "$got" -ne "$status" ]; then
        echo "$name: exit status $got (expected $status)"
        head -n 5 "$tmp/err"
        failed=1
    elif cmp -s "$tmp/expected" "$tmp/yours"; then
        echo "$name: OK"
    else
        echo "$name: DIFFERENT (- expected, + yours)"
        diff -u --label expected --label yours "$tmp/expected" "$tmp/yours" | tail -n +3 | head -n 30
        head -n 5 "$tmp/err"
        failed=1
    fi
}}
{checks}
if [ "$wanted" != "  " ]; then
    for n in "$@"; do
        case " {names} " in *" $n "*) ;; *) echo "$n: no such program here (programs: {names})"; failed=1 ;; esac
    done
fi
exit $failed
'''


# only in the script of a machine that has a terminal entry; "$@" of check() calls it like a command
_ON_TERMINAL = r'''on_terminal() {  # a program run on a terminal of its own: its lines in the order you see when you type it
    SHELL=/bin/sh script -qec "stty -opost; $* < /dev/null 2>> '$tmp/err'" /dev/null
}
'''


def _terminal_words(command: str) -> str:
    """The command of a terminal entry as the words given to on_terminal(): plain words as they are; any other
    command as one quoted word, which the shell of the terminal reads as one simple command (``bash -c '...'``:
    the redirections of on_terminal() apply to it)."""
    if not command.strip() or "\n" in command:
        raise ValueError(f"bad command of a terminal entry {command!r}")
    return command if _PLAIN_RE.fullmatch(command) else shlex.quote(command)


def check_script(entries: Sequence[CheckEntry], command_name: str = "awk-check",
                 expected_dir: str = "/home/admin/awk/expected") -> str:
    """The text of the self-check command of a machine (POSIX sh).  With no argument it checks every entry,
    else the names given; it exits 1 when one is missing or different.  An exact entry is compared as it is
    printed (a missing newline at the very end counts there, as ``cmp`` sees it).  A terminal entry is run on a
    terminal of its own: its command is plain words, or one simple command with quoted words (``bash -c 'a; b'``:
    several runs on the same terminal), on one line."""
    names = [e.name for e in entries]
    if len(set(names)) != len(names) or not all(_NAME_RE.fullmatch(n) for n in names):
        raise ValueError(f"bad names {names!r}")
    lines = []
    for e in entries:
        compare = "exact" if e.exact else "no" if e.ordered else "yes"  # no / yes: sorted (the first form)
        lines.append("check " + " ".join(shlex.quote(x) for x in (
            e.name, e.program, e.expected, compare, str(int(e.status)))) + " "
            + (f"on_terminal {_terminal_words(e.command)}" if e.terminal else e.command))
    exact = [e.name for e in entries if e.exact]
    if exact and len(exact) == len(entries):
        comparison = "The outputs are compared as they are: empty lines and blanks at the end of a line count."
    else:
        comparison = 'Blanks at the end of a line and empty lines are ignored; "any order" outputs are compared sorted.'
        if exact:
            comparison += "\n# Compared as they are (empty lines and blanks count): " + " ".join(exact) + "."
    return _CHECK_SCRIPT.format(command_name=command_name, expected_dir=expected_dir, checks="\n".join(lines),
                                names=" ".join(names), comparison=comparison,
                                on_terminal=_ON_TERMINAL if any(e.terminal for e in entries) else "")
