"""Shell scripting 1: arguments, tests, loops and expansions.

The first of two labs on bash scripts (``linux-scripting2.py``: functions, robust scripts and scheduled runs); it
starts where part 6 of ``linux-shell.py`` stops. The students write bash scripts on four machines on the Debian
13 base image (bash 5.2), one machine per part:

- ``tools`` (part 1, arguments and variables: ``$1``, ``$#``, ``"$@"``, ``shift``, quoting, a usage message and
  its exit status): ``show-args``, ``mkname``, ``label``, ``run-quiet``;
- ``monitor`` (part 2, tests and exit statuses: ``[ ]`` / ``[[ ]]``, ``&&`` / ``||``, ``case``): ``filetype``,
  ``check-level``, ``check-pid``, ``kind``; and the bonus (output for people and for programs: ``[ -t 1 ]``,
  ``printf``): ``status-line``, ``table``;
- ``files`` (part 3, loops over files and lines: ``for``, ``while``, ``read``): ``count-lines``, ``inventory``,
  ``retry``, ``each-host``;
- ``build`` (part 4, parameter expansion and arrays): ``parts``, ``settings``, ``slug``, ``pack``, ``tally``.

The scripts go in ``/usr/local/bin`` of their machine and are run **by their name** (shebang and execute bit).
``bash-check`` (``/usr/local/bin``, written by ``initial``) runs them on the sample data of the machine
(``/root/samples/<script>``) and compares what they print and their exit statuses with the expected text
written in ``/root/expected``. A check is a series of runs of the script (``lib/program_check.py``,
``steps_cmd``): each run is shown after a line ``== command`` and followed by a line ``exit status N``. The
samples hold every case of the hidden runs.

Grading: the samples are never graded. At each evaluation one test per machine writes **hidden inputs** (two
series of runs per script, drawn from ``Data.seed``, with the cases each question names: arguments with spaces,
empty ones, a ``*``, file names with spaces and a newline, a last line without newline, stand-in commands that
print their arguments...) into a temporary directory, runs the scripts there and compares the text with a
Python reference of the lab. ``status-line`` runs once on a terminal (``terminal=True``) and once into a file.
A script gets its points when both series are right, half when one is. Values drawn per instance: the exit
status of a usage error, the two thresholds of ``check-level``, the file extension of ``count-lines``, the
default host and port of ``settings``.

Points: part 1 = 12, part 2 = 14, part 3 = 14, part 4 = 14, bonus 4 (54 + 4). The states ``solve_part1`` to
``solve_part4``, ``solve_bonus`` and ``final`` write the reference scripts, shown to the instructor at the end of
each question.
"""

import random
import re
import shlex
from dataclasses import dataclass, field
from ipaddress import IPv4Network
from typing import Callable, Dict, List, Mapping, Tuple

from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from ips import random_ipv4networks, random_ipv4s
from net_config import set_net_config_entry, set_ip_forward
from program_check import (CheckEntry, ProgramCase, Step, StepResult, cases_passed, check_cmd, check_script,
                           parse_runs, steps_cmd, steps_expected, write_file_cmd, write_odd_file_cmd)

default_language = "en"
tr = make_tr(default_language)

title = tr("Shell scripting 1: arguments, tests, loops and expansions")
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
eval_interval_without_exam_mode = 300
eval_before_exit = True

IMAGE = sre_docker_image("base13")
MACHINES = ("tools", "monitor", "files", "build")
BIN = "/usr/local/bin"
SAMPLES = "/root/samples"
EXPECTED_DIR = "/root/expected"
CHECK = f"{BIN}/bash-check"
HOSTS = "/etc/hosts"
STEP_TIMEOUT = 5      # seconds for one run of a script
CASE_TIMEOUT = 40     # seconds for one series of runs
CHECK_TIMEOUT = 420   # one test per machine: every series of its scripts

USAGE_STATUSES = (2, 3, 4, 64)
WARN_LEVELS = (60, 65, 70, 75, 80)
CRIT_LEVELS = (85, 90, 95)
EXTENSIONS = (".log", ".txt", ".csv", ".out")
APP_HOSTS = ("app.internal", "backend.lan", "db.internal", "cache.lan", "api.internal", "queue.lan")
APP_PORTS = (3000, 5000, 8081, 8443, 8888, 9000, 9090, 9443)

WORDS = ("amber", "anchor", "aspen", "basalt", "beacon", "birch", "canyon", "cedar", "comet", "coral", "delta",
         "ember", "fennel", "garnet", "harbor", "indigo", "juniper", "lagoon", "maple", "nectar", "onyx", "pebble",
         "quartz", "raven", "saffron", "tundra", "umber", "velvet", "willow", "zephyr")
SERVICES = ("nginx", "postgres", "redis", "cron", "sshd", "rsyslog", "haproxy", "mariadb", "exim", "unbound")
ROLES = ("frontend", "database", "cache", "worker", "proxy", "storage", "mail", "monitoring")


def _rnd(d, salt: str) -> random.Random:
    return random.Random(f"{d.seed}:{salt}")


def _text(rnd, lines: int) -> str:
    """*lines* lines of a few words."""
    return "".join(" ".join(rnd.sample(WORDS, rnd.randint(2, 5))) + "\n" for _ in range(lines))


# ---------------------------------------------------------------------------
# command lines
# ---------------------------------------------------------------------------

_SAFE_WORD = re.compile(r"[A-Za-z0-9_./:=@%+,-]+")


def quote(word: str) -> str:
    """A word of a bash command line, quoted as a student would type it."""
    if _SAFE_WORD.fullmatch(word):
        return word
    if "\n" in word or "\t" in word:
        escaped = word.replace("\\", "\\\\").replace("'", "\\'").replace("\n", "\\n").replace("\t", "\\t")
        return f"$'{escaped}'"
    if "'" not in word:
        return f"'{word}'"
    if not any(c in word for c in '"$`\\!'):
        return f'"{word}"'
    return shlex.quote(word)


def call(command: str, *args: str, **env: str) -> str:
    """The command line ``NAME=value... command arg...``."""
    return " ".join([f"{k}={quote(v)}" for k, v in env.items()] + [command] + [quote(a) for a in args])


@dataclass(frozen=True)
class Scenario:
    """A series of runs of one script in a directory of its own: the files of the directory, the commands that
    finish it, and the runs with what each must print and return."""
    steps: Tuple[Tuple[str, StepResult, bool], ...]      # (command line, expected, error output compared)
    files: Mapping[str, str] = field(default_factory=dict)
    odd_files: Mapping[str, str] = field(default_factory=dict)   # names with blanks, a newline...
    setup: Tuple[str, ...] = ()                          # run in the directory once the files are there
    stand_ins: bool = False                              # ./bin first on the PATH of the runs


def scenario_steps(root, sc: Scenario) -> List[Tuple[Step, StepResult]]:
    """The steps of a scenario: each run as ``bash -c`` under a timeout, in the directory *root* (``None``: the
    one the steps are run from), with ``bin`` first on the PATH when the scenario has stand-in commands."""
    there = f"cd {root} && " if root else ""
    path = 'PATH="$PWD/bin:$PATH" ' if sc.stand_ins else ""
    return [(Step(label=line, command=f"{there}{path}timeout {STEP_TIMEOUT} bash -c {shlex.quote(line)}",
                  stderr=stderr), result) for line, result, stderr in sc.steps]


def scenario_setup(sc: Scenario) -> List[str]:
    """The commands that make the directory of a scenario, run from inside it."""
    return ([write_file_cmd(name, text) for name, text in sc.files.items()]
            + [write_odd_file_cmd(name, text) for name, text in sc.odd_files.items()]
            + (["chmod +x bin/*"] if sc.stand_ins else []) + list(sc.setup))


# ---------------------------------------------------------------------------
# part 1 (tools): arguments and variables
# ---------------------------------------------------------------------------

def ref_show_args(args) -> StepResult:
    return StepResult(f"{len(args)}\n" + "".join(f"{i}: [{a}]\n" for i, a in enumerate(args, 1)))


def scenario_show_args(d, rnd, edges: str) -> Scenario:
    w = rnd.sample(WORDS, 6)
    runs = []
    if "a" in edges:      # no argument, one, then blanks inside, an empty one, a star
        runs += [[], [w[0]], [f"{w[1]} {w[2]}", "", "*"]]
    if "b" in edges:      # an argument that echo would take as an option, two blanks in a row, a backslash, a quote
        runs += [["-n", f"{w[3]}  {w[4]}"], ["-e", "\\n", f"it's {w[5]}"]]
    return Scenario(tuple((call("show-args", *a), ref_show_args(a), False) for a in runs),
                    files={"notes.txt": _text(rnd, 2), "todo.txt": _text(rnd, 1)})


def ref_mkname(base: str, n: int) -> StepResult:
    return StepResult(f"{base}_{n}.log\n{base}_{n + 1}.log\n")


def scenario_mkname(d, rnd, edges: str) -> Scenario:
    w = rnd.sample(WORDS, 5)
    runs = []
    if "a" in edges:      # a plain name, then a name with a blank and 9 -> 10
        runs += [(w[0], rnd.randint(1, 7)), (f"{w[1]} {w[2]}", 9)]
    if "b" in edges:      # a dash and an underscore in the name, 0, two digits
        runs += [(f"{w[3]}-{rnd.randint(1, 9)}", 0), (f"{w[4]}_main", rnd.choice((19, 29, 99)))]
    return Scenario(tuple((call("mkname", base, str(n)), ref_mkname(base, n), False) for base, n in runs))


LABEL_USAGE = "usage: label LABEL FILE..."


def ref_label(d, files: Mapping[str, str], args) -> StepResult:
    if len(args) < 2:
        return StepResult("", d.usage_status, LABEL_USAGE + "\n")
    return StepResult("".join(f"{args[0]}: {f} ({files[f].count(chr(10))} lines)\n" for f in args[1:]))


def scenario_label(d, rnd, edges: str) -> Scenario:
    w = rnd.sample(WORDS, 4)
    spaced = f"{w[0]} {w[1]}.txt"
    files = {"access.log": _text(rnd, rnd.randint(3, 9)), "empty.txt": ""}
    odd = {spaced: _text(rnd, rnd.randint(11, 19))}
    every = {**files, **odd}
    runs = []
    if "a" in edges:      # two files, one with a blank in its name; no argument at all
        runs += [[w[2], "access.log", spaced], []]
    if "b" in edges:      # a label with a blank, a file without line; the label alone
        runs += [[f"{w[3]} 2", "empty.txt", "access.log"], [w[3]]]
    return Scenario(tuple((call("label", *a), ref_label(d, every, a), True) for a in runs), files=files,
                    odd_files=odd)


PROBE = r"""#!/bin/sh
# probe: a stand-in command of the checks. It notes its arguments in probe.log, writes a line on its
# standard output and a line on its error output, and ends with the status PROBE_STATUS (0 by default).
: > probe.log
for a in "$@"; do printf '[%s]\n' "$a" >> probe.log; done
echo "probe: a line on the standard output"
echo "probe: a line on the error output" >&2
exit "${PROBE_STATUS:-0}"
"""
RUN_QUIET_USAGE = "usage: run-quiet COMMAND [ARG...]"


def ref_run_quiet(d, args, status: int = 0) -> StepResult:
    if not args:
        return StepResult("", d.usage_status, RUN_QUIET_USAGE + "\n")
    return StepResult(f"ok: {args[0]}\n" if status == 0 else f"failed ({status}): {args[0]}\n", status)


def _probe_log(args) -> StepResult:
    return StepResult("".join(f"[{a}]\n" for a in args))


def _other_status(d, rnd) -> int:
    """An exit status that is neither the usage status nor one the shell gives itself."""
    return rnd.choice([s for s in range(5, 100) if s != d.usage_status])


def scenario_run_quiet(d, rnd, edges: str) -> Scenario:
    w = rnd.sample(WORDS, 4)
    steps = []
    if "a" in edges:      # the arguments passed on as they are, nothing of the command printed; a failure; no argument
        args, status = ["probe", f"{w[0]} {w[1]}", "", "*"], _other_status(d, rnd)
        steps += [(call("run-quiet", *args), ref_run_quiet(d, args), True),
                  ("cat probe.log", _probe_log(args[1:]), False),
                  (call("run-quiet", "probe", w[2], PROBE_STATUS=str(status)),
                   ref_run_quiet(d, ["probe"], status), True),
                  ("run-quiet", ref_run_quiet(d, []), True)]
    if "b" in edges:      # commands of the system, one that does not exist, a failure with arguments
        args, status = ["probe", "-n", f"{w[3]}  {w[0]}"], _other_status(d, rnd)
        steps += [("run-quiet true", ref_run_quiet(d, ["true"]), True),
                  ("run-quiet false", ref_run_quiet(d, ["false"], 1), True),
                  ("run-quiet no-such-command", ref_run_quiet(d, ["no-such-command"], 127), True),
                  (call("run-quiet", *args, PROBE_STATUS=str(status)), ref_run_quiet(d, ["probe"], status), True),
                  ("cat < probe.log", _probe_log(args[1:]), False)]
    return Scenario(tuple(steps), files={"bin/probe": PROBE, "notes.txt": _text(rnd, 2)}, stand_ins=True)


# ---------------------------------------------------------------------------
# part 2 (monitor): tests and exit statuses
# ---------------------------------------------------------------------------

def ref_filetype(kinds: Mapping[str, str], args) -> StepResult:
    return StepResult("".join(f"{a}: {kinds.get(a, 'missing')}\n" for a in args),
                      int(any(a not in kinds for a in args)))


def scenario_filetype(d, rnd, edges: str) -> Scenario:
    w = rnd.sample(WORDS, 9)
    plain, empty, directory, config = f"{w[0]}.txt", f"{w[1]}.log", f"{w[2]} d", f"{w[3]}.conf"
    link, broken, to_dir, pipe = w[4], w[5], w[6], f"{w[7]}.fifo"
    kinds = {plain: "file", empty: "empty file", directory: "directory", link: "link", broken: "link",
             to_dir: "link", pipe: "other"}
    runs = []
    if "a" in edges:      # a file, a directory with a blank, an empty file; three links; a missing path first
        runs += [[plain, directory, empty], [link, broken, to_dir], [f"{w[8]}.missing", plain]]
    if "b" in edges:      # a named pipe; a missing path in the middle: the status is not the one of the last path
        runs += [[pipe], [plain, f"no-{w[8]}", directory]]
    setup = (f"ln -s {plain} {link}", f"ln -s nothing-{w[8]} {broken}", f"ln -s {quote(directory)} {to_dir}",
             f"mkfifo {pipe}")
    return Scenario(tuple((call("filetype", *a), ref_filetype(kinds, a), False) for a in runs),
                    files={plain: _text(rnd, 3), empty: ""}, odd_files={f"{directory}/{config}": _text(rnd, 2)},
                    setup=setup)


LEVEL_USAGE = "UNKNOWN - usage: check-level PERCENT"


def ref_check_level(d, args) -> StepResult:
    if len(args) != 1 or not re.fullmatch(r"[0-9]+", args[0]):
        return StepResult(LEVEL_USAGE + "\n", 3)
    value = int(args[0])
    if value >= d.crit:
        return StepResult(f"CRITICAL - {value}% (limit {d.crit}%)\n", 2)
    if value >= d.warn:
        return StepResult(f"WARNING - {value}% (limit {d.warn}%)\n", 1)
    return StepResult(f"OK - {value}%\n", 0)


def scenario_check_level(d, rnd, edges: str) -> Scenario:
    runs = []
    if "a" in edges:      # each limit and the value just below the first; 9 (as a text it is above both limits); a word
        runs += [[str(d.warn - 1)], [str(d.warn)], [str(d.crit)], ["9"], [rnd.choice(WORDS)]]
    if "b" in edges:      # 0, just below the second limit, three digits, no argument, two, a sign, digits then a letter
        runs += [["0"], [str(d.crit - 1)], ["100"], [], [str(d.warn), str(d.crit)], ["-5"],
                 [f"{rnd.randint(10, 50)}x"], [""]]
    return Scenario(tuple((call("check-level", *a), ref_check_level(d, a), False) for a in runs))


def scenario_check_pid(d, rnd, edges: str) -> Scenario:
    w = rnd.sample(SERVICES, 4)
    steps = []
    if "a" in edges:      # a process that runs; no pid file
        steps += [(f"sleep 30 & echo $! > {w[0]}.pid; check-pid {w[0]}.pid; s=$?; kill $!; exit $s",
                   StepResult("running\n", 0), False),
                  (f"check-pid {w[1]}.pid", StepResult("stopped\n", 1), False)]
    if "b" in edges:      # the pid of a process that has ended; an empty pid file
        steps += [(f"sleep 0 & wait; echo $! > {w[2]}.pid; check-pid {w[2]}.pid", StepResult("stale pid file\n", 2),
                   False),
                  (f": > {w[3]}.pid; check-pid {w[3]}.pid", StepResult("stale pid file\n", 2), False)]
    return Scenario(tuple(steps))


def kind_of(name: str) -> str:
    if name.startswith("."):
        return "hidden"
    for kind, endings in (("archive", (".tar.gz", ".tgz", ".zip")), ("image", (".jpg", ".jpeg", ".png")),
                          ("config", (".conf", ".ini", ".yml"))):
        if name.endswith(endings):
            return kind
    return "other"


def ref_kind(args) -> StepResult:
    return StepResult("".join(f"{a}: {kind_of(a)}\n" for a in args))


def scenario_kind(d, rnd, edges: str) -> Scenario:
    w = rnd.sample(WORDS, 12)
    runs = []
    if "a" in edges:      # one of each kind; a blank in a name, a hidden file
        runs += [[f"{w[0]}.tar.gz", f"{w[1]}.png", f"{w[2]}.conf", f"{w[3]}.txt"],
                 [f"{w[4]} {w[5]}.jpg", ".env", f"{w[6]}.tgz"]]
    if "b" in edges:      # the ending decides, not a word inside; a hidden file with a known ending; the other endings
        runs += [[f"{w[7]}.tar.gz.sig", "png", f".{w[8]}.conf", f"{w[9]}.conf.png"],
                 [f"{w[10]}.yml", f"{w[11]}.ini", f"{w[7]}.zip", f"{w[8]}.jpeg", f"{w[9]}.gz"]]
    return Scenario(tuple((call("kind", *a), ref_kind(a), False) for a in runs))


# ---------------------------------------------------------------------------
# part 3 (files): loops over files and lines
# ---------------------------------------------------------------------------

def ref_count_lines(d, files: Mapping[str, str], directory: str) -> StepResult:
    """*files*: {path: text} of the regular files of the scenario."""
    out, total = [], 0
    names = sorted(p[len(directory) + 1:] for p in files if p.startswith(directory + "/"))
    for name in names:
        if "/" in name or not name.endswith(d.ext):
            continue
        n = files[f"{directory}/{name}"].count("\n")
        out.append(f"{n} {name}\n")
        total += n
    return StepResult("".join(out) + f"total: {total}\n")


def scenario_count_lines(d, rnd, edges: str) -> Scenario:
    """Two directories: names with a blank and a file of another kind in the first, a name with a newline, an
    empty file and a directory named like a file in the second; a third one is empty. The names of a directory
    start with letters in alphabetical order: every locale sorts them alike."""
    w = sorted(rnd.sample(WORDS, 8))
    first, second, ext = "logs", f"{w[0]} archive", d.ext
    files = {f"{first}/{w[1]}{ext}": _text(rnd, rnd.randint(2, 9)), f"{first}/{w[3]}.bak": _text(rnd, 4)}
    odd = {f"{first}/{w[2]} {w[0]}{ext}": _text(rnd, rnd.randint(11, 19)),
           f"{second}/{w[4]}\n{w[1]}{ext}": _text(rnd, rnd.randint(2, 9)),
           f"{second}/{w[5]}{ext}": "",
           f"{second}/{w[6]}{ext}/inside{ext}": _text(rnd, 5),
           f"{second}/{w[7]} {w[2]}{ext}": _text(rnd, rnd.randint(2, 9))}
    every = {**files, **odd}
    steps = []
    if "a" in edges:
        steps += [(call("count-lines", first), ref_count_lines(d, every, first), False),
                  ("count-lines empty", StepResult("total: 0\n"), False)]
    if "b" in edges:
        steps += [(call("count-lines", second), ref_count_lines(d, every, second), False)]
    return Scenario(tuple(steps), files=files, odd_files=odd, setup=("mkdir -p empty",))


def ref_inventory(text: str) -> StepResult:
    out = []
    for line in text.split("\n"):
        name, _, rest = line.partition(":")
        if not name or name.startswith("#"):
            continue
        address, role, note = (rest.split(":", 2) + ["", ""])[:3]
        out.append(f"{name} at {address}: {role} - {note}\n")
    return StepResult("".join(out) + f"{len(out)} hosts\n")


def _host_lines(rnd, count: int) -> List[str]:
    names = rnd.sample(SERVICES, count)
    return [f"{name}{rnd.randint(1, 9)}:192.0.2.{rnd.randint(10, 250)}:{rnd.choice(ROLES)}:"
            f"{' '.join(rnd.sample(WORDS, 2))}" for name in names]


def inventory_text(rnd, variant: int) -> str:
    """Variant 1: a comment, an empty line, a note with colons and one with backslashes. Variant 2: a comment
    first and a host commented out, a note with a colon, and no newline after the last line."""
    lines = _host_lines(rnd, rnd.randint(5, 7))
    if variant == 1:
        lines[1] = lines[1].rsplit(":", 1)[0] + f":port {rnd.randint(1024, 9999)}:tcp, {rnd.choice(WORDS)}"
        lines[3] = lines[3].rsplit(":", 1)[0] + f":path C:\\{rnd.choice(WORDS)}\\new"
        lines[2:2] = [f"# {rnd.choice(WORDS)} site", ""]
        return "\n".join(lines) + "\n"
    lines[0] = lines[0].rsplit(":", 1)[0] + f":since {rnd.randint(1, 23)}:{rnd.randint(10, 59)}"
    lines[3] = "#" + lines[3]
    return "\n".join(["# name:address:role:note"] + lines)


def scenario_inventory(d, rnd, edges: str) -> Scenario:
    files, steps = {}, []
    if "a" in edges:
        files["hosts.txt"] = inventory_text(rnd, 1)
        steps.append(("inventory hosts.txt", ref_inventory(files["hosts.txt"]), False))
    if "b" in edges:
        files["site.txt"] = inventory_text(rnd, 2)
        steps.append(("inventory site.txt", ref_inventory(files["site.txt"]), False))
    return Scenario(tuple(steps), files=files)


FLAKY = r"""#!/bin/sh
# flaky: a stand-in command of the checks. It fails FLAKY_FAILS times with the status FLAKY_STATUS (1 by
# default), then succeeds; it counts its runs in the file flaky.count and prints its arguments.
n=$(cat flaky.count 2> /dev/null || echo 0)
n=$((n + 1))
echo "$n" > flaky.count
if [ "$n" -le "${FLAKY_FAILS:-0}" ]; then
    printf 'flaky: run %d fails:' "$n"
    status=${FLAKY_STATUS:-1}
else
    printf 'flaky: run %d succeeds:' "$n"
    status=0
fi
for a in "$@"; do printf ' [%s]' "$a"; done
echo
exit "$status"
"""


def ref_retry(maximum: int, command: str, args=(), fails: int = 0, status: int = 1) -> StepResult:
    """What ``retry MAXIMUM COMMAND ARGS`` prints: *command* is ``flaky`` (it fails *fails* times), ``true`` or
    ``false``."""
    shown = "".join(f" [{a}]" for a in args)
    out = []
    for attempt in range(1, maximum + 1):
        out.append(f"attempt {attempt} of {maximum}\n")
        failed = command == "false" or (command == "flaky" and attempt <= fails)
        if command == "flaky":
            out.append(f"flaky: run {attempt} {'fails' if failed else 'succeeds'}:{shown}\n")
        if not failed:
            return StepResult("".join(out), 0)
    return StepResult("".join(out) + f"giving up after attempt {maximum}\n", status)


def scenario_retry(d, rnd, edges: str) -> Scenario:
    w = rnd.sample(WORDS, 4)
    steps = []
    if "a" in edges:      # a success at the third attempt, the arguments kept; every attempt fails
        status, args = _other_status(d, rnd), [f"{w[0]} {w[1]}", w[2]]
        steps += [("rm -f flaky.count; " + call("retry", "5", "flaky", *args, FLAKY_FAILS="2", FLAKY_STATUS=str(status)),
                   ref_retry(5, "flaky", args, 2, status), False),
                  ("rm -f flaky.count; " + call("retry", "2", "flaky", FLAKY_FAILS="9", FLAKY_STATUS=str(status)),
                   ref_retry(2, "flaky", (), 9, status), False)]
    if "b" in edges:      # a success at once, one attempt allowed, a success at the last attempt
        status = _other_status(d, rnd)
        steps += [("retry 3 true", ref_retry(3, "true"), False),
                  ("retry 1 false", ref_retry(1, "false", status=1), False),
                  ("rm -f flaky.count; " + call("retry", "4", "flaky", w[3], FLAKY_FAILS="3", FLAKY_STATUS=str(status)),
                   ref_retry(4, "flaky", [w[3]], 3, status), False)]
    return Scenario(tuple(steps), files={"bin/flaky": FLAKY}, stand_ins=True)


REMOTE = r"""#!/bin/sh
# remote: a stand-in command of the checks. Like ssh, it reads its standard input to the end; then it
# prints its arguments.
cat > /dev/null
printf 'remote:'
for a in "$@"; do printf ' [%s]' "$a"; done
echo
"""


def _host_names(text: str) -> List[str]:
    return [line for line in text.split("\n") if line and not line.startswith("#")]


def ref_each_host(text: str, command: str, args) -> StepResult:
    """*command*: ``remote`` (the stand-in) or ``echo``."""
    out = []
    for host in _host_names(text):
        words = list(args) + [host]
        out.append("remote:" + "".join(f" [{x}]" for x in words) + "\n" if command == "remote"
                   else " ".join(words) + "\n")
    return StepResult("".join(out))


def host_list(rnd, variant: int) -> str:
    names = [f"{s}{rnd.randint(1, 9)}" for s in rnd.sample(SERVICES, 5)]
    if variant == 1:      # a comment first, an empty line inside
        return "\n".join([f"# {rnd.choice(WORDS)} hosts", names[0], names[1], "", names[2], names[3]]) + "\n"
    return "\n".join([names[0], f"#{names[4]}", names[1], names[2], "", names[3]]) + "\n"


def scenario_each_host(d, rnd, edges: str) -> Scenario:
    w = rnd.sample(WORDS, 2)
    files, steps = {"bin/remote": REMOTE}, []
    if "a" in edges:      # a command that reads its standard input: the list must survive it
        files["hosts.list"] = host_list(rnd, 1)
        steps.append(("each-host hosts.list remote uptime", ref_each_host(files["hosts.list"], "remote", ["uptime"]),
                      False))
    if "b" in edges:      # several arguments, one with a blank; a command that reads nothing
        files["site.list"] = host_list(rnd, 2)
        args = ["df", "-h", f"/srv/{w[0]} {w[1]}"]
        steps += [(call("each-host", "site.list", "remote", *args), ref_each_host(files["site.list"], "remote", args),
                   False),
                  (call("each-host", "site.list", "echo", w[0]), ref_each_host(files["site.list"], "echo", [w[0]]),
                   False)]
    return Scenario(tuple(steps), files=files, stand_ins=True)


# ---------------------------------------------------------------------------
# part 4 (build): parameter expansion and arrays
# ---------------------------------------------------------------------------

def ref_parts(args) -> StepResult:
    out = []
    for path in args:
        directory, slash, base = path.rpartition("/")
        stem, dot, ext = base.rpartition(".")
        if not dot:
            stem, ext = base, ""
        out.append(f"dir={directory if slash else '.'} base={base} stem={stem} ext={ext}\n")
    return StepResult("".join(out))


def scenario_parts(d, rnd, edges: str) -> Scenario:
    w = rnd.sample(WORDS, 10)
    runs = []
    if "a" in edges:      # a full path, two extensions, no extension and no directory
        runs += [[f"/var/log/{w[0]}/{w[1]}.log", f"{w[2]}.tar.gz", w[3].upper()]]
    if "b" in edges:      # blanks, a dot in the directory only, a relative path
        runs += [[f"{w[4]} docs/{w[5]} v2.txt", f"{w[6]}.d/{w[7]}", f"src/{w[8]}/{w[9]}.c"]]
    return Scenario(tuple((call("parts", *a), ref_parts(a), False) for a in runs))


def ref_settings(d, env: Mapping[str, str]) -> StepResult:
    if not env.get("APP_NAME"):
        return StepResult("", 1)
    return StepResult(f"name={env['APP_NAME']}\nhost={env.get('APP_HOST') or d.app_host}\n"
                      f"port={env.get('APP_PORT') or d.app_port}\ndebug={env.get('APP_DEBUG') or 'no'}\n")


def scenario_settings(d, rnd, edges: str) -> Scenario:
    w = rnd.sample(WORDS, 4)
    runs = []
    if "a" in edges:      # the defaults; every variable set, a blank in a value; APP_NAME not set
        runs += [{"APP_NAME": w[0]},
                 {"APP_NAME": f"{w[1]} shop", "APP_PORT": str(rnd.randint(10000, 60000)),
                  "APP_HOST": f"{w[2]}.example.net", "APP_DEBUG": "yes"},
                 {}]
    if "b" in edges:      # a variable set to nothing takes its default; APP_NAME empty; a port 0 is a value
        runs += [{"APP_NAME": w[3], "APP_HOST": ""}, {"APP_NAME": ""}, {"APP_NAME": w[3], "APP_PORT": "0"}]
    return Scenario(tuple((call("settings", **env), ref_settings(d, env), False) for env in runs))


def ref_slug(args) -> StepResult:
    return StepResult(" ".join(args).lower().replace(" ", "-") + "\n")


def scenario_slug(d, rnd, edges: str) -> Scenario:
    w = [x.capitalize() for x in rnd.sample(WORDS, 7)]
    runs = []
    if "a" in edges:      # several arguments, a blank inside an argument
        runs += [[w[0], w[1]], [f"{w[2]} Notes", str(rnd.randint(2020, 2030))]]
    if "b" in edges:      # capitals inside a word, other characters kept, two blanks in a row
        runs += [[f"v1.{rnd.randint(2, 9)}_{w[3]}", "RC"], [f"{w[4]}  {w[5]}", w[6].upper()]]
    return Scenario(tuple((call("slug", *a), ref_slug(a), False) for a in runs))


TAR = r"""#!/bin/sh
# tar: a stand-in command of the checks. It archives nothing: it prints its arguments, one per line.
echo "tar"
for a in "$@"; do printf '[%s]\n' "$a"; done
"""


def ref_pack(existing, archive: str, args) -> StepResult:
    files = [a for a in args if a in existing]
    if not files:
        return StepResult("", 1)
    options = ["-c", "-f", archive]
    if archive.endswith((".gz", ".tgz")):
        options.append("-z")
    elif archive.endswith(".xz"):
        options.append("-J")
    return StepResult("tar\n" + "".join(f"[{x}]\n" for x in options + files))


def scenario_pack(d, rnd, edges: str) -> Scenario:
    w = rnd.sample(WORDS, 8)
    page, data, spaced = f"{w[0]}.html", f"{w[1]}.csv", f"{w[2]} notes.txt"
    files, odd = {"bin/tar": TAR, page: _text(rnd, 2), data: _text(rnd, 3)}, {spaced: _text(rnd, 2)}
    existing = (page, data, spaced)
    runs = []
    if "a" in edges:      # blanks in the archive and in a file, a file that does not exist; no compression
        runs += [(f"{w[3]} backup.tar.gz", [page, spaced, f"{w[4]}.gone"]), (f"{w[5]}.tar", [data])]
    if "b" in edges:      # the two other endings; no file left
        runs += [(f"{w[6]} 2.tgz", [data, page]), (f"{w[7]}.tar.xz", [spaced]),
                 (f"{w[5]}.tar", [f"{w[4]}.gone", f"no {w[3]}"])]
    return Scenario(tuple((call("pack", archive, *a), ref_pack(existing, archive, a), False) for archive, a in runs),
                    files=files, odd_files=odd, stand_ins=True)


def ref_tally(args) -> StepResult:
    counts: Dict[str, int] = {}
    for word in args:
        counts[word] = counts.get(word, 0) + 1
    return StepResult("".join(f"{word} {n}\n" for word, n in counts.items()))


def scenario_tally(d, rnd, edges: str) -> Scenario:
    """Five words in each long run, first seen from the last of the alphabet to the first: neither a sorted
    output nor the order in which bash lists the keys of an associative array gives the expected lines."""
    w = rnd.sample(WORDS, 10)
    runs = []
    if "a" in edges:      # the order of the first appearance is not the alphabetical one
        x = sorted(w[:5], reverse=True)
        runs += [[x[0], x[1], x[0], x[2], x[3], x[0], x[1], x[4]]]
    if "b" in edges:      # a word with a blank, one word alone
        x = sorted(w[5:], reverse=True)
        spaced = f"{x[0]} {x[2]}"
        runs += [[spaced, x[1], spaced, x[2], x[1], x[1], x[3], x[4]], [x[4]]]
    return Scenario(tuple((call("tally", *a), ref_tally(a), False) for a in runs))


# ---------------------------------------------------------------------------
# bonus (monitor): output for people and for programs
# ---------------------------------------------------------------------------

ESC = "\x1b"
COLOURS = {"ok": "32", "fail": "31"}
OTHER_COLOUR = "33"
STATES = ("waiting", "skipped", "unknown", "paused")


def status_line(state: str, words, terminal: bool) -> str:
    message = " ".join(words)
    if terminal:
        return f"[{ESC}[{COLOURS.get(state, OTHER_COLOUR)}m{state}{ESC}[0m] {message}\n"
    return f"[{state}] {message}\n"


def status_line_runs(d, rnd):
    """Three runs: the two states with a colour of their own and another state."""
    return [(state, rnd.sample(WORDS, rnd.randint(2, 4))) for state in ("ok", "fail", rnd.choice(STATES))]


def scenario_status_line(d, rnd, edges: str) -> Scenario:
    """The runs into a file (not a terminal): no colour."""
    return Scenario(tuple((call("status-line", state, *words), StepResult(status_line(state, words, False)), False)
                          for state, words in status_line_runs(d, rnd)))


def terminal_command(runs) -> str:
    """The runs on one terminal, as one command."""
    return "bash -c " + shlex.quote("; ".join(call("status-line", state, *words) for state, words in runs))


TABLE_HEAD = ("SERVICE", "STATE", "RESTARTS")
UNIT_STATES = ("active", "failed", "inactive", "reloading")


def ref_table(text: str) -> StepResult:
    rows = [TABLE_HEAD] + [tuple(line.split()) for line in text.splitlines()]
    return StepResult("".join(f"{name:<12} {state:<8} {restarts:>8}\n" for name, state, restarts in rows))


def table_text(rnd, variant: int) -> str:
    """Variant 1: a name longer than its column, restarts of one to three digits. Variant 2: a name of
    exactly twelve characters, a state longer than its column."""
    names = rnd.sample(SERVICES, 4)
    rows = [[name, rnd.choice(UNIT_STATES[:3]), str(n)] for name, n in zip(names, (0, rnd.randint(1, 9),
                                                                                   rnd.randint(10, 99),
                                                                                   rnd.randint(100, 999)))]
    if variant == 1:
        rows[1][0] = f"{names[1]}-{rnd.choice(WORDS)}-{rnd.randint(10, 99)}"[:20].ljust(14, "x")
    else:
        rows[2][0] = f"{names[2]}-{rnd.choice(WORDS)}"[:12].ljust(12, "x")
        rows[0][1] = "reloading"
    rnd.shuffle(rows)
    return "".join(" ".join(row) + "\n" for row in rows)


def scenario_table(d, rnd, edges: str) -> Scenario:
    files, steps = {}, []
    if "a" in edges:
        files["services.txt"] = table_text(rnd, 1)
        steps.append(("table services.txt", ref_table(files["services.txt"]), False))
    if "b" in edges:
        files["units.txt"] = table_text(rnd, 2)
        steps.append(("table units.txt", ref_table(files["units.txt"]), False))
    return Scenario(tuple(steps), files=files)


# ---------------------------------------------------------------------------
# the scripts, their checks and their reference solutions
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Script:
    name: str
    machine: str
    part: str
    points: int
    scenario: Callable[..., Scenario]   # (d, rnd, edges) -> the runs: edges "a", "b" (the two hidden series) or "ab"

    @property
    def path(self) -> str:
        return f"{BIN}/{self.name}"

    @property
    def key(self) -> str:
        return self.name.replace("-", "_")


SCRIPTS = (
    Script("show-args", "tools", "part1", 2, scenario_show_args),
    Script("mkname", "tools", "part1", 2, scenario_mkname),
    Script("label", "tools", "part1", 4, scenario_label),
    Script("run-quiet", "tools", "part1", 4, scenario_run_quiet),
    Script("filetype", "monitor", "part2", 4, scenario_filetype),
    Script("check-level", "monitor", "part2", 4, scenario_check_level),
    Script("check-pid", "monitor", "part2", 4, scenario_check_pid),
    Script("kind", "monitor", "part2", 2, scenario_kind),
    Script("count-lines", "files", "part3", 4, scenario_count_lines),
    Script("inventory", "files", "part3", 4, scenario_inventory),
    Script("retry", "files", "part3", 4, scenario_retry),
    Script("each-host", "files", "part3", 2, scenario_each_host),
    Script("parts", "build", "part4", 2, scenario_parts),
    Script("settings", "build", "part4", 4, scenario_settings),
    Script("slug", "build", "part4", 2, scenario_slug),
    Script("pack", "build", "part4", 4, scenario_pack),
    Script("tally", "build", "part4", 2, scenario_tally),
    Script("status-line", "monitor", "bonus", 2, scenario_status_line),
    Script("table", "monitor", "bonus", 2, scenario_table),
)
SCRIPT = {s.name: s for s in SCRIPTS}
PARTS = ("part1", "part2", "part3", "part4", "bonus")
TERMINAL = "status-line"                    # its second hidden series runs on a terminal
TERMINAL_CHECK = "status-line-terminal"     # and bash-check has a second entry for it

# The reference scripts (the solve states write them; each question shows its own to the instructor).
# @USAGE@, @WARN@, @CRIT@, @EXT@, @HOST@ and @PORT@ are replaced by the values of the instance.
SOLUTIONS = {
    "show-args": r"""#!/bin/bash
# show-args [ARG...]: the number of arguments, then each of them
echo "$#"
i=0
for a in "$@"; do
    i=$((i + 1))
    echo "$i: [$a]"
done
""",
    "mkname": r"""#!/bin/bash
# mkname BASE N: the names of the log files N and N + 1
base=$1
n=$2
echo "${base}_$n.log"
echo "${base}_$((n + 1)).log"
""",
    "label": r"""#!/bin/bash
# label LABEL FILE...: the number of lines of each file, after the label
if [ "$#" -lt 2 ]; then
    echo "usage: label LABEL FILE..." >&2
    exit @USAGE@
fi
label=$1
shift
for f in "$@"; do
    echo "$label: $f ($(wc -l < "$f") lines)"
done
""",
    "run-quiet": r"""#!/bin/bash
# run-quiet COMMAND [ARG...]: run a command without its output and tell how it ended
if [ "$#" -eq 0 ]; then
    echo "usage: run-quiet COMMAND [ARG...]" >&2
    exit @USAGE@
fi
"$@" > /dev/null 2>&1
status=$?
if [ "$status" -eq 0 ]; then
    echo "ok: $1"
else
    echo "failed ($status): $1"
fi
exit "$status"
""",
    "filetype": r"""#!/bin/bash
# filetype PATH...: what each path is; status 1 when one is missing
status=0
for p in "$@"; do
    if [ -L "$p" ]; then
        kind="link"
    elif [ -d "$p" ]; then
        kind="directory"
    elif [ -f "$p" ] && [ -s "$p" ]; then
        kind="file"
    elif [ -f "$p" ]; then
        kind="empty file"
    elif [ -e "$p" ]; then
        kind="other"
    else
        kind="missing"
        status=1
    fi
    echo "$p: $kind"
done
exit "$status"
""",
    "check-level": r"""#!/bin/bash
# check-level PERCENT: a monitoring check (0 OK, 1 WARNING, 2 CRITICAL, 3 UNKNOWN)
warn=@WARN@
crit=@CRIT@
usage() {
    echo "UNKNOWN - usage: check-level PERCENT"
    exit 3
}
[ "$#" -eq 1 ] || usage
case $1 in
    '' | *[!0-9]*) usage ;;
esac
if [ "$1" -ge "$crit" ]; then
    echo "CRITICAL - $1% (limit $crit%)"
    exit 2
elif [ "$1" -ge "$warn" ]; then
    echo "WARNING - $1% (limit $warn%)"
    exit 1
fi
echo "OK - $1%"
""",
    "check-pid": r"""#!/bin/bash
# check-pid PIDFILE: is the process of a pid file running? (0 running, 1 stopped, 2 stale pid file)
file=$1
if [ ! -f "$file" ]; then
    echo "stopped"
    exit 1
fi
pid=$(cat "$file")
if [ -n "$pid" ] && kill -0 "$pid" 2> /dev/null; then
    echo "running"
    exit 0
fi
echo "stale pid file"
exit 2
""",
    "kind": r"""#!/bin/bash
# kind NAME...: the kind of each file, from its name
for name in "$@"; do
    case $name in
        .*) kind="hidden" ;;
        *.tar.gz | *.tgz | *.zip) kind="archive" ;;
        *.jpg | *.jpeg | *.png) kind="image" ;;
        *.conf | *.ini | *.yml) kind="config" ;;
        *) kind="other" ;;
    esac
    echo "$name: $kind"
done
""",
    "count-lines": r"""#!/bin/bash
# count-lines DIR: the lines of each @EXT@ file of a directory, then their total
dir=$1
total=0
for f in "$dir"/*@EXT@; do
    [ -f "$f" ] || continue
    n=$(wc -l < "$f")
    echo "$n ${f##*/}"
    total=$((total + n))
done
echo "total: $total"
""",
    "inventory": r"""#!/bin/bash
# inventory FILE: the hosts of a file name:address:role:note, then their number
count=0
while IFS=: read -r name address role note || [ -n "$name" ]; do
    case $name in
        '' | '#'*) continue ;;
    esac
    echo "$name at $address: $role - $note"
    count=$((count + 1))
done < "$1"
echo "$count hosts"
""",
    "retry": r"""#!/bin/bash
# retry MAX COMMAND [ARG...]: run a command until it succeeds, MAX times at most
max=$1
shift
attempt=1
while true; do
    echo "attempt $attempt of $max"
    "$@"
    status=$?
    if [ "$status" -eq 0 ]; then
        exit 0
    fi
    if [ "$attempt" -ge "$max" ]; then
        echo "giving up after attempt $attempt"
        exit "$status"
    fi
    attempt=$((attempt + 1))
done
""",
    "each-host": r"""#!/bin/bash
# each-host FILE COMMAND [ARG...]: run a command once per host of a list, the host as its last argument
file=$1
shift
while read -r host; do
    case $host in
        '' | '#'*) continue ;;
    esac
    "$@" "$host" < /dev/null
done < "$file"
""",
    "parts": r"""#!/bin/bash
# parts PATH...: the directory, the name, the name without its extension and the extension of each path
for p in "$@"; do
    base=${p##*/}
    case $p in
        */*) dir=${p%/*} ;;
        *) dir=. ;;
    esac
    case $base in
        *.*) stem=${base%.*} ext=${base##*.} ;;
        *) stem=$base ext= ;;
    esac
    echo "dir=$dir base=$base stem=$stem ext=$ext"
done
""",
    "settings": r"""#!/bin/bash
# settings: the settings of the application, read from the environment
: "${APP_NAME:?APP_NAME is not set}"
echo "name=$APP_NAME"
echo "host=${APP_HOST:-@HOST@}"
echo "port=${APP_PORT:-@PORT@}"
echo "debug=${APP_DEBUG:-no}"
""",
    "slug": r"""#!/bin/bash
# slug WORD...: the words as one name, in lower case, with a dash for each blank
s="$*"
s=${s,,}
echo "${s// /-}"
""",
    "pack": r"""#!/bin/bash
# pack ARCHIVE FILE...: archive the files that exist, compressed as the name of the archive says
archive=$1
shift
options=(-c -f "$archive")
case $archive in
    *.gz | *.tgz) options+=(-z) ;;
    *.xz) options+=(-J) ;;
esac
files=()
for f in "$@"; do
    if [ -e "$f" ]; then
        files+=("$f")
    else
        echo "pack: $f: no such file, left out" >&2
    fi
done
if [ "${#files[@]}" -eq 0 ]; then
    echo "pack: nothing to archive" >&2
    exit 1
fi
tar "${options[@]}" "${files[@]}"
""",
    "tally": r"""#!/bin/bash
# tally WORD...: how many times each word is given, in the order of their first appearance
declare -A count
order=()
for w in "$@"; do
    if [ -z "${count[$w]}" ]; then
        order+=("$w")
    fi
    count[$w]=$((${count[$w]:-0} + 1))
done
for w in "${order[@]}"; do
    echo "$w ${count[$w]}"
done
""",
    "status-line": r"""#!/bin/bash
# status-line STATE WORD...: a status line, the state in colour when the line goes to a terminal
state=$1
shift
if [ -t 1 ]; then
    case $state in
        ok) colour=32 ;;
        fail) colour=31 ;;
        *) colour=33 ;;
    esac
    printf '[\e[%sm%s\e[0m] %s\n' "$colour" "$state" "$*"
else
    printf '[%s] %s\n' "$state" "$*"
fi
""",
    "table": r"""#!/bin/bash
# table FILE: the lines NAME STATE RESTARTS of a file, in columns under a header
printf '%-12s %-8s %8s\n' SERVICE STATE RESTARTS
while read -r name state restarts; do
    printf '%-12s %-8s %8s\n' "$name" "$state" "$restarts"
done < "$1"
""",
}


def solution(name: str, d) -> str:
    return (SOLUTIONS[name].replace("@USAGE@", str(d.usage_status)).replace("@WARN@", str(d.warn))
            .replace("@CRIT@", str(d.crit)).replace("@EXT@", d.ext).replace("@HOST@", d.app_host)
            .replace("@PORT@", str(d.app_port)))


def hidden_scenario(d, script: Script, i: int) -> Scenario:
    """The hidden series *i* (1 or 2) of a script."""
    return script.scenario(d, _rnd(d, f"hidden:{script.name}:{i}"), "ab"[i - 1])


def sample_scenario(d, script: Script) -> Scenario:
    """The runs of bash-check: every case of the two hidden series, on other values."""
    return script.scenario(d, _rnd(d, f"sample:{script.name}"), "ab")


def terminal_case(d) -> ProgramCase:
    """The second hidden series of status-line: three runs on a terminal."""
    runs = status_line_runs(d, _rnd(d, f"hidden:{TERMINAL}:2"))
    return ProgramCase(key=f"{TERMINAL}.2", command=terminal_command(runs), terminal=True,
                       expected="".join(status_line(state, words, True) for state, words in runs))


def machine_cases(d, machine: str):
    """What the check of a machine needs: the files of its work directory, those with odd names, the commands
    that finish the directories, the cases of each script, and every case."""
    files: Dict[str, str] = {}
    odd_files: Dict[str, str] = {}
    setup: List[str] = []
    cases: Dict[str, List[ProgramCase]] = {}
    for script in SCRIPTS:
        if script.machine != machine:
            continue
        cases[script.name] = []
        for i in (1, 2):
            if script.name == TERMINAL and i == 2:
                cases[script.name].append(terminal_case(d))
                continue
            root = f"{script.name}.{i}"
            sc = hidden_scenario(d, script, i)
            files.update({f"{root}/{name}": text for name, text in sc.files.items()})
            odd_files.update({f"{root}/{name}": text for name, text in sc.odd_files.items()})
            finish = (["chmod +x bin/*"] if sc.stand_ins else []) + list(sc.setup)
            setup.append(f"mkdir -p {root}" + (f" && ( cd {root} && {' && '.join(finish)} )" if finish else ""))
            steps = scenario_steps(root, sc)
            cases[script.name].append(ProgramCase(key=root, command=steps_cmd([step for step, _ in steps]),
                                                  expected=steps_expected(steps)))
    return files, odd_files, setup, cases, [c for cs in cases.values() for c in cs]


def machine_check(d, machine: str) -> str:
    """The command of the one test of a machine."""
    files, odd_files, setup, _, every = machine_cases(d, machine)
    return check_cmd(files, every, timeout=CASE_TIMEOUT, odd_files=odd_files, setup=setup)


# bash-check and the samples of the machines

def sample_dir(script: Script) -> str:
    return f"{SAMPLES}/{script.name}"


def sample_setup_cmd(d, script: Script) -> str:
    """The command that makes the sample directory of a script again (initial runs it)."""
    directory = sample_dir(script)
    return " && ".join([f"rm -rf {directory}", f"mkdir -p {directory}", f"cd {directory}"]
                       + scenario_setup(sample_scenario(d, script)))


def check_command(d, script: Script) -> str:
    """What bash-check runs for a script: the runs of its sample, in a new directory that holds the files of
    its sample directory (what a student did there never changes a check)."""
    sc = sample_scenario(d, script)
    steps = steps_cmd([step for step, _ in scenario_steps(None, sc)])
    inner = " && ".join(['d=$(mktemp -d)', 'cd "$d"'] + scenario_setup(sc) + [steps])
    return "sh -c " + shlex.quote(f'{inner}; s=$?; cd / && rm -rf "$d"; exit $s')


def sample_expected(d, script: Script) -> str:
    return steps_expected(scenario_steps(None, sample_scenario(d, script)))


def sample_terminal_runs(d):
    """The runs bash-check makes on a terminal: the three colours, as the hidden series."""
    return status_line_runs(d, _rnd(d, f"sample:{TERMINAL}:terminal"))


def check_entries(d, machine: str) -> List[CheckEntry]:
    entries = []
    for script in SCRIPTS:
        if script.machine != machine:
            continue
        entries.append(CheckEntry(name=script.name, program=script.path, command=check_command(d, script),
                                  expected=f"{EXPECTED_DIR}/{script.name}.out"))
        if script.name == TERMINAL:
            entries.append(CheckEntry(name=TERMINAL_CHECK, program=script.path, terminal=True,
                                      command=terminal_command(sample_terminal_runs(d)),
                                      expected=f"{EXPECTED_DIR}/{TERMINAL_CHECK}.out"))
    return entries


def expected_files(d, machine: str) -> Dict[str, str]:
    """The expected outputs bash-check compares with, by path."""
    files = {}
    for script in SCRIPTS:
        if script.machine != machine:
            continue
        files[f"{EXPECTED_DIR}/{script.name}.out"] = sample_expected(d, script)
        if script.name == TERMINAL:
            files[f"{EXPECTED_DIR}/{TERMINAL_CHECK}.out"] = "".join(
                status_line(state, words, True) for state, words in sample_terminal_runs(d))
    return files


@dataclass(slots=True)
class Data(Data0):
    seed: int = 0
    usage_status: int = 0   # part 1: the exit status of a usage error (label, run-quiet)
    warn: int = 0           # part 2: the two limits of check-level
    crit: int = 0
    ext: str = ""           # part 3: the files count-lines reads
    app_host: str = ""      # part 4: the defaults of settings
    app_port: int = 0

    @classmethod
    def generate(cls):
        d = cls()
        d.seed = random.randint(1, 10 ** 9)
        rnd = random.Random(d.seed)
        d.usage_status = rnd.choice(USAGE_STATUSES)
        d.warn = rnd.choice(WARN_LEVELS)
        d.crit = rnd.choice(CRIT_LEVELS)
        d.ext = rnd.choice(EXTENSIONS)
        d.app_host = rnd.choice(APP_HOSTS)
        d.app_port = rnd.choice(APP_PORTS)
        d.nets.lan = random_ipv4networks(masks=24, from_private_network=True,
                                         exclude=[IPv4Network("10.0.0.0/16"), IPv4Network("172.17.0.0/16")])[0]
        d.ips.tools, d.ips.monitor, d.ips.files, d.ips.build = random_ipv4s(d.nets.lan, 4)
        return d


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _machine_specs = {
        "tools": {"image": IMAGE, "color": "lightyellow"},
        "monitor": {"image": IMAGE, "color": "lightblue"},
        "files": {"image": IMAGE, "color": "lightgreen"},
        "build": {"image": IMAGE, "color": "lightpink"},
    }
    _network_specs = {"lan": {"color": "lightyellow"}}
    _topology = {"lan": {"tools": 0, "monitor": 0, "files": 0, "build": 0}}

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        d = self.data
        self.net_config = {m: [([getattr(d.ips, m)], [])] for m in MACHINES}
        self.informations = (
            no_tr("## ") + title + no_tr("\n")
            + tr("**Contents**\n") + info_toc()
            + info_subtitle(tr("Running a script"), tag="run")
            + tr("""

A **shell script** is a text file of commands. Three things make it a command like the others:

- its first line, the **shebang**, names the program that reads the file: `#!/bin/bash`;
- the file is **executable**: `chmod +x FILE`;
- it is in a directory of the `PATH`, such as `/usr/local/bin`. Elsewhere it is run with a path:
  `./hello`.

```
#!/bin/bash
# hello: greet the user
echo "Hello, $USER"
```

Write this text in `/usr/local/bin/hello` (with `nano` or `vim`), then `chmod +x /usr/local/bin/hello`
and type `hello`.

- A line that starts with `#` is a comment. Start each script with a comment that says how it is called.
- A script without the execute bit answers `Permission denied` (exit status 126); a name that is in no
  directory of the `PATH` answers `command not found` (127).
- `bash FILE` runs a file that has neither shebang nor execute bit; `bash -n FILE` only reads it and tells
  the syntax errors; `bash -x FILE` prints each command before running it (section @@ref:method@@).
- On Debian `/bin/sh` is `dash`, a smaller shell: it has no `[[ ]]`, no arrays, no `${v,,}`. The scripts
  of this lab are **bash** scripts: `#!/bin/bash`.
""")
            + info_subtitle(tr("Variables and quoting"), tag="variables")
            + tr("""

```
name="backup"
count=3
echo "$name has $count files"
```

- No blank around `=`: `name = backup` runs a command called `name`.
- `$name` and `${name}` are the same value. The braces are needed when a letter, a digit or `_`
  follows: `"${name}_old"`. Without them, `$name_old` is another variable, `name_old`, which is empty.
- Between **double quotes** the variables are replaced and the blanks kept; between **single quotes**
  nothing is replaced: `'$name'` is the five characters `$name`.
- `today=$(date +%F)` puts what a command prints into a variable (**command substitution**), without the
  newlines at its end.
- `$((count + 1))` computes (**arithmetic expansion**), on whole numbers only: `$((7 / 2))` is 3. Inside,
  the variables need no `$`.
- `NAME=value command` gives a variable to one command, through its environment; `export NAME` gives a
  variable of the shell to every command started afterwards. A script reads them as `$NAME`.

**Always quote your variables.** A variable used without quotes is first **cut at its blanks**, then each
piece that holds `*` or `?` is replaced by the **file names** it matches:

```
f="my report.txt"
ls $f          # two arguments: my and report.txt
ls "$f"        # one argument: my report.txt
v="*"
echo $v        # the names of the files of the directory
echo "$v"      # a star
```

The same holds for `$(...)`: write `"$(...)"`.
""")
            + info_subtitle(tr("Arguments"), tag="arguments")
            + tr("""

| in a script | value |
|-------------|-------|
| `$0` | the name the script was called with |
| `$1`, `$2`... `${10}` | its arguments |
| `$#` | the number of arguments |
| `"$@"` | every argument, **each one as a word of its own** |
| `"$*"` | every argument in **one** word, with a blank between them |
| `shift` | drops `$1`: `$2` becomes `$1`, `$#` goes down by one (`shift 2`: two of them) |

```
#!/bin/bash
# greet GREETING NAME...: greet each name
greeting=$1
shift
for name in "$@"; do
    echo "$greeting, $name!"
done
```

- `"$@"` is the only form that gives the arguments back as they came, even when one holds blanks, is
  empty or is a `*`. Without the quotes, `$@` and `$*` are cut again at the blanks.
- A script passes its arguments on to another command with `"$@"`. When the arguments are themselves a
  command line, `"$@"` alone runs it: `$1` is the command, the rest its arguments.
- A script that is called wrongly says so on the **error output** and ends with a status that is not 0
  (the usage message):

```
if [ "$#" -lt 2 ]; then
    echo "usage: greet GREETING NAME..." >&2
    exit 1
fi
```
""")
            + info_subtitle(tr("The exit status"), tag="status")
            + tr("""

Every command ends with an **exit status**, a number from 0 to 255: **0 means success**, anything else a
failure. `$?` is the status of the last command; keep it at once (`status=$?`), the next command replaces
it.

| status | usual meaning |
|--------|---------------|
| 0 | success |
| 1 | failure (the status of `false`) |
| 2 | wrong use of the command (a convention; also what `[` answers to an expression it cannot read) |
| 126 | the command was found but cannot be run (no execute bit) |
| 127 | command not found |
| 128 + N | ended by the signal N (143: ended by `kill`, signal 15) |

- `exit N` ends the script with the status N; a script without `exit` ends with the status of its last
  command. Only the last eight bits count: `exit 256` is a status 0.
- `cmd1 && cmd2` runs `cmd2` only when `cmd1` succeeded, `cmd1 || cmd2` only when it failed:
  `cd "$dir" || exit 1`.
- `if` tests the status of **any command**: `if grep -q '^www-data:' /etc/passwd; then ... fi`;
  `if ! COMMAND` reverses it. Further branches: `elif COMMAND; then`, `else`.
- Monitoring systems (Nagios, Icinga and their plugins) read the state of a check in its exit status:
  **0 OK, 1 WARNING, 2 CRITICAL, 3 UNKNOWN**, with one line of text on the standard output.
""")
            + info_subtitle(tr("Tests"), tag="tests")
            + tr("""

`[` is a command (also called `test`): it needs a blank around each of its words, the last of which is
`]`, and its exit status is 0 when the expression is true.

| test | true when |
|------|-----------|
| `[ -e P ]` | the path `P` exists (a link whose target is missing: false) |
| `[ -f P ]` | it is a regular file, or a link to one |
| `[ -d P ]` | it is a directory, or a link to one |
| `[ -L P ]` | it is a symbolic link, whatever its target |
| `[ -s P ]` | it exists and is not empty |
| `[ -r P ]`, `[ -w P ]`, `[ -x P ]` | you may read it, write it, run it |
| `[ -z "$s" ]`, `[ -n "$s" ]` | the string is empty, is not empty |
| `[ "$a" = "$b" ]`, `[ "$a" != "$b" ]` | the strings are equal, differ |
| `[ "$a" -eq "$b" ]`, `-ne`, `-lt`, `-le`, `-gt`, `-ge` | the **numbers** are equal, differ, `a` is lower, lower or equal, greater, greater or equal |
| `[ ! EXPRESSION ]` | the expression is false |
| `[ A ] && [ B ]`, `[ A ] || [ B ]` | both are true, one is true |

- Quote the variables: when `x` is empty, `[ $x = yes ]` is `[ = yes ]`, an error (`unary operator
  expected`, status 2); when it holds a blank, `too many arguments`.
- **Numbers are compared with `-lt`, `-ge`...** In `[[ ]]`, `<` and `>` compare **texts**: `[[ 9 > 10 ]]`
  is true, since the character `9` comes after `1`. In `[ ]` it is worse: `[ 9 > 10 ]` is a redirection,
  which creates a file called `10`.
- `[[ ... ]]` is a bash syntax, not a command: the variables are not cut inside, `&&` and `||` are
  written inside, `==` compares with a pattern (`[[ $f == *.bak ]]`) and `=~` with a regular expression
  (`[[ $n =~ ^[0-9]+$ ]]`).
- `(( ... ))` tests a computation: `(( count > 5 ))`. A number written with a leading zero is read in
  base 8 there: `(( 08 > 5 ))` is an error.
- A string that is not a number makes `[ "$n" -ge 5 ]` fail with `integer expression expected` (status
  2): check what the user gave first (the patterns of section @@ref:case@@, or `=~`).
- `kill -0 PID` sends no signal: its status only says whether the process `PID` exists.
""")
            + info_subtitle(tr("case"), tag="case")
            + tr("""

```
case $answer in
    y | yes) echo "go" ;;
    n*) echo "stop" ;;
    '') echo "nothing was typed" ;;
    *) echo "yes or no?" ;;
esac
```

- The patterns are those of file names: `*` any text, `?` one character, `[abc]` one of these, `[!0-9]`
  one character that is not a digit. A pattern is compared with the **whole** word.
- `|` separates patterns that share a branch. Only the **first** branch that matches runs: put the
  special cases first and `*)`, which matches everything, last.
- Capitals and small letters differ: `*.TGZ` does not match `a.tgz`.
- The word after `case` is not cut at its blanks: `case $answer in` is safe without quotes.
- Two patterns that are worth knowing: `'' | *[!0-9]*` matches every text that is **not** a number written
  with digits only (it is empty, or it holds a character that is not a digit); `'#'*` matches a text that
  starts with `#`.
""")
            + info_subtitle(tr("Loops"), tag="loops")
            + tr("""

```
for f in /etc/*.conf; do
    echo "$f"
done

for word in "$@"; do
    echo "$word"
done

n=1
while [ "$n" -le 3 ]; do
    echo "turn $n"
    n=$((n + 1))
done

for ((i = 1; i <= 3; i++)); do
    echo "turn $i"
done
```

- `for f in PATTERN` gives the files in sorted order, **each name as one word**, whatever it holds
  (blanks, a newline). Never write `for f in $(ls)`: the names are cut at their blanks.
- A pattern that matches no file **stays as it is**: the loop runs once, with `f` equal to
  `/etc/*.nothing`. Check each name (`[ -e "$f" ] || continue`), which also lets you keep only the regular
  files (`-f`).
- `while COMMAND` loops as long as the command succeeds; `while true` loops until a `break` or an
  `exit`. `break` leaves the loop, `continue` goes to its next turn.
- `{1..3}` is replaced by `1 2 3`, but `{1..$n}` is not (the braces are read before the variables): use
  the `for ((...))` form.
- `wc -l < "$f"` prints the number of lines alone; `wc -l "$f"` prints the name after it.
- The name of a file without its directory: `basename "$f"`, or `${f##*/}` (section @@ref:expansion@@).
""")
            + info_subtitle(tr("Reading lines"), tag="read")
            + tr("""

```
while IFS= read -r line; do
    echo "read: $line"
done < "$file"
```

`read` reads **one line** of its standard input into a variable and fails at the end of the file: the
loop reads the file given after `done`, line by line.

- `-r` keeps the backslashes: without it, the line `a\\tb` is read as `atb`. `IFS=` in front keeps the
  blanks at both ends of the line.
- With several variables the line is cut at the characters of `IFS`, and **the last variable takes the
  rest of the line**, separators included:

```
while IFS=: read -r user _ uid _ _ home shell; do
    echo "$user ($uid) lives in $home"
done < /etc/passwd
```

- When the last line has **no newline**, `read` fills the variable and fails all the same: that line is
  lost unless the loop is written `while read -r line || [ -n "$line" ]; do`.
- Lines to skip: `case $line in '' | '#'*) continue ;; esac` (empty lines, comments).
- `COMMAND | while read ...` runs the loop in **another process**: a counter changed inside is back to
  its old value after `done`. Give the loop a file (`done < FILE`) or `done < <(COMMAND)`.
- The commands of the loop share its standard input. One that reads it (`ssh`, `cat`...) takes the
  **rest of the file**, and the loop stops after its first turn. Give that command `< /dev/null`.
""")
            + info_subtitle(tr("Parameter expansion"), tag="expansion")
            + tr("""

Bash can change a value while it replaces a variable, without any other command:

| form | value |
|------|-------|
| `${v:-word}` | `$v`, or `word` when `v` is not set **or is empty** (`${v-word}`: only when it is not set) |
| `${v:=word}` | the same, and `v` takes this value |
| `${v:?message}` | `$v`; when `v` is not set or empty, the message goes to the error output and the script ends, with status 1 |
| `${v:+word}` | `word` when `v` has a value, nothing otherwise |
| `${#v}` | the length of the value |
| `${v#pattern}`, `${v##pattern}` | the value without the shortest, the longest **beginning** that matches the pattern |
| `${v%pattern}`, `${v%%pattern}` | the value without the shortest, the longest **end** that matches |
| `${v/pattern/text}`, `${v//pattern/text}` | the first match, every match replaced by the text |
| `${v,,}`, `${v^^}` | in small letters, in capitals |
| `${v:2:3}` | three characters from the third one |

With `p=/var/log/nginx/access.log.gz`:

| form | value |
|------|-------|
| `${p##*/}` | `access.log.gz` (what `basename` prints) |
| `${p%/*}` | `/var/log/nginx` (what `dirname` prints) |
| `${p%.*}` | `/var/log/nginx/access.log` |
| `${p%%.*}` | `/var/log/nginx/access` |
| `${p##*.}` | `gz` |

- When the pattern matches nothing, the value is **unchanged**: `${p##*.}` of `README` is `README`, and
  `${p%/*}` of `notes.txt` is `notes.txt`. Test first: `case $p in */*) ... ;; esac`.
- A dot may be in a directory name (`conf.d/hosts`): take the name of the file first, then look for
  its extension.
- `: "${EDITOR:?EDITOR is not set}"` at the top of a script stops it at once when a variable it needs is
  missing (`:` is a command that does nothing but let its arguments be expanded).
""")
            + info_subtitle(tr("Arrays"), tag="arrays")
            + tr("""

```
files=(notes.txt "my report.pdf")
files+=("last one.txt")
echo "${#files[@]} files, the first one is ${files[0]}"
for f in "${files[@]}"; do
    echo "$f"
done
```

`"${files[@]}"` gives every element as a word of its own (as `"$@"` does for the arguments),
`${#files[@]}` their number; `files=()` is an empty array; `$files` alone is the first element only.

**A command line is built in an array**, one element per argument:

```
options=(-l)
if [ "$all" = yes ]; then
    options+=(-a)
fi
ls "${options[@]}" "$dir"
```

A plain variable `options="-l -a"` cannot do that: quoted it is one argument, unquoted it is cut at every
blank, also inside a file name.

An **associative array** has texts as its keys:

```
declare -A port
port[http]=80
port[https]=443
for name in "${!port[@]}"; do
    echo "$name uses port ${port[$name]}"
done
```

- `"${!port[@]}"` gives the keys, **in no particular order**: when the order matters, keep the keys in a
  second, ordinary array as you meet them.
- A key that was never set gives an empty value.
- To count: `seen[$key]=$((${seen[$key]:-0} + 1))`.
""")
            + info_subtitle(tr("Output for people and for programs"), tag="output")
            + tr("""

- `echo` reads some of its arguments as options: `echo "$v"` prints nothing when `v` is `-n`.
  `printf '%s\\n' "$v"` prints any value.
- `printf FORMAT ARGUMENT...` writes the arguments into the format: `%s` a text, `%d` a whole number.
  A number between `%` and the letter is a **width**: `%8s` puts the text at the right of eight columns,
  `%-8s` at the left. A longer text is not cut. `printf` adds no newline: end the format with `\\n`. The
  format is used again as long as arguments are left: `printf '%s\\n' a b c` prints three lines.

```
printf '%-10s %5s\\n' USER UID
printf '%-10s %5s\\n' "$user" "$uid"
```

- The standard output of a script is its **result**, which another program may read; the messages for
  the person who runs it go to the error output (`>&2`).
- `[ -t 1 ]` is true when the standard output is a **terminal**. Colours and progress bars are written
  only then: a file or a pipe must receive plain text.
- A colour is the sequence `ESC [ NUMBER m`, written `\\e[NUMBERm` in a `printf` format: 31 red, 32 green,
  33 yellow, 34 blue, 1 bold, and 0 to come back to normal text:
  `printf '\\e[34m%s\\e[0m\\n' "in blue"`.
""")
            + info_subtitle(tr("Method and debugging"), tag="method")
            + tr("""

- Write a script a few lines at a time and run it after each step, on easy values, then on awkward ones:
  an argument with a blank, an empty one, a `*`, a file that does not exist.
- `bash -n SCRIPT` reads the script without running it; a syntax error is told with a line number, often
  the end of the file when an `if`, a loop or a quote was never closed.
- `bash -x SCRIPT ARGUMENTS` prints each command after a `+`, **with its values, as the shell is about
  to run it**: a variable that was cut in two, or replaced by file names, shows there. `set -x` and
  `set +x` in the script do it for a few lines only.
- **shellcheck** reads a script and warns about most of the mistakes below (an unquoted variable, a
  `read` without `-r`, `for f in $(ls)`). It is not installed on the machines of this lab; on your own
  Debian machine it is the package `shellcheck`.

| what you see | the usual cause |
|--------------|-----------------|
| `name: command not found` for an assignment | blanks around `=` |
| a file name cut in two, or a `*` replaced by file names | a variable without quotes |
| `[: too many arguments`, `[: =: unary operator expected` | a variable without quotes in `[ ]` |
| `[: missing ']'`, `[5: command not found` | a blank is missing around `[` or `]` |
| a file with a number as its name | `>` used to compare in `[ ]` |
| the wrong branch for a one-digit number | numbers compared as texts (`<`, `>`, `=`) |
| a counter still at 0 after the loop | the loop is after a pipe (`COMMAND | while read ...`) |
| a loop over the lines of a file that stops after one turn | a command of the loop read the rest of the file |
| `Permission denied` | no execute bit: `chmod +x` |
| `bad interpreter` | a wrong first line (or a file written on Windows: a carriage return after `bash`) |
""")
            + info_subtitle(tr("Quick reference"), tag="reference")
            + tr("""

| goal | bash |
|------|------|
| the first line of a script | `#!/bin/bash` |
| the number of arguments, all of them | `$#`, `"$@"` |
| drop the first argument | `shift` |
| a message for the user, then leave | `echo "usage: ..." >&2; exit 1` |
| the status of the last command | `$?` |
| a test | `if [ "$n" -ge 10 ]; then ... elif ...; then ... else ... fi` |
| several cases of a text | `case $x in a | b) ... ;; *.md) ... ;; *) ... ;; esac` |
| each argument, each file | `for a in "$@"; do ... done`, `for f in "$dir"/*.conf; do ... done` |
| each line of a file | `while IFS= read -r line; do ... done < "$file"` |
| count | `n=$((n + 1))` |
| a default value | `${v:-default}` |
| the name without the directory, without the last extension | `${p##*/}`, `${p%.*}` |
| replace in a value, small letters | `${v//old/new}`, `${v,,}` |
| an array, one more element, all of them | `a=(x y)`, `a+=(z)`, `"${a[@]}"` |
| a table of texts | `declare -A t`, `t[$key]=value`, `"${!t[@]}"` |
| columns | `printf '%-12s %6s\\n' "$name" "$n"` |
| is the output a terminal? | `[ -t 1 ]` |
| check, trace | `bash -n SCRIPT`, `bash -x SCRIPT` |
""")
        )

    # -- states ------------------------------------------------------------------

    @sre_state(user_allowed=False)
    def initial(self):
        """Addresses, the sample directories, bash-check and the expected outputs of each machine."""
        d = self.data
        for m, nc in self.net_config.items():
            set_net_config_entry(net_scheme=self, machine_name=m, nc_entry=nc)
            set_ip_forward(net_scheme=self, machine_name=m, ip_forward=False)
            self.file(m, HOSTS, "127.0.0.1\tlocalhost\n"
                      + "".join(f"{getattr(d.ips, x).ip}\t{x}\n" for x in MACHINES))
            self.file(m, CHECK, check_script(check_entries(d, m), command_name="bash-check",
                                             expected_dir=EXPECTED_DIR), permissions=0o755)
            for path, text in expected_files(d, m).items():
                self.file(m, path, text)
        for script in SCRIPTS:
            self.cmd(script.machine, sample_setup_cmd(d, script))

    def _solve_scripts(self, part: str):
        for script in SCRIPTS:
            if script.part == part:
                self.file(script.machine, script.path, solution(script.name, self.data), permissions=0o755)

    @sre_state(user_allowed=False, description=tr("Part 1: solution (the four scripts of tools)."))
    def solve_part1(self):
        self._solve_scripts("part1")

    @sre_state(user_allowed=False, description=tr("Part 2: solution (the four scripts of part 2 on monitor)."))
    def solve_part2(self):
        self._solve_scripts("part2")

    @sre_state(user_allowed=False, description=tr("Part 3: solution (the four scripts of files)."))
    def solve_part3(self):
        self._solve_scripts("part3")

    @sre_state(user_allowed=False, description=tr("Part 4: solution (the five scripts of build)."))
    def solve_part4(self):
        self._solve_scripts("part4")

    @sre_state(user_allowed=False, description=tr("Bonus: solution (the two scripts of the bonus on monitor)."))
    def solve_bonus(self):
        self._solve_scripts("bonus")

    @sre_state(user_allowed=False, description=tr("Reference solution: every script of every part and of the bonus."))
    def final(self):
        for part in PARTS:
            self._solve_scripts(part)


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------


class Grade(Grade0):
    def __init__(self, net_scheme):
        super().__init__(net_scheme=net_scheme)
        self.section_fmt = [("N", 1), ("N", 2), ("l", 3), ("N", 4)]

    def _script_element(self, script: Script, part, runs, cases, description):
        passed = cases_passed(runs, cases)
        self.add_grade_element(title=no_tr(script.key), max_grade=script.points, grade_part=part,
                               grade=script.points * passed // len(cases), bonus=script.part == "bonus",
                               description=description)

    def grade(self):
        d = self.get_data()

        # one test per machine, registered on every pass
        runs, cases = {}, {}
        for m in MACHINES:
            files, odd_files, setup, machine_cases_of, every = machine_cases(d, m)
            cases.update(machine_cases_of)
            output, _ = self.test(m, check_cmd(files, every, timeout=CASE_TIMEOUT, odd_files=odd_files, setup=setup),
                                  timeout=CHECK_TIMEOUT, allow_error=True)
            runs[m] = parse_runs(output)

        def element(name, part, description):
            script = SCRIPT[name]
            self._script_element(script, part, runs[script.machine], cases[name], description)

        def sol(name):
            return solution(name, d)

        def program_hint(name):
            script = SCRIPT[name]
            return hint(tr("""
**Hint 3.** On `{machine}`, in `{path}`:

```
{program}```

then `chmod +x {path}` and `bash-check {name}`.
""").format(machine=script.machine, path=script.path, program=sol(name), name=name), level=3)

        self.question_dummy(
            title=tr("Organisation of the lab"),
            hash="b93eb86f71835102",
            description=tr("""
Read the **Informations** tab first: it is the course of this lab. Open a terminal on each machine; you
work as **root**. In each part you write **bash scripts** in `/usr/local/bin` of the machine of the part.
Each script starts with the line `#!/bin/bash`, is executable (`chmod +x`) and is run **by its name**, as
a command of the system.

| machine | address | scripts |
|---------|---------|---------|
| `tools` | {tools} | part 1: `show-args`, `mkname`, `label`, `run-quiet` |
| `monitor` | {monitor} | part 2: `filetype`, `check-level`, `check-pid`, `kind`; bonus: `status-line`, `table` |
| `files` | {files} | part 3: `count-lines`, `inventory`, `retry`, `each-host` |
| `build` | {build} | part 4: `parts`, `settings`, `slug`, `pack`, `tally` |

The parts are independent: do them in any order.

**Checking a script.** Each question gives the command line of a script, what it prints and its exit
status. On each machine, `bash-check` runs your scripts several times, with the arguments and the files
of the directory `/root/samples/NAME`, and compares what they print and their exit statuses with the
expected text (`/root/expected/NAME.out`); `bash-check label` checks one script. The text of a check
shows each run after a line `== COMMAND`, followed by what the run printed and by a line
`exit status N`. Where the error output is checked too (`label`, `run-quiet`), its lines follow
`stderr: `. To try a run yourself, `cd /root/samples/NAME` and type the command. `bash-check` works in a
directory of its own, which holds the same files: what you change in the samples does not change its
answer.

Four checks use small **stand-in commands**, in the directory `bin` of their samples: `probe`, `flaky`,
`remote` and a false `tar`. They only note or print what they are given; read them, they are a few lines
of shell. To use them by hand, type `PATH=$PWD/bin:$PATH` in the directory of the sample.

**The evaluation** does not use these samples. It runs each script in **two other series of runs**, with
other values, in directories written for the evaluation and removed afterwards; they hold the cases each
question names. A script gets its points when both series are right, half of them when one is. Blanks at
the end of a line and empty lines are not compared; a run that lasts more than {step} seconds is stopped.

The values of your session: a usage error ends with the exit status **{usage}** (`label`, `run-quiet`);
`check-level` warns from **{warn}** % and is critical from **{crit}** %; `count-lines` reads the files
whose name ends with `{ext}`; the defaults of `settings` are the host `{host}` and the port `{port}`.
""").format(tools=d.ips.tools.ip, monitor=d.ips.monitor.ip, files=d.ips.files.ip, build=d.ips.build.ip,
            step=STEP_TIMEOUT, usage=d.usage_status, warn=d.warn, crit=d.crit, ext=d.ext, host=d.app_host,
            port=d.app_port)
            + instructor(tr("""
**For the instructor.** Each question ends with its reference script, written for the values of this
project. The states `solve_part1` to `solve_part4` and `solve_bonus` write the scripts of one part (mode
755), `final` all of them. Each evaluation runs one test per machine: it makes a directory
`/tmp/sre-check.XXXXXX` with one sub-directory per series (the files, the links and the stand-in commands
of the runs, drawn from the data of the project), runs each series with `bash -c`, each run under
`timeout {step}`, compares the text (each run, its output and its exit status) with the Python reference
of the lab, and removes the directory. The second series of `status-line` runs on a terminal (`script`).
""").format(step=STEP_TIMEOUT)),
        )

        # =====================================================================
        # Part 1: arguments and variables (tools)
        # =====================================================================
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 - Arguments and variables"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Arguments and variables (on tools)"),
            hash="0961ce4df86cb7f2",
            description=tr("""
Sections @@ref:run@@ to @@ref:status@@ of the Informations tab. On `tools`, write the four scripts below
in `/usr/local/bin`, make them executable, then check them with `bash-check`.
""")
            + hint(tr("""
**Hint 1.** How a file becomes a command is in section @@ref:run@@, the quoting rules in section
@@ref:variables@@, `$#`, `"$@"`, `shift` and the usage message in section @@ref:arguments@@, the exit
status in section @@ref:status@@. The texts to obtain are in `/root/expected`.
"""))
            + hint(tr("""
**Hint 2.**

- `bash-check NAME` answers `missing` as long as the file `/usr/local/bin/NAME` does not exist, and
  shows `Permission denied` when it is not executable.
- Put every variable between double quotes, and use `"$@"` for the arguments, never `$*`: the runs give
  arguments with blanks, an empty one and a `*`.
- `bash -x /usr/local/bin/NAME ARGUMENTS` shows each command as the shell runs it.
- A difference on a line `exit status`: look at the last command the script runs, or at its `exit`.
"""), level=2)
            + hint(tr("""
**Hint 3.** See what a script receives, in a terminal of `tools` (`set --` gives the shell itself a list
of arguments):

```
cd /root/samples/show-args
set -- 'two words' '' '*'
echo "$#"
for a in "$@"; do echo "[$a]"; done
for a in $@; do echo "[$a]"; done
```

The first loop prints the three arguments. The second one cuts the first argument in two, loses the
empty one and replaces the star by the names of the files of the directory. Then, after each script,
`bash-check NAME`.
"""), level=3)
            + instructor(tr("""
**For the instructor.** The hidden runs of `tools`: `show-args` with no argument, one, three (blanks
inside, an empty one, a `*` in a directory that holds files), then `-n`, `-e`, a backslash, an
apostrophe and two blanks in a row; `mkname` with a blank, a dash and an underscore in the name, 9 and
99 as numbers; `label` with a file whose name holds a blank, an empty file, a label with a blank, and
the usage error with no argument and with the label alone (error output and status {usage});
`run-quiet` with the stand-in `probe` (its arguments noted in `probe.log`: blanks, an empty one, a `*`,
`-n`), `true`, `false`, a command that does not exist (127), two statuses drawn from 5 to 99, and no
argument.
""").format(usage=d.usage_status)),
        )
        self.question_dummy(
            section=self.section(1),
            title=tr("show-args: what a script receives"),
            hash="fc534b4ef026bf26",
            description=tr("""
Command: `show-args [ARGUMENT...]`.

Print the number of arguments on a first line, then one line per argument: its number, a colon, a
blank, and the argument between square brackets. For instance `show-args 'two words' x` prints:

```
2
1: [two words]
2: [x]
```

With no argument the script prints `0` alone. The arguments of the evaluation hold blanks (two in a row
too), an empty argument, a `*` (in a directory that holds files), `-n` and a backslash: each one must
come out as it was given.
""")
            + hint(tr("""
**Hint 1.** `$#` and `"$@"` are in section @@ref:arguments@@, the `for` loop in section @@ref:loops@@,
the computation `$((...))` in section @@ref:variables@@.
"""))
            + hint(tr("""
**Hint 2.**

- Loop over `"$@"`, with its quotes: without them the argument `two words` gives two turns and the `*`
  becomes file names.
- Count the turns in a variable that starts at 0 and gets 1 more at each turn.
- Print each line with one `echo` and its text between double quotes; the text starts with the number,
  so `echo` takes none of the arguments for an option.
"""), level=2)
            + program_hint("show-args")
            + instructor(tr("""
**Solution.** `"$@"` gives each argument as one word, whatever it holds; a script that loops over `$*`
or over `$@` without quotes fails both series:

```
{program}```
""").format(program=sol("show-args"))),
        )
        element("show-args", part1, tr("show-args: the number of arguments, then each of them as it was given"))

        self.question_dummy(
            section=self.section(1),
            title=tr("mkname: names built from variables"),
            hash="8a081c9abe3d7040",
            description=tr("""
Command: `mkname BASE N`, `N` a whole number.

Print two lines: the name `BASE_N.log`, then the name of the next file, `BASE_M.log` where `M` is
`N` + 1. For instance `mkname app 3` prints:

```
app_3.log
app_4.log
```

`BASE` may hold a blank, a dash or an underscore; the evaluation gives 9 and 99 among its numbers.
""")
            + hint(tr("""
**Hint 1.** The braces around the name of a variable and the computation `$((...))` are in section
@@ref:variables@@.
"""))
            + hint(tr("""
**Hint 2.**

- The script prints `3.log` instead of `app_3.log`: the shell read the name of the variable as far as
  it could, the `_` included, and that longer variable is empty. Put the name between braces.
- The next number is a computation, not a text: after 9 comes 10, after 99 comes 100.
"""), level=2)
            + program_hint("mkname")
            + instructor(tr("""
**Solution.** `$base_$n` is the variable `base_`, which is empty, followed by `$n`: the braces end the
name of the variable.

```
{program}```
""").format(program=sol("mkname"))),
        )
        element("mkname", part1, tr("mkname: the two names, the braces around the variable and the next number"))

        self.question_dummy(
            section=self.section(1),
            title=tr("label: a usage message and shift"),
            hash="fe6d4d81441df096",
            description=tr("""
Command: `label LABEL FILE...`.

For each file print the line `LABEL: FILE (N lines)`, `N` being the number of lines of the file. For
instance `label web access.log 'old log.txt'` prints:

```
web: access.log (12 lines)
web: old log.txt (3 lines)
```

With fewer than two arguments the script prints nothing on its standard output, writes the line
`usage: label LABEL FILE...` on its **error output** and ends with the exit status **{usage}**.
Otherwise its exit status is 0. The label and the file names of the evaluation hold blanks; one file is
empty (`0 lines`).
""").format(usage=d.usage_status)
            + hint(tr("""
**Hint 1.** The usage message, `shift` and the loop over the arguments are in section
@@ref:arguments@@; the number of lines of a file, alone, in section @@ref:loops@@.
"""))
            + hint(tr("""
**Hint 2.**

- Test `$#` first; the message goes to the error output with `>&2`, and `exit` gives the status.
- Keep the label in a variable, then `shift`: `"$@"` now holds the files only.
- `wc -l FILE` prints the name of the file after the number; `wc -l < FILE` prints the number alone.
  Put it inside the line with `$(...)`.
- In the check, the lines of the error output are shown after `stderr: `.
"""), level=2)
            + program_hint("label")
            + instructor(tr("""
**Solution.** The test of `$#`, the message on the error output and the status {usage}; then `shift`
leaves the files in `"$@"`:

```
{program}```
""").format(usage=d.usage_status, program=sol("label"))),
        )
        element("label", part1, tr("label: one line per file after the label, the usage error on the error output "
                                   "with its exit status"))

        self.question_dummy(
            section=self.section(1),
            title=tr("run-quiet: run the command given as arguments"),
            hash="51bc76041843e835",
            description=tr("""
Command: `run-quiet COMMAND [ARGUMENT...]`.

Run the command with its arguments **without showing anything it writes** (neither its standard output
nor its error output), then print one line: `ok: COMMAND` when it succeeded, `failed (STATUS): COMMAND`
otherwise, `STATUS` being its exit status and `COMMAND` the first argument alone. The script ends
**with the exit status of the command**. For instance:

| command line | prints | exit status |
|--------------|--------|-------------|
| `run-quiet ls /etc` | `ok: ls` | 0 |
| `run-quiet ls /nowhere` | `failed (2): ls` | 2 |

With no argument: nothing on the standard output, the line `usage: run-quiet COMMAND [ARG...]` on the
error output, and the exit status **{usage}**.

The evaluation runs commands whose arguments hold blanks, an empty argument and a `*`, and checks that
they received them unchanged; one command does not exist (its status is 127).
""").format(usage=d.usage_status)
            + hint(tr("""
**Hint 1.** Running the arguments as a command is in section @@ref:arguments@@, `$?` in section
@@ref:status@@. The two outputs of a command are hidden with `> /dev/null 2>&1` after it.
"""))
            + hint(tr("""
**Hint 2.**

- `"$@"` on a line runs `$1` as a command, with the other arguments, each one unchanged.
- Keep `$?` in a variable on the very next line: the `if` and the `echo` that follow replace it.
- End with `exit` and that variable.
- The check uses a stand-in command, `probe`, which notes the arguments it receives in the file
  `probe.log`: the run `cat probe.log` shows them, one per line between brackets.
"""), level=2)
            + program_hint("run-quiet")
            + instructor(tr("""
**Solution.** `"$@"` is the command line; its status is kept before anything else runs, and given back
with `exit`:

```
{program}```
""").format(program=sol("run-quiet"))),
        )
        element("run-quiet", part1, tr("run-quiet: the command run with its arguments unchanged and without its "
                                       "output, its exit status told and given back"))

        # =====================================================================
        # Part 2: tests and exit statuses (monitor)
        # =====================================================================
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 - Tests and exit statuses"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Tests and exit statuses (on monitor)"),
            hash="bb279969ca5e4017",
            description=tr("""
Sections @@ref:status@@, @@ref:tests@@ and @@ref:case@@ of the Informations tab. On `monitor`, write the
four scripts below in `/usr/local/bin`, make them executable, then check them with `bash-check`.
""")
            + hint(tr("""
**Hint 1.** The exit status and the convention of the monitoring checks are in section @@ref:status@@,
the tests on files, texts and numbers in section @@ref:tests@@, the patterns of `case` in section
@@ref:case@@. The texts to obtain are in `/root/expected`.
"""))
            + hint(tr("""
**Hint 2.**

- A blank on each side of `[` and of `]`.
- The order of the tests counts: in a chain `if ... elif ...`, as in a `case`, the first branch that is
  true is the only one that runs.
- Numbers are compared with `-ge`, `-lt`...; `<` and `>` compare texts.
- The line `exit status N` of each run is part of the check: these scripts answer with their status as
  much as with their text.
"""), level=2)
            + hint(tr("""
**Hint 3.** Try the tests in a terminal of `monitor`:

```
cd /root/samples/filetype
ls -l
for p in *; do
    [ -e "$p" ] && echo "$p exists"
    [ -L "$p" ] && echo "$p is a link"
done
[[ 9 > 10 ]] && echo "as texts, 9 comes after 10"
[ 9 -gt 10 ] || echo "as numbers, 9 is not greater than 10"
```

One link of the directory does not exist for `-e`: its target is missing. Then, after each script,
`bash-check NAME`.
"""), level=3)
            + instructor(tr("""
**For the instructor.** The hidden runs of part 2: `filetype` on a file, a directory whose name holds a
blank, an empty file, three links (to a file, to nothing, to a directory), a named pipe, and a missing
path given first, then in the middle (the status is 1, not that of the last path); `check-level` with
{below}, {warn}, {crit}, a value of one digit, 0, {below_crit}, 100, a word, no argument, two arguments,
`-5`, digits followed by a letter and an empty argument; `check-pid` with a process that runs, no file,
the PID of a process that has ended, an empty file; `kind` with one name of each kind, a blank in a
name, a hidden file with a known ending, endings in the middle of a name and `png` alone.
""").format(below=d.warn - 1, warn=d.warn, crit=d.crit, below_crit=d.crit - 1)),
        )
        self.question_dummy(
            section=self.section(1),
            title=tr("filetype: what is at this path?"),
            hash="5d5364fd5bdb23a3",
            description=tr("""
Command: `filetype PATH...`.

For each path print the line `PATH: KIND`, where `KIND` is the **first** line of this table that
applies:

| kind | the path is |
|------|-------------|
| `link` | a symbolic link, whatever it points to (a file, a directory, nothing any more) |
| `directory` | a directory |
| `empty file` | a regular file of size 0 |
| `file` | another regular file |
| `other` | anything else that exists (a named pipe, a device) |
| `missing` | nothing |

The exit status is **1 when at least one path is missing**, 0 otherwise. The paths of the evaluation
hold blanks; there are links to a file, to a directory and to nothing, a named pipe, and a missing path
that is not the last argument.
""")
            + hint(tr("""
**Hint 1.** `-L`, `-d`, `-f`, `-s` and `-e` are in section @@ref:tests@@, the chain `if ... elif ...
else` in section @@ref:status@@.
"""))
            + hint(tr("""
**Hint 2.**

- `-d` and `-f` follow the links: test `-L` first.
- A link whose target is missing does not exist for `-e`: tested after `-e`, it would be told
  `missing`.
- `-s` is true for a file that is not empty.
- For the status, set a variable to 0 before the loop and to 1 when a path is missing, then `exit`
  with it after the loop. The status of the last command of the loop is not what is asked.
"""), level=2)
            + program_hint("filetype")
            + instructor(tr("""
**Solution.** The tests in the order of the table (`-L` before the tests that follow links), and a
variable that remembers a missing path until the end:

```
{program}```
""").format(program=sol("filetype"))),
        )
        element("filetype", part2, tr("filetype: the kind of each path (links first), and the status 1 when a path "
                                      "is missing"))

        self.question_dummy(
            section=self.section(1),
            title=tr("check-level: a monitoring check"),
            hash="2100ffb830038d10",
            description=tr("""
Command: `check-level PERCENT`, `PERCENT` being a whole number written with digits only (how full a
disk is, for instance).

Answer as the plugins of the monitoring systems do, with one line on the standard output and the exit
status:

| argument | line | exit status |
|----------|------|-------------|
| a number below {warn} | `OK - N%` | 0 |
| a number from {warn}, below {crit} | `WARNING - N% (limit {warn}%)` | 1 |
| a number from {crit} | `CRITICAL - N% (limit {crit}%)` | 2 |
| anything else: no argument, several, an argument that is not made of digits only | `UNKNOWN - usage: check-level PERCENT` | 3 |

For instance `check-level {example}` prints `WARNING - {example}% (limit {warn}%)` and ends with the
status 1. The evaluation gives the two limits, the values just below them, a value of one digit, `0`,
`100`, a word, `-5`, digits followed by a letter, an empty argument and two arguments.
""").format(warn=d.warn, crit=d.crit, example=d.warn + 2)
            + hint(tr("""
**Hint 1.** The comparison of numbers is in section @@ref:tests@@, the pattern that recognises what is
not a number in section @@ref:case@@, the convention of the four statuses in section @@ref:status@@.
"""))
            + hint(tr("""
**Hint 2.**

- Compare with `-ge`. With `>` between `[[ ]]`, the value 9 is "greater" than {warn}: texts are
  compared, character by character.
- Test the highest limit first.
- Check the argument before you compare it: `[ abc -ge {warn} ]` is an error of `[` itself, not the
  answer `UNKNOWN`. An empty argument is not a number either.
- `$#` must be 1 exactly.
""").format(warn=d.warn), level=2)
            + program_hint("check-level")
            + instructor(tr("""
**Solution.** The argument is checked first (one argument, digits only), then compared as a number,
the highest limit first:

```
{program}```

`[[ $1 =~ ^[0-9]+$ ]]` checks the argument as well. A script that compares with `>` or `<` in `[[ ]]`
fails the series that holds the value of one digit.
""").format(program=sol("check-level"))),
        )
        element("check-level", part2, tr("check-level: the line and the exit status of each of the four states, "
                                         "numbers compared as numbers"))

        self.question_dummy(
            section=self.section(1),
            title=tr("check-pid: is the service running?"),
            hash="b57e1ec56fb847a3",
            description=tr("""
Command: `check-pid PIDFILE`. A service that starts writes the number of its process (its PID) in a
file, such as `/run/sshd.pid`.

| situation | line | exit status |
|-----------|------|-------------|
| the file holds the PID of a process that exists | `running` | 0 |
| the file does not exist | `stopped` | 1 |
| the file exists, but holds no PID of a process that exists (the process has ended, or the file is empty) | `stale pid file` | 2 |

The evaluation starts a process and writes its PID in a file, then gives a file that does not exist,
the PID of a process that has just ended, and an empty file.
""")
            + hint(tr("""
**Hint 1.** `-f` and `kill -0` are in section @@ref:tests@@; `$(cat FILE)` puts the content of a file
in a variable (section @@ref:variables@@).
"""))
            + hint(tr("""
**Hint 2.**

- Three answers, three exit statuses: test the file first.
- `kill -0 "$pid"` says whether the process exists; it writes an error when there is none: send its
  error output to `/dev/null`.
- An empty file gives an empty variable: test it with `-n` before you use it. Looking for the directory
  `/proc/PID` is another way to find a process, but with an empty PID it tests `/proc/`, which exists.
"""), level=2)
            + program_hint("check-pid")
            + instructor(tr("""
**Solution.** The file first, then the PID (not empty) and the process (`kill -0`):

```
{program}```
""").format(program=sol("check-pid"))),
        )
        element("check-pid", part2, tr("check-pid: running, stopped or stale pid file, with the exit statuses 0, 1 "
                                       "and 2"))

        self.question_dummy(
            section=self.section(1),
            title=tr("kind: sort files by their name"),
            hash="e0dfd47e8d2df964",
            description=tr("""
Command: `kind NAME...`.

For each name print the line `NAME: KIND`, the kind being given by the **first** line of this table
that applies:

| the name | kind |
|----------|------|
| starts with a dot | `hidden` |
| ends with `.tar.gz`, `.tgz` or `.zip` | `archive` |
| ends with `.jpg`, `.jpeg` or `.png` | `image` |
| ends with `.conf`, `.ini` or `.yml` | `config` |
| anything else | `other` |

The files need not exist: only the names are read. The evaluation gives names with a blank, a hidden
file that ends with `.conf`, names with an ending of the table in their middle (`x.tar.gz.sig`) and a
name that is an ending without its dot (`png`).
""")
            + hint(tr("""
**Hint 1.** `case`, its patterns and the order of its branches are in section @@ref:case@@.
"""))
            + hint(tr("""
**Hint 2.**

- One `case` inside a loop over `"$@"`, with one branch per line of the table, in the same order: the
  first branch that matches is the only one that runs.
- `*.tgz` reads "anything, then `.tgz`"; `.*` reads "a dot, then anything".
- The endings of one line share a branch, separated by `|`.
- The last branch is `*)`.
"""), level=2)
            + program_hint("kind")
            + instructor(tr("""
**Solution.** One branch per line of the table, the hidden files first:

```
{program}```
""").format(program=sol("kind"))),
        )
        element("kind", part2, tr("kind: the kind of each name, by the first pattern that matches"))

        # =====================================================================
        # Part 3: loops over files and lines (files)
        # =====================================================================
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 - Loops over files and lines"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Loops over files and lines (on files)"),
            hash="913fce2c6bc8ec8e",
            description=tr("""
Sections @@ref:loops@@ and @@ref:read@@ of the Informations tab. On `files`, write the four scripts
below in `/usr/local/bin`, make them executable, then check them with `bash-check`.
""")
            + hint(tr("""
**Hint 1.** The loops over files and the patterns that match nothing are in section @@ref:loops@@; the
loop that reads a file line by line, its fields, its last line and its traps in section @@ref:read@@.
The texts to obtain are in `/root/expected`.
"""))
            + hint(tr("""
**Hint 2.**

- Loop over a pattern, never over what `ls` prints.
- Read a file with `while read -r`, the file being given after `done`.
- A counter that is back to 0 after the loop: the loop was after a pipe.
- The stand-in commands `flaky` and `remote` of the checks are in the directory `bin` of their
  samples: read them.
"""), level=2)
            + hint(tr("""
**Hint 3.** Compare three loops in a terminal of `files`:

```
cd /root/samples/count-lines
ls -l logs
for f in $(ls logs); do echo "[$f]"; done
for f in logs/*; do echo "[$f]"; done
for f in empty/*; do echo "[$f]"; done
```

The first loop cuts a file name in two. The second one gives each name whole. The third one runs once,
although the directory is empty: with the pattern itself. Then, after each script, `bash-check NAME`.
"""), level=3)
            + instructor(tr("""
**For the instructor.** The hidden runs of `files`: `count-lines` on a directory with a blank in a file
name and a file of another kind, on an empty directory, then on a directory whose own name holds a
blank, with a newline in a file name, an empty file and a sub-directory called like a file; `inventory`
on a file with a comment, an empty line, a note with colons and a note with backslashes, then on a file
with a host commented out, a colon in a note and no newline after the last line; `retry` with the
stand-in `flaky` (a success at the third attempt with its arguments kept, every attempt failing with a
status drawn from 5 to 99, a success at the last attempt), `true` and `false`; `each-host` with the
stand-in `remote`, which reads its standard input (a list with comments and empty lines, several
arguments, one with a blank), and with `echo`.
""")),
        )
        self.question_dummy(
            section=self.section(1),
            title=tr("count-lines: a loop over files"),
            hash="b6925c2db0e11454",
            description=tr("""
Command: `count-lines DIRECTORY`.

For each **regular file** of the directory whose name ends with `{ext}`, in the order the pattern
`*{ext}` gives them, print its number of lines, a blank and its name without the directory; then the
line `total: N`, the sum of these numbers. For instance, in a directory that holds `a{ext}` (3 lines),
`b c{ext}` (10 lines) and `notes.md`:

```
3 a{ext}
10 b c{ext}
total: 13
```

The file names of the evaluation hold blanks, and one holds a newline (its line is then printed on two
lines). A directory whose name ends with `{ext}` is not a file: it is not counted. An empty file counts
0 lines. A directory without any such file gives the line `total: 0` alone. The name of one directory
of the evaluation holds a blank.
""").format(ext=d.ext)
            + hint(tr("""
**Hint 1.** The loop over a pattern, the pattern that matches nothing, `wc -l` and the name without
its directory are in section @@ref:loops@@; the sum in section @@ref:variables@@.
"""))
            + hint(tr("""
**Hint 2.**

- The pattern is `"$dir"/*{ext}`: the variable between quotes, the star outside them.
- `[ -f "$f" ] || continue` skips the directory, and the pattern itself when no file matches.
- `wc -l < "$f"` gives the number alone; add it to the total with `$((...))`.
- Print the name without its directory: `basename "$f"`, or the expansion that removes everything up
  to the last `/` (section @@ref:expansion@@).
""").format(ext=d.ext), level=2)
            + program_hint("count-lines")
            + instructor(tr("""
**Solution.** The pattern with its variable quoted, `-f` to skip what is not a regular file (the
pattern left as it is included), `wc -l` on the standard input:

```
{program}```

A loop over `$(ls ...)` fails both series (blanks in the names); a script without the test `-f` fails
the empty directory and the sub-directory.
""").format(program=sol("count-lines"))),
        )
        element("count-lines", part3, tr("count-lines: the lines of each file of the directory, whatever its name "
                                         "holds, and their total"))

        self.question_dummy(
            section=self.section(1),
            title=tr("inventory: read a file field by field"),
            hash="234aebd35eed274b",
            description=tr("""
Command: `inventory FILE`. Each line of the file describes a host: `NAME:ADDRESS:ROLE:NOTE`. The empty
lines and the lines that start with `#` are not hosts.

For each host print the line `NAME at ADDRESS: ROLE - NOTE`, then, after the last one, the line
`N hosts` (their number). For instance the line `web1:192.0.2.10:frontend:rack 4` gives:

```
web1 at 192.0.2.10: frontend - rack 4
```

The note is the rest of the line: it may hold colons (`since 10:30`) and backslashes (`C:\\temp`),
printed as they are. In one file of the evaluation the last line has **no newline** at its end: it is
a host like the others.
""")
            + hint(tr("""
**Hint 1.** Everything is in section @@ref:read@@: `read -r`, several variables with `IFS`, the last
line, the lines to skip, and the counter that a pipe loses.
"""))
            + hint(tr("""
**Hint 2.**

- `IFS=:` in front of `read` cuts the line at its colons. With four variables, the fourth takes the
  rest of the line, colons included.
- Without `-r` the backslashes of a note disappear.
- The number of hosts is 0 after the loop: the loop is after a pipe (`cat FILE | while ...`). Give it
  the file after `done`.
- One host is missing: the last line of its file has no newline. See the form of the loop with `||`
  in the course.
"""), level=2)
            + program_hint("inventory")
            + instructor(tr("""
**Solution.** `IFS=:` and four variables, `-r`, the test that keeps a last line without newline, and
the file given to the loop so that the counter is still there after it:

```
{program}```
""").format(program=sol("inventory"))),
        )
        element("inventory", part3, tr("inventory: one line per host (colons and backslashes of the note kept, "
                                       "the last line read), and their number"))

        self.question_dummy(
            section=self.section(1),
            title=tr("retry: try again until it works"),
            hash="09854748b3aa1376",
            description=tr("""
Command: `retry MAX COMMAND [ARGUMENT...]`, `MAX` being a whole number, 1 or more.

Run the command with its arguments until it succeeds, `MAX` times at most:

- before each attempt, print the line `attempt N of MAX`;
- as soon as an attempt succeeds, end with the exit status 0;
- when the attempt number `MAX` fails too, print the line `giving up after attempt MAX` and end **with
  the exit status of that last attempt**.

What the command writes is not hidden: its lines come after the line of each attempt. For instance,
with a command that fails once and then works, `retry 3 COMMAND` prints `attempt 1 of 3`, then
`attempt 2 of 3`, and ends with the status 0.

A real `retry` would wait between two attempts (`sleep`); this one does not. The evaluation uses a
command that fails a given number of times with a given status, and checks the arguments it receives
(one holds a blank).
""")
            + hint(tr("""
**Hint 1.** The `while` loop and `break` are in section @@ref:loops@@, running the arguments as a
command in section @@ref:arguments@@, `$?` in section @@ref:status@@.
"""))
            + hint(tr("""
**Hint 2.**

- Take `MAX` out of the arguments with `shift`: `"$@"` is then the command line.
- Keep `$?` on the line that follows the command.
- There are two ways out of the loop: a success (`exit 0`), or a failure of the last attempt.
- The stand-in `flaky` of the check counts its runs in the file `flaky.count`; each run of the check
  removes that file first.
"""), level=2)
            + program_hint("retry")
            + instructor(tr("""
**Solution.** A counter, the command run as `"$@"`, its status kept, and the two ways out:

```
{program}```
""").format(program=sol("retry"))),
        )
        element("retry", part3, tr("retry: the attempts counted, the command run again until it succeeds, the "
                                   "status of the last attempt given back"))

        self.question_dummy(
            section=self.section(1),
            title=tr("each-host: a loop that survives its commands"),
            hash="fadc7e8cb689fc5d",
            description=tr("""
Command: `each-host FILE COMMAND [ARGUMENT...]`. The file holds one host name per line; the empty lines
and the lines that start with `#` are skipped.

For each host run the command with its arguments **followed by the name of the host**:
`each-host hosts.list ping -c 1` runs `ping -c 1 HOST` for each host of the file, in the order of the
file. The script prints nothing itself.

The command of the evaluation, as `ssh` does, **reads its standard input** to the end. Every host of
the list must be served all the same. One argument holds a blank.
""")
            + hint(tr("""
**Hint 1.** The loop over the lines of a file, the lines to skip and the commands that read the
standard input of the loop are in section @@ref:read@@.
"""))
            + hint(tr("""
**Hint 2.**

- Only the first host is served: the command read the rest of the list, which is the standard input of
  the whole loop. Give the command another input: `< /dev/null`.
- Take the file out of the arguments with `shift`; the command line is `"$@"`, and the host one more
  argument after it.
- The stand-in `remote` of the check, in the directory `bin` of the sample, reads its input and then
  prints its arguments.
"""), level=2)
            + program_hint("each-host")
            + instructor(tr("""
**Solution.** The loop reads the list on its standard input; the command gets `/dev/null` as its own:

```
{program}```

Without `< /dev/null` the two runs with `remote` serve one host only; the run with `echo`, which reads
nothing, would pass alone.
""").format(program=sol("each-host"))),
        )
        element("each-host", part3, tr("each-host: the command run for every host of the list, although it reads "
                                       "its standard input"))

        # =====================================================================
        # Part 4: parameter expansion and arrays (build)
        # =====================================================================
        part4 = self.add_grade_part(no_tr("part4"), tr("Part 4 - Parameter expansion and arrays"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Parameter expansion and arrays (on build)"),
            hash="2368381979b77ddd",
            description=tr("""
Sections @@ref:expansion@@ and @@ref:arrays@@ of the Informations tab. On `build`, write the five
scripts below in `/usr/local/bin`, make them executable, then check them with `bash-check`.
""")
            + hint(tr("""
**Hint 1.** The forms that give a default, cut or replace a value are in the two tables of section
@@ref:expansion@@; the arrays, the command line built in an array and the associative arrays in section
@@ref:arrays@@. The texts to obtain are in `/root/expected`.
"""))
            + hint(tr("""
**Hint 2.**

- This part needs no `sed`, `cut`, `tr`, `basename` nor `dirname`: every change of a text is an
  expansion of section @@ref:expansion@@.
- When its pattern matches nothing, an expansion gives the value unchanged: test first.
- A list of arguments is an array, expanded with the quoted `[@]` form of section @@ref:arrays@@.
- The sample of `pack` has a false `tar` in its directory `bin`: it prints its arguments instead of
  writing an archive.
"""), level=2)
            + hint(tr("""
**Hint 3.** Try the expansions in a terminal of `build`:

```
p=/srv/www/site.d/index.html.bak
echo "${p##*/}"
echo "${p%/*}"
echo "${p%.*}"
echo "${p##*.}"
q=Makefile
echo "${q##*.}"
```

The last line prints `Makefile`: there is no dot, nothing is removed. Then, after each script,
`bash-check NAME`.
"""), level=3)
            + instructor(tr("""
**For the instructor.** The hidden runs of `build`: `parts` on a full path, a name with two extensions
and no directory, a name with neither, then blanks, a dot in a directory only and a relative path;
`settings` with the defaults, every variable set (a blank in a value), `APP_NAME` missing then empty,
`APP_HOST` empty and `APP_PORT=0`; `slug` with several arguments, a blank inside an argument, capitals
inside a word, two blanks in a row; `pack` with a false `tar` that prints its arguments: blanks in the
archive and in a file, a file that does not exist, each ending (`.tar`, `.tar.gz`, `.tgz`, `.tar.xz`)
and no file left; `tally` with first appearances that are not in alphabetical order, a word with a
blank and one word alone.
""")),
        )
        self.question_dummy(
            section=self.section(1),
            title=tr("parts: take a path apart"),
            hash="8d7e5aadc7a4e7a9",
            description=tr("""
Command: `parts PATH...`.

For each path print one line `dir=D base=B stem=S ext=E`:

| | value |
|---|-------|
| `B` | the name of the file: what follows the last `/` |
| `D` | what precedes the last `/`, or `.` when the path has no `/` |
| `E` | what follows the last dot **of the name** `B`, or nothing when that name has no dot |
| `S` | the name `B` without that dot and what follows it |

For instance `parts /etc/nginx/nginx.conf backup.tar.gz` prints:

```
dir=/etc/nginx base=nginx.conf stem=nginx ext=conf
dir=. base=backup.tar.gz stem=backup.tar ext=gz
```

Use the expansions of bash, no other command. The paths of the evaluation hold blanks; one name has no
dot (`ext=` is then empty and `stem` is the whole name), and one path has a dot in a directory but none
in the name of the file.
""")
            + hint(tr("""
**Hint 1.** The forms with `#`, `##`, `%` and `%%`, with their values for a path, are in the second
table of section @@ref:expansion@@, and the case where nothing matches just below it.
"""))
            + hint(tr("""
**Hint 2.**

- `#` removes at the beginning, `%` at the end; doubled, they remove the longest match.
- Compute `B` first, then take `S` and `E` from `B`, not from the path: a dot in a directory would be
  taken for the extension.
- A path without `/`, a name without dot: the pattern matches nothing and the value is unchanged. Test
  with a `case` before.
"""), level=2)
            + program_hint("parts")
            + instructor(tr("""
**Solution.** The name first, then the stem and the extension from the name; a `case` for a path
without `/` and for a name without dot:

```
{program}```
""").format(program=sol("parts"))),
        )
        element("parts", part4, tr("parts: the directory, the name, the stem and the extension of each path, with "
                                   "expansions"))

        self.question_dummy(
            section=self.section(1),
            title=tr("settings: defaults and required variables"),
            hash="e16229cf604f19d9",
            description=tr("""
Command: `settings`, without argument. The script reads four variables of its **environment** and
prints their values on four lines, `name=`, `host=`, `port=` and `debug=`:

| line | variable | when the variable is not set, or is empty |
|------|----------|--------------------------------------------|
| `name=` | `APP_NAME` | nothing on the standard output, a message on the error output, exit status 1 |
| `host=` | `APP_HOST` | `{host}` |
| `port=` | `APP_PORT` | `{port}` |
| `debug=` | `APP_DEBUG` | `no` |

For instance `APP_NAME=shop APP_DEBUG=yes settings` prints:

```
name=shop
host={host}
port={port}
debug=yes
```

The values of the evaluation hold blanks; `APP_HOST` is once given empty, `APP_PORT` once given as `0`.
""").format(host=d.app_host, port=d.app_port)
            + hint(tr("""
**Hint 1.** The default of a variable and the variable a script requires are in the first table of
section @@ref:expansion@@; giving a variable to one command in section @@ref:variables@@.
"""))
            + hint(tr("""
**Hint 2.**

- Try it: `APP_NAME=shop settings`, then `APP_NAME=shop APP_HOST= settings`.
- The form with `:-` also replaces an empty value; the form with `-` alone would print `host=` for an
  empty `APP_HOST`.
- The form with `:?` writes its message on the error output and ends the script with the status 1. Use
  it before the first `echo`, as the argument of the command `:`.
"""), level=2)
            + program_hint("settings")
            + instructor(tr("""
**Solution.** `:?` for the variable the script needs, before anything is printed, and `:-` for the
three defaults:

```
{program}```

An explicit test (`if [ -z "$APP_NAME" ]`, a message on the error output, `exit 1`) is as good.
""").format(program=sol("settings"))),
        )
        element("settings", part4, tr("settings: the four values, the defaults for a variable that is missing or "
                                      "empty, the error without APP_NAME"))

        self.question_dummy(
            section=self.section(1),
            title=tr("slug: a name for a file or a URL"),
            hash="c73b23a896164290",
            description=tr("""
Command: `slug WORD...`.

Print one line: the arguments joined with a blank, in small letters, each blank replaced by a dash. For
instance `slug 'Release Notes' 2024 Final` prints `release-notes-2024-final`. Two blanks in a row give
two dashes; the other characters stay as they are. Use the expansions of bash, no other command.
""")
            + hint(tr("""
**Hint 1.** `"$*"` is in section @@ref:arguments@@; the small letters and the replacement in the first
table of section @@ref:expansion@@.
"""))
            + hint(tr("""
**Hint 2.**

- `"$*"` is every argument in one text, a blank between them: put it in a variable.
- Two expansions, one after the other, each one on that variable.
- Replace **every** blank: the form with two slashes.
"""), level=2)
            + program_hint("slug")
            + instructor(tr("""
**Solution.** `"$*"` joins the arguments; one expansion for the small letters, one that replaces every
blank:

```
{program}```
""").format(program=sol("slug"))),
        )
        element("slug", part4, tr("slug: the arguments joined, in small letters, a dash for each blank"))

        self.question_dummy(
            section=self.section(1),
            title=tr("pack: a command line in an array"),
            hash="6a7e441a969d4226",
            description=tr("""
Command: `pack ARCHIVE FILE...`.

Run **one** command, `tar -c -f ARCHIVE [-z or -J] FILE...`, its arguments in this order:

- `-z` is added when the name of the archive ends with `.gz` or `.tgz`, `-J` when it ends with `.xz`,
  nothing otherwise;
- only the files **that exist** are given to `tar`, in the order of the arguments (a message on the
  error output may name the others);
- when no file is left, `tar` is not run and the exit status is 1.

For instance `pack site.tar.gz index.html nothing.css 'my notes.txt'`, where `nothing.css` does not
exist, runs:

```
tar -c -f site.tar.gz -z index.html 'my notes.txt'
```

The names of the evaluation hold blanks. The check puts a false `tar` first on the `PATH`: it writes no
archive and prints the arguments it receives, one per line between brackets.
""")
            + hint(tr("""
**Hint 1.** The command line built in an array is in section @@ref:arrays@@, the test `-e` in section
@@ref:tests@@, the endings of a name in section @@ref:case@@.
"""))
            + hint(tr("""
**Hint 2.**

- Two arrays: the options, which start as `-c`, `-f` and the archive, and the files that exist.
- `+=( ... )` adds an element; quote what you add.
- The number of elements of the second array tells whether a file is left.
- On the line of `tar`, each array is expanded with its quoted `[@]` form: a name with a blank stays
  one argument.
"""), level=2)
            + program_hint("pack")
            + instructor(tr("""
**Solution.** An array for the options, one for the files that exist, both expanded with their quoted
`[@]` form:

```
{program}```
""").format(program=sol("pack"))),
        )
        element("pack", part4, tr("pack: the tar command line built in arrays (the option of the compression, the "
                                  "files that exist), nothing run without a file"))

        self.question_dummy(
            section=self.section(1),
            title=tr("tally: count with an associative array"),
            hash="cf4e5321f3000126",
            description=tr("""
Command: `tally WORD...`.

Print one line per **different** argument, `WORD COUNT` (how many times it was given), in the order in
which the words **first appear**. For instance `tally b a b c b` prints:

```
b 3
a 1
c 1
```

One word of the evaluation holds a blank.
""")
            + hint(tr("""
**Hint 1.** The associative arrays, the order of their keys and the way to count are at the end of
section @@ref:arrays@@.
"""))
            + hint(tr("""
**Hint 2.**

- `declare -A` before the first use of the array of counts.
- Its keys come back in no particular order: note each word in an ordinary array the first time you
  meet it (its count is still empty then).
- A second loop, over that ordinary array, prints each word and its count.
"""), level=2)
            + program_hint("tally")
            + instructor(tr("""
**Solution.** An associative array for the counts, an ordinary one for the order of the first
appearances:

```
{program}```
""").format(program=sol("tally"))),
        )
        element("tally", part4, tr("tally: the count of each word, in the order of the first appearances"))

        # =====================================================================
        # Bonus: output for people and for programs (monitor)
        # =====================================================================
        bonus = self.add_grade_part(no_tr("bonus"), tr("Bonus - Output for people and for programs"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: output for people and for programs (on monitor)"),
            hash="327dba0e8447329b",
            description=tr("""
Section @@ref:output@@ of the Informations tab. On `monitor`, write the two scripts below in
`/usr/local/bin`, make them executable, then check them with `bash-check`.
""")
            + hint(tr("""
**Hint 1.** `printf` and its widths, the test of the terminal and the colour sequences are in section
@@ref:output@@. The texts to obtain are in `/root/expected`.
"""))
            + hint(tr("""
**Hint 2.**

- `bash-check` has two entries for `status-line`: `status-line`, whose runs write into a file, and
  `status-line-terminal`, three runs on a terminal (the three colours).
- By hand: `status-line ok done` in your terminal shows the colour; `status-line ok done | cat -v` must
  show plain text (`cat -v` writes an escape character as `^[`).
- In `table`, every column is a width of `printf`.
"""), level=2)
            + hint(tr("""
**Hint 3.** Try these lines in a terminal of `monitor`:

```
if [ -t 1 ]; then echo "a terminal"; else echo "not a terminal"; fi
if [ -t 1 ]; then echo "a terminal"; else echo "not a terminal"; fi | cat
printf '\\e[34m%s\\e[0m\\n' "in blue"
printf '\\e[34m%s\\e[0m\\n' "in blue" | cat -v
printf '%-10s|%6s|\\n' left right
```

Then, after each script, `bash-check NAME`.
"""), level=3)
            + instructor(tr("""
**For the instructor.** The hidden runs of the bonus: `status-line` three times with its output in a
file (`ok`, `fail`, another state: no escape sequence) and three times on a terminal (`script`: the
three colours), one point each; `table` on two files (a name longer than its column, restarts of one to
three digits; a name of exactly twelve characters and the state `reloading`, longer than its column).
""")),
        )
        self.question_dummy(
            section=self.section(1),
            title=tr("status-line: colours on a terminal only"),
            hash="7ca24cfb5bec9879",
            description=tr("""
Command: `status-line STATE WORD...`.

Print one line, `[STATE] MESSAGE`, the message being the words joined with a blank.

When the **standard output is a terminal**, the state is written in colour: the sequence
`ESC [ COLOUR m` before it and `ESC [ 0 m` after it (`\\e[COLOURm` and `\\e[0m` in a `printf` format, with
no blank), with the colour 32 (green) for the state `ok`, 31 (red) for `fail`, and 33 (yellow) for any
other state. On a terminal, `status-line ok backup done` writes exactly `[\\e[32mok\\e[0m] backup done`.
The brackets and the message are never in colour.

When the output is a file or a pipe, no sequence at all is written: `[ok] backup done`.

The evaluation runs the script three times with its output in a file and three times on a terminal.
""")
            + hint(tr("""
**Hint 1.** The test of the terminal, the colour sequences and `printf` are in section @@ref:output@@;
`case` chooses the colour (section @@ref:case@@).
"""))
            + hint(tr("""
**Hint 2.**

- Test the output of the script (`-t 1`), not its input.
- Write the line with `printf`, the state and the message as `%s`: `echo` would need an option to
  write the sequences.
- The message is `"$*"` once a `shift` has removed the state.
- `status-line ok done | cat -v` must show no `^[`.
"""), level=2)
            + program_hint("status-line")
            + instructor(tr("""
**Solution.** `[ -t 1 ]` chooses between the two formats, a `case` the colour:

```
{program}```
""").format(program=sol("status-line"))),
        )
        element("status-line", bonus, tr("status-line: the state in colour on a terminal, plain text in a file"))

        self.question_dummy(
            section=self.section(1),
            title=tr("table: columns with printf"),
            hash="2f957c89614cc212",
            description=tr("""
Command: `table FILE`. Each line of the file is `NAME STATE RESTARTS`, three words separated by blanks.

Print a header, then one line per line of the file, in three columns separated by one blank: the first
column is **12** characters wide and the second **8**, both aligned on the left; the third is **8**
wide, aligned on the **right**. The header holds the words `SERVICE`, `STATE` and `RESTARTS`. For
instance:

```
SERVICE      STATE    RESTARTS
nginx        active          0
postgresql   failed         12
```

A value longer than its column is not cut: it pushes the rest of its line. The evaluation gives a name
longer than 12 characters, a name of exactly 12, and a state of 9.
""")
            + hint(tr("""
**Hint 1.** The widths of `printf` are in section @@ref:output@@; a line read into three variables in
section @@ref:read@@.
"""))
            + hint(tr("""
**Hint 2.**

- One format, used for the header and for each line.
- `read` with three variables cuts the line at its blanks.
- A `-` after the `%` aligns on the left; without it the text is on the right of its width.
"""), level=2)
            + program_hint("table")
            + instructor(tr("""
**Solution.** The same `printf` format for the header and for each line read:

```
{program}```
""").format(program=sol("table"))),
        )
        element("table", bonus, tr("table: the three columns with their widths, under the header"))


_TRANSLATIONS = {}
