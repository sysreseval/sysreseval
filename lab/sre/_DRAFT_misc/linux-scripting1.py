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
(``/home/admin/samples/<script>``) and compares what they print and their exit statuses with the expected text
written in ``/home/admin/expected``. A check is a series of runs of the script (``lib/program_check.py``,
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

English first (``default_language = "en"``), its French in ``_TRANSLATIONS['fr']``. What a script must print, and
the reference scripts with their comments, are the same in both languages.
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
from sysadmin import LOGIN_SHELL, lock_root_password

default_language = "en"
tr = make_tr(default_language)

title = tr("Shell scripting 1: arguments, tests, loops and expansions",
           fr="Scripts shell 1 : arguments, tests, boucles et développements")
lab_version = "1.0"
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
eval_interval_without_exam_mode = 300
eval_before_exit = True

IMAGE = sre_docker_image("base13")
MACHINES = ("tools", "monitor", "files", "build")
BIN = "/usr/local/bin"
SAMPLES = "/home/admin/samples"
EXPECTED_DIR = "/home/admin/expected"
OWNER = "admin:admin"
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
        "tools": {"image": IMAGE, "shell": LOGIN_SHELL, "color": "lightyellow"},
        "monitor": {"image": IMAGE, "shell": LOGIN_SHELL, "color": "lightblue"},
        "files": {"image": IMAGE, "shell": LOGIN_SHELL, "color": "lightgreen"},
        "build": {"image": IMAGE, "shell": LOGIN_SHELL, "color": "lightpink"},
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
            lock_root_password(self, m)
            set_ip_forward(net_scheme=self, machine_name=m, ip_forward=False)
            self.file(m, HOSTS, "127.0.0.1\tlocalhost\n"
                      + "".join(f"{getattr(d.ips, x).ip}\t{x}\n" for x in MACHINES))
            self.file(m, CHECK, check_script(check_entries(d, m), command_name="bash-check",
                                             expected_dir=EXPECTED_DIR), permissions=0o755)
            for path, text in expected_files(d, m).items():
                self.file(m, path, text)
        for script in SCRIPTS:
            self.cmd(script.machine, sample_setup_cmd(d, script))
        for m in MACHINES:
            self.cmd(m, f"chown -R {OWNER} {SAMPLES} {EXPECTED_DIR}")

    def _solve_scripts(self, part: str):
        for script in SCRIPTS:
            if script.part == part:
                self.file(script.machine, script.path, solution(script.name, self.data), permissions=0o755)

    @sre_state(user_allowed=False,
               description=tr("Part 1: solution (the four scripts of tools).",
                              fr="Partie 1 : solution (les quatre scripts de la machine tools)."))
    def solve_part1(self):
        self._solve_scripts("part1")

    @sre_state(user_allowed=False,
               description=tr("Part 2: solution (the four scripts of part 2 on monitor).",
                              fr="Partie 2 : solution (les quatre scripts de la partie 2 sur la machine monitor)."))
    def solve_part2(self):
        self._solve_scripts("part2")

    @sre_state(user_allowed=False,
               description=tr("Part 3: solution (the four scripts of files).",
                              fr="Partie 3 : solution (les quatre scripts de la machine files)."))
    def solve_part3(self):
        self._solve_scripts("part3")

    @sre_state(user_allowed=False,
               description=tr("Part 4: solution (the five scripts of build).",
                              fr="Partie 4 : solution (les cinq scripts de la machine build)."))
    def solve_part4(self):
        self._solve_scripts("part4")

    @sre_state(user_allowed=False,
               description=tr("Bonus: solution (the two scripts of the bonus on monitor).",
                              fr="Bonus : solution (les deux scripts du bonus sur la machine monitor)."))
    def solve_bonus(self):
        self._solve_scripts("bonus")

    @sre_state(user_allowed=False,
               description=tr("Reference solution: every script of every part and of the bonus.",
                              fr="Solution de référence : tous les scripts de toutes les parties et du bonus."))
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
**Hint 3.** On `{machine}`, in a root shell (`sudo -i`), in `{path}`:

```
{program}```

then `chmod +x {path}` and `bash-check {name}`.
""").format(machine=script.machine, path=script.path, program=sol(name), name=name), level=3)

        self.question_dummy(
            title=tr("Organisation of the lab"),
            hash="b93eb86f71835102",
            description=tr("""
Read the **Informations** tab first: it is the course of this lab. Open a terminal on each machine.

**Logging in.** A terminal asks for a login: type `admin`, then the password `admin` (nothing is shown while
you type it). You work as the ordinary user `admin`, and `sudo` gives you the rights of root when a command
needs them (the usual sign: `Permission denied`). It asks for the password of `admin`:

- `sudo command` runs one command as root;
- `sudo -i` opens a **root shell**: the prompt ends with `#` instead of `$`, and `exit` closes it.

Here, root is needed to write in `/usr/local/bin` only: create and change your scripts there with
`sudo nano /usr/local/bin/label`, or with the editor of your choice in a root shell; run them, and
`bash-check`, as `admin`. Nobody can log in as root here: its password is locked.

In each part you write **bash scripts** in `/usr/local/bin` of the machine of the part. Each script starts
with the line `#!/bin/bash`, is executable (`chmod +x`) and is run **by its name**, as a command of the system.

| machine | address | scripts |
|---------|---------|---------|
| `tools` | {tools} | part 1: `show-args`, `mkname`, `label`, `run-quiet` |
| `monitor` | {monitor} | part 2: `filetype`, `check-level`, `check-pid`, `kind`; bonus: `status-line`, `table` |
| `files` | {files} | part 3: `count-lines`, `inventory`, `retry`, `each-host` |
| `build` | {build} | part 4: `parts`, `settings`, `slug`, `pack`, `tally` |

The parts are independent: do them in any order.

**Checking a script.** Each question gives the command line of a script, what it prints and its exit
status. On each machine, `bash-check` runs your scripts several times, with the arguments and the files
of the directory `/home/admin/samples/NAME`, and compares what they print and their exit statuses with the
expected text (`/home/admin/expected/NAME.out`); `bash-check label` checks one script. The text of a check
shows each run after a line `== COMMAND`, followed by what the run printed and by a line
`exit status N`. Where the error output is checked too (`label`, `run-quiet`), its lines follow
`stderr: `. To try a run yourself, `cd /home/admin/samples/NAME` and type the command. `bash-check` works in a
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
status in section @@ref:status@@. The texts to obtain are in `/home/admin/expected`.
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
cd /home/admin/samples/show-args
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
@@ref:case@@. The texts to obtain are in `/home/admin/expected`.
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
cd /home/admin/samples/filetype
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
The texts to obtain are in `/home/admin/expected`.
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
cd /home/admin/samples/count-lines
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
@@ref:arrays@@. The texts to obtain are in `/home/admin/expected`.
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
@@ref:output@@. The texts to obtain are in `/home/admin/expected`.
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


_TRANSLATIONS = {'fr': {
    "Shell scripting 1: arguments, tests, loops and expansions": "Scripts shell 1 : arguments, tests, boucles et développements",
    "**Contents**\n": """**Sommaire**
""",
    "Running a script": "Lancer un script",
    """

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
""": """

Un **script shell** est un fichier texte de commandes. Trois choses en font une commande comme les autres :

- sa première ligne, le **shebang**, nomme le programme qui lit le fichier : `#!/bin/bash` ;
- le fichier est **exécutable** : `chmod +x FICHIER` ;
- il se trouve dans un répertoire du `PATH`, comme `/usr/local/bin`. Ailleurs, on le lance avec un chemin :
  `./hello`.

```
#!/bin/bash
# hello : saluer l'utilisateur
echo "Hello, $USER"
```

Écrivez ce texte dans `/usr/local/bin/hello` (avec `nano` ou `vim`), puis `chmod +x /usr/local/bin/hello`
et tapez `hello`.

- Une ligne qui commence par `#` est un commentaire. Commencez chaque script par un commentaire qui dit comment on
  l'appelle.
- Un script sans le droit d'exécution répond `Permission denied` (code de retour 126) ; un nom qui ne se trouve dans
  aucun répertoire du `PATH` répond `command not found` (127).
- `bash FICHIER` lance un fichier qui n'a ni shebang ni droit d'exécution ; `bash -n FICHIER` ne fait que le lire et
  signale les erreurs de syntaxe ; `bash -x FICHIER` affiche chaque commande avant de l'exécuter (section
  @@ref:method@@).
- Sous Debian, `/bin/sh` est `dash`, un shell plus petit : il n'a ni `[[ ]]`, ni tableaux, ni `${v,,}`. Les scripts
  de ce TP sont des scripts **bash** : `#!/bin/bash`.
""",
    "Variables and quoting": "Variables et guillemets",
    """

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
""": """

```
name="backup"
count=3
echo "$name has $count files"
```

- Pas de blanc autour de `=` : `name = backup` lance une commande appelée `name`.
- `$name` et `${name}` sont la même valeur. Les accolades sont nécessaires quand une lettre, un chiffre ou `_`
  suit : `"${name}_old"`. Sans elles, `$name_old` est une autre variable, `name_old`, qui est vide.
- Entre **guillemets doubles**, les variables sont remplacées et les blancs conservés ; entre **apostrophes**,
  rien n'est remplacé : `'$name'` donne les cinq caractères `$name`.
- `today=$(date +%F)` met ce qu'affiche une commande dans une variable (**substitution de commande**), sans les
  sauts de ligne de la fin.
- `$((count + 1))` calcule (**développement arithmétique**), sur des nombres entiers seulement : `$((7 / 2))` vaut 3.
  À l'intérieur, les variables n'ont pas besoin de `$`.
- `NOM=valeur commande` donne une variable à une seule commande, par son environnement ; `export NOM` donne une
  variable du shell à toutes les commandes lancées ensuite. Un script les lit sous la forme `$NOM`.

**Mettez toujours vos variables entre guillemets.** Une variable utilisée sans guillemets est d'abord **coupée à
ses blancs**, puis chaque morceau qui contient `*` ou `?` est remplacé par les **noms de fichiers** auxquels il
correspond :

```
f="my report.txt"
ls $f          # deux arguments : my et report.txt
ls "$f"        # un argument : my report.txt
v="*"
echo $v        # les noms des fichiers du répertoire
echo "$v"      # une étoile
```

Il en va de même pour `$(...)` : écrivez `"$(...)"`.
""",
    "Arguments": "Arguments",
    """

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
""": """

| dans un script | valeur |
|-------------|-------|
| `$0` | le nom sous lequel le script a été appelé |
| `$1`, `$2`... `${10}` | ses arguments |
| `$#` | le nombre d'arguments |
| `"$@"` | tous les arguments, **chacun formant un mot à lui seul** |
| `"$*"` | tous les arguments en **un seul** mot, avec un blanc entre eux |
| `shift` | supprime `$1` : `$2` devient `$1`, `$#` diminue de un (`shift 2` : deux d'entre eux) |

```
#!/bin/bash
# greet GREETING NAME... : saluer chaque nom
greeting=$1
shift
for name in "$@"; do
    echo "$greeting, $name!"
done
```

- `"$@"` est la seule forme qui rend les arguments tels qu'ils sont arrivés, même quand l'un d'eux contient des
  blancs, est vide ou est un `*`. Sans les guillemets, `$@` et `$*` sont de nouveau coupés aux blancs.
- Un script transmet ses arguments à une autre commande avec `"$@"`. Quand les arguments sont eux-mêmes une
  ligne de commande, `"$@"` seul la lance : `$1` est la commande, le reste ses arguments.
- Un script mal appelé le dit sur la **sortie d'erreur** et se termine avec un code de retour différent de 0
  (le message d'usage) :

```
if [ "$#" -lt 2 ]; then
    echo "usage: greet GREETING NAME..." >&2
    exit 1
fi
```
""",
    "The exit status": "Le code de retour",
    """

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
""": """

Chaque commande se termine avec un **code de retour**, un nombre de 0 à 255 : **0 signifie le succès**, toute autre
valeur un échec. `$?` est le code de la dernière commande ; gardez-le tout de suite (`status=$?`), la commande
suivante le remplace.

| code | sens habituel |
|--------|---------------|
| 0 | succès |
| 1 | échec (le code de `false`) |
| 2 | mauvais usage de la commande (une convention ; c'est aussi ce que répond `[` à une expression qu'il ne sait pas lire) |
| 126 | la commande a été trouvée mais ne peut pas être exécutée (pas de droit d'exécution) |
| 127 | commande introuvable |
| 128 + N | terminée par le signal N (143 : terminée par `kill`, signal 15) |

- `exit N` termine le script avec le code N ; un script sans `exit` se termine avec le code de sa dernière
  commande. Seuls les huit derniers bits comptent : `exit 256` donne un code 0.
- `cmd1 && cmd2` ne lance `cmd2` que si `cmd1` a réussi, `cmd1 || cmd2` que si elle a échoué :
  `cd "$dir" || exit 1`.
- `if` teste le code de **n'importe quelle commande** : `if grep -q '^www-data:' /etc/passwd; then ... fi` ;
  `if ! COMMANDE` l'inverse. Autres branches : `elif COMMANDE; then`, `else`.
- Les systèmes de supervision (Nagios, Icinga et leurs greffons) lisent l'état d'une sonde dans son code de retour :
  **0 OK, 1 WARNING, 2 CRITICAL, 3 UNKNOWN**, avec une ligne de texte sur la sortie standard.
""",
    "Tests": "Tests",
    """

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
""": """

`[` est une commande (appelée aussi `test`) : il lui faut un blanc autour de chacun de ses mots, dont le dernier est
`]`, et son code de retour est 0 quand l'expression est vraie.

| test | vrai quand |
|------|-----------|
| `[ -e P ]` | le chemin `P` existe (un lien dont la cible manque : faux) |
| `[ -f P ]` | c'est un fichier ordinaire, ou un lien vers un fichier ordinaire |
| `[ -d P ]` | c'est un répertoire, ou un lien vers un répertoire |
| `[ -L P ]` | c'est un lien symbolique, quelle que soit sa cible |
| `[ -s P ]` | il existe et n'est pas vide |
| `[ -r P ]`, `[ -w P ]`, `[ -x P ]` | vous pouvez le lire, y écrire, l'exécuter |
| `[ -z "$s" ]`, `[ -n "$s" ]` | la chaîne est vide, n'est pas vide |
| `[ "$a" = "$b" ]`, `[ "$a" != "$b" ]` | les chaînes sont égales, diffèrent |
| `[ "$a" -eq "$b" ]`, `-ne`, `-lt`, `-le`, `-gt`, `-ge` | les **nombres** sont égaux, diffèrent, `a` est inférieur, inférieur ou égal, supérieur, supérieur ou égal |
| `[ ! EXPRESSION ]` | l'expression est fausse |
| `[ A ] && [ B ]`, `[ A ] || [ B ]` | les deux sont vraies, l'une des deux est vraie |

- Mettez les variables entre guillemets : quand `x` est vide, `[ $x = yes ]` devient `[ = yes ]`, une erreur
  (`unary operator expected`, code 2) ; quand elle contient un blanc, `too many arguments`.
- **Les nombres se comparent avec `-lt`, `-ge`...** Dans `[[ ]]`, `<` et `>` comparent des **textes** :
  `[[ 9 > 10 ]]` est vrai, puisque le caractère `9` vient après `1`. Dans `[ ]`, c'est pire : `[ 9 > 10 ]` est une
  redirection, qui crée un fichier appelé `10`.
- `[[ ... ]]` est une syntaxe de bash, pas une commande : les variables n'y sont pas coupées, `&&` et `||`
  s'écrivent à l'intérieur, `==` compare avec un motif (`[[ $f == *.bak ]]`) et `=~` avec une expression régulière
  (`[[ $n =~ ^[0-9]+$ ]]`).
- `(( ... ))` teste un calcul : `(( count > 5 ))`. Un nombre écrit avec un zéro en tête y est lu en
  base 8 : `(( 08 > 5 ))` est une erreur.
- Une chaîne qui n'est pas un nombre fait échouer `[ "$n" -ge 5 ]` avec `integer expression expected` (code
  2) : vérifiez d'abord ce que l'utilisateur a donné (les motifs de la section @@ref:case@@, ou `=~`).
- `kill -0 PID` n'envoie aucun signal : son code de retour dit seulement si le processus `PID` existe.
""",
    "case": "case",
    """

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
""": """

```
case $answer in
    y | yes) echo "go" ;;
    n*) echo "stop" ;;
    '') echo "nothing was typed" ;;
    *) echo "yes or no?" ;;
esac
```

- Les motifs sont ceux des noms de fichiers : `*` n'importe quel texte, `?` un caractère, `[abc]` l'un de ces
  caractères, `[!0-9]` un caractère qui n'est pas un chiffre. Un motif est comparé au mot **entier**.
- `|` sépare des motifs qui partagent une branche. Seule la **première** branche qui correspond est exécutée :
  mettez les cas particuliers en premier et `*)`, qui correspond à tout, en dernier.
- Majuscules et minuscules sont distinguées : `*.TGZ` ne correspond pas à `a.tgz`.
- Le mot qui suit `case` n'est pas coupé à ses blancs : `case $answer in` est sûr sans guillemets.
- Deux motifs à connaître : `'' | *[!0-9]*` correspond à tout texte qui n'est **pas** un nombre écrit avec des
  chiffres seulement (il est vide, ou il contient un caractère qui n'est pas un chiffre) ; `'#'*` correspond à un
  texte qui commence par `#`.
""",
    "Loops": "Boucles",
    """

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
""": """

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

- `for f in MOTIF` donne les fichiers triés, **chaque nom formant un seul mot**, quoi qu'il contienne
  (des blancs, un saut de ligne). N'écrivez jamais `for f in $(ls)` : les noms sont coupés à leurs blancs.
- Un motif qui ne correspond à aucun fichier **reste tel quel** : la boucle fait un seul tour, avec `f` égal à
  `/etc/*.nothing`. Vérifiez chaque nom (`[ -e "$f" ] || continue`), ce qui permet aussi de ne garder que les
  fichiers ordinaires (`-f`).
- `while COMMANDE` boucle tant que la commande réussit ; `while true` boucle jusqu'à un `break` ou un
  `exit`. `break` quitte la boucle, `continue` passe à son tour suivant.
- `{1..3}` est remplacé par `1 2 3`, mais pas `{1..$n}` (les accolades sont lues avant les variables) : utilisez
  la forme `for ((...))`.
- `wc -l < "$f"` affiche le nombre de lignes seul ; `wc -l "$f"` affiche le nom après lui.
- Le nom d'un fichier sans son répertoire : `basename "$f"`, ou `${f##*/}` (section @@ref:expansion@@).
""",
    "Reading lines": "Lire des lignes",
    """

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
""": """

```
while IFS= read -r line; do
    echo "read: $line"
done < "$file"
```

`read` lit **une ligne** de son entrée standard dans une variable et échoue à la fin du fichier : la
boucle lit le fichier donné après `done`, ligne par ligne.

- `-r` garde les barres obliques inverses : sans lui, la ligne `a\\tb` est lue `atb`. `IFS=` devant garde les
  blancs aux deux bouts de la ligne.
- Avec plusieurs variables, la ligne est coupée aux caractères de `IFS`, et **la dernière variable prend le
  reste de la ligne**, séparateurs compris :

```
while IFS=: read -r user _ uid _ _ home shell; do
    echo "$user ($uid) lives in $home"
done < /etc/passwd
```

- Quand la dernière ligne n'a **pas de saut de ligne**, `read` remplit la variable et échoue quand même : cette
  ligne est perdue, sauf si la boucle s'écrit `while read -r line || [ -n "$line" ]; do`.
- Les lignes à sauter : `case $line in '' | '#'*) continue ;; esac` (lignes vides, commentaires).
- `COMMANDE | while read ...` exécute la boucle dans **un autre processus** : un compteur modifié à l'intérieur
  retrouve son ancienne valeur après `done`. Donnez à la boucle un fichier (`done < FICHIER`) ou
  `done < <(COMMANDE)`.
- Les commandes de la boucle partagent son entrée standard. Une commande qui la lit (`ssh`, `cat`...) prend le
  **reste du fichier**, et la boucle s'arrête après son premier tour. Donnez à cette commande `< /dev/null`.
""",
    "Parameter expansion": "Développement des paramètres",
    """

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
""": """

Bash peut modifier une valeur au moment où il remplace une variable, sans aucune autre commande :

| forme | valeur |
|------|-------|
| `${v:-mot}` | `$v`, ou `mot` quand `v` n'est pas définie **ou est vide** (`${v-mot}` : seulement quand elle n'est pas définie) |
| `${v:=mot}` | la même chose, et `v` prend cette valeur |
| `${v:?message}` | `$v` ; quand `v` n'est pas définie ou est vide, le message part sur la sortie d'erreur et le script se termine, avec le code 1 |
| `${v:+mot}` | `mot` quand `v` a une valeur, rien sinon |
| `${#v}` | la longueur de la valeur |
| `${v#motif}`, `${v##motif}` | la valeur sans le plus court, le plus long **début** qui correspond au motif |
| `${v%motif}`, `${v%%motif}` | la valeur sans la plus courte, la plus longue **fin** qui correspond |
| `${v/motif/texte}`, `${v//motif/texte}` | la première correspondance, toutes les correspondances remplacées par le texte |
| `${v,,}`, `${v^^}` | en minuscules, en majuscules |
| `${v:2:3}` | trois caractères à partir du troisième |

Avec `p=/var/log/nginx/access.log.gz` :

| forme | valeur |
|------|-------|
| `${p##*/}` | `access.log.gz` (ce qu'affiche `basename`) |
| `${p%/*}` | `/var/log/nginx` (ce qu'affiche `dirname`) |
| `${p%.*}` | `/var/log/nginx/access.log` |
| `${p%%.*}` | `/var/log/nginx/access` |
| `${p##*.}` | `gz` |

- Quand le motif ne correspond à rien, la valeur est **inchangée** : `${p##*.}` de `README` donne `README`, et
  `${p%/*}` de `notes.txt` donne `notes.txt`. Testez d'abord : `case $p in */*) ... ;; esac`.
- Un point peut se trouver dans un nom de répertoire (`conf.d/hosts`) : prenez d'abord le nom du fichier, puis
  cherchez son extension.
- `: "${EDITOR:?EDITOR is not set}"` au début d'un script l'arrête tout de suite quand une variable dont il a
  besoin manque (`:` est une commande qui ne fait rien d'autre que laisser développer ses arguments).
""",
    "Arrays": "Tableaux",
    """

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
""": """

```
files=(notes.txt "my report.pdf")
files+=("last one.txt")
echo "${#files[@]} files, the first one is ${files[0]}"
for f in "${files[@]}"; do
    echo "$f"
done
```

`"${files[@]}"` donne chaque élément comme un mot à lui seul (comme `"$@"` pour les arguments),
`${#files[@]}` leur nombre ; `files=()` est un tableau vide ; `$files` seul n'est que le premier élément.

**Une ligne de commande se construit dans un tableau**, un élément par argument :

```
options=(-l)
if [ "$all" = yes ]; then
    options+=(-a)
fi
ls "${options[@]}" "$dir"
```

Une variable simple `options="-l -a"` ne peut pas faire cela : entre guillemets, c'est un seul argument ; sans
guillemets, elle est coupée à chaque blanc, y compris à l'intérieur d'un nom de fichier.

Un **tableau associatif** a des textes pour clés :

```
declare -A port
port[http]=80
port[https]=443
for name in "${!port[@]}"; do
    echo "$name uses port ${port[$name]}"
done
```

- `"${!port[@]}"` donne les clés, **sans ordre particulier** : quand l'ordre compte, gardez les clés dans un
  second tableau, ordinaire, au fur et à mesure que vous les rencontrez.
- Une clé qui n'a jamais été définie donne une valeur vide.
- Pour compter : `seen[$key]=$((${seen[$key]:-0} + 1))`.
""",
    "Output for people and for programs": "Sortie pour les humains et pour les programmes",
    """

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
""": """

- `echo` lit certains de ses arguments comme des options : `echo "$v"` n'affiche rien quand `v` vaut `-n`.
  `printf '%s\\n' "$v"` affiche n'importe quelle valeur.
- `printf FORMAT ARGUMENT...` écrit les arguments dans le format : `%s` un texte, `%d` un nombre entier.
  Un nombre entre `%` et la lettre est une **largeur** : `%8s` place le texte à droite sur huit colonnes,
  `%-8s` à gauche. Un texte plus long n'est pas coupé. `printf` n'ajoute pas de saut de ligne : terminez le format
  par `\\n`. Le format est réutilisé tant qu'il reste des arguments : `printf '%s\\n' a b c` affiche trois lignes.

```
printf '%-10s %5s\\n' USER UID
printf '%-10s %5s\\n' "$user" "$uid"
```

- La sortie standard d'un script est son **résultat**, qu'un autre programme peut lire ; les messages destinés à
  la personne qui le lance vont sur la sortie d'erreur (`>&2`).
- `[ -t 1 ]` est vrai quand la sortie standard est un **terminal**. Les couleurs et les barres de progression ne
  s'écrivent que dans ce cas : un fichier ou un tube doit recevoir du texte brut.
- Une couleur est la séquence `ESC [ NOMBRE m`, écrite `\\e[NOMBREm` dans un format de `printf` : 31 rouge, 32 vert,
  33 jaune, 34 bleu, 1 gras, et 0 pour revenir au texte normal :
  `printf '\\e[34m%s\\e[0m\\n' "in blue"`.
""",
    "Method and debugging": "Méthode et débogage",
    """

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
""": """

- Écrivez un script quelques lignes à la fois et lancez-le après chaque étape, sur des valeurs faciles, puis sur
  des valeurs délicates : un argument avec un blanc, un argument vide, un `*`, un fichier qui n'existe pas.
- `bash -n SCRIPT` lit le script sans l'exécuter ; une erreur de syntaxe est signalée avec un numéro de ligne,
  souvent la fin du fichier quand un `if`, une boucle ou un guillemet n'a jamais été fermé.
- `bash -x SCRIPT ARGUMENTS` affiche chaque commande après un `+`, **avec ses valeurs, telle que le shell s'apprête
  à l'exécuter** : une variable coupée en deux, ou remplacée par des noms de fichiers, s'y voit. `set -x` et
  `set +x` dans le script le font pour quelques lignes seulement.
- **shellcheck** lit un script et signale la plupart des erreurs ci-dessous (une variable sans guillemets, un
  `read` sans `-r`, `for f in $(ls)`). Il n'est pas installé sur les machines de ce TP ; sur votre propre
  machine Debian, c'est le paquet `shellcheck`.

| ce que vous voyez | la cause habituelle |
|--------------|-----------------|
| `name: command not found` pour une affectation | des blancs autour de `=` |
| un nom de fichier coupé en deux, ou un `*` remplacé par des noms de fichiers | une variable sans guillemets |
| `[: too many arguments`, `[: =: unary operator expected` | une variable sans guillemets dans `[ ]` |
| `[: missing ']'`, `[5: command not found` | il manque un blanc autour de `[` ou de `]` |
| un fichier dont le nom est un nombre | `>` utilisé pour comparer dans `[ ]` |
| la mauvaise branche pour un nombre d'un seul chiffre | des nombres comparés comme des textes (`<`, `>`, `=`) |
| un compteur encore à 0 après la boucle | la boucle est après un tube (`COMMANDE | while read ...`) |
| une boucle sur les lignes d'un fichier qui s'arrête après un tour | une commande de la boucle a lu le reste du fichier |
| `Permission denied` | pas de droit d'exécution : `chmod +x` |
| `bad interpreter` | une première ligne erronée (ou un fichier écrit sous Windows : un retour chariot après `bash`) |
""",
    "Quick reference": "Aide-mémoire",
    """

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
""": """

| but | bash |
|------|------|
| la première ligne d'un script | `#!/bin/bash` |
| le nombre d'arguments, tous les arguments | `$#`, `"$@"` |
| supprimer le premier argument | `shift` |
| un message pour l'utilisateur, puis quitter | `echo "usage: ..." >&2; exit 1` |
| le code de retour de la dernière commande | `$?` |
| un test | `if [ "$n" -ge 10 ]; then ... elif ...; then ... else ... fi` |
| plusieurs cas d'un texte | `case $x in a | b) ... ;; *.md) ... ;; *) ... ;; esac` |
| chaque argument, chaque fichier | `for a in "$@"; do ... done`, `for f in "$dir"/*.conf; do ... done` |
| chaque ligne d'un fichier | `while IFS= read -r line; do ... done < "$file"` |
| compter | `n=$((n + 1))` |
| une valeur par défaut | `${v:-défaut}` |
| le nom sans le répertoire, sans la dernière extension | `${p##*/}`, `${p%.*}` |
| remplacer dans une valeur, minuscules | `${v//ancien/nouveau}`, `${v,,}` |
| un tableau, un élément de plus, tous les éléments | `a=(x y)`, `a+=(z)`, `"${a[@]}"` |
| une table de textes | `declare -A t`, `t[$key]=valeur`, `"${!t[@]}"` |
| des colonnes | `printf '%-12s %6s\\n' "$name" "$n"` |
| la sortie est-elle un terminal ? | `[ -t 1 ]` |
| vérifier, tracer | `bash -n SCRIPT`, `bash -x SCRIPT` |
""",
    "Part 1: solution (the four scripts of tools).": "Partie 1 : solution (les quatre scripts de la machine tools).",
    "Part 2: solution (the four scripts of part 2 on monitor).": "Partie 2 : solution (les quatre scripts de la partie 2 sur la machine monitor).",
    "Part 3: solution (the four scripts of files).": "Partie 3 : solution (les quatre scripts de la machine files).",
    "Part 4: solution (the five scripts of build).": "Partie 4 : solution (les cinq scripts de la machine build).",
    "Bonus: solution (the two scripts of the bonus on monitor).": "Bonus : solution (les deux scripts du bonus sur la machine monitor).",
    "Reference solution: every script of every part and of the bonus.": "Solution de référence : tous les scripts de toutes les parties et du bonus.",
    """
**Hint 3.** On `{machine}`, in a root shell (`sudo -i`), in `{path}`:

```
{program}```

then `chmod +x {path}` and `bash-check {name}`.
""": """
**Indice 3.** Sur `{machine}`, dans un shell root (`sudo -i`), dans `{path}` :

```
{program}```

puis `chmod +x {path}` et `bash-check {name}`.
""",
    "Organisation of the lab": "Organisation du TP",
    """
Read the **Informations** tab first: it is the course of this lab. Open a terminal on each machine.

**Logging in.** A terminal asks for a login: type `admin`, then the password `admin` (nothing is shown while
you type it). You work as the ordinary user `admin`, and `sudo` gives you the rights of root when a command
needs them (the usual sign: `Permission denied`). It asks for the password of `admin`:

- `sudo command` runs one command as root;
- `sudo -i` opens a **root shell**: the prompt ends with `#` instead of `$`, and `exit` closes it.

Here, root is needed to write in `/usr/local/bin` only: create and change your scripts there with
`sudo nano /usr/local/bin/label`, or with the editor of your choice in a root shell; run them, and
`bash-check`, as `admin`. Nobody can log in as root here: its password is locked.

In each part you write **bash scripts** in `/usr/local/bin` of the machine of the part. Each script starts
with the line `#!/bin/bash`, is executable (`chmod +x`) and is run **by its name**, as a command of the system.

| machine | address | scripts |
|---------|---------|---------|
| `tools` | {tools} | part 1: `show-args`, `mkname`, `label`, `run-quiet` |
| `monitor` | {monitor} | part 2: `filetype`, `check-level`, `check-pid`, `kind`; bonus: `status-line`, `table` |
| `files` | {files} | part 3: `count-lines`, `inventory`, `retry`, `each-host` |
| `build` | {build} | part 4: `parts`, `settings`, `slug`, `pack`, `tally` |

The parts are independent: do them in any order.

**Checking a script.** Each question gives the command line of a script, what it prints and its exit
status. On each machine, `bash-check` runs your scripts several times, with the arguments and the files
of the directory `/home/admin/samples/NAME`, and compares what they print and their exit statuses with the
expected text (`/home/admin/expected/NAME.out`); `bash-check label` checks one script. The text of a check
shows each run after a line `== COMMAND`, followed by what the run printed and by a line
`exit status N`. Where the error output is checked too (`label`, `run-quiet`), its lines follow
`stderr: `. To try a run yourself, `cd /home/admin/samples/NAME` and type the command. `bash-check` works in a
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
""": """
Lisez d'abord l'onglet **Informations** : c'est le cours de ce TP. Ouvrez un terminal sur chaque machine.

**Se connecter.** Un terminal demande un nom d'utilisateur (`login:`) : tapez `admin`, puis le mot de passe
`admin` (rien ne s'affiche pendant la saisie). Vous travaillez sous le compte ordinaire `admin`, et `sudo`
vous donne les droits de root quand une commande en a besoin (le signe habituel : `Permission denied`). Il
demande le mot de passe d'`admin` :

- `sudo commande` lance une commande en root ;
- `sudo -i` ouvre un **shell root** : l'invite se termine par `#` au lieu de `$`, et `exit` le ferme.

Ici, root n'est nécessaire que pour écrire dans `/usr/local/bin` : créez et modifiez-y vos scripts avec
`sudo nano /usr/local/bin/label`, ou avec l'éditeur de votre choix dans un shell root ; lancez-les, ainsi
que `bash-check`, sous le compte `admin`. Personne ne peut se connecter en root ici : son mot de passe est
verrouillé.

Dans chaque partie, vous écrivez des **scripts bash** dans `/usr/local/bin` sur la machine de la partie. Chaque
script commence par la ligne `#!/bin/bash`, est exécutable (`chmod +x`) et est lancé **par son
nom**, comme une commande du système.

| machine | adresse | scripts |
|---------|---------|---------|
| `tools` | {tools} | partie 1 : `show-args`, `mkname`, `label`, `run-quiet` |
| `monitor` | {monitor} | partie 2 : `filetype`, `check-level`, `check-pid`, `kind` ; bonus : `status-line`, `table` |
| `files` | {files} | partie 3 : `count-lines`, `inventory`, `retry`, `each-host` |
| `build` | {build} | partie 4 : `parts`, `settings`, `slug`, `pack`, `tally` |

Les parties sont indépendantes : faites-les dans l'ordre que vous voulez.

**Vérifier un script.** Chaque question donne la ligne de commande d'un script, ce qu'il affiche et son code de
retour. Sur chaque machine, `bash-check` lance vos scripts plusieurs fois, avec les arguments et les fichiers
du répertoire `/home/admin/samples/NOM`, et compare ce qu'ils affichent et leurs codes de retour avec le
texte attendu (`/home/admin/expected/NOM.out`) ; `bash-check label` vérifie un seul script. Le texte d'une vérification
montre chaque exécution après une ligne `== COMMANDE`, suivie de ce que l'exécution a affiché et d'une ligne
`exit status N`. Là où la sortie d'erreur est vérifiée aussi (`label`, `run-quiet`), ses lignes suivent
`stderr: `. Pour essayer vous-même une exécution, `cd /home/admin/samples/NOM` et tapez la commande. `bash-check`
travaille dans un répertoire à lui, qui contient les mêmes fichiers : ce que vous changez dans les exemples ne
change pas sa réponse.

Quatre vérifications utilisent de petites **commandes factices**, dans le répertoire `bin` de leurs exemples :
`probe`, `flaky`, `remote` et un faux `tar`. Elles ne font que noter ou afficher ce qu'on leur donne ; lisez-les,
ce sont quelques lignes de shell. Pour les utiliser à la main, tapez `PATH=$PWD/bin:$PATH` dans le répertoire de
l'exemple.

**L'évaluation** n'utilise pas ces exemples. Elle lance chaque script dans **deux autres séries d'exécutions**,
avec d'autres valeurs, dans des répertoires écrits pour l'évaluation et supprimés ensuite ; ils contiennent les cas
que cite chaque question. Un script obtient ses points quand les deux séries sont justes, la moitié quand une
seule l'est. Les blancs en fin de ligne et les lignes vides ne sont pas comparés ; une exécution qui dure plus de
{step} secondes est arrêtée.

Les valeurs de votre session : une erreur d'usage se termine avec le code de retour **{usage}** (`label`,
`run-quiet`) ; `check-level` avertit à partir de **{warn}** % et est critique à partir de **{crit}** % ;
`count-lines` lit les fichiers dont le nom se termine par `{ext}` ; les valeurs par défaut de `settings` sont
l'hôte `{host}` et le port `{port}`.
""",
    """
**For the instructor.** Each question ends with its reference script, written for the values of this
project. The states `solve_part1` to `solve_part4` and `solve_bonus` write the scripts of one part (mode
755), `final` all of them. Each evaluation runs one test per machine: it makes a directory
`/tmp/sre-check.XXXXXX` with one sub-directory per series (the files, the links and the stand-in commands
of the runs, drawn from the data of the project), runs each series with `bash -c`, each run under
`timeout {step}`, compares the text (each run, its output and its exit status) with the Python reference
of the lab, and removes the directory. The second series of `status-line` runs on a terminal (`script`).
""": """
**Pour l'enseignant.** Chaque question se termine par son script de référence, écrit pour les valeurs de ce
projet. Les états `solve_part1` à `solve_part4` et `solve_bonus` écrivent les scripts d'une partie (mode
755), `final` tous les scripts. Chaque évaluation lance un test par machine : il crée un répertoire
`/tmp/sre-check.XXXXXX` avec un sous-répertoire par série (les fichiers, les liens et les commandes factices
des exécutions, tirés des données du projet), lance chaque série avec `bash -c`, chaque exécution sous
`timeout {step}`, compare le texte (chaque exécution, sa sortie et son code de retour) avec la référence Python
du TP, et supprime le répertoire. La seconde série de `status-line` s'exécute sur un terminal (`script`).
""",
    "Part 1 - Arguments and variables": "Partie 1 - Arguments et variables",
    "Arguments and variables (on tools)": "Arguments et variables (sur tools)",
    """
Sections @@ref:run@@ to @@ref:status@@ of the Informations tab. On `tools`, write the four scripts below
in `/usr/local/bin`, make them executable, then check them with `bash-check`.
""": """
Sections @@ref:run@@ à @@ref:status@@ de l'onglet Informations. Sur `tools`, écrivez les quatre scripts ci-dessous
dans `/usr/local/bin`, rendez-les exécutables, puis vérifiez-les avec `bash-check`.
""",
    """
**Hint 1.** How a file becomes a command is in section @@ref:run@@, the quoting rules in section
@@ref:variables@@, `$#`, `"$@"`, `shift` and the usage message in section @@ref:arguments@@, the exit
status in section @@ref:status@@. The texts to obtain are in `/home/admin/expected`.
""": """
**Indice 1.** La façon dont un fichier devient une commande est dans la section @@ref:run@@, les règles des
guillemets dans la section @@ref:variables@@, `$#`, `"$@"`, `shift` et le message d'usage dans la section
@@ref:arguments@@, le code de retour dans la section @@ref:status@@. Les textes à obtenir sont dans
`/home/admin/expected`.
""",
    """
**Hint 2.**

- `bash-check NAME` answers `missing` as long as the file `/usr/local/bin/NAME` does not exist, and
  shows `Permission denied` when it is not executable.
- Put every variable between double quotes, and use `"$@"` for the arguments, never `$*`: the runs give
  arguments with blanks, an empty one and a `*`.
- `bash -x /usr/local/bin/NAME ARGUMENTS` shows each command as the shell runs it.
- A difference on a line `exit status`: look at the last command the script runs, or at its `exit`.
""": """
**Indice 2.**

- `bash-check NOM` répond `missing` tant que le fichier `/usr/local/bin/NOM` n'existe pas, et
  montre `Permission denied` quand il n'est pas exécutable.
- Mettez chaque variable entre guillemets doubles, et utilisez `"$@"` pour les arguments, jamais `$*` : les
  exécutions donnent des arguments avec des blancs, un argument vide et un `*`.
- `bash -x /usr/local/bin/NOM ARGUMENTS` montre chaque commande telle que le shell l'exécute.
- Une différence sur une ligne `exit status` : regardez la dernière commande que lance le script, ou son `exit`.
""",
    """
**Hint 3.** See what a script receives, in a terminal of `tools` (`set --` gives the shell itself a list
of arguments):

```
cd /home/admin/samples/show-args
set -- 'two words' '' '*'
echo "$#"
for a in "$@"; do echo "[$a]"; done
for a in $@; do echo "[$a]"; done
```

The first loop prints the three arguments. The second one cuts the first argument in two, loses the
empty one and replaces the star by the names of the files of the directory. Then, after each script,
`bash-check NAME`.
""": """
**Indice 3.** Regardez ce que reçoit un script, dans un terminal de `tools` (`set --` donne au shell lui-même une
liste d'arguments) :

```
cd /home/admin/samples/show-args
set -- 'two words' '' '*'
echo "$#"
for a in "$@"; do echo "[$a]"; done
for a in $@; do echo "[$a]"; done
```

La première boucle affiche les trois arguments. La seconde coupe le premier argument en deux, perd
l'argument vide et remplace l'étoile par les noms des fichiers du répertoire. Ensuite, après chaque script,
`bash-check NOM`.
""",
    """
**For the instructor.** The hidden runs of `tools`: `show-args` with no argument, one, three (blanks
inside, an empty one, a `*` in a directory that holds files), then `-n`, `-e`, a backslash, an
apostrophe and two blanks in a row; `mkname` with a blank, a dash and an underscore in the name, 9 and
99 as numbers; `label` with a file whose name holds a blank, an empty file, a label with a blank, and
the usage error with no argument and with the label alone (error output and status {usage});
`run-quiet` with the stand-in `probe` (its arguments noted in `probe.log`: blanks, an empty one, a `*`,
`-n`), `true`, `false`, a command that does not exist (127), two statuses drawn from 5 to 99, and no
argument.
""": """
**Pour l'enseignant.** Les exécutions cachées de `tools` : `show-args` sans argument, avec un, avec trois (des
blancs à l'intérieur, un argument vide, un `*` dans un répertoire qui contient des fichiers), puis `-n`, `-e`, une
barre oblique inverse, une apostrophe et deux blancs de suite ; `mkname` avec un blanc, un tiret et un tiret bas
dans le nom, 9 et 99 comme nombres ; `label` avec un fichier dont le nom contient un blanc, un fichier vide, une
étiquette avec un blanc, et l'erreur d'usage sans argument et avec l'étiquette seule (sortie d'erreur et code
{usage}) ; `run-quiet` avec la commande factice `probe` (ses arguments notés dans `probe.log` : des blancs, un
argument vide, un `*`, `-n`), `true`, `false`, une commande qui n'existe pas (127), deux codes tirés de 5 à 99, et
aucun argument.
""",
    "show-args: what a script receives": "show-args : ce que reçoit un script",
    """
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
""": """
Commande : `show-args [ARGUMENT...]`.

Affichez le nombre d'arguments sur une première ligne, puis une ligne par argument : son numéro, un deux-points,
un blanc, et l'argument entre crochets. Par exemple, `show-args 'two words' x` affiche :

```
2
1: [two words]
2: [x]
```

Sans argument, le script affiche `0` seul. Les arguments de l'évaluation contiennent des blancs (deux de suite
aussi), un argument vide, un `*` (dans un répertoire qui contient des fichiers), `-n` et une barre oblique
inverse : chacun doit ressortir tel qu'il a été donné.
""",
    """
**Hint 1.** `$#` and `"$@"` are in section @@ref:arguments@@, the `for` loop in section @@ref:loops@@,
the computation `$((...))` in section @@ref:variables@@.
""": """
**Indice 1.** `$#` et `"$@"` sont dans la section @@ref:arguments@@, la boucle `for` dans la section
@@ref:loops@@, le calcul `$((...))` dans la section @@ref:variables@@.
""",
    """
**Hint 2.**

- Loop over `"$@"`, with its quotes: without them the argument `two words` gives two turns and the `*`
  becomes file names.
- Count the turns in a variable that starts at 0 and gets 1 more at each turn.
- Print each line with one `echo` and its text between double quotes; the text starts with the number,
  so `echo` takes none of the arguments for an option.
""": """
**Indice 2.**

- Bouclez sur `"$@"`, avec ses guillemets : sans eux, l'argument `two words` donne deux tours et le `*`
  devient des noms de fichiers.
- Comptez les tours dans une variable qui part de 0 et augmente de 1 à chaque tour.
- Affichez chaque ligne avec un seul `echo` et son texte entre guillemets doubles ; le texte commence par le
  numéro, donc `echo` ne prend aucun des arguments pour une option.
""",
    """
**Solution.** `"$@"` gives each argument as one word, whatever it holds; a script that loops over `$*`
or over `$@` without quotes fails both series:

```
{program}```
""": """
**Solution.** `"$@"` donne chaque argument comme un seul mot, quoi qu'il contienne ; un script qui boucle sur `$*`
ou sur `$@` sans guillemets échoue aux deux séries :

```
{program}```
""",
    "show-args: the number of arguments, then each of them as it was given": "show-args : le nombre d'arguments, puis chacun d'eux tel qu'il a été donné",
    "mkname: names built from variables": "mkname : des noms construits à partir de variables",
    """
Command: `mkname BASE N`, `N` a whole number.

Print two lines: the name `BASE_N.log`, then the name of the next file, `BASE_M.log` where `M` is
`N` + 1. For instance `mkname app 3` prints:

```
app_3.log
app_4.log
```

`BASE` may hold a blank, a dash or an underscore; the evaluation gives 9 and 99 among its numbers.
""": """
Commande : `mkname BASE N`, `N` étant un nombre entier.

Affichez deux lignes : le nom `BASE_N.log`, puis le nom du fichier suivant, `BASE_M.log` où `M` vaut
`N` + 1. Par exemple, `mkname app 3` affiche :

```
app_3.log
app_4.log
```

`BASE` peut contenir un blanc, un tiret ou un tiret bas ; l'évaluation donne 9 et 99 parmi ses nombres.
""",
    """
**Hint 1.** The braces around the name of a variable and the computation `$((...))` are in section
@@ref:variables@@.
""": """
**Indice 1.** Les accolades autour du nom d'une variable et le calcul `$((...))` sont dans la section
@@ref:variables@@.
""",
    """
**Hint 2.**

- The script prints `3.log` instead of `app_3.log`: the shell read the name of the variable as far as
  it could, the `_` included, and that longer variable is empty. Put the name between braces.
- The next number is a computation, not a text: after 9 comes 10, after 99 comes 100.
""": """
**Indice 2.**

- Le script affiche `3.log` au lieu de `app_3.log` : le shell a lu le nom de la variable aussi loin qu'il
  le pouvait, le `_` compris, et cette variable plus longue est vide. Mettez le nom entre accolades.
- Le nombre suivant est un calcul, pas un texte : après 9 vient 10, après 99 vient 100.
""",
    """
**Solution.** `$base_$n` is the variable `base_`, which is empty, followed by `$n`: the braces end the
name of the variable.

```
{program}```
""": """
**Solution.** `$base_$n` est la variable `base_`, qui est vide, suivie de `$n` : les accolades terminent le
nom de la variable.

```
{program}```
""",
    "mkname: the two names, the braces around the variable and the next number": "mkname : les deux noms, les accolades autour de la variable et le nombre suivant",
    "label: a usage message and shift": "label : un message d'usage et shift",
    """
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
""": """
Commande : `label ÉTIQUETTE FICHIER...`.

Pour chaque fichier, affichez la ligne `ÉTIQUETTE: FICHIER (N lines)`, `N` étant le nombre de lignes du fichier.
Par exemple, `label web access.log 'old log.txt'` affiche :

```
web: access.log (12 lines)
web: old log.txt (3 lines)
```

Avec moins de deux arguments, le script n'affiche rien sur sa sortie standard, écrit la ligne
`usage: label LABEL FILE...` sur sa **sortie d'erreur** et se termine avec le code de retour **{usage}**.
Sinon, son code de retour est 0. L'étiquette et les noms de fichiers de l'évaluation contiennent des blancs ; un
fichier est vide (`0 lines`).
""",
    """
**Hint 1.** The usage message, `shift` and the loop over the arguments are in section
@@ref:arguments@@; the number of lines of a file, alone, in section @@ref:loops@@.
""": """
**Indice 1.** Le message d'usage, `shift` et la boucle sur les arguments sont dans la section
@@ref:arguments@@ ; le nombre de lignes d'un fichier, seul, dans la section @@ref:loops@@.
""",
    """
**Hint 2.**

- Test `$#` first; the message goes to the error output with `>&2`, and `exit` gives the status.
- Keep the label in a variable, then `shift`: `"$@"` now holds the files only.
- `wc -l FILE` prints the name of the file after the number; `wc -l < FILE` prints the number alone.
  Put it inside the line with `$(...)`.
- In the check, the lines of the error output are shown after `stderr: `.
""": """
**Indice 2.**

- Testez d'abord `$#` ; le message part sur la sortie d'erreur avec `>&2`, et `exit` donne le code de retour.
- Gardez l'étiquette dans une variable, puis `shift` : `"$@"` ne contient plus que les fichiers.
- `wc -l FICHIER` affiche le nom du fichier après le nombre ; `wc -l < FICHIER` affiche le nombre seul.
  Mettez-le dans la ligne avec `$(...)`.
- Dans la vérification, les lignes de la sortie d'erreur sont montrées après `stderr: `.
""",
    """
**Solution.** The test of `$#`, the message on the error output and the status {usage}; then `shift`
leaves the files in `"$@"`:

```
{program}```
""": """
**Solution.** Le test de `$#`, le message sur la sortie d'erreur et le code {usage} ; puis `shift`
laisse les fichiers dans `"$@"` :

```
{program}```
""",
    "label: one line per file after the label, the usage error on the error output "
                                   "with its exit status": "label : une ligne par fichier après l'étiquette, l'erreur d'usage sur la sortie d'erreur avec son code de retour",
    "run-quiet: run the command given as arguments": "run-quiet : lancer la commande donnée en arguments",
    """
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
""": """
Commande : `run-quiet COMMANDE [ARGUMENT...]`.

Lancez la commande avec ses arguments **sans rien montrer de ce qu'elle écrit** (ni sa sortie standard
ni sa sortie d'erreur), puis affichez une ligne : `ok: COMMANDE` quand elle a réussi, `failed (CODE): COMMANDE`
sinon, `CODE` étant son code de retour et `COMMANDE` le premier argument seul. Le script se termine
**avec le code de retour de la commande**. Par exemple :

| ligne de commande | affiche | code de retour |
|--------------|--------|-------------|
| `run-quiet ls /etc` | `ok: ls` | 0 |
| `run-quiet ls /nowhere` | `failed (2): ls` | 2 |

Sans argument : rien sur la sortie standard, la ligne `usage: run-quiet COMMAND [ARG...]` sur la
sortie d'erreur, et le code de retour **{usage}**.

L'évaluation lance des commandes dont les arguments contiennent des blancs, un argument vide et un `*`, et vérifie
qu'elles les ont reçus inchangés ; une commande n'existe pas (son code de retour est 127).
""",
    """
**Hint 1.** Running the arguments as a command is in section @@ref:arguments@@, `$?` in section
@@ref:status@@. The two outputs of a command are hidden with `> /dev/null 2>&1` after it.
""": """
**Indice 1.** Lancer les arguments comme une commande est dans la section @@ref:arguments@@, `$?` dans la section
@@ref:status@@. Les deux sorties d'une commande se cachent avec `> /dev/null 2>&1` après elle.
""",
    """
**Hint 2.**

- `"$@"` on a line runs `$1` as a command, with the other arguments, each one unchanged.
- Keep `$?` in a variable on the very next line: the `if` and the `echo` that follow replace it.
- End with `exit` and that variable.
- The check uses a stand-in command, `probe`, which notes the arguments it receives in the file
  `probe.log`: the run `cat probe.log` shows them, one per line between brackets.
""": """
**Indice 2.**

- `"$@"` sur une ligne lance `$1` comme une commande, avec les autres arguments, chacun inchangé.
- Gardez `$?` dans une variable dès la ligne suivante : le `if` et le `echo` qui suivent le remplacent.
- Terminez par `exit` et cette variable.
- La vérification utilise une commande factice, `probe`, qui note les arguments qu'elle reçoit dans le fichier
  `probe.log` : l'exécution `cat probe.log` les montre, un par ligne entre crochets.
""",
    """
**Solution.** `"$@"` is the command line; its status is kept before anything else runs, and given back
with `exit`:

```
{program}```
""": """
**Solution.** `"$@"` est la ligne de commande ; son code de retour est gardé avant que quoi que ce soit d'autre ne
s'exécute, et rendu avec `exit` :

```
{program}```
""",
    "run-quiet: the command run with its arguments unchanged and without its "
                                       "output, its exit status told and given back": "run-quiet : la commande lancée avec ses arguments inchangés et sans sa sortie, son code de retour annoncé et rendu",
    "Part 2 - Tests and exit statuses": "Partie 2 - Tests et codes de retour",
    "Tests and exit statuses (on monitor)": "Tests et codes de retour (sur monitor)",
    """
Sections @@ref:status@@, @@ref:tests@@ and @@ref:case@@ of the Informations tab. On `monitor`, write the
four scripts below in `/usr/local/bin`, make them executable, then check them with `bash-check`.
""": """
Sections @@ref:status@@, @@ref:tests@@ et @@ref:case@@ de l'onglet Informations. Sur `monitor`, écrivez les
quatre scripts ci-dessous dans `/usr/local/bin`, rendez-les exécutables, puis vérifiez-les avec `bash-check`.
""",
    """
**Hint 1.** The exit status and the convention of the monitoring checks are in section @@ref:status@@,
the tests on files, texts and numbers in section @@ref:tests@@, the patterns of `case` in section
@@ref:case@@. The texts to obtain are in `/home/admin/expected`.
""": """
**Indice 1.** Le code de retour et la convention des sondes de supervision sont dans la section @@ref:status@@,
les tests sur les fichiers, les textes et les nombres dans la section @@ref:tests@@, les motifs de `case` dans la
section @@ref:case@@. Les textes à obtenir sont dans `/home/admin/expected`.
""",
    """
**Hint 2.**

- A blank on each side of `[` and of `]`.
- The order of the tests counts: in a chain `if ... elif ...`, as in a `case`, the first branch that is
  true is the only one that runs.
- Numbers are compared with `-ge`, `-lt`...; `<` and `>` compare texts.
- The line `exit status N` of each run is part of the check: these scripts answer with their status as
  much as with their text.
""": """
**Indice 2.**

- Un blanc de chaque côté de `[` et de `]`.
- L'ordre des tests compte : dans une chaîne `if ... elif ...`, comme dans un `case`, la première branche
  vraie est la seule qui s'exécute.
- Les nombres se comparent avec `-ge`, `-lt`... ; `<` et `>` comparent des textes.
- La ligne `exit status N` de chaque exécution fait partie de la vérification : ces scripts répondent par leur code
  de retour autant que par leur texte.
""",
    """
**Hint 3.** Try the tests in a terminal of `monitor`:

```
cd /home/admin/samples/filetype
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
""": """
**Indice 3.** Essayez les tests dans un terminal de `monitor` :

```
cd /home/admin/samples/filetype
ls -l
for p in *; do
    [ -e "$p" ] && echo "$p exists"
    [ -L "$p" ] && echo "$p is a link"
done
[[ 9 > 10 ]] && echo "as texts, 9 comes after 10"
[ 9 -gt 10 ] || echo "as numbers, 9 is not greater than 10"
```

Un lien du répertoire n'existe pas pour `-e` : sa cible manque. Ensuite, après chaque script,
`bash-check NOM`.
""",
    """
**For the instructor.** The hidden runs of part 2: `filetype` on a file, a directory whose name holds a
blank, an empty file, three links (to a file, to nothing, to a directory), a named pipe, and a missing
path given first, then in the middle (the status is 1, not that of the last path); `check-level` with
{below}, {warn}, {crit}, a value of one digit, 0, {below_crit}, 100, a word, no argument, two arguments,
`-5`, digits followed by a letter and an empty argument; `check-pid` with a process that runs, no file,
the PID of a process that has ended, an empty file; `kind` with one name of each kind, a blank in a
name, a hidden file with a known ending, endings in the middle of a name and `png` alone.
""": """
**Pour l'enseignant.** Les exécutions cachées de la partie 2 : `filetype` sur un fichier, un répertoire dont le nom
contient un blanc, un fichier vide, trois liens (vers un fichier, vers rien, vers un répertoire), un tube nommé, et
un chemin manquant donné en premier, puis au milieu (le code est 1, pas celui du dernier chemin) ; `check-level`
avec {below}, {warn}, {crit}, une valeur d'un seul chiffre, 0, {below_crit}, 100, un mot, aucun argument, deux
arguments, `-5`, des chiffres suivis d'une lettre et un argument vide ; `check-pid` avec un processus qui tourne,
pas de fichier, le PID d'un processus qui s'est terminé, un fichier vide ; `kind` avec un nom de chaque type, un
blanc dans un nom, un fichier caché avec une terminaison connue, des terminaisons au milieu d'un nom et `png` seul.
""",
    "filetype: what is at this path?": "filetype : qu'y a-t-il à ce chemin ?",
    """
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
""": """
Commande : `filetype CHEMIN...`.

Pour chaque chemin, affichez la ligne `CHEMIN: TYPE`, où `TYPE` est la **première** ligne de ce tableau qui
s'applique :

| type | le chemin est |
|------|-------------|
| `link` | un lien symbolique, quelle que soit sa cible (un fichier, un répertoire, plus rien) |
| `directory` | un répertoire |
| `empty file` | un fichier ordinaire de taille 0 |
| `file` | un autre fichier ordinaire |
| `other` | toute autre chose qui existe (un tube nommé, un périphérique) |
| `missing` | rien |

Le code de retour est **1 quand au moins un chemin manque**, 0 sinon. Les chemins de l'évaluation
contiennent des blancs ; il y a des liens vers un fichier, vers un répertoire et vers rien, un tube nommé, et un
chemin manquant qui n'est pas le dernier argument.
""",
    """
**Hint 1.** `-L`, `-d`, `-f`, `-s` and `-e` are in section @@ref:tests@@, the chain `if ... elif ...
else` in section @@ref:status@@.
""": """
**Indice 1.** `-L`, `-d`, `-f`, `-s` et `-e` sont dans la section @@ref:tests@@, la chaîne
`if ... elif ... else` dans la section @@ref:status@@.
""",
    """
**Hint 2.**

- `-d` and `-f` follow the links: test `-L` first.
- A link whose target is missing does not exist for `-e`: tested after `-e`, it would be told
  `missing`.
- `-s` is true for a file that is not empty.
- For the status, set a variable to 0 before the loop and to 1 when a path is missing, then `exit`
  with it after the loop. The status of the last command of the loop is not what is asked.
""": """
**Indice 2.**

- `-d` et `-f` suivent les liens : testez `-L` en premier.
- Un lien dont la cible manque n'existe pas pour `-e` : testé après `-e`, il serait annoncé
  `missing`.
- `-s` est vrai pour un fichier qui n'est pas vide.
- Pour le code de retour, mettez une variable à 0 avant la boucle et à 1 quand un chemin manque, puis `exit`
  avec elle après la boucle. Le code de la dernière commande de la boucle n'est pas ce qui est demandé.
""",
    """
**Solution.** The tests in the order of the table (`-L` before the tests that follow links), and a
variable that remembers a missing path until the end:

```
{program}```
""": """
**Solution.** Les tests dans l'ordre du tableau (`-L` avant les tests qui suivent les liens), et une
variable qui retient un chemin manquant jusqu'à la fin :

```
{program}```
""",
    "filetype: the kind of each path (links first), and the status 1 when a path "
                                      "is missing": "filetype : le type de chaque chemin (les liens d'abord), et le code 1 quand un chemin manque",
    "check-level: a monitoring check": "check-level : une sonde de supervision",
    """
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
""": """
Commande : `check-level POURCENTAGE`, `POURCENTAGE` étant un nombre entier écrit avec des chiffres seulement (le
taux d'occupation d'un disque, par exemple).

Répondez comme le font les greffons des systèmes de supervision, par une ligne sur la sortie standard et par le
code de retour :

| argument | ligne | code de retour |
|----------|------|-------------|
| un nombre inférieur à {warn} | `OK - N%` | 0 |
| un nombre à partir de {warn}, inférieur à {crit} | `WARNING - N% (limit {warn}%)` | 1 |
| un nombre à partir de {crit} | `CRITICAL - N% (limit {crit}%)` | 2 |
| tout le reste : aucun argument, plusieurs, un argument qui n'est pas fait uniquement de chiffres | `UNKNOWN - usage: check-level PERCENT` | 3 |

Par exemple, `check-level {example}` affiche `WARNING - {example}% (limit {warn}%)` et se termine avec le
code 1. L'évaluation donne les deux limites, les valeurs juste en dessous, une valeur d'un seul chiffre, `0`,
`100`, un mot, `-5`, des chiffres suivis d'une lettre, un argument vide et deux arguments.
""",
    """
**Hint 1.** The comparison of numbers is in section @@ref:tests@@, the pattern that recognises what is
not a number in section @@ref:case@@, the convention of the four statuses in section @@ref:status@@.
""": """
**Indice 1.** La comparaison des nombres est dans la section @@ref:tests@@, le motif qui reconnaît ce qui n'est
pas un nombre dans la section @@ref:case@@, la convention des quatre codes dans la section @@ref:status@@.
""",
    """
**Hint 2.**

- Compare with `-ge`. With `>` between `[[ ]]`, the value 9 is "greater" than {warn}: texts are
  compared, character by character.
- Test the highest limit first.
- Check the argument before you compare it: `[ abc -ge {warn} ]` is an error of `[` itself, not the
  answer `UNKNOWN`. An empty argument is not a number either.
- `$#` must be 1 exactly.
""": """
**Indice 2.**

- Comparez avec `-ge`. Avec `>` entre `[[ ]]`, la valeur 9 est « plus grande » que {warn} : ce sont des textes
  qui sont comparés, caractère par caractère.
- Testez d'abord la limite la plus haute.
- Vérifiez l'argument avant de le comparer : `[ abc -ge {warn} ]` est une erreur de `[` lui-même, pas la
  réponse `UNKNOWN`. Un argument vide n'est pas un nombre non plus.
- `$#` doit valoir exactement 1.
""",
    """
**Solution.** The argument is checked first (one argument, digits only), then compared as a number,
the highest limit first:

```
{program}```

`[[ $1 =~ ^[0-9]+$ ]]` checks the argument as well. A script that compares with `>` or `<` in `[[ ]]`
fails the series that holds the value of one digit.
""": """
**Solution.** L'argument est d'abord vérifié (un seul argument, des chiffres seulement), puis comparé comme un
nombre, la limite la plus haute en premier :

```
{program}```

`[[ $1 =~ ^[0-9]+$ ]]` vérifie l'argument tout aussi bien. Un script qui compare avec `>` ou `<` dans `[[ ]]`
échoue à la série qui contient la valeur d'un seul chiffre.
""",
    "check-level: the line and the exit status of each of the four states, "
                                         "numbers compared as numbers": "check-level : la ligne et le code de retour de chacun des quatre états, les nombres comparés comme des nombres",
    "check-pid: is the service running?": "check-pid : le service tourne-t-il ?",
    """
Command: `check-pid PIDFILE`. A service that starts writes the number of its process (its PID) in a
file, such as `/run/sshd.pid`.

| situation | line | exit status |
|-----------|------|-------------|
| the file holds the PID of a process that exists | `running` | 0 |
| the file does not exist | `stopped` | 1 |
| the file exists, but holds no PID of a process that exists (the process has ended, or the file is empty) | `stale pid file` | 2 |

The evaluation starts a process and writes its PID in a file, then gives a file that does not exist,
the PID of a process that has just ended, and an empty file.
""": """
Commande : `check-pid FICHIER_PID`. Un service qui démarre écrit le numéro de son processus (son PID) dans un
fichier, comme `/run/sshd.pid`.

| situation | ligne | code de retour |
|-----------|------|-------------|
| le fichier contient le PID d'un processus qui existe | `running` | 0 |
| le fichier n'existe pas | `stopped` | 1 |
| le fichier existe, mais ne contient pas le PID d'un processus qui existe (le processus s'est terminé, ou le fichier est vide) | `stale pid file` | 2 |

L'évaluation lance un processus et écrit son PID dans un fichier, puis donne un fichier qui n'existe pas,
le PID d'un processus qui vient de se terminer, et un fichier vide.
""",
    """
**Hint 1.** `-f` and `kill -0` are in section @@ref:tests@@; `$(cat FILE)` puts the content of a file
in a variable (section @@ref:variables@@).
""": """
**Indice 1.** `-f` et `kill -0` sont dans la section @@ref:tests@@ ; `$(cat FICHIER)` met le contenu d'un fichier
dans une variable (section @@ref:variables@@).
""",
    """
**Hint 2.**

- Three answers, three exit statuses: test the file first.
- `kill -0 "$pid"` says whether the process exists; it writes an error when there is none: send its
  error output to `/dev/null`.
- An empty file gives an empty variable: test it with `-n` before you use it. Looking for the directory
  `/proc/PID` is another way to find a process, but with an empty PID it tests `/proc/`, which exists.
""": """
**Indice 2.**

- Trois réponses, trois codes de retour : testez d'abord le fichier.
- `kill -0 "$pid"` dit si le processus existe ; il écrit une erreur quand il n'y en a pas : envoyez sa
  sortie d'erreur vers `/dev/null`.
- Un fichier vide donne une variable vide : testez-la avec `-n` avant de vous en servir. Chercher le répertoire
  `/proc/PID` est une autre façon de trouver un processus, mais avec un PID vide on teste `/proc/`, qui existe.
""",
    """
**Solution.** The file first, then the PID (not empty) and the process (`kill -0`):

```
{program}```
""": """
**Solution.** Le fichier d'abord, puis le PID (non vide) et le processus (`kill -0`) :

```
{program}```
""",
    "check-pid: running, stopped or stale pid file, with the exit statuses 0, 1 "
                                       "and 2": "check-pid : running, stopped ou stale pid file, avec les codes de retour 0, 1 et 2",
    "kind: sort files by their name": "kind : classer des fichiers d'après leur nom",
    """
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
""": """
Commande : `kind NOM...`.

Pour chaque nom, affichez la ligne `NOM: TYPE`, le type étant donné par la **première** ligne de ce tableau
qui s'applique :

| le nom | type |
|----------|------|
| commence par un point | `hidden` |
| se termine par `.tar.gz`, `.tgz` ou `.zip` | `archive` |
| se termine par `.jpg`, `.jpeg` ou `.png` | `image` |
| se termine par `.conf`, `.ini` ou `.yml` | `config` |
| tout le reste | `other` |

Les fichiers n'ont pas besoin d'exister : seuls les noms sont lus. L'évaluation donne des noms avec un blanc, un
fichier caché qui se termine par `.conf`, des noms avec une terminaison du tableau en leur milieu
(`x.tar.gz.sig`) et un nom qui est une terminaison sans son point (`png`).
""",
    """
**Hint 1.** `case`, its patterns and the order of its branches are in section @@ref:case@@.
""": """
**Indice 1.** `case`, ses motifs et l'ordre de ses branches sont dans la section @@ref:case@@.
""",
    """
**Hint 2.**

- One `case` inside a loop over `"$@"`, with one branch per line of the table, in the same order: the
  first branch that matches is the only one that runs.
- `*.tgz` reads "anything, then `.tgz`"; `.*` reads "a dot, then anything".
- The endings of one line share a branch, separated by `|`.
- The last branch is `*)`.
""": """
**Indice 2.**

- Un seul `case` dans une boucle sur `"$@"`, avec une branche par ligne du tableau, dans le même ordre : la
  première branche qui correspond est la seule qui s'exécute.
- `*.tgz` se lit « n'importe quoi, puis `.tgz` » ; `.*` se lit « un point, puis n'importe quoi ».
- Les terminaisons d'une même ligne partagent une branche, séparées par `|`.
- La dernière branche est `*)`.
""",
    """
**Solution.** One branch per line of the table, the hidden files first:

```
{program}```
""": """
**Solution.** Une branche par ligne du tableau, les fichiers cachés en premier :

```
{program}```
""",
    "kind: the kind of each name, by the first pattern that matches": "kind : le type de chaque nom, d'après le premier motif qui correspond",
    "Part 3 - Loops over files and lines": "Partie 3 - Boucles sur des fichiers et des lignes",
    "Loops over files and lines (on files)": "Boucles sur des fichiers et des lignes (sur files)",
    """
Sections @@ref:loops@@ and @@ref:read@@ of the Informations tab. On `files`, write the four scripts
below in `/usr/local/bin`, make them executable, then check them with `bash-check`.
""": """
Sections @@ref:loops@@ et @@ref:read@@ de l'onglet Informations. Sur `files`, écrivez les quatre scripts
ci-dessous dans `/usr/local/bin`, rendez-les exécutables, puis vérifiez-les avec `bash-check`.
""",
    """
**Hint 1.** The loops over files and the patterns that match nothing are in section @@ref:loops@@; the
loop that reads a file line by line, its fields, its last line and its traps in section @@ref:read@@.
The texts to obtain are in `/home/admin/expected`.
""": """
**Indice 1.** Les boucles sur des fichiers et les motifs qui ne correspondent à rien sont dans la section
@@ref:loops@@ ; la boucle qui lit un fichier ligne par ligne, ses champs, sa dernière ligne et ses pièges dans la
section @@ref:read@@. Les textes à obtenir sont dans `/home/admin/expected`.
""",
    """
**Hint 2.**

- Loop over a pattern, never over what `ls` prints.
- Read a file with `while read -r`, the file being given after `done`.
- A counter that is back to 0 after the loop: the loop was after a pipe.
- The stand-in commands `flaky` and `remote` of the checks are in the directory `bin` of their
  samples: read them.
""": """
**Indice 2.**

- Bouclez sur un motif, jamais sur ce qu'affiche `ls`.
- Lisez un fichier avec `while read -r`, le fichier étant donné après `done`.
- Un compteur revenu à 0 après la boucle : la boucle était après un tube.
- Les commandes factices `flaky` et `remote` des vérifications sont dans le répertoire `bin` de leurs
  exemples : lisez-les.
""",
    """
**Hint 3.** Compare three loops in a terminal of `files`:

```
cd /home/admin/samples/count-lines
ls -l logs
for f in $(ls logs); do echo "[$f]"; done
for f in logs/*; do echo "[$f]"; done
for f in empty/*; do echo "[$f]"; done
```

The first loop cuts a file name in two. The second one gives each name whole. The third one runs once,
although the directory is empty: with the pattern itself. Then, after each script, `bash-check NAME`.
""": """
**Indice 3.** Comparez trois boucles dans un terminal de `files` :

```
cd /home/admin/samples/count-lines
ls -l logs
for f in $(ls logs); do echo "[$f]"; done
for f in logs/*; do echo "[$f]"; done
for f in empty/*; do echo "[$f]"; done
```

La première boucle coupe un nom de fichier en deux. La deuxième donne chaque nom entier. La troisième fait un tour,
bien que le répertoire soit vide : avec le motif lui-même. Ensuite, après chaque script, `bash-check NOM`.
""",
    """
**For the instructor.** The hidden runs of `files`: `count-lines` on a directory with a blank in a file
name and a file of another kind, on an empty directory, then on a directory whose own name holds a
blank, with a newline in a file name, an empty file and a sub-directory called like a file; `inventory`
on a file with a comment, an empty line, a note with colons and a note with backslashes, then on a file
with a host commented out, a colon in a note and no newline after the last line; `retry` with the
stand-in `flaky` (a success at the third attempt with its arguments kept, every attempt failing with a
status drawn from 5 to 99, a success at the last attempt), `true` and `false`; `each-host` with the
stand-in `remote`, which reads its standard input (a list with comments and empty lines, several
arguments, one with a blank), and with `echo`.
""": """
**Pour l'enseignant.** Les exécutions cachées de `files` : `count-lines` sur un répertoire avec un blanc dans un
nom de fichier et un fichier d'un autre type, sur un répertoire vide, puis sur un répertoire dont le nom lui-même
contient un blanc, avec un saut de ligne dans un nom de fichier, un fichier vide et un sous-répertoire nommé comme
un fichier ; `inventory` sur un fichier avec un commentaire, une ligne vide, une note avec des deux-points et une
note avec des barres obliques inverses, puis sur un fichier avec un hôte mis en commentaire, un deux-points dans
une note et pas de saut de ligne après la dernière ligne ; `retry` avec la commande factice `flaky` (un succès à la
troisième tentative avec ses arguments conservés, toutes les tentatives échouant avec un code tiré de 5 à 99, un
succès à la dernière tentative), `true` et `false` ; `each-host` avec la commande factice `remote`, qui lit son
entrée standard (une liste avec des commentaires et des lignes vides, plusieurs arguments, dont un avec un blanc),
et avec `echo`.
""",
    "count-lines: a loop over files": "count-lines : une boucle sur des fichiers",
    """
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
""": """
Commande : `count-lines RÉPERTOIRE`.

Pour chaque **fichier ordinaire** du répertoire dont le nom se termine par `{ext}`, dans l'ordre où le motif
`*{ext}` les donne, affichez son nombre de lignes, un blanc et son nom sans le répertoire ; puis la
ligne `total: N`, la somme de ces nombres. Par exemple, dans un répertoire qui contient `a{ext}` (3 lignes),
`b c{ext}` (10 lignes) et `notes.md` :

```
3 a{ext}
10 b c{ext}
total: 13
```

Les noms de fichiers de l'évaluation contiennent des blancs, et l'un d'eux contient un saut de ligne (sa ligne
s'affiche alors sur deux lignes). Un répertoire dont le nom se termine par `{ext}` n'est pas un fichier : il n'est
pas compté. Un fichier vide compte 0 ligne. Un répertoire sans aucun fichier de ce genre donne la ligne `total: 0`
seule. Le nom d'un des répertoires de l'évaluation contient un blanc.
""",
    """
**Hint 1.** The loop over a pattern, the pattern that matches nothing, `wc -l` and the name without
its directory are in section @@ref:loops@@; the sum in section @@ref:variables@@.
""": """
**Indice 1.** La boucle sur un motif, le motif qui ne correspond à rien, `wc -l` et le nom sans
son répertoire sont dans la section @@ref:loops@@ ; la somme dans la section @@ref:variables@@.
""",
    """
**Hint 2.**

- The pattern is `"$dir"/*{ext}`: the variable between quotes, the star outside them.
- `[ -f "$f" ] || continue` skips the directory, and the pattern itself when no file matches.
- `wc -l < "$f"` gives the number alone; add it to the total with `$((...))`.
- Print the name without its directory: `basename "$f"`, or the expansion that removes everything up
  to the last `/` (section @@ref:expansion@@).
""": """
**Indice 2.**

- Le motif est `"$dir"/*{ext}` : la variable entre guillemets, l'étoile en dehors.
- `[ -f "$f" ] || continue` saute le répertoire, et le motif lui-même quand aucun fichier ne correspond.
- `wc -l < "$f"` donne le nombre seul ; ajoutez-le au total avec `$((...))`.
- Affichez le nom sans son répertoire : `basename "$f"`, ou le développement qui supprime tout jusqu'au
  dernier `/` (section @@ref:expansion@@).
""",
    """
**Solution.** The pattern with its variable quoted, `-f` to skip what is not a regular file (the
pattern left as it is included), `wc -l` on the standard input:

```
{program}```

A loop over `$(ls ...)` fails both series (blanks in the names); a script without the test `-f` fails
the empty directory and the sub-directory.
""": """
**Solution.** Le motif avec sa variable entre guillemets, `-f` pour sauter ce qui n'est pas un fichier ordinaire
(y compris le motif resté tel quel), `wc -l` sur l'entrée standard :

```
{program}```

Une boucle sur `$(ls ...)` échoue aux deux séries (des blancs dans les noms) ; un script sans le test `-f` échoue
au répertoire vide et au sous-répertoire.
""",
    "count-lines: the lines of each file of the directory, whatever its name "
                                         "holds, and their total": "count-lines : les lignes de chaque fichier du répertoire, quoi que contienne son nom, et leur total",
    "inventory: read a file field by field": "inventory : lire un fichier champ par champ",
    """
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
""": """
Commande : `inventory FICHIER`. Chaque ligne du fichier décrit un hôte : `NOM:ADRESSE:RÔLE:NOTE`. Les lignes
vides et les lignes qui commencent par `#` ne sont pas des hôtes.

Pour chaque hôte, affichez la ligne `NOM at ADRESSE: RÔLE - NOTE`, puis, après le dernier, la ligne
`N hosts` (leur nombre). Par exemple, la ligne `web1:192.0.2.10:frontend:rack 4` donne :

```
web1 at 192.0.2.10: frontend - rack 4
```

La note est le reste de la ligne : elle peut contenir des deux-points (`since 10:30`) et des barres obliques
inverses (`C:\\temp`), affichés tels quels. Dans un fichier de l'évaluation, la dernière ligne n'a **pas de saut de
ligne** à la fin : c'est un hôte comme les autres.
""",
    """
**Hint 1.** Everything is in section @@ref:read@@: `read -r`, several variables with `IFS`, the last
line, the lines to skip, and the counter that a pipe loses.
""": """
**Indice 1.** Tout est dans la section @@ref:read@@ : `read -r`, plusieurs variables avec `IFS`, la dernière
ligne, les lignes à sauter, et le compteur qu'un tube fait perdre.
""",
    """
**Hint 2.**

- `IFS=:` in front of `read` cuts the line at its colons. With four variables, the fourth takes the
  rest of the line, colons included.
- Without `-r` the backslashes of a note disappear.
- The number of hosts is 0 after the loop: the loop is after a pipe (`cat FILE | while ...`). Give it
  the file after `done`.
- One host is missing: the last line of its file has no newline. See the form of the loop with `||`
  in the course.
""": """
**Indice 2.**

- `IFS=:` devant `read` coupe la ligne à ses deux-points. Avec quatre variables, la quatrième prend le
  reste de la ligne, deux-points compris.
- Sans `-r`, les barres obliques inverses d'une note disparaissent.
- Le nombre d'hôtes est 0 après la boucle : la boucle est après un tube (`cat FICHIER | while ...`). Donnez-lui
  le fichier après `done`.
- Il manque un hôte : la dernière ligne de son fichier n'a pas de saut de ligne. Voyez la forme de la boucle avec
  `||` dans le cours.
""",
    """
**Solution.** `IFS=:` and four variables, `-r`, the test that keeps a last line without newline, and
the file given to the loop so that the counter is still there after it:

```
{program}```
""": """
**Solution.** `IFS=:` et quatre variables, `-r`, le test qui garde une dernière ligne sans saut de ligne, et
le fichier donné à la boucle pour que le compteur soit encore là après elle :

```
{program}```
""",
    "inventory: one line per host (colons and backslashes of the note kept, "
                                       "the last line read), and their number": "inventory : une ligne par hôte (deux-points et barres obliques inverses de la note conservés, la dernière ligne lue), et leur nombre",
    "retry: try again until it works": "retry : réessayer jusqu'à ce que ça marche",
    """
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
""": """
Commande : `retry MAX COMMANDE [ARGUMENT...]`, `MAX` étant un nombre entier, 1 ou plus.

Lancez la commande avec ses arguments jusqu'à ce qu'elle réussisse, `MAX` fois au plus :

- avant chaque tentative, affichez la ligne `attempt N of MAX` ;
- dès qu'une tentative réussit, terminez avec le code de retour 0 ;
- quand la tentative numéro `MAX` échoue elle aussi, affichez la ligne `giving up after attempt MAX` et terminez
  **avec le code de retour de cette dernière tentative**.

Ce qu'écrit la commande n'est pas caché : ses lignes viennent après la ligne de chaque tentative. Par exemple,
avec une commande qui échoue une fois puis fonctionne, `retry 3 COMMANDE` affiche `attempt 1 of 3`, puis
`attempt 2 of 3`, et se termine avec le code 0.

Un vrai `retry` attendrait entre deux tentatives (`sleep`) ; celui-ci ne le fait pas. L'évaluation utilise une
commande qui échoue un nombre donné de fois avec un code donné, et vérifie les arguments qu'elle reçoit
(l'un d'eux contient un blanc).
""",
    """
**Hint 1.** The `while` loop and `break` are in section @@ref:loops@@, running the arguments as a
command in section @@ref:arguments@@, `$?` in section @@ref:status@@.
""": """
**Indice 1.** La boucle `while` et `break` sont dans la section @@ref:loops@@, lancer les arguments comme une
commande dans la section @@ref:arguments@@, `$?` dans la section @@ref:status@@.
""",
    """
**Hint 2.**

- Take `MAX` out of the arguments with `shift`: `"$@"` is then the command line.
- Keep `$?` on the line that follows the command.
- There are two ways out of the loop: a success (`exit 0`), or a failure of the last attempt.
- The stand-in `flaky` of the check counts its runs in the file `flaky.count`; each run of the check
  removes that file first.
""": """
**Indice 2.**

- Retirez `MAX` des arguments avec `shift` : `"$@"` est alors la ligne de commande.
- Gardez `$?` sur la ligne qui suit la commande.
- Il y a deux façons de sortir de la boucle : un succès (`exit 0`), ou l'échec de la dernière tentative.
- La commande factice `flaky` de la vérification compte ses exécutions dans le fichier `flaky.count` ; chaque
  exécution de la vérification supprime d'abord ce fichier.
""",
    """
**Solution.** A counter, the command run as `"$@"`, its status kept, and the two ways out:

```
{program}```
""": """
**Solution.** Un compteur, la commande lancée sous la forme `"$@"`, son code de retour gardé, et les deux façons
de sortir :

```
{program}```
""",
    "retry: the attempts counted, the command run again until it succeeds, the "
                                   "status of the last attempt given back": "retry : les tentatives comptées, la commande relancée jusqu'à ce qu'elle réussisse, le code de la dernière tentative rendu",
    "each-host: a loop that survives its commands": "each-host : une boucle qui survit à ses commandes",
    """
Command: `each-host FILE COMMAND [ARGUMENT...]`. The file holds one host name per line; the empty lines
and the lines that start with `#` are skipped.

For each host run the command with its arguments **followed by the name of the host**:
`each-host hosts.list ping -c 1` runs `ping -c 1 HOST` for each host of the file, in the order of the
file. The script prints nothing itself.

The command of the evaluation, as `ssh` does, **reads its standard input** to the end. Every host of
the list must be served all the same. One argument holds a blank.
""": """
Commande : `each-host FICHIER COMMANDE [ARGUMENT...]`. Le fichier contient un nom d'hôte par ligne ; les lignes
vides et les lignes qui commencent par `#` sont sautées.

Pour chaque hôte, lancez la commande avec ses arguments **suivis du nom de l'hôte** :
`each-host hosts.list ping -c 1` lance `ping -c 1 HÔTE` pour chaque hôte du fichier, dans l'ordre du
fichier. Le script n'affiche rien lui-même.

La commande de l'évaluation, comme le fait `ssh`, **lit son entrée standard** jusqu'au bout. Tous les hôtes de
la liste doivent être servis malgré cela. Un argument contient un blanc.
""",
    """
**Hint 1.** The loop over the lines of a file, the lines to skip and the commands that read the
standard input of the loop are in section @@ref:read@@.
""": """
**Indice 1.** La boucle sur les lignes d'un fichier, les lignes à sauter et les commandes qui lisent
l'entrée standard de la boucle sont dans la section @@ref:read@@.
""",
    """
**Hint 2.**

- Only the first host is served: the command read the rest of the list, which is the standard input of
  the whole loop. Give the command another input: `< /dev/null`.
- Take the file out of the arguments with `shift`; the command line is `"$@"`, and the host one more
  argument after it.
- The stand-in `remote` of the check, in the directory `bin` of the sample, reads its input and then
  prints its arguments.
""": """
**Indice 2.**

- Seul le premier hôte est servi : la commande a lu le reste de la liste, qui est l'entrée standard de
  toute la boucle. Donnez à la commande une autre entrée : `< /dev/null`.
- Retirez le fichier des arguments avec `shift` ; la ligne de commande est `"$@"`, et l'hôte un argument de plus
  après elle.
- La commande factice `remote` de la vérification, dans le répertoire `bin` de l'exemple, lit son entrée puis
  affiche ses arguments.
""",
    """
**Solution.** The loop reads the list on its standard input; the command gets `/dev/null` as its own:

```
{program}```

Without `< /dev/null` the two runs with `remote` serve one host only; the run with `echo`, which reads
nothing, would pass alone.
""": """
**Solution.** La boucle lit la liste sur son entrée standard ; la commande reçoit `/dev/null` comme la sienne :

```
{program}```

Sans `< /dev/null`, les deux exécutions avec `remote` ne servent qu'un hôte ; l'exécution avec `echo`, qui ne lit
rien, passerait seule.
""",
    "each-host: the command run for every host of the list, although it reads "
                                       "its standard input": "each-host : la commande lancée pour chaque hôte de la liste, bien qu'elle lise son entrée standard",
    "Part 4 - Parameter expansion and arrays": "Partie 4 - Développement des paramètres et tableaux",
    "Parameter expansion and arrays (on build)": "Développement des paramètres et tableaux (sur build)",
    """
Sections @@ref:expansion@@ and @@ref:arrays@@ of the Informations tab. On `build`, write the five
scripts below in `/usr/local/bin`, make them executable, then check them with `bash-check`.
""": """
Sections @@ref:expansion@@ et @@ref:arrays@@ de l'onglet Informations. Sur `build`, écrivez les cinq
scripts ci-dessous dans `/usr/local/bin`, rendez-les exécutables, puis vérifiez-les avec `bash-check`.
""",
    """
**Hint 1.** The forms that give a default, cut or replace a value are in the two tables of section
@@ref:expansion@@; the arrays, the command line built in an array and the associative arrays in section
@@ref:arrays@@. The texts to obtain are in `/home/admin/expected`.
""": """
**Indice 1.** Les formes qui donnent une valeur par défaut, coupent ou remplacent une valeur sont dans les deux
tableaux de la section @@ref:expansion@@ ; les tableaux de bash, la ligne de commande construite dans un tableau
et les tableaux associatifs dans la section @@ref:arrays@@. Les textes à obtenir sont dans `/home/admin/expected`.
""",
    """
**Hint 2.**

- This part needs no `sed`, `cut`, `tr`, `basename` nor `dirname`: every change of a text is an
  expansion of section @@ref:expansion@@.
- When its pattern matches nothing, an expansion gives the value unchanged: test first.
- A list of arguments is an array, expanded with the quoted `[@]` form of section @@ref:arrays@@.
- The sample of `pack` has a false `tar` in its directory `bin`: it prints its arguments instead of
  writing an archive.
""": """
**Indice 2.**

- Cette partie n'a besoin ni de `sed`, ni de `cut`, ni de `tr`, ni de `basename`, ni de `dirname` : chaque
  modification d'un texte est un développement de la section @@ref:expansion@@.
- Quand son motif ne correspond à rien, un développement donne la valeur inchangée : testez d'abord.
- Une liste d'arguments est un tableau, développé avec la forme `[@]` entre guillemets de la section
  @@ref:arrays@@.
- L'exemple de `pack` a un faux `tar` dans son répertoire `bin` : il affiche ses arguments au lieu
  d'écrire une archive.
""",
    """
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
""": """
**Indice 3.** Essayez les développements dans un terminal de `build` :

```
p=/srv/www/site.d/index.html.bak
echo "${p##*/}"
echo "${p%/*}"
echo "${p%.*}"
echo "${p##*.}"
q=Makefile
echo "${q##*.}"
```

La dernière ligne affiche `Makefile` : il n'y a pas de point, rien n'est supprimé. Ensuite, après chaque script,
`bash-check NOM`.
""",
    """
**For the instructor.** The hidden runs of `build`: `parts` on a full path, a name with two extensions
and no directory, a name with neither, then blanks, a dot in a directory only and a relative path;
`settings` with the defaults, every variable set (a blank in a value), `APP_NAME` missing then empty,
`APP_HOST` empty and `APP_PORT=0`; `slug` with several arguments, a blank inside an argument, capitals
inside a word, two blanks in a row; `pack` with a false `tar` that prints its arguments: blanks in the
archive and in a file, a file that does not exist, each ending (`.tar`, `.tar.gz`, `.tgz`, `.tar.xz`)
and no file left; `tally` with first appearances that are not in alphabetical order, a word with a
blank and one word alone.
""": """
**Pour l'enseignant.** Les exécutions cachées de `build` : `parts` sur un chemin complet, un nom avec deux
extensions et sans répertoire, un nom sans l'un ni l'autre, puis des blancs, un point dans un répertoire seulement
et un chemin relatif ; `settings` avec les valeurs par défaut, toutes les variables définies (un blanc dans une
valeur), `APP_NAME` absente puis vide, `APP_HOST` vide et `APP_PORT=0` ; `slug` avec plusieurs arguments, un blanc
à l'intérieur d'un argument, des majuscules à l'intérieur d'un mot, deux blancs de suite ; `pack` avec un faux
`tar` qui affiche ses arguments : des blancs dans l'archive et dans un fichier, un fichier qui n'existe pas, chaque
terminaison (`.tar`, `.tar.gz`, `.tgz`, `.tar.xz`) et aucun fichier restant ; `tally` avec des premières
apparitions qui ne sont pas dans l'ordre alphabétique, un mot avec un blanc et un mot seul.
""",
    "parts: take a path apart": "parts : décomposer un chemin",
    """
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
""": """
Commande : `parts CHEMIN...`.

Pour chaque chemin, affichez une ligne `dir=D base=B stem=S ext=E` :

| | valeur |
|---|-------|
| `B` | le nom du fichier : ce qui suit le dernier `/` |
| `D` | ce qui précède le dernier `/`, ou `.` quand le chemin n'a pas de `/` |
| `E` | ce qui suit le dernier point **du nom** `B`, ou rien quand ce nom n'a pas de point |
| `S` | le nom `B` sans ce point et ce qui le suit |

Par exemple, `parts /etc/nginx/nginx.conf backup.tar.gz` affiche :

```
dir=/etc/nginx base=nginx.conf stem=nginx ext=conf
dir=. base=backup.tar.gz stem=backup.tar ext=gz
```

Utilisez les développements de bash, aucune autre commande. Les chemins de l'évaluation contiennent des blancs ; un
nom n'a pas de point (`ext=` est alors vide et `stem` est le nom entier), et un chemin a un point dans un
répertoire mais aucun dans le nom du fichier.
""",
    """
**Hint 1.** The forms with `#`, `##`, `%` and `%%`, with their values for a path, are in the second
table of section @@ref:expansion@@, and the case where nothing matches just below it.
""": """
**Indice 1.** Les formes avec `#`, `##`, `%` et `%%`, avec leurs valeurs pour un chemin, sont dans le second
tableau de la section @@ref:expansion@@, et le cas où rien ne correspond juste en dessous.
""",
    """
**Hint 2.**

- `#` removes at the beginning, `%` at the end; doubled, they remove the longest match.
- Compute `B` first, then take `S` and `E` from `B`, not from the path: a dot in a directory would be
  taken for the extension.
- A path without `/`, a name without dot: the pattern matches nothing and the value is unchanged. Test
  with a `case` before.
""": """
**Indice 2.**

- `#` supprime au début, `%` à la fin ; doublés, ils suppriment la correspondance la plus longue.
- Calculez d'abord `B`, puis tirez `S` et `E` de `B`, pas du chemin : un point dans un répertoire serait
  pris pour l'extension.
- Un chemin sans `/`, un nom sans point : le motif ne correspond à rien et la valeur est inchangée. Testez
  d'abord avec un `case`.
""",
    """
**Solution.** The name first, then the stem and the extension from the name; a `case` for a path
without `/` and for a name without dot:

```
{program}```
""": """
**Solution.** Le nom d'abord, puis le radical et l'extension à partir du nom ; un `case` pour un chemin
sans `/` et pour un nom sans point :

```
{program}```
""",
    "parts: the directory, the name, the stem and the extension of each path, with "
                                   "expansions": "parts : le répertoire, le nom, le radical et l'extension de chaque chemin, avec des développements",
    "settings: defaults and required variables": "settings : valeurs par défaut et variables obligatoires",
    """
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
""": """
Commande : `settings`, sans argument. Le script lit quatre variables de son **environnement** et
affiche leurs valeurs sur quatre lignes, `name=`, `host=`, `port=` et `debug=` :

| ligne | variable | quand la variable n'est pas définie, ou est vide |
|------|----------|--------------------------------------------|
| `name=` | `APP_NAME` | rien sur la sortie standard, un message sur la sortie d'erreur, code de retour 1 |
| `host=` | `APP_HOST` | `{host}` |
| `port=` | `APP_PORT` | `{port}` |
| `debug=` | `APP_DEBUG` | `no` |

Par exemple, `APP_NAME=shop APP_DEBUG=yes settings` affiche :

```
name=shop
host={host}
port={port}
debug=yes
```

Les valeurs de l'évaluation contiennent des blancs ; `APP_HOST` est donnée une fois vide, `APP_PORT` une fois avec
la valeur `0`.
""",
    """
**Hint 1.** The default of a variable and the variable a script requires are in the first table of
section @@ref:expansion@@; giving a variable to one command in section @@ref:variables@@.
""": """
**Indice 1.** La valeur par défaut d'une variable et la variable qu'un script exige sont dans le premier tableau
de la section @@ref:expansion@@ ; donner une variable à une seule commande, dans la section @@ref:variables@@.
""",
    """
**Hint 2.**

- Try it: `APP_NAME=shop settings`, then `APP_NAME=shop APP_HOST= settings`.
- The form with `:-` also replaces an empty value; the form with `-` alone would print `host=` for an
  empty `APP_HOST`.
- The form with `:?` writes its message on the error output and ends the script with the status 1. Use
  it before the first `echo`, as the argument of the command `:`.
""": """
**Indice 2.**

- Essayez : `APP_NAME=shop settings`, puis `APP_NAME=shop APP_HOST= settings`.
- La forme avec `:-` remplace aussi une valeur vide ; la forme avec `-` seul afficherait `host=` pour une
  `APP_HOST` vide.
- La forme avec `:?` écrit son message sur la sortie d'erreur et termine le script avec le code 1. Utilisez-la
  avant le premier `echo`, comme argument de la commande `:`.
""",
    """
**Solution.** `:?` for the variable the script needs, before anything is printed, and `:-` for the
three defaults:

```
{program}```

An explicit test (`if [ -z "$APP_NAME" ]`, a message on the error output, `exit 1`) is as good.
""": """
**Solution.** `:?` pour la variable dont le script a besoin, avant que rien ne soit affiché, et `:-` pour les
trois valeurs par défaut :

```
{program}```

Un test explicite (`if [ -z "$APP_NAME" ]`, un message sur la sortie d'erreur, `exit 1`) convient tout aussi bien.
""",
    "settings: the four values, the defaults for a variable that is missing or "
                                      "empty, the error without APP_NAME": "settings : les quatre valeurs, les valeurs par défaut pour une variable absente ou vide, l'erreur sans APP_NAME",
    "slug: a name for a file or a URL": "slug : un nom pour un fichier ou une URL",
    """
Command: `slug WORD...`.

Print one line: the arguments joined with a blank, in small letters, each blank replaced by a dash. For
instance `slug 'Release Notes' 2024 Final` prints `release-notes-2024-final`. Two blanks in a row give
two dashes; the other characters stay as they are. Use the expansions of bash, no other command.
""": """
Commande : `slug MOT...`.

Affichez une ligne : les arguments joints par un blanc, en minuscules, chaque blanc remplacé par un tiret. Par
exemple, `slug 'Release Notes' 2024 Final` affiche `release-notes-2024-final`. Deux blancs de suite donnent
deux tirets ; les autres caractères restent tels quels. Utilisez les développements de bash, aucune autre commande.
""",
    """
**Hint 1.** `"$*"` is in section @@ref:arguments@@; the small letters and the replacement in the first
table of section @@ref:expansion@@.
""": """
**Indice 1.** `"$*"` est dans la section @@ref:arguments@@ ; les minuscules et le remplacement dans le premier
tableau de la section @@ref:expansion@@.
""",
    """
**Hint 2.**

- `"$*"` is every argument in one text, a blank between them: put it in a variable.
- Two expansions, one after the other, each one on that variable.
- Replace **every** blank: the form with two slashes.
""": """
**Indice 2.**

- `"$*"` est l'ensemble des arguments en un seul texte, un blanc entre eux : mettez-le dans une variable.
- Deux développements, l'un après l'autre, chacun sur cette variable.
- Remplacez **tous** les blancs : la forme avec deux barres obliques.
""",
    """
**Solution.** `"$*"` joins the arguments; one expansion for the small letters, one that replaces every
blank:

```
{program}```
""": """
**Solution.** `"$*"` joint les arguments ; un développement pour les minuscules, un autre qui remplace tous les
blancs :

```
{program}```
""",
    "slug: the arguments joined, in small letters, a dash for each blank": "slug : les arguments joints, en minuscules, un tiret pour chaque blanc",
    "pack: a command line in an array": "pack : une ligne de commande dans un tableau",
    """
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
""": """
Commande : `pack ARCHIVE FICHIER...`.

Lancez **une seule** commande, `tar -c -f ARCHIVE [-z ou -J] FICHIER...`, ses arguments dans cet ordre :

- `-z` est ajouté quand le nom de l'archive se termine par `.gz` ou `.tgz`, `-J` quand il se termine par `.xz`,
  rien sinon ;
- seuls les fichiers **qui existent** sont donnés à `tar`, dans l'ordre des arguments (un message sur la
  sortie d'erreur peut nommer les autres) ;
- quand il ne reste aucun fichier, `tar` n'est pas lancé et le code de retour est 1.

Par exemple, `pack site.tar.gz index.html nothing.css 'my notes.txt'`, où `nothing.css` n'existe
pas, lance :

```
tar -c -f site.tar.gz -z index.html 'my notes.txt'
```

Les noms de l'évaluation contiennent des blancs. La vérification met un faux `tar` en premier dans le `PATH` : il
n'écrit aucune archive et affiche les arguments qu'il reçoit, un par ligne entre crochets.
""",
    """
**Hint 1.** The command line built in an array is in section @@ref:arrays@@, the test `-e` in section
@@ref:tests@@, the endings of a name in section @@ref:case@@.
""": """
**Indice 1.** La ligne de commande construite dans un tableau est dans la section @@ref:arrays@@, le test `-e`
dans la section @@ref:tests@@, les terminaisons d'un nom dans la section @@ref:case@@.
""",
    """
**Hint 2.**

- Two arrays: the options, which start as `-c`, `-f` and the archive, and the files that exist.
- `+=( ... )` adds an element; quote what you add.
- The number of elements of the second array tells whether a file is left.
- On the line of `tar`, each array is expanded with its quoted `[@]` form: a name with a blank stays
  one argument.
""": """
**Indice 2.**

- Deux tableaux : les options, qui sont au départ `-c`, `-f` et l'archive, et les fichiers qui existent.
- `+=( ... )` ajoute un élément ; mettez entre guillemets ce que vous ajoutez.
- Le nombre d'éléments du second tableau dit s'il reste un fichier.
- Sur la ligne de `tar`, chaque tableau est développé avec sa forme `[@]` entre guillemets : un nom avec un blanc
  reste un seul argument.
""",
    """
**Solution.** An array for the options, one for the files that exist, both expanded with their quoted
`[@]` form:

```
{program}```
""": """
**Solution.** Un tableau pour les options, un autre pour les fichiers qui existent, tous deux développés avec leur
forme `[@]` entre guillemets :

```
{program}```
""",
    "pack: the tar command line built in arrays (the option of the compression, the "
                                  "files that exist), nothing run without a file": "pack : la ligne de commande de tar construite dans des tableaux (l'option de compression, les fichiers qui existent), rien de lancé sans fichier",
    "tally: count with an associative array": "tally : compter avec un tableau associatif",
    """
Command: `tally WORD...`.

Print one line per **different** argument, `WORD COUNT` (how many times it was given), in the order in
which the words **first appear**. For instance `tally b a b c b` prints:

```
b 3
a 1
c 1
```

One word of the evaluation holds a blank.
""": """
Commande : `tally MOT...`.

Affichez une ligne par argument **différent**, `MOT NOMBRE` (combien de fois il a été donné), dans l'ordre
de la **première apparition** des mots. Par exemple, `tally b a b c b` affiche :

```
b 3
a 1
c 1
```

Un mot de l'évaluation contient un blanc.
""",
    """
**Hint 1.** The associative arrays, the order of their keys and the way to count are at the end of
section @@ref:arrays@@.
""": """
**Indice 1.** Les tableaux associatifs, l'ordre de leurs clés et la façon de compter sont à la fin de
la section @@ref:arrays@@.
""",
    """
**Hint 2.**

- `declare -A` before the first use of the array of counts.
- Its keys come back in no particular order: note each word in an ordinary array the first time you
  meet it (its count is still empty then).
- A second loop, over that ordinary array, prints each word and its count.
""": """
**Indice 2.**

- `declare -A` avant la première utilisation du tableau des comptes.
- Ses clés reviennent sans ordre particulier : notez chaque mot dans un tableau ordinaire la première fois que
  vous le rencontrez (son compte est alors encore vide).
- Une seconde boucle, sur ce tableau ordinaire, affiche chaque mot et son compte.
""",
    """
**Solution.** An associative array for the counts, an ordinary one for the order of the first
appearances:

```
{program}```
""": """
**Solution.** Un tableau associatif pour les comptes, un tableau ordinaire pour l'ordre des premières
apparitions :

```
{program}```
""",
    "tally: the count of each word, in the order of the first appearances": "tally : le compte de chaque mot, dans l'ordre des premières apparitions",
    "Bonus - Output for people and for programs": "Bonus - Sortie pour les humains et pour les programmes",
    "Bonus: output for people and for programs (on monitor)": "Bonus : sortie pour les humains et pour les programmes (sur monitor)",
    """
Section @@ref:output@@ of the Informations tab. On `monitor`, write the two scripts below in
`/usr/local/bin`, make them executable, then check them with `bash-check`.
""": """
Section @@ref:output@@ de l'onglet Informations. Sur `monitor`, écrivez les deux scripts ci-dessous dans
`/usr/local/bin`, rendez-les exécutables, puis vérifiez-les avec `bash-check`.
""",
    """
**Hint 1.** `printf` and its widths, the test of the terminal and the colour sequences are in section
@@ref:output@@. The texts to obtain are in `/home/admin/expected`.
""": """
**Indice 1.** `printf` et ses largeurs, le test du terminal et les séquences de couleur sont dans la section
@@ref:output@@. Les textes à obtenir sont dans `/home/admin/expected`.
""",
    """
**Hint 2.**

- `bash-check` has two entries for `status-line`: `status-line`, whose runs write into a file, and
  `status-line-terminal`, three runs on a terminal (the three colours).
- By hand: `status-line ok done` in your terminal shows the colour; `status-line ok done | cat -v` must
  show plain text (`cat -v` writes an escape character as `^[`).
- In `table`, every column is a width of `printf`.
""": """
**Indice 2.**

- `bash-check` a deux entrées pour `status-line` : `status-line`, dont les exécutions écrivent dans un fichier, et
  `status-line-terminal`, trois exécutions sur un terminal (les trois couleurs).
- À la main : `status-line ok done` dans votre terminal montre la couleur ; `status-line ok done | cat -v` doit
  montrer du texte brut (`cat -v` écrit un caractère d'échappement sous la forme `^[`).
- Dans `table`, chaque colonne est une largeur de `printf`.
""",
    """
**Hint 3.** Try these lines in a terminal of `monitor`:

```
if [ -t 1 ]; then echo "a terminal"; else echo "not a terminal"; fi
if [ -t 1 ]; then echo "a terminal"; else echo "not a terminal"; fi | cat
printf '\\e[34m%s\\e[0m\\n' "in blue"
printf '\\e[34m%s\\e[0m\\n' "in blue" | cat -v
printf '%-10s|%6s|\\n' left right
```

Then, after each script, `bash-check NAME`.
""": """
**Indice 3.** Essayez ces lignes dans un terminal de `monitor` :

```
if [ -t 1 ]; then echo "a terminal"; else echo "not a terminal"; fi
if [ -t 1 ]; then echo "a terminal"; else echo "not a terminal"; fi | cat
printf '\\e[34m%s\\e[0m\\n' "in blue"
printf '\\e[34m%s\\e[0m\\n' "in blue" | cat -v
printf '%-10s|%6s|\\n' left right
```

Ensuite, après chaque script, `bash-check NOM`.
""",
    """
**For the instructor.** The hidden runs of the bonus: `status-line` three times with its output in a
file (`ok`, `fail`, another state: no escape sequence) and three times on a terminal (`script`: the
three colours), one point each; `table` on two files (a name longer than its column, restarts of one to
three digits; a name of exactly twelve characters and the state `reloading`, longer than its column).
""": """
**Pour l'enseignant.** Les exécutions cachées du bonus : `status-line` trois fois avec sa sortie dans un
fichier (`ok`, `fail`, un autre état : aucune séquence d'échappement) et trois fois sur un terminal (`script` : les
trois couleurs), un point par série ; `table` sur deux fichiers (un nom plus long que sa colonne, des redémarrages de
un à trois chiffres ; un nom d'exactement douze caractères et l'état `reloading`, plus long que sa colonne).
""",
    "status-line: colours on a terminal only": "status-line : des couleurs sur un terminal seulement",
    """
Command: `status-line STATE WORD...`.

Print one line, `[STATE] MESSAGE`, the message being the words joined with a blank.

When the **standard output is a terminal**, the state is written in colour: the sequence
`ESC [ COLOUR m` before it and `ESC [ 0 m` after it (`\\e[COLOURm` and `\\e[0m` in a `printf` format, with
no blank), with the colour 32 (green) for the state `ok`, 31 (red) for `fail`, and 33 (yellow) for any
other state. On a terminal, `status-line ok backup done` writes exactly `[\\e[32mok\\e[0m] backup done`.
The brackets and the message are never in colour.

When the output is a file or a pipe, no sequence at all is written: `[ok] backup done`.

The evaluation runs the script three times with its output in a file and three times on a terminal.
""": """
Commande : `status-line ÉTAT MOT...`.

Affichez une ligne, `[ÉTAT] MESSAGE`, le message étant les mots joints par un blanc.

Quand la **sortie standard est un terminal**, l'état est écrit en couleur : la séquence
`ESC [ COULEUR m` avant lui et `ESC [ 0 m` après lui (`\\e[COULEURm` et `\\e[0m` dans un format de `printf`, sans
blanc), avec la couleur 32 (vert) pour l'état `ok`, 31 (rouge) pour `fail`, et 33 (jaune) pour tout
autre état. Sur un terminal, `status-line ok backup done` écrit exactement `[\\e[32mok\\e[0m] backup done`.
Les crochets et le message ne sont jamais en couleur.

Quand la sortie est un fichier ou un tube, aucune séquence n'est écrite : `[ok] backup done`.

L'évaluation lance le script trois fois avec sa sortie dans un fichier et trois fois sur un terminal.
""",
    """
**Hint 1.** The test of the terminal, the colour sequences and `printf` are in section @@ref:output@@;
`case` chooses the colour (section @@ref:case@@).
""": """
**Indice 1.** Le test du terminal, les séquences de couleur et `printf` sont dans la section @@ref:output@@ ;
`case` choisit la couleur (section @@ref:case@@).
""",
    """
**Hint 2.**

- Test the output of the script (`-t 1`), not its input.
- Write the line with `printf`, the state and the message as `%s`: `echo` would need an option to
  write the sequences.
- The message is `"$*"` once a `shift` has removed the state.
- `status-line ok done | cat -v` must show no `^[`.
""": """
**Indice 2.**

- Testez la sortie du script (`-t 1`), pas son entrée.
- Écrivez la ligne avec `printf`, l'état et le message sous la forme de `%s` : `echo` aurait besoin d'une option
  pour écrire les séquences.
- Le message est `"$*"` une fois qu'un `shift` a retiré l'état.
- `status-line ok done | cat -v` ne doit montrer aucun `^[`.
""",
    """
**Solution.** `[ -t 1 ]` chooses between the two formats, a `case` the colour:

```
{program}```
""": """
**Solution.** `[ -t 1 ]` choisit entre les deux formats, un `case` la couleur :

```
{program}```
""",
    "status-line: the state in colour on a terminal, plain text in a file": "status-line : l'état en couleur sur un terminal, du texte brut dans un fichier",
    "table: columns with printf": "table : des colonnes avec printf",
    """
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
""": """
Commande : `table FICHIER`. Chaque ligne du fichier est `NOM ÉTAT REDÉMARRAGES`, trois mots séparés par des blancs.

Affichez un en-tête, puis une ligne par ligne du fichier, en trois colonnes séparées par un blanc : la première
colonne fait **12** caractères de large et la deuxième **8**, toutes deux alignées à gauche ; la troisième fait
**8** de large, alignée à **droite**. L'en-tête contient les mots `SERVICE`, `STATE` et `RESTARTS`. Par
exemple :

```
SERVICE      STATE    RESTARTS
nginx        active          0
postgresql   failed         12
```

Une valeur plus longue que sa colonne n'est pas coupée : elle pousse le reste de sa ligne. L'évaluation donne un
nom de plus de 12 caractères, un nom d'exactement 12, et un état de 9.
""",
    """
**Hint 1.** The widths of `printf` are in section @@ref:output@@; a line read into three variables in
section @@ref:read@@.
""": """
**Indice 1.** Les largeurs de `printf` sont dans la section @@ref:output@@ ; une ligne lue dans trois variables
dans la section @@ref:read@@.
""",
    """
**Hint 2.**

- One format, used for the header and for each line.
- `read` with three variables cuts the line at its blanks.
- A `-` after the `%` aligns on the left; without it the text is on the right of its width.
""": """
**Indice 2.**

- Un seul format, utilisé pour l'en-tête et pour chaque ligne.
- `read` avec trois variables coupe la ligne à ses blancs.
- Un `-` après le `%` aligne à gauche ; sans lui, le texte est à droite de sa largeur.
""",
    """
**Solution.** The same `printf` format for the header and for each line read:

```
{program}```
""": """
**Solution.** Le même format de `printf` pour l'en-tête et pour chaque ligne lue :

```
{program}```
""",
    "table: the three columns with their widths, under the header": "table : les trois colonnes avec leurs largeurs, sous l'en-tête",
}}
