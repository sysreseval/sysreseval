"""Shell scripting 2: functions, robust scripts and scheduled runs.

The second of two labs on bash scripts (``linux-scripting1.py``: arguments, tests, loops and expansions). Three
machines, one per part, on the Debian 13 images (bash 5.2):

- ``library`` (base13, part 1, functions and a library): ``/usr/local/lib/site.sh`` with ``log``, ``die``,
  ``is_number`` and ``join_by``, then ``disk-report`` and ``user-count``, two scripts that source it from
  ``${SITE_LIB:-/usr/local/lib/site.sh}``;
- ``batch`` (base13, part 2, robust scripts): the fragile ``/usr/local/bin/export-orders`` is **given** and
  hardened in four steps (``set -euo pipefail``, ``mktemp`` and ``trap``, the output replaced in one move,
  ``flock``); and the bonus (``getopts``): ``mkreport``;
- ``timers`` (init13, privileged, a real systemd; part 3, a script run by a timer): ``queue-watch``, its service
  (``EnvironmentFile``, ``SyslogIdentifier``, the ``<N>`` prefixes of the journal) and its timer.

``bash-check`` (``/usr/local/bin``, written by ``initial``) runs the scripts on the sample data of the machine
(``/home/admin/samples/<name>``) and compares what they print and their exit statuses with the expected text of
``/home/admin/expected``, as in the first lab (``lib/program_check.py``, ``steps_cmd``).

Grading: the samples are never graded. At each evaluation one test per machine writes **hidden inputs** (two
series of runs per check, drawn from ``Data.seed``) into a temporary directory, runs the scripts there and compares
the text with a Python reference of the lab; an element gets its points when both series are right, half when one
is.

- Part 1: the hidden runs source the student's library (outputs, return statuses, and the variables of the
  caller, compared before and after a call: ``local``). The two scripts are run with a **stand-in library** in
  ``SITE_LIB`` whose functions only tell how they are called: a script that copies the functions, or that names
  the library by its path, does not pass, and the stand-in is no answer to the library question.
- Part 2: a driver (``scenario``) runs ``export-orders`` in eight situations with stand-ins of ``fetch-orders`` and
  ``check-orders`` (a failing step, an unset variable, a ``TERM`` and a ``KILL`` during a step that waits for a
  marker file, two copies at once) and prints one line per fact; the five elements read those lines, and each
  counts only where the normal run is right. The given script scores 0; each hardening step scores alone.
- Part 3: the script on hidden queue directories; ``systemctl show`` of the service and of the timer; and the
  grader starts the service twice (the queue of the machine as it is, then filled up to its limit with files of
  its own, removed afterwards) and reads the journal as JSON (identifier, unit, priority, message).

Values drawn per instance: the tag of ``log`` and the status of ``die``, the status of a refused second copy, the
identifier in the journal, the default limit of ``queue-watch`` and the limit of the machine's queue, the period
of the timer, the default of ``-n`` and the status of a usage error of ``mkreport``.

Points: part 1 = 12, part 2 = 16, part 3 = 12, bonus 6 (40 + 6). The states ``solve_part1`` to ``solve_part3``,
``solve_bonus`` and ``final`` write the reference files, shown to the instructor at the end of each question.

English first (``default_language = "en"``), its French in ``_TRANSLATIONS['fr']``. What a script must print, and
the reference files with their comments, are the same in both languages.
"""

import json
import random
import re
import shlex
from dataclasses import dataclass, field, replace
from ipaddress import IPv4Network
from typing import Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from SRE.lib_sre import Data0, NetScheme0, Grade0, sre_state, make_tr, no_tr, hint, instructor, info_subtitle, info_toc
from SRE.params import sre_docker_image
from ips import random_ipv4networks, random_ipv4s
from net_config import set_net_config_entry, set_ip_forward
from program_check import (STEP_HEAD, STEP_STATUS, CheckEntry, ProgramCase, Step, StepResult, cases_passed,
                           check_cmd, check_script, parse_runs, steps_cmd, steps_expected, write_file_cmd,
                           write_odd_file_cmd)
from state_helpers import WAIT_FOR_SYSTEMD_CMD
from sysadmin import (LOGIN_SHELL, lock_root_password, marked_cmd, parse_marked, parse_systemctl_show,
                      systemctl_show_cmd)

default_language = "en"
tr = make_tr(default_language)

title = tr("Shell scripting 2: functions, robust scripts and scheduled runs",
           fr="Scripts shell 2 : fonctions, scripts robustes et exécutions planifiées")
lab_version = "1.0"
allow_self_grade = True
no_mark_on_self_grade = True
delay_between_self_grade = 30
eval_interval_without_exam_mode = 300
eval_before_exit = True

BASE_IMAGE = sre_docker_image("base13")
SYSTEMD_MACHINE = {"image": sre_docker_image("init13"), "privileged": True, "entrypoint": "/sbin/init"}
MACHINES = ("library", "batch", "timers")
BIN = "/usr/local/bin"
SITE_LIB = "/usr/local/lib/site.sh"
SAMPLES = "/home/admin/samples"
EXPECTED_DIR = "/home/admin/expected"
OWNER = "admin:admin"
CHECK = f"{BIN}/bash-check"
HOSTS = "/etc/hosts"
STEP_TIMEOUT = 5          # seconds for one run of a script
SCENARIO_TIMEOUT = 30     # seconds for one scenario of export-orders (it waits for processes)
CASE_TIMEOUT = 120        # seconds for one series of runs
CHECK_TIMEOUT = 420       # one test per machine: every series of its checks
JOURNAL_TIMEOUT = 90      # the two starts of queue-watch.service and the reading of the journal

LOG_TAGS = ("site", "ops", "infra", "admin", "sysop", "tools")
DIE_STATUSES = (3, 4, 5, 6, 7)
BUSY_STATUSES = (11, 12, 13, 75)
JOURNAL_IDS = ("queuemon", "spoolwatch", "qwatch", "queue-alert", "jobqueue", "spool-check")
QUEUE_LIMITS = (10, 12, 15, 20)       # the default limit of queue-watch
SERVICE_LIMITS = (5, 6, 7, 8)         # the limit of the queue of the machine (/etc/default/queue-watch)
TIMER_MINUTES = (2, 3, 5, 10, 15)
REPORT_COUNTS = (3, 4, 5, 6)
USAGE_STATUSES = (2, 64, 65)

WORDS = ("amber", "anchor", "aspen", "basalt", "beacon", "birch", "canyon", "cedar", "comet", "coral", "delta",
         "ember", "fennel", "garnet", "harbor", "indigo", "juniper", "lagoon", "maple", "nectar", "onyx", "pebble",
         "quartz", "raven", "saffron", "tundra", "umber", "velvet", "willow", "zephyr")
MOUNTS = ("/", "/boot", "/home", "/var", "/var/log", "/srv", "/srv/data", "/tmp", "/opt", "/backup")
SHELLS = ("/bin/bash", "/usr/sbin/nologin", "/usr/bin/zsh", "/bin/false")

# part 2: the files of the machine batch
EXPORT = f"{BIN}/export-orders"
FETCH = f"{BIN}/fetch-orders"
CHECK_ORDERS = f"{BIN}/check-orders"
SHOP_ORDERS = "/var/lib/shop/orders.csv"
EXPORT_DIR = "/srv/export"
# part 3: the files of the machine timers
QUEUE_WATCH = f"{BIN}/queue-watch"
QUEUE_DEFAULT_DIR = "/var/spool/queue"     # the default of the script; it does not exist on the machine
QUEUE_DIR = "/srv/queue"                   # the queue of the machine, named by the environment file
QUEUE_ENV = "/etc/default/queue-watch"
SERVICE = "queue-watch.service"
TIMER = "queue-watch.timer"
SERVICE_FILE = f"/etc/systemd/system/{SERVICE}"
TIMER_FILE = f"/etc/systemd/system/{TIMER}"
GRADER_JOBS = "sre-check"                  # the files the grader adds to the queue are sre-check-N.job
# bonus
MKREPORT = f"{BIN}/mkreport"


def _rnd(d, salt: str) -> random.Random:
    return random.Random(f"{d.seed}:{salt}")


def _text(rnd, lines: int) -> str:
    """*lines* lines of a few words."""
    return "".join(" ".join(rnd.sample(WORDS, rnd.randint(2, 5))) + "\n" for _ in range(lines))


# ---------------------------------------------------------------------------
# command lines and scenarios (as in linux-scripting1.py)
# ---------------------------------------------------------------------------

_SAFE_WORD = re.compile(r"[A-Za-z0-9_./:=@%+,-]+")


def quote(word: str) -> str:
    """A word of a bash command line, quoted as a student would type it."""
    if _SAFE_WORD.fullmatch(word):
        return word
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
    """A series of runs in a directory of its own: the files of the directory, the commands that finish it, and
    the runs with what each must print and return."""
    steps: Tuple[Tuple[str, StepResult, bool], ...]      # (command line, expected, error output compared)
    files: Mapping[str, str] = field(default_factory=dict)
    odd_files: Mapping[str, str] = field(default_factory=dict)   # names with blanks, a leading dash...
    setup: Tuple[str, ...] = ()                          # run in the directory once the files are there
    timeout: int = STEP_TIMEOUT                          # seconds for each run


def scenario_steps(root, sc: Scenario) -> List[Tuple[Step, StepResult]]:
    """The steps of a scenario: each run as ``bash -c`` under a timeout, in the directory *root* (``None``: the
    one the steps are run from)."""
    there = f"cd {root} && " if root else ""
    return [(Step(label=line, command=f"{there}timeout {sc.timeout} bash -c {shlex.quote(line)}", stderr=stderr),
             result) for line, result, stderr in sc.steps]


def scenario_setup(sc: Scenario) -> List[str]:
    """The commands that make the directory of a scenario, run from inside it."""
    return ([write_file_cmd(name, text) for name, text in sc.files.items()]
            + [write_odd_file_cmd(name, text) for name, text in sc.odd_files.items()] + list(sc.setup))


# ---------------------------------------------------------------------------
# part 1 (library): functions and a library
# ---------------------------------------------------------------------------

SOURCE = f". {SITE_LIB}"
# what a call changed in the variables of the shell that made it (the checks of local)
VARS_SH = r"""# vars.sh: tell which variables of the shell a command changed or created.
#   . ./vars.sh; watch_vars; COMMAND; changed_vars
_vars() {
    declare -p | LC_ALL=C grep -Ev '^declare -[-A-Za-z]+ (_|_vars_[a-z]+|BASH_[A-Z_]+|FUNCNAME|PIPESTATUS|RANDOM|SRANDOM|SECONDS|LINENO|EPOCHSECONDS|EPOCHREALTIME|COLUMNS|LINES)(=|$)'
}
watch_vars() { _vars_before=$(_vars); }
changed_vars() {
    _vars_after=$(_vars)
    local names
    names=$(diff <(printf '%s\n' "$_vars_before") <(printf '%s\n' "$_vars_after") \
        | sed -n 's/^[<>] declare -[-A-Za-z]* \([A-Za-z_][A-Za-z_0-9]*\).*/\1/p' | sort -u | tr '\n' ' ')
    echo "variables changed: ${names:-none}"
}
"""
WATCHED = f". ./vars.sh; {SOURCE}; watch_vars; "
UNCHANGED = "variables changed: none\n"


def ref_log(d, words: Sequence[str]) -> str:
    """The line log writes on the error output."""
    return f"{d.log_tag}: {' '.join(words)}\n"


def scenario_log_die(d, rnd, edges: str) -> Scenario:
    w = rnd.sample(WORDS, 12)
    steps = []
    if "a" in edges:      # log: several words; two blanks in a row, a star, an empty word; the caller's variables
        first, odd = [w[0], w[1], w[2]], [f"{w[3]}  {w[4]}", "*", "", w[5]]
        steps += [(f"{SOURCE}; " + call("log", *first), StepResult("", 0, ref_log(d, first)), True),
                  (f"{SOURCE}; " + call("log", *odd), StepResult("", 0, ref_log(d, odd)), True),
                  (WATCHED + call("log", w[6]) + "; changed_vars", StepResult(UNCHANGED, 0, ref_log(d, [w[6]])),
                   True)]
    if "b" in edges:      # die: the script ends there; in a subshell; a message with blanks and a star
        last, inner, odd = [w[7], w[8]], [w[9]], [f"{w[10]}  {w[11]}", "*"]
        steps += [(f"{SOURCE}; " + call("die", *last) + '; echo "still here"',
                   StepResult("", d.die_status, ref_log(d, last)), True),
                  (f"{SOURCE}; ( " + call("die", *inner) + ' ); echo "the subshell ended with $?"',
                   StepResult(f"the subshell ended with {d.die_status}\n", 0, ref_log(d, inner)), True),
                  (f"{SOURCE}; " + call("die", *odd), StepResult("", d.die_status, ref_log(d, odd)), True)]
    return Scenario(tuple(steps), files={"vars.sh": VARS_SH, "notes.txt": _text(rnd, 2), "todo.txt": _text(rnd, 1)})


def ref_is_number(value: str) -> int:
    """The return status of is_number: 0 for a text made of digits only."""
    return 0 if re.fullmatch(r"[0-9]+", value) else 1


def _is_number_step(values: Sequence[str]):
    line = (f"{SOURCE}; for v in " + " ".join(quote(v) for v in values)
            + '; do is_number "$v"; echo "[$v] $?"; done')
    return line, StepResult("".join(f"[{v}] {ref_is_number(v)}\n" for v in values)), False


def scenario_is_number(d, rnd, edges: str) -> Scenario:
    w = rnd.sample(WORDS, 3)
    n = [str(rnd.randint(10, 9999)) for _ in range(4)]
    steps = []
    if "a" in edges:      # numbers, a zero, zeros in front, a word, the empty text; the caller's variables
        steps += [_is_number_step([n[0], "0", f"00{rnd.randint(1, 9)}", w[0], ""]),
                  (WATCHED + f"is_number {n[1]}; is_number {w[1]}; changed_vars", StepResult(UNCHANGED), False)]
    if "b" in edges:      # a sign, a dot, a letter after or before, a blank in front or inside, a star
        steps += [_is_number_step([f"-{rnd.randint(1, 9)}", f"{rnd.randint(1, 9)}.{rnd.randint(1, 9)}", f"{n[2]}a",
                                   f"{w[2]}{n[3]}"]),
                  _is_number_step([f" {n[2]}", f"{rnd.randint(1, 9)} {rnd.randint(1, 9)}", "*", f"+{n[3]}", n[3]])]
    return Scenario(tuple(steps), files={"vars.sh": VARS_SH, "notes.txt": _text(rnd, 2), "todo.txt": _text(rnd, 1)})


def ref_join(separator: str, words: Sequence[str]) -> str:
    return separator.join(words) + "\n"


def _join_step(separator: str, words: Sequence[str]):
    return f"{SOURCE}; " + call("join_by", separator, *words), StepResult(ref_join(separator, words)), False


def scenario_join_by(d, rnd, edges: str) -> Scenario:
    w = rnd.sample(WORDS, 14)
    steps = []
    if "a" in edges:      # one character, two characters with a word that holds a blank, one word; the variables
        steps += [_join_step(",", w[0:3]), _join_step(", ", [f"{w[3]} {w[4]}", w[5]]), _join_step("-", [w[6]]),
                  (WATCHED + call("join_by", ":", *w[7:10]) + "; changed_vars",
                   StepResult(ref_join(":", w[7:10]) + UNCHANGED), False)]
    if "b" in edges:      # an empty word and a star, a separator read as a format, a word read as an option, $( )
        steps += [_join_step(" | ", [w[10], "", "*", w[11]]), _join_step("%s", [w[12], w[13]]),
                  _join_step(",", ["-n"]),
                  (f"{SOURCE}; path=$(" + call("join_by", "/", *w[0:3]) + '); echo "[$path]"',
                   StepResult("[" + "/".join(w[0:3]) + "]\n"), False),
                  (f"{SOURCE}; " + call("join_by", ",") + '; echo "status $?"', StepResult("status 0\n"), False)]
    return Scenario(tuple(steps), files={"vars.sh": VARS_SH, "notes.txt": _text(rnd, 2), "todo.txt": _text(rnd, 1)})


# The two scripts are run with a stand-in library: its functions only tell how they are called.

@dataclass(frozen=True)
class Spy:
    mark: str                      # the first word of what its functions write
    status: int                    # the status its die ends with
    numbers: Tuple[str, ...]       # what its is_number calls a number: the numbers of the runs, nothing else

    def library(self) -> str:
        known = "|".join(self.numbers) or "-"
        return ("# site.sh of a check: a stand-in library. Its functions only tell how they are called;\n"
                "# its is_number knows the numbers of the runs of the check and no other.\n"
                f"log() {{ printf '{self.mark} log: %s\\n' \"$*\" >&2; }}\n"
                f"die() {{ printf '{self.mark} die: %s\\n' \"$*\" >&2; exit {self.status}; }}\n"
                f"is_number() {{ case $1 in {known}) return 0 ;; *) return 1 ;; esac; }}\n"
                f"join_by() {{ printf '{self.mark} join_by:'; printf ' [%s]' \"$@\"; printf '\\n'; }}\n")

    def died(self, message: str) -> StepResult:
        return StepResult("", self.status, f"{self.mark} die: {message}\n")


SPY_LIB = "lib/site.sh"
DISK_USAGE = "usage: disk-report LIMIT FILE"
COUNT_USAGE = "usage: user-count FILE SHELL..."


def _spy(d, rnd, numbers: Sequence[int]) -> Spy:
    status = rnd.choice([s for s in range(20, 100) if s != d.die_status])
    return Spy(mark=f"spy-{rnd.choice(WORDS)}", status=status, numbers=tuple(str(n) for n in numbers))


def ref_disk_report(spy: Spy, files: Mapping[str, str], args: Sequence[str]) -> StepResult:
    if len(args) != 2:
        return spy.died(DISK_USAGE)
    limit, name = args
    if limit not in spy.numbers:
        return spy.died(f"not a number: {limit}")
    if name not in files:
        return spy.died(f"cannot read {name}")
    rows = [line.split() for line in files[name].splitlines()]
    full = [mount for mount, use in rows if int(use) >= int(limit)]
    return StepResult(f"{spy.mark} join_by: [, ]" + "".join(f" [{m}]" for m in full) + "\n", 0,
                      f"{spy.mark} log: {len(full)} of {len(rows)} file systems at {limit}% or more\n")


def _disks(rnd, uses: Sequence[int]) -> str:
    """Lines ``MOUNT USE``, the uses given in a drawn order."""
    uses = list(uses)
    rnd.shuffle(uses)
    return "".join(f"{mount} {use}\n" for mount, use in zip(rnd.sample(MOUNTS, len(uses)), uses))


def scenario_disk_report(d, rnd, edges: str) -> Scenario:
    files, runs, numbers = {}, [], []
    if "a" in edges:      # a limit that one file system reaches exactly; no argument at all
        limit = rnd.randint(70, 90)
        files["disks.txt"] = _disks(rnd, [limit, rnd.randint(limit + 1, 99), rnd.randint(40, limit - 1),
                                          rnd.randint(20, 39), rnd.randint(10, 19)])
        runs += [[str(limit), "disks.txt"], []]
        numbers.append(limit)
    if "b" in edges:      # one digit and three digits; nothing over the limit; not a number; a missing file
        top = rnd.randint(91, 97)
        files["volumes.txt"] = _disks(rnd, [rnd.randint(2, 7), 100, rnd.randint(60, 89), 9, rnd.randint(20, 59)])
        files["small.txt"] = _disks(rnd, [top, rnd.randint(30, 80), rnd.randint(3, 9)])
        runs += [["8", "volumes.txt"], [str(top + 1), "small.txt"], [f"{rnd.randint(1, 9)}o", "volumes.txt"],
                 [str(top), f"{rnd.choice(WORDS)}.txt"]]
        numbers += [8, top + 1, top]
    spy = _spy(d, rnd, numbers)
    steps = tuple((call("disk-report", *a, SITE_LIB=SPY_LIB), ref_disk_report(spy, files, a), True) for a in runs)
    return Scenario(steps, files={**files, SPY_LIB: spy.library()})


def _accounts(rnd, shells: Sequence[str]) -> str:
    """Lines in the format of /etc/passwd, one account per shell given."""
    names = rnd.sample(WORDS, len(shells))
    return "".join(f"{name}:x:{1000 + i}:{1000 + i}:{name.capitalize()} {rnd.choice(('Team', 'Admin', 'Service'))}"
                   f":/home/{name}:{shell}\n" for i, (name, shell) in enumerate(zip(names, shells)))


def ref_user_count(spy: Spy, files: Mapping[str, str], args: Sequence[str]) -> StepResult:
    if len(args) < 2:
        return spy.died(COUNT_USAGE)
    name, shells = args[0], args[1:]
    if name not in files:
        return spy.died(f"cannot read {name}")
    last = [line.split(":")[6] for line in files[name].splitlines()]
    return StepResult("".join(f"{shell} {last.count(shell)}\n" for shell in shells))


def scenario_user_count(d, rnd, edges: str) -> Scenario:
    files, runs = {}, []
    if "a" in edges:      # two shells with different counts; the file alone
        shells = ["/bin/bash"] * rnd.randint(3, 5) + ["/usr/sbin/nologin"] * rnd.randint(1, 2) + ["/bin/false"]
        rnd.shuffle(shells)
        files["accounts.txt"] = _accounts(rnd, shells)
        runs += [["accounts.txt", "/bin/bash", "/usr/sbin/nologin"], ["accounts.txt"]]
    if "b" in edges:      # a shell whose path ends another one, a shell nobody has; a missing file
        shells = (["/bin/sh"] * rnd.randint(1, 2) + ["/usr/local/bin/sh"] * rnd.randint(2, 3)
                  + ["/bin/bash"] * rnd.randint(1, 3))
        rnd.shuffle(shells)
        files["staff.txt"] = _accounts(rnd, shells)
        runs += [["staff.txt", "/bin/sh", "/usr/local/bin/sh", "/usr/bin/zsh"],
                 [f"{rnd.choice(WORDS)}.txt", "/bin/bash"]]
    spy = _spy(d, rnd, [])
    steps = tuple((call("user-count", *a, SITE_LIB=SPY_LIB), ref_user_count(spy, files, a), True) for a in runs)
    return Scenario(steps, files={**files, SPY_LIB: spy.library()})


# ---------------------------------------------------------------------------
# part 2 (batch): a script hardened in four steps
# ---------------------------------------------------------------------------

EXPORT_SCENARIOS = ("ok", "empty", "fetch-fails", "check-fails", "unset", "killed", "two-copies", "kill-9")

# the given script: it works when nothing goes wrong
FRAGILE_EXPORT = r"""#!/bin/bash
# export-orders: write the orders of the day, sorted by customer, in $EXPORT_DIR/orders.txt
# (fetch-orders prints them, one per line; its lines that start with # are comments)
work=/tmp/export-orders.work
echo "# orders of $ORDERS_DAY" > $EXPORT_DIR/orders.txt
fetch-orders | grep -v '^#' | sort -t ';' -k 2,2 > $work
check-orders $work
cat $work >> $EXPORT_DIR/orders.txt
count=$(wc -l < $work)
rm $work
echo "export done: $count orders"
"""

# the two commands export-orders calls, as the machine has them
FETCH_ORDERS = f"""#!/bin/sh
# fetch-orders: print the orders of the day, one per line: ID;CUSTOMER;AMOUNT
# (on this machine: the file of the shop; its lines that start with # are comments)
cat {SHOP_ORDERS}
"""
CHECK_ORDERS_PROGRAM = r"""#!/bin/sh
# check-orders FILE: check that each line of FILE is ID;CUSTOMER;AMOUNT; status 1 when one is not
awk -F ';' 'NF != 3 { printf "check-orders: line %d: %d fields\n", NR, NF > "/dev/stderr"; bad = 1 }
            END { exit bad }' "$1"
"""

# their stand-ins in the checks
FETCH_STAND_IN = r"""#!/bin/bash
# fetch-orders (stand-in of the checks): print the orders of the day. With FETCH_MODE,
#   empty: no order today, a comment only;   fail: two orders, then an error and the status 3.
echo "fetch" >> "$STATE/calls"
case ${FETCH_MODE:-ok} in
    empty)
        echo "# no order today" ;;
    fail)
        head -n 3 "$STATE/../orders.csv"
        echo "fetch-orders: connection lost" >&2
        exit 3 ;;
    *)
        cat "$STATE/../orders.csv" ;;
esac
"""
CHECK_STAND_IN = r"""#!/bin/bash
# check-orders FILE (stand-in of the checks): it notes the file it is given and whether orders.txt is
# still the one of the day before. With CHECK_MODE,
#   fail: an error and the status 4;
#   slow: its first call waits until the file state/go exists (15 seconds at most).
echo "check" >> "$STATE/calls"
printf '%s\n' "${1:-}" >> "$STATE/workfiles"
if cmp -s "$EXPORT_DIR/orders.txt" "$STATE/../previous.txt"; then echo unchanged; else echo changed; fi > "$STATE/during"
case ${CHECK_MODE:-ok} in
    fail)
        echo "check-orders: line 2: bad amount" >&2
        exit 4 ;;
    slow)
        if mkdir "$STATE/first" 2> /dev/null; then
            echo $$ > "$STATE/slow.pid"
            : > "$STATE/started"
            n=0
            while [ ! -e "$STATE/go" ] && [ "$n" -lt 150 ]; do
                sleep 0.1
                n=$((n + 1))
            done
        fi ;;
esac
exit 0
"""
EXPORT_DRIVER = r"""#!/bin/bash
# scenario NAME: run export-orders in one situation and tell what it did, one fact per line.
#   ok           a normal day (two runs)
#   empty        fetch-orders has no order today: not an error
#   fetch-fails  fetch-orders fails after two orders
#   check-fails  check-orders refuses the orders
#   unset        ORDERS_DAY is not set
#   killed       the script gets a TERM signal while check-orders runs
#   two-copies   a second copy is started while the first one is still in check-orders
#   kill-9       the script is killed with KILL while check-orders runs, then run again
# It works in the directory of this file: export/ is EXPORT_DIR (it starts with the export of the day
# before, previous.txt), tmp/ is TMPDIR, bin/ holds stand-ins of fetch-orders and check-orders (read
# them), state/ what they note. expected.txt is the right orders.txt of the day.
cd "$(dirname "$0")" || exit 2
here=$PWD
export PATH="$here/bin:$PATH" EXPORT_DIR="$here/export" TMPDIR="$here/tmp" STATE="$here/state"
export ORDERS_DAY=@DAY@

rm -rf export tmp state
mkdir export tmp state
cp previous.txt export/orders.txt

wait_started() {    # wait_started PID: until the slow check-orders has started; false when PID ended before
    local n=0
    while [ ! -e state/started ] && kill -0 "$1" 2> /dev/null && [ "$n" -lt 100 ]; do
        sleep 0.1
        n=$((n + 1))
    done
    [ -e state/started ]
}
wait_end() {        # wait_end PID: until PID has ended (10 seconds at most, then it is killed); sets status
    local n=0
    while kill -0 "$1" 2> /dev/null && [ "$n" -lt 100 ]; do
        sleep 0.1
        n=$((n + 1))
    done
    kill -9 "$1" 2> /dev/null
    wait "$1" 2> /dev/null
    status=$?
}
release() {         # let the slow check-orders end, and wait until it has closed its files
    : > state/go
    [ -e state/slow.pid ] || return 0
    local n=0 pid
    pid=$(cat state/slow.pid)
    while [ -n "$(ls "/proc/$pid/fd" 2> /dev/null)" ] && [ "$n" -lt 100 ]; do
        sleep 0.1
        n=$((n + 1))
    done
}
orders() {          # orders [FILE]: is export/orders.txt the new one (FILE), the one of the day before, or neither?
    if cmp -s export/orders.txt "${1:-expected.txt}"; then
        echo new
    elif cmp -s export/orders.txt previous.txt; then
        echo unchanged
    else
        echo damaged
    fi
}
left() {            # the files a run left in tmp/ and, beside orders.txt and orders.lock, in export/
    find tmp export -mindepth 1 ! -path export/orders.txt ! -path export/orders.lock | wc -l
}
said_done() { if grep -q '^export done' "$1"; then echo yes; else echo no; fi; }
zero() { if [ "$1" -eq 0 ]; then echo 0; else echo "not 0"; fi; }
work_file() {       # where the last work file given to check-orders was
    case $(tail -n 1 state/workfiles 2> /dev/null) in
        "$TMPDIR"/*) echo 'in $TMPDIR' ;;
        '') echo 'not seen' ;;
        *) echo 'not in $TMPDIR' ;;
    esac
}

case ${1:-} in
    ok)
        export-orders > state/out 2> state/err
        echo "status: $(zero $?)"
        echo "says: $(head -n 1 state/out)"
        echo "orders.txt: $(orders)"
        echo "mode of orders.txt: $(stat -c %a export/orders.txt 2> /dev/null)"
        echo "orders.txt while the export ran: $(cat state/during 2> /dev/null)"
        echo "files left: $(left)"
        where=$(work_file)
        first=$(tail -n 1 state/workfiles 2> /dev/null)
        export-orders > /dev/null 2>&1
        if [ "$where" = 'in $TMPDIR' ]; then
            if [ "$(tail -n 1 state/workfiles)" != "$first" ]; then
                where="$where, another name at each run"
            else
                where="$where, the same name at each run"
            fi
        fi
        echo "work file: $where"
        ;;
    empty)
        FETCH_MODE=empty export-orders > state/out 2> state/err
        echo "status: $(zero $?)"
        echo "says: $(head -n 1 state/out)"
        echo "orders.txt: $(orders expected-empty.txt)"
        echo "files left: $(left)"
        ;;
    fetch-fails | check-fails | unset)
        case $1 in
            fetch-fails) FETCH_MODE=fail export-orders > state/out 2> state/err ;;
            check-fails) CHECK_MODE=fail export-orders > state/out 2> state/err ;;
            unset) ( unset ORDERS_DAY; exec export-orders ) > state/out 2> state/err ;;
        esac
        echo "status: $(zero $?)"
        echo "says done: $(said_done state/out)"
        echo "orders.txt: $(orders)"
        echo "files left: $(left)"
        ;;
    killed)
        CHECK_MODE=slow export-orders > state/out 2> state/err &
        pid=$!
        if wait_started "$pid"; then
            kill -TERM "$pid"
            # a script that handles TERM itself does it once check-orders has ended: one second for the others
            n=0
            while kill -0 "$pid" 2> /dev/null && [ "$n" -lt 10 ]; do
                sleep 0.1
                n=$((n + 1))
            done
        fi
        release
        wait_end "$pid"
        echo "work file: $(work_file)"
        echo "orders.txt while the export ran: $(cat state/during 2> /dev/null)"
        echo "status: $(zero "$status")"
        echo "says done: $(said_done state/out)"
        echo "orders.txt: $(orders)"
        echo "files left: $(left)"
        ;;
    two-copies)
        CHECK_MODE=slow export-orders > state/out 2> state/err &
        pid=$!
        wait_started "$pid"
        fetched=$(grep -c '^fetch' state/calls 2> /dev/null)
        before=$(cksum < export/orders.txt)
        timeout 15 export-orders > state/out2 2> state/err2
        echo "second copy, status: $?"
        echo "second copy, says done: $(said_done state/out2)"
        if [ "$(grep -c '^fetch' state/calls 2> /dev/null)" = "$fetched" ]; then again=no; else again=yes; fi
        echo "second copy, fetch-orders called: $again"
        if [ "$(cksum < export/orders.txt)" = "$before" ]; then changed=no; else changed=yes; fi
        echo "second copy, orders.txt changed: $changed"
        release
        wait_end "$pid"
        echo "first copy, status: $(zero "$status")"
        echo "first copy, says: $(head -n 1 state/out)"
        echo "orders.txt: $(orders)"
        export-orders > state/out3 2> state/err3
        echo "a later run, status: $(zero $?)"
        ;;
    kill-9)
        CHECK_MODE=slow export-orders > state/out 2> state/err &
        pid=$!
        wait_started "$pid"
        kill -KILL "$pid" 2> /dev/null
        wait "$pid" 2> /dev/null
        release
        export-orders > state/out2 2> state/err2
        echo "a run after a kill -9, status: $(zero $?)"
        echo "a run after a kill -9, says: $(head -n 1 state/out2)"
        ;;
    *)
        echo "usage: scenario ok|empty|fetch-fails|check-fails|unset|killed|two-copies|kill-9" >&2
        exit 2 ;;
esac
"""
DURING = "orders.txt while the export ran"
WORK_FILE_OK = "in $TMPDIR, another name at each run"


def export_done(count: int) -> str:
    return f"export done: {count} orders"


def ref_export(d, name: str, count: int) -> str:
    """What the driver prints for the scenario *name* when export-orders is right (*count* orders that day)."""
    done = export_done(count)
    stopped = ["status: not 0", "says done: no", "orders.txt: unchanged", "files left: 0"]
    lines = {
        "ok": ["status: 0", f"says: {done}", "orders.txt: new", "mode of orders.txt: 644", f"{DURING}: unchanged",
               "files left: 0", f"work file: {WORK_FILE_OK}"],
        "empty": ["status: 0", f"says: {export_done(0)}", "orders.txt: new", "files left: 0"],
        "fetch-fails": stopped,
        "check-fails": stopped,
        "unset": stopped,
        "killed": ["work file: in $TMPDIR", f"{DURING}: unchanged"] + stopped,
        "two-copies": [f"second copy, status: {d.busy_status}", "second copy, says done: no",
                       "second copy, fetch-orders called: no", "second copy, orders.txt changed: no",
                       "first copy, status: 0", f"first copy, says: {done}", "orders.txt: new",
                       "a later run, status: 0"],
        "kill-9": ["a run after a kill -9, status: 0", f"a run after a kill -9, says: {done}"],
    }[name]
    return "".join(line + "\n" for line in lines)


def _orders(rnd, count: int) -> List[str]:
    """*count* orders ``ID;CUSTOMER;AMOUNT``, each customer once."""
    return [f"{rnd.randint(1000, 9999)};{customer};{rnd.randint(5, 990)}.{rnd.randint(0, 99):02d}"
            for customer in rnd.sample(WORDS, count)]


def by_customer(orders: Sequence[str]) -> List[str]:
    return sorted(orders, key=lambda line: line.split(";")[1])


def orders_file(orders: Sequence[str]) -> str:
    """What fetch-orders prints: the orders between comment lines."""
    half = len(orders) // 2
    return "".join(line + "\n" for line in ["# orders received by the shop"] + list(orders[:half])
                   + ["# second batch"] + list(orders[half:]))


def exported(day: str, orders: Sequence[str]) -> str:
    """The orders.txt of a day."""
    return f"# orders of {day}\n" + "".join(line + "\n" for line in by_customer(orders))


def scenario_export(d, rnd, edges: str) -> Scenario:
    day = f"2026-{rnd.randint(1, 12):02d}-{rnd.randint(2, 28):02d}"
    before = f"{day[:8]}{int(day[8:]) - 1:02d}"
    orders = _orders(rnd, rnd.randint(5, 9))
    files = {
        "scenario": EXPORT_DRIVER.replace("@DAY@", day),
        "bin/fetch-orders": FETCH_STAND_IN,
        "bin/check-orders": CHECK_STAND_IN,
        "orders.csv": orders_file(orders),
        "previous.txt": exported(before, _orders(rnd, rnd.randint(3, 6))),
        "expected.txt": exported(day, orders),
        "expected-empty.txt": exported(day, []),
    }
    steps = tuple((f"./scenario {name}", StepResult(ref_export(d, name, len(orders))), False)
                  for name in EXPORT_SCENARIOS)
    return Scenario(steps, files=files, setup=("chmod +x scenario bin/fetch-orders bin/check-orders",),
                    timeout=SCENARIO_TIMEOUT)


def export_count(d, i: int) -> int:
    """How many orders the hidden series *i* of export-orders exports."""
    return hidden_scenario(d, CHECK_OF["export-orders"], i).files["orders.csv"].count(";") // 2


def parse_scenarios(text: Optional[str]) -> Dict[str, Dict[str, str]]:
    """What the scenarios of export-orders printed: ``{scenario: {fact: value}}``."""
    result: Dict[str, Dict[str, str]] = {}
    current = None
    for line in (text or "").splitlines():
        if line.startswith(STEP_HEAD):
            words = line[len(STEP_HEAD):].split()
            current = result.setdefault(words[-1], {}) if words else None
        elif current is not None and ": " in line and not line.startswith(STEP_STATUS):
            key, _, value = line.partition(": ")
            current[key] = value.strip()
    return result


EXPORT_ELEMENTS = ("stops_on_error", "temp_files", "killed", "output_atomic", "one_at_a_time")


def export_properties(scenarios: Mapping[str, Mapping[str, str]], count: int, busy: int) -> Dict[str, bool]:
    """Which of the five properties one series of scenarios shows.  Each one counts only where the normal run
    is right, and none needs another: the given script has none, each hardening step brings its own."""
    def facts(name):
        return scenarios.get(name, {})

    def stopped(run):
        return run.get("status") == "not 0" and run.get("says done") == "no"

    def kept(run):     # a run that went on to its end is not the business of the atomic replacement
        return run.get("orders.txt") == "unchanged" or run.get("status") == "0"

    done = export_done(count)
    ok, empty, killed, two, nine = (facts(n) for n in ("ok", "empty", "killed", "two-copies", "kill-9"))
    failures = [facts(n) for n in ("fetch-fails", "check-fails", "unset")]
    normal = ok.get("status") == "0" and ok.get("says") == done and ok.get("orders.txt") == "new"
    return {
        "stops_on_error": normal and empty.get("status") == "0" and empty.get("says") == export_done(0)
        and empty.get("orders.txt") == "new" and all(stopped(run) for run in failures),
        "temp_files": normal and ok.get("work file") == WORK_FILE_OK and killed.get("work file") == "in $TMPDIR"
        and all(run.get("files left") == "0" for run in [ok, empty, killed] + failures),
        "killed": normal and killed.get("work file") == "in $TMPDIR" and stopped(killed)
        and killed.get("files left") == "0",
        "output_atomic": normal and ok.get("mode of orders.txt") == "644" and ok.get(DURING) == "unchanged"
        and killed.get(DURING) == "unchanged" and killed.get("orders.txt") == "unchanged"
        and all(kept(run) for run in failures),
        "one_at_a_time": normal and two.get("second copy, status") == str(busy)
        and two.get("second copy, says done") == "no" and two.get("second copy, fetch-orders called") == "no"
        and two.get("second copy, orders.txt changed") == "no" and two.get("first copy, status") == "0"
        and two.get("first copy, says") == done and two.get("orders.txt") == "new"
        and two.get("a later run, status") == "0" and nine.get("a run after a kill -9, status") == "0"
        and nine.get("a run after a kill -9, says") == done,
    }


# ---------------------------------------------------------------------------
# part 3 (timers): a script for the journal, its service and its timer
# ---------------------------------------------------------------------------

def queue_line(count: int, limit: int, directory: str) -> Tuple[int, str]:
    """The priority and the message of queue-watch for *count* jobs."""
    if count >= limit:
        return 4, f"{count} jobs waiting in {directory}, limit {limit}"
    return 6, f"{count} jobs waiting in {directory}"


def ref_queue_watch(count: Optional[int], limit: int, directory: str) -> StepResult:
    """What queue-watch prints and returns (*count* ``None``: no such directory)."""
    if count is None:
        return StepResult(f"<3>no queue directory {directory}\n", 1)
    priority, message = queue_line(count, limit, directory)
    return StepResult(f"<{priority}>{message}\n", 0)


def _jobs(rnd, directory: str, count: int) -> Dict[str, str]:
    return {f"{directory}/order-{n}.job": "" for n in rnd.sample(range(1000, 9999), count)}


def scenario_queue_watch(d, rnd, edges: str) -> Scenario:
    files, odd, setup, steps = {}, {}, [], []

    def run(directory, count, limit=None):
        env = {"QUEUE_DIR": directory, **({} if limit is None else {"QUEUE_LIMIT": str(limit)})}
        steps.append((call("queue-watch", **env),
                      ref_queue_watch(count, d.queue_limit if limit is None else limit, directory), False))

    if "a" in edges:      # under the limit beside other files, at the limit exactly, an empty directory
        spool, count = f"{rnd.choice(WORDS)}-spool", rnd.randint(2, 5)
        files.update(_jobs(rnd, spool, count))
        files.update({f"{spool}/README": _text(rnd, 1), f"{spool}/{rnd.choice(WORDS)}.tmp": "",
                      f"{spool}/job.txt": ""})
        setup.append("mkdir -p empty")
        run(spool, count, count + rnd.randint(2, 4))
        run(spool, count, count)
        run("empty", 0, rnd.randint(2, 9))
    if "b" in edges:      # blanks in the names, the default limit just missed then reached, no such directory
        w = rnd.sample(WORDS, 4)
        inbox, count = f"{w[3]} inbox", rnd.randint(1, 3)
        odd.update(_jobs(rnd, inbox, count))
        odd.update({f"{inbox}/{w[0]} {w[1]}.job": "", f"{inbox}/rush {w[2]} 2.job": ""})
        files.update(_jobs(rnd, "calm", d.queue_limit - 1))
        files.update(_jobs(rnd, "busy", d.queue_limit))
        run(inbox, count + 2, count + 3)
        run("calm", d.queue_limit - 1)
        run("busy", d.queue_limit)
        run(f"{rnd.choice(WORDS)}-queue", None, rnd.randint(2, 9))
    return Scenario(tuple(steps), files=files, odd_files=odd, setup=tuple(setup))


def queue_env(d) -> str:
    """The environment file of the service, given on the machine."""
    return (f"# the queue of this machine, for {SERVICE}\n"
            f"QUEUE_DIR={QUEUE_DIR}\nQUEUE_LIMIT={d.service_limit}\n")


JOURNAL_FIELDS = ("MESSAGE", "PRIORITY", "SYSLOG_IDENTIFIER", "_SYSTEMD_UNIT")   # what the grader reads of an entry


def journal_cmd(d) -> str:
    """The test of the journal: the service started with the queue as it is, then with the queue filled to its
    limit by files of the grader (removed afterwards); after each start, the entries of the identifier."""
    count = f"find {QUEUE_DIR} -maxdepth 1 -name '*.job' 2> /dev/null | wc -l"
    start = (f"t=$(date +%s); timeout 30 systemctl start {SERVICE}; echo \"start $?\"; journalctl --sync; "
             f"journalctl -t {shlex.quote(d.journal_id)} --since \"@$((t - 1))\" -o json "
             f"--output-fields={','.join(JOURNAL_FIELDS)} --no-pager")
    clean = f"rm -f {QUEUE_DIR}/{GRADER_JOBS}-*.job"
    fill = (f"n=$({count}); i=0; while [ \"$i\" -lt 1 ] || [ $((n + i)) -lt {d.service_limit} ]; do "
            f": > {QUEUE_DIR}/{GRADER_JOBS}-$i.job; i=$((i + 1)); done; {count}")
    return marked_cmd({"clean": clean, "count": count, "first": start, "filled": fill, "second": start,
                       "remove": clean})


def journal_run(d, marked: Mapping[str, Tuple[str, Optional[int]]], count_key: str, run_key: str) -> bool:
    """Is the last journal entry of a start the line of the count read before it, with its priority, from the
    service?"""
    count = marked.get(count_key, ("", None))[0].split()
    lines = marked.get(run_key, ("", None))[0].splitlines()
    if not count or not count[-1].isdigit() or "start 0" not in lines:
        return False
    entries = []
    for line in lines:
        if line.startswith("{"):
            try:
                entries.append(json.loads(line))
            except ValueError:
                pass
    if not entries:
        return False
    priority, message = queue_line(int(count[-1]), d.service_limit, QUEUE_DIR)
    last = entries[-1]
    return (last.get("MESSAGE") == message and last.get("PRIORITY") == str(priority)
            and last.get("_SYSTEMD_UNIT") == SERVICE and last.get("SYSLOG_IDENTIFIER") == d.journal_id)


UNIT_PROPERTIES = ("LoadState", "Type", "EnvironmentFiles", "SyslogIdentifier", "ExecStart", "ActiveState",
                   "UnitFileState", "TimersMonotonic", "Unit")
_ARGV = re.compile(r"argv\[\]=([^;]*);")


def service_ok(d, unit: Mapping[str, str]) -> bool:
    """The service as systemctl show tells it: a oneshot that runs the script (by its path, or given to a
    shell), with the environment file of the machine and the identifier of the session."""
    argv = _ARGV.search(unit.get("ExecStart", ""))
    return (unit.get("LoadState") == "loaded" and unit.get("Type") == "oneshot"
            and QUEUE_ENV in unit.get("EnvironmentFiles", "").split()
            and unit.get("SyslogIdentifier") == d.journal_id
            and argv is not None and QUEUE_WATCH in argv.group(1).split())


def timer_ok(d, unit: Mapping[str, str]) -> bool:
    """The timer as systemctl show tells it: enabled, started, for the service, with the period of the session
    counted from the last run and a first run of its own."""
    monotonic = unit.get("TimersMonotonic", "")
    period = re.search(rf"\bOnUnit(?:Active|Inactive)USec={d.timer_minutes}min\s*;", monotonic)
    first = re.search(r"\bOn(?:Active|Boot|Startup)USec=", monotonic)
    return (unit.get("LoadState") == "loaded" and unit.get("ActiveState") == "active"
            and unit.get("UnitFileState") == "enabled" and unit.get("Unit") == SERVICE
            and period is not None and first is not None)


# ---------------------------------------------------------------------------
# bonus (batch): options with getopts
# ---------------------------------------------------------------------------

MKREPORT_USAGE = "usage: mkreport [-v] [-n COUNT] [-o FILE] NAME..."


def ref_report(d, logs: Mapping[str, str], names: Sequence[str], count: Optional[int] = None) -> str:
    """The report of the names: a line ``[NAME]`` then the last lines of ``NAME.log``."""
    count = d.report_count if count is None else count
    return "".join(f"[{name}]\n" + "".join(line + "\n" for line in logs[f"{name}.log"].splitlines()[-count:])
                   for name in names)


def ref_verbose(names: Sequence[str], count: int) -> str:
    return f"mkreport: {len(names)} names, {count} lines each\n"


def _logs(rnd):
    """The logs of a mkreport scenario: two plain names, one with a blank, one that starts with a dash."""
    w = rnd.sample(WORDS, 4)
    names = {"plain": [w[0], w[1]], "spaced": f"{w[2]} {w[3]}", "dashed": f"-{rnd.choice(('old', 'new', 'tmp'))}"}
    files = {f"{name}.log": _text(rnd, rnd.randint(8, 12)) for name in names["plain"]}
    odd = {f"{names['spaced']}.log": _text(rnd, rnd.randint(8, 12)),
           f"{names['dashed']}.log": _text(rnd, rnd.randint(8, 12))}
    return names, files, odd


def scenario_mkreport(d, rnd, edges: str) -> Scenario:
    names, files, odd = _logs(rnd)
    logs = {**files, **odd}
    a, b = names["plain"]
    spaced, dashed = names["spaced"], names["dashed"]
    steps = []

    def run(line, shown, count=None, verbose=False, before=""):
        used = d.report_count if count is None else count
        steps.append((line, StepResult(before + ref_report(d, logs, shown, count), 0,
                                       ref_verbose(shown, used) if verbose else ""), verbose))

    if "a" in edges:      # no option, -n, two options, -o (nothing on the standard output), a name with a blank
        run(call("mkreport", a, b), [a, b])
        run(call("mkreport", "-n", "2", a), [a], 2)
        run(call("mkreport", "-v", "-n", "1", a, b), [a, b], 1, verbose=True)
        run(call("mkreport", "-o", "report.txt", b) + '; echo "in report.txt:"; cat report.txt', [b],
            before="in report.txt:\n")
        run(call("mkreport", spaced), [spaced])
    if "b" in edges:      # options glued, a value glued to its option, -- before a name that starts with a dash
        run(call("mkreport", "-vn", "2", a), [a], 2, verbose=True)
        run(call("mkreport", "-n1", b), [b], 1)
        run(call("mkreport", "--", dashed, a), [dashed, a])
        run(call("mkreport", "-v", "-o", "all.txt", "--", dashed) + '; echo "in all.txt:"; cat all.txt', [dashed],
            verbose=True, before="in all.txt:\n")
    return Scenario(tuple(steps), files=files, odd_files=odd)


def scenario_mkreport_errors(d, rnd, edges: str) -> Scenario:
    names, files, odd = _logs(rnd)
    a = names["plain"][0]
    usage = MKREPORT_USAGE + "\n"
    letter = rnd.choice("xzqkw")
    lines = []
    if "a" in edges:      # an unknown option, no argument at all, options without a name
        lines += [(call("mkreport", f"-{letter}", a), f"mkreport: unknown option -{letter}\n" + usage),
                  ("mkreport", usage), (call("mkreport", "-n", "2"), usage)]
    if "b" in edges:      # an option without its value (alone, after another option), -v alone
        lines += [(call("mkreport", "-n"), "mkreport: option -n needs a value\n" + usage),
                  (call("mkreport", "-v", "-o"), "mkreport: option -o needs a value\n" + usage),
                  (call("mkreport", "-v"), usage)]
    return Scenario(tuple((line, StepResult("", d.usage_status, err), True) for line, err in lines), files=files,
                    odd_files=odd)


# ---------------------------------------------------------------------------
# the checks, the grade elements and the reference solutions
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Check:
    name: str                           # what bash-check calls it, and the key of its hidden series
    machine: str
    program: str                        # the file the student writes
    scenario: Callable[..., Scenario]   # (d, rnd, edges) -> the runs: edges "a", "b" (the hidden series) or "ab"


CHECKS = (
    Check("log-die", "library", SITE_LIB, scenario_log_die),
    Check("is_number", "library", SITE_LIB, scenario_is_number),
    Check("join_by", "library", SITE_LIB, scenario_join_by),
    Check("disk-report", "library", f"{BIN}/disk-report", scenario_disk_report),
    Check("user-count", "library", f"{BIN}/user-count", scenario_user_count),
    Check("export-orders", "batch", EXPORT, scenario_export),
    Check("mkreport", "batch", MKREPORT, scenario_mkreport),
    Check("mkreport-errors", "batch", MKREPORT, scenario_mkreport_errors),
    Check("queue-watch", "timers", QUEUE_WATCH, scenario_queue_watch),
)
CHECK_OF = {c.name: c for c in CHECKS}
PARTS = ("part1", "part2", "part3", "bonus")

# (title, points, part, the check whose two series give the points; None: read another way)
ELEMENTS = (
    ("log_die", 2, "part1", "log-die"),
    ("is_number", 2, "part1", "is_number"),
    ("join_by", 2, "part1", "join_by"),
    ("disk_report", 4, "part1", "disk-report"),
    ("user_count", 2, "part1", "user-count"),
    ("stops_on_error", 4, "part2", None),
    ("temp_files", 4, "part2", None),
    ("killed", 2, "part2", None),
    ("output_atomic", 2, "part2", None),
    ("one_at_a_time", 4, "part2", None),
    ("queue_watch", 4, "part3", "queue-watch"),
    ("service", 2, "part3", None),
    ("journal", 4, "part3", None),
    ("timer", 2, "part3", None),
    ("options", 4, "bonus", "mkreport"),
    ("errors", 2, "bonus", "mkreport-errors"),
)
POINTS = {name: points for name, points, _, _ in ELEMENTS}

# The reference files (the solve states write them; each question shows its own to the instructor).
# @TAG@, @DIE@, @BUSY@, @LIMIT@, @ID@, @MINUTES@, @COUNT@ and @USAGE@ are replaced by the values of the instance.
LIB_HEAD = r"""# site.sh: the functions the scripts of this site share.
# Use, in a script:   . "${SITE_LIB:-/usr/local/lib/site.sh}"
"""
LIB_LOG_DIE = r"""
log() {    # log WORD...: a message on the error output
    printf '%s: %s\n' "@TAG@" "$*" >&2
}

die() {    # die WORD...: a message, then the end of the script
    log "$@"
    exit @DIE@
}
"""
LIB_IS_NUMBER = r"""
is_number() {    # is_number VALUE: true when VALUE is made of digits only
    case $1 in
        '' | *[!0-9]*) return 1 ;;
    esac
    return 0
}
"""
LIB_JOIN_BY = r"""
join_by() {    # join_by SEPARATOR [WORD...]: the words on one line, the separator between them
    local separator=$1 line="" first=1 word
    shift
    for word in "$@"; do
        if [ "$first" = 1 ]; then
            line=$word
            first=0
        else
            line+="$separator$word"
        fi
    done
    printf '%s\n' "$line"
}
"""
EXPORT_HEAD = r"""#!/bin/bash
# export-orders: write the orders of the day, sorted by customer, in $EXPORT_DIR/orders.txt
# (fetch-orders prints them, one per line; its lines that start with # are comments)
"""
# export-orders after each of the four steps of part 2 (the last one is the reference solution)
EXPORT_STEPS = (
    EXPORT_HEAD + r"""set -euo pipefail

work=/tmp/export-orders.work
echo "# orders of $ORDERS_DAY" > "$EXPORT_DIR/orders.txt"
fetch-orders | { grep -v '^#' || true; } | sort -t ';' -k 2,2 > "$work"
check-orders "$work"
cat "$work" >> "$EXPORT_DIR/orders.txt"
count=$(wc -l < "$work")
rm "$work"
echo "export done: $count orders"
""",
    EXPORT_HEAD + r"""set -euo pipefail

work=$(mktemp)
trap 'rm -f "$work"' EXIT

echo "# orders of $ORDERS_DAY" > "$EXPORT_DIR/orders.txt"
fetch-orders | { grep -v '^#' || true; } | sort -t ';' -k 2,2 > "$work"
check-orders "$work"
cat "$work" >> "$EXPORT_DIR/orders.txt"
count=$(wc -l < "$work")
echo "export done: $count orders"
""",
    EXPORT_HEAD + r"""set -euo pipefail

work=$(mktemp)
new=$(mktemp "$EXPORT_DIR/orders.txt.XXXXXX")
trap 'rm -f "$work" "$new"' EXIT

echo "# orders of $ORDERS_DAY" > "$new"
fetch-orders | { grep -v '^#' || true; } | sort -t ';' -k 2,2 > "$work"
check-orders "$work"
cat "$work" >> "$new"
count=$(wc -l < "$work")
chmod 644 "$new"
mv "$new" "$EXPORT_DIR/orders.txt"
echo "export done: $count orders"
""",
    EXPORT_HEAD + r"""set -euo pipefail

exec 9> "$EXPORT_DIR/orders.lock"
if ! flock -n 9; then
    echo "export-orders: another copy is running" >&2
    exit @BUSY@
fi

work=$(mktemp)
new=$(mktemp "$EXPORT_DIR/orders.txt.XXXXXX")
trap 'rm -f "$work" "$new"' EXIT

echo "# orders of $ORDERS_DAY" > "$new"
fetch-orders | { grep -v '^#' || true; } | sort -t ';' -k 2,2 > "$work"
check-orders "$work"
cat "$work" >> "$new"
count=$(wc -l < "$work")
chmod 644 "$new"
mv "$new" "$EXPORT_DIR/orders.txt"
echo "export done: $count orders"
""",
)
# which elements of part 2 each step brings
EXPORT_STEP_ELEMENTS = (("stops_on_error",), ("temp_files", "killed"), ("output_atomic",), ("one_at_a_time",))

SOLUTIONS = {
    "site.sh": LIB_HEAD + LIB_LOG_DIE + LIB_IS_NUMBER + LIB_JOIN_BY,
    "disk-report": r"""#!/bin/bash
# disk-report LIMIT FILE: the file systems of FILE (lines "MOUNT USE") used at LIMIT % or more
. "${SITE_LIB:-/usr/local/lib/site.sh}"

[ "$#" -eq 2 ] || die "usage: disk-report LIMIT FILE"
limit=$1
file=$2
is_number "$limit" || die "not a number: $limit"
[ -r "$file" ] || die "cannot read $file"

full=()
total=0
while read -r mount use; do
    total=$((total + 1))
    if [ "$use" -ge "$limit" ]; then
        full+=("$mount")
    fi
done < "$file"
join_by ", " "${full[@]}"
log "${#full[@]} of $total file systems at $limit% or more"
""",
    "user-count": r"""#!/bin/bash
# user-count FILE SHELL...: how many accounts of FILE (the format of /etc/passwd) have each shell
. "${SITE_LIB:-/usr/local/lib/site.sh}"

count_shell() {    # count_shell FILE SHELL: print the number of accounts of FILE whose shell is SHELL
    local file=$1 shell=$2 count=0 name rest last
    while IFS=: read -r name rest; do
        last=${rest##*:}
        if [ "$last" = "$shell" ]; then
            count=$((count + 1))
        fi
    done < "$file"
    echo "$count"
}

[ "$#" -ge 2 ] || die "usage: user-count FILE SHELL..."
file=$1
shift
[ -r "$file" ] || die "cannot read $file"
for shell in "$@"; do
    echo "$shell $(count_shell "$file" "$shell")"
done
""",
    "export-orders": EXPORT_STEPS[-1],
    "queue-watch": r"""#!/bin/bash
# queue-watch: tell how many jobs wait in the queue, in a line for the journal of systemd
# (the environment: QUEUE_DIR, the directory of the queue; QUEUE_LIMIT, the number of jobs that is too many)
dir=${QUEUE_DIR:-/var/spool/queue}
limit=${QUEUE_LIMIT:-@LIMIT@}

if [ ! -d "$dir" ]; then
    echo "<3>no queue directory $dir"
    exit 1
fi
count=0
for job in "$dir"/*.job; do
    if [ -e "$job" ]; then
        count=$((count + 1))
    fi
done
if [ "$count" -ge "$limit" ]; then
    echo "<4>$count jobs waiting in $dir, limit $limit"
else
    echo "<6>$count jobs waiting in $dir"
fi
""",
    SERVICE: f"""[Unit]
Description=Watch the job queue

[Service]
Type=oneshot
EnvironmentFile={QUEUE_ENV}
SyslogIdentifier=@ID@
ExecStart={QUEUE_WATCH}
""",
    TIMER: """[Unit]
Description=Watch the job queue regularly

[Timer]
OnActiveSec=1min
OnUnitActiveSec=@MINUTES@min

[Install]
WantedBy=timers.target
""",
    "mkreport": r"""#!/bin/bash
# mkreport [-v] [-n COUNT] [-o FILE] NAME...: the last lines of the log NAME.log of each name
usage() {
    echo "usage: mkreport [-v] [-n COUNT] [-o FILE] NAME..." >&2
    exit @USAGE@
}

verbose=0
count=@COUNT@
output=""
while getopts ":vn:o:" option; do
    case $option in
        v) verbose=1 ;;
        n) count=$OPTARG ;;
        o) output=$OPTARG ;;
        :)
            echo "mkreport: option -$OPTARG needs a value" >&2
            usage ;;
        *)
            echo "mkreport: unknown option -$OPTARG" >&2
            usage ;;
    esac
done
shift $((OPTIND - 1))
[ "$#" -ge 1 ] || usage

if [ -n "$output" ]; then
    exec > "$output"
fi
for name in "$@"; do
    echo "[$name]"
    tail -n "$count" -- "$name.log"
done
if [ "$verbose" = 1 ]; then
    echo "mkreport: $# names, $count lines each" >&2
fi
""",
}
# where each reference file goes: (machine, path, mode, part)
SOLUTION_FILES = {
    "site.sh": ("library", SITE_LIB, 0o644, "part1"),
    "disk-report": ("library", f"{BIN}/disk-report", 0o755, "part1"),
    "user-count": ("library", f"{BIN}/user-count", 0o755, "part1"),
    "export-orders": ("batch", EXPORT, 0o755, "part2"),
    "queue-watch": ("timers", QUEUE_WATCH, 0o755, "part3"),
    SERVICE: ("timers", SERVICE_FILE, 0o644, "part3"),
    TIMER: ("timers", TIMER_FILE, 0o644, "part3"),
    "mkreport": ("batch", MKREPORT, 0o755, "bonus"),
}
ENABLE_TIMER = f"systemctl daemon-reload && systemctl enable --now {TIMER}"


def fill(text: str, d) -> str:
    """A reference text with the values of the instance."""
    return (text.replace("@TAG@", d.log_tag).replace("@DIE@", str(d.die_status))
            .replace("@BUSY@", str(d.busy_status)).replace("@LIMIT@", str(d.queue_limit))
            .replace("@ID@", d.journal_id).replace("@MINUTES@", str(d.timer_minutes))
            .replace("@COUNT@", str(d.report_count)).replace("@USAGE@", str(d.usage_status)))


def solution(name: str, d) -> str:
    return fill(SOLUTIONS[name], d)


def hidden_scenario(d, check: Check, i: int) -> Scenario:
    """The hidden series *i* (1 or 2) of a check."""
    return check.scenario(d, _rnd(d, f"hidden:{check.name}:{i}"), "ab"[i - 1])


def sample_scenario(d, check: Check) -> Scenario:
    """The runs of bash-check: every case of the two hidden series, on other values."""
    return check.scenario(d, _rnd(d, f"sample:{check.name}"), "ab")


def machine_cases(d, machine: str):
    """What the check of a machine needs: the files of its work directory, those with odd names, the commands
    that finish the directories, the cases of each check, and every case."""
    files: Dict[str, str] = {}
    odd_files: Dict[str, str] = {}
    setup: List[str] = []
    cases: Dict[str, List[ProgramCase]] = {}
    for check in CHECKS:
        if check.machine != machine:
            continue
        cases[check.name] = []
        for i in (1, 2):
            root = f"{check.name}.{i}"
            sc = hidden_scenario(d, check, i)
            files.update({f"{root}/{name}": text for name, text in sc.files.items()})
            odd_files.update({f"{root}/{name}": text for name, text in sc.odd_files.items()})
            setup.append(f"mkdir -p {root}" + (f" && ( cd {root} && {' && '.join(sc.setup)} )" if sc.setup else ""))
            steps = scenario_steps(root, sc)
            cases[check.name].append(ProgramCase(key=root, command=steps_cmd([step for step, _ in steps]),
                                                 expected=steps_expected(steps)))
    return files, odd_files, setup, cases, [c for cs in cases.values() for c in cs]


def machine_check(d, machine: str) -> str:
    """The command of the test of a machine that runs its hidden series."""
    files, odd_files, setup, _, every = machine_cases(d, machine)
    return check_cmd(files, every, timeout=CASE_TIMEOUT, odd_files=odd_files, setup=setup)


# bash-check and the samples of the machines

def sample_dir(check: Check) -> str:
    return f"{SAMPLES}/{check.name}"


# the driver of the students' sample directory, started from a root shell, leaves nothing that admin cannot remove
NEW_RUN = "rm -rf export tmp state\n"
GIVE_BACK = """[ "$(id -u)" -ne 0 ] || trap 'chown -R --reference=. export tmp state' EXIT     # root gives its files back
"""


def sample_setup_cmd(d, check: Check) -> str:
    """The command that makes the sample directory of a check again (initial runs it)."""
    directory = sample_dir(check)
    sc = sample_scenario(d, check)
    if "scenario" in sc.files:       # this copy alone: the checks run the driver as it is, in directories of their own
        sc = replace(sc, files={**sc.files, "scenario": sc.files["scenario"].replace(NEW_RUN, GIVE_BACK + NEW_RUN)})
    return " && ".join([f"rm -rf {directory}", f"mkdir -p {directory}", f"cd {directory}"] + scenario_setup(sc))


def check_command(d, check: Check) -> str:
    """What bash-check runs for a check: the runs of its sample, in a new directory that holds the files of its
    sample directory (what a student did there never changes a check)."""
    sc = sample_scenario(d, check)
    steps = steps_cmd([step for step, _ in scenario_steps(None, sc)])
    inner = " && ".join(['d=$(mktemp -d)', 'cd "$d"'] + scenario_setup(sc) + [steps])
    return "sh -c " + shlex.quote(f'{inner}; s=$?; cd / && rm -rf "$d"; exit $s')


def sample_expected(d, check: Check) -> str:
    return steps_expected(scenario_steps(None, sample_scenario(d, check)))


def check_entries(d, machine: str) -> List[CheckEntry]:
    return [CheckEntry(name=check.name, program=check.program, command=check_command(d, check),
                       expected=f"{EXPECTED_DIR}/{check.name}.out") for check in CHECKS if check.machine == machine]


def expected_files(d, machine: str) -> Dict[str, str]:
    """The expected outputs bash-check compares with, by path."""
    return {f"{EXPECTED_DIR}/{check.name}.out": sample_expected(d, check)
            for check in CHECKS if check.machine == machine}


@dataclass(slots=True)
class Data(Data0):
    seed: int = 0
    log_tag: str = ""          # part 1: the first word of the lines of log
    die_status: int = 0        # part 1: the exit status of die
    busy_status: int = 0       # part 2: the exit status of a copy of export-orders refused by the lock
    queue_limit: int = 0       # part 3: the default limit of queue-watch
    service_limit: int = 0     # part 3: the limit of the queue of the machine (the environment file)
    queue_jobs: int = 0        # part 3: the jobs waiting in the queue of the machine at the start
    journal_id: str = ""       # part 3: the identifier of the service in the journal
    timer_minutes: int = 0     # part 3: the period of the timer
    report_count: int = 0      # bonus: the default of mkreport -n
    usage_status: int = 0      # bonus: the exit status of a usage error of mkreport

    @classmethod
    def generate(cls):
        d = cls()
        d.seed = random.randint(1, 10 ** 9)
        rnd = random.Random(d.seed)
        d.log_tag = rnd.choice(LOG_TAGS)
        d.die_status = rnd.choice(DIE_STATUSES)
        d.busy_status = rnd.choice(BUSY_STATUSES)
        d.queue_limit = rnd.choice(QUEUE_LIMITS)
        d.service_limit = rnd.choice(SERVICE_LIMITS)
        d.queue_jobs = rnd.randint(2, d.service_limit - 2)
        d.journal_id = rnd.choice(JOURNAL_IDS)
        d.timer_minutes = rnd.choice(TIMER_MINUTES)
        d.report_count = rnd.choice(REPORT_COUNTS)
        d.usage_status = rnd.choice(USAGE_STATUSES)
        d.nets.lan = random_ipv4networks(masks=24, from_private_network=True,
                                         exclude=[IPv4Network("10.0.0.0/16"), IPv4Network("172.17.0.0/16")])[0]
        d.ips.library, d.ips.batch, d.ips.timers = random_ipv4s(d.nets.lan, 3)
        return d


def shop_orders(d) -> str:
    """The orders of the shop on the machine batch (what its fetch-orders prints)."""
    return orders_file(_orders(_rnd(d, "machine:orders"), 6))


def previous_export(d) -> str:
    """The orders.txt the machine batch starts with."""
    return exported("2026-03-13", _orders(_rnd(d, "machine:previous"), 4))


def queue_files(d) -> List[str]:
    """The files of the queue of the machine timers at the start."""
    rnd = _rnd(d, "machine:queue")
    return ([f"{QUEUE_DIR}/order-{n}.job" for n in sorted(rnd.sample(range(1000, 9999), d.queue_jobs))]
            + [f"{QUEUE_DIR}/upload.tmp"])


# ---------------------------------------------------------------------------
# NetScheme
# ---------------------------------------------------------------------------


class NetScheme(NetScheme0):
    _machine_specs = {
        "library": {"image": BASE_IMAGE, "shell": LOGIN_SHELL, "color": "lightyellow"},
        "batch": {"image": BASE_IMAGE, "shell": LOGIN_SHELL, "color": "lightgreen"},
        "timers": {**SYSTEMD_MACHINE, "shell": LOGIN_SHELL, "color": "lightblue"},
    }
    _network_specs = {"lan": {"color": "lightyellow"}}
    _topology = {"lan": {"library": 0, "batch": 0, "timers": 0}}

    def __init__(self, data, running_lab_name):
        super().__init__(data=data, running_lab_name=running_lab_name)
        d = self.data
        self.net_config = {m: [([getattr(d.ips, m)], [])] for m in MACHINES}
        self.informations = (
            no_tr("## ") + title + no_tr("\n")
            + tr("**Contents**\n") + info_toc()
            + info_subtitle(tr("Functions"), tag="functions")
            + tr("""

A **function** is a group of commands with a name. It is called like a command, with arguments:

```
greet() {
    echo "Hello, $1"
}

greet world
```

- In a function, `$1`, `$2`, `$#` and `"$@"` are the arguments **of the function**; those of the script
  are back when it returns.
- A function is defined before the line that calls it: a script starts with its functions.
- A variable set in a function is a variable of the whole script, unless the function declares it with
  **`local`**: `local count=0 name`. Declare every working variable of a function `local`: a function
  that changes `i`, `line` or `IFS` behind the back of its caller is a bug that takes hours to find.
- A function **returns a status**, as a command does: `return N` (0 to 255), or else the status of its
  last command. So `is_root() { [ "$(id -u)" -eq 0 ]; }` is used as `if is_root; then ... fi`.
- A function **gives a text back by printing it**; its caller takes it with `$(...)`:
  `today=$(timestamp)`.
- `exit` in a function ends the **script**. But a function called inside `$(...)` or in a pipeline runs
  in a copy of the shell (a subshell): there `exit` only ends the copy, and a variable it sets is lost.

| what you write | what happens |
|----------------|--------------|
| `local v=$(command)` | the status is the one of `local`, always 0: write `local v`, then `v=$(command)` |
| a function whose last line is `[ -n "$x" ] && echo "$x"` | it returns 1 when `$x` is empty: use `if`, or end with `return 0` |
| `return 300` | the status is 44: only 0 to 255 count |
| `f() { echo x }` on one line | a syntax error: a `;` is needed before `}` |
""")
            + info_subtitle(tr("A library of functions"), tag="library")
            + tr("""

Functions that several scripts need go into one file, which each script **reads into itself** with `.`
(a dot; bash also says `source`):

```
# /usr/local/lib/mylib.sh
is_root() { [ "$(id -u)" -eq 0 ]; }
timestamp() { date +%Y-%m-%dT%H:%M:%S; }
```

```
#!/bin/bash
. /usr/local/lib/mylib.sh

if ! is_root; then
    echo "run me as root" >&2
    exit 1
fi
echo "$(timestamp) start"
```

- The file is read **by the shell of the script**, not run as another program: its functions and its
  variables stay. It needs neither a `#!` line nor the execute bit.
- A library only **defines** functions and a few constants. It prints nothing, sets no option of the
  shell and never calls `exit` outside a function: an `exit` in a file read with `.` ends the script
  that reads it.
- When the file is missing, `.` fails with a message and the script goes on without the functions,
  unless it stops at the first error (section @@ref:strict@@).
- A script can let its user name another copy of the library, for a test:
  `. "${MYLIB:-/usr/local/lib/mylib.sh}"` reads the file that the variable `MYLIB` names, and the
  usual one when it is not set.
- Try a function in a shell of its own: `bash -c '. /usr/local/lib/mylib.sh; is_root; echo $?'`.
""")
            + info_subtitle(tr("Stopping at the first error"), tag="strict")
            + tr("""

By default a script **goes on after a command that failed**: `cd "$dir"` fails, and the next line,
`rm -rf ./*`, runs in the wrong directory. Three options, set at the top of the script, change that:

```
#!/bin/bash
set -euo pipefail
```

| option | effect |
|--------|--------|
| `set -e` | the script ends as soon as a command fails (a status other than 0), with that status |
| `set -u` | a variable that was never set is an error (`NAME: unbound variable`, status 1), not an empty text |
| `set -o pipefail` | a pipeline fails when **any** of its commands fails; by default only the last one counts: `false | true` succeeds |

`set -e` does not look at every command. It **ignores** a failure:

- in the condition of `if`, `while` and `until`, and after `!`;
- on the left of `&&` or `||`: `grep -q x FILE || echo "no x"` is a way to say "this may fail";
- of every command of a pipeline but the last one (hence `pipefail`);
- inside a function called in one of these places: in `if check_all; then`, nothing in `check_all`
  stops the script.

And some commands "fail" although nothing is wrong:

| command | when | usual cure |
|---------|------|------------|
| `grep PATTERN` | no line matches: status 1 (2 is a real error) | `grep ... || true`; in a pipeline `{ grep ... || true; }` |
| `((count++))` | the value was 0: status 1 | `count=$((count + 1))` |
| `[ -n "$x" ] && echo "$x"` | `$x` is empty: status 1 | `if [ -n "$x" ]; then ... fi` |
| `local v=$(command)` | the failure of `command` is hidden | `local v`, then `v=$(command)` |
| `command | head -n 1` under `pipefail` | `command` is cut short: status 141 | `command | head -n 1 || true` |
| `"$1"` under `set -u`, without argument | unbound variable | `"${1:-}"`, or test `$#` first |

- `command || true` accepts a failure; `${NAME:-}` accepts a variable that is not set; `${NAME:?message}`
  demands it, with a message of yours.
- `set -e` is a safety net, not a way to handle errors: where a failure is expected, test it
  (`if ! command; then ... fi`).
- `trap 'echo "error line $LINENO: $BASH_COMMAND" >&2' ERR` tells where a script stopped.
""")
            + info_subtitle(tr("Temporary files and traps"), tag="cleanup")
            + tr("""

A fixed name such as `/tmp/myscript.tmp` is wrong twice: two runs at the same time write into the same
file, and anybody can create that name first. **`mktemp`** creates a new file, with a name nobody could
guess, and prints the name:

```
work=$(mktemp)
dir=$(mktemp -d)
page=$(mktemp /srv/www/index.html.XXXXXX)
```

- `mktemp` alone creates a file such as `/tmp/tmp.Xk3vB9qZ2a`; `-d` a directory; with a path, the file
  is created there and the `X` are replaced.
- Without a path, the file is created in the directory the variable **`TMPDIR`** names, `/tmp` when it
  is not set.
- The file has the mode 600 (a directory 700): only its owner reads it.

A temporary file must go **however the script ends**. `trap 'COMMANDS' EXIT` gives bash commands to run
when the script ends: after its last line, at an `exit`, when `set -e` stops it:

```
work=$(mktemp)
trap 'rm -f "$work"' EXIT
```

- The commands are between **single quotes**: `$work` is read when the trap runs.
- Set the trap right after the file is created. Under `set -u`, every variable it names must be set by
  then.
- The exit status of the script is kept.
- A new `trap ... EXIT` replaces the one before: one trap that removes everything is the simplest.

**Signals.** `kill PID` sends the signal TERM, Ctrl-C sends INT; `kill -9 PID` sends KILL, which no
program can catch.

- bash runs the `EXIT` trap when a TERM ends the script: `trap ... EXIT` alone covers a `kill`. It does
  so at once, even while a command of the script is running (that command is left running).
- `trap 'COMMANDS' TERM` replaces the effect of the signal: bash runs the commands once the command it
  is waiting for has ended, and then **the script goes on**, unless the commands end with `exit`.
- After a KILL nothing runs: the files of the script stay; its locks (section @@ref:lock@@) are given
  back by the kernel.
""")
            + info_subtitle(tr("Replacing a file in one move"), tag="atomic")
            + tr("""

`command > report.txt` empties `report.txt` **first**, then fills it little by little: a program that
reads it meanwhile sees half a file, and when the command fails the old content is gone. The safe way is
to write a new file **beside** the old one, then give it the name:

```
new=$(mktemp /srv/www/index.html.XXXXXX)
build-page > "$new"
chmod 644 "$new"
mv "$new" /srv/www/index.html
```

- Inside one file system `mv` only changes a name: a reader sees the old file or the new one, never a
  mix. From `/tmp` to another file system `mv` copies, which is no longer one move: hence the new file
  in the directory of the old one.
- `mktemp` creates its files with the mode **600**, and `mv` keeps the mode: `chmod` before `mv` when
  others must read the result.
- Until the `mv` nothing has changed: a script that fails or is killed before it leaves the old file
  whole. Its trap removes the new file; after the `mv`, `rm -f` of the old name of the new file does
  nothing and says nothing.
""")
            + info_subtitle(tr("One copy at a time"), tag="lock")
            + tr("""

A job started every five minutes that sometimes lasts ten ends up running twice at once. **`flock`**
makes the second copy give up (or wait), with a lock the kernel holds on an open file:

```
exec 8> /run/lock/nightly.lock
if ! flock -n 8; then
    echo "nightly: already running" >&2
    exit 1
fi
```

- `exec 8> FILE` opens `FILE` on the descriptor 8 for the rest of the script (a number of your choice
  from 3 to 9). `flock -n 8` takes the lock, or fails at once with the status 1 when another process
  holds it; without `-n` it waits.
- The lock belongs to the open file, not to its name: it ends when the script ends, **however it ends**,
  `kill -9` included. There is nothing to clean, and the lock file is never removed.
- A file "I am running" that the script creates at its start and removes at its end is not a lock: two
  copies can both find it missing, and a killed script leaves it for ever.
- The commands the script starts inherit the descriptor: the lock lasts until the last of them has
  ended.
- Take the lock **before any work**.
- For one command: `flock -n FILE COMMAND ARGUMENT...` (status 1 when the lock is taken; `-E N` chooses
  that status).
""")
            + info_subtitle(tr("Scripts that run unattended"), tag="unattended")
            + tr("""

A script started by a systemd timer (or by cron) runs **without a terminal and without you**:

- its environment is not the one of your shell: a short `PATH`, none of the variables of your
  `.bashrc`. Give it what it needs in the unit (`Environment=`, `EnvironmentFile=`), and defaults in
  the script (`${NAME:-default}`);
- what it prints goes to the **journal**; nobody answers a question it asks;
- its **exit status** is all the system knows of it: a service whose script ends with a status other
  than 0 is `failed`.

A service that runs a script once, and the timer that starts it:

```
# /etc/systemd/system/cleanup.service
[Unit]
Description=Remove the old uploads

[Service]
Type=oneshot
EnvironmentFile=/etc/default/cleanup
SyslogIdentifier=cleanup
ExecStart=/usr/local/bin/cleanup-uploads
```

```
# /etc/systemd/system/cleanup.timer
[Unit]
Description=Remove the old uploads every hour

[Timer]
OnActiveSec=30s
OnUnitActiveSec=1h

[Install]
WantedBy=timers.target
```

- `Type=oneshot`: the service is a command that ends, not a daemon.
- `EnvironmentFile=` names a file of lines `NAME=value` (no `export`), which systemd reads: the settings
  of a machine stay out of the script and out of the unit.
- `SyslogIdentifier=` is the name the lines of the service carry in the journal (by default the name of
  the program): `journalctl -t cleanup`.
- A line the script prints that starts with **`<N>`** gets the priority N in the journal, and the
  prefix is removed: `<3>` an error, `<4>` a warning, `<5>` a notice, `<6>` information (the priority of
  a line without prefix), `<7>` debug. `journalctl -p warning` then shows the warnings and worse.
- `OnUnitActiveSec=1h` starts the service one hour after its last start; alone, it never starts a
  service that has never run: `OnActiveSec=` (counted from the start of the timer) or `OnBootSec=`
  gives the first run. A timer starts the service of the same name.
- No comment at the end of a line of a unit file: systemd takes it for a part of the value.
- Starting a service and reading the lines of the services in the journal need root: as an ordinary user,
  `journalctl` shows your own messages only, or nothing.
- After a unit file is written or changed: `systemctl daemon-reload`. A timer is enabled and started
  (`systemctl enable --now cleanup.timer`); its service is not enabled: the timer starts it.

| command | shows |
|---------|-------|
| `systemctl start cleanup.service` | runs the service now and waits for its end |
| `systemctl status cleanup.service` | its last run: the exit status, the last lines |
| `journalctl -u cleanup.service -n 20` | its last lines in the journal |
| `journalctl -t cleanup -p warning` | the lines of an identifier, by priority |
| `journalctl -t cleanup -n 1 -o verbose` | every field of the last line: `PRIORITY`, `SYSLOG_IDENTIFIER`, `_SYSTEMD_UNIT` |
| `systemctl list-timers` | the next and the last run of each timer |

Cron, the calendars of the timers and the journal are the subject of the lab *Scheduled tasks and logs*.
""")
            + info_subtitle(tr("Options: getopts"), tag="getopts")
            + tr("""

`getopts` reads the options of a script the way the commands of the system read theirs: `-v`, `-s 5`,
`-s5`, `-vs 5`, and `--` to end the options.

```
verbose=0
size=10
while getopts ":vs:" option; do
    case $option in
        v) verbose=1 ;;
        s) size=$OPTARG ;;
        :) echo "option -$OPTARG needs a value" >&2; exit 1 ;;
        *) echo "unknown option -$OPTARG" >&2; exit 1 ;;
    esac
done
shift $((OPTIND - 1))
```

- The first argument of `getopts` lists the letters; a letter followed by `:` takes a value, which the
  loop finds in `$OPTARG`.
- With a `:` **in front** of the list, getopts prints nothing itself and reports the mistakes to the
  loop: the option is `?` for an unknown letter and `:` for a missing value, with the letter in
  `$OPTARG`. Without that `:`, getopts prints its own message (`illegal option -- x`), the option is `?`
  in both cases and `$OPTARG` is not set.
- `$OPTIND` is the number of the next argument to read: after the loop, `shift $((OPTIND - 1))` drops
  the options, and the `--` that ended them; `"$@"` then holds the other arguments.
- The options come first: getopts stops at the first argument that is not an option.
- A value that looks like an option is taken as the value: in `-s -v`, the size is `-v`.
- No long options: getopts reads `--verbose` as the letters `-`, `v`, `e`, `r`...
- After `--` a name may start with a dash; the command it is given to must be told as well:
  `tail -n 3 -- "$file"`.
- In a function, declare `local OPTIND` before the loop: else a second call starts where the first one
  stopped.
""")
            + info_subtitle(tr("Debugging"), tag="debug")
            + tr("""

- `bash -n SCRIPT` reads a script without running it: the syntax errors, with a line number (often the
  end of the file for an `if` or a quote that was never closed).
- `bash -x SCRIPT ARGUMENTS` prints each command after a `+`, with its values, before running it.
  `set -x` and `set +x` in the script do it for a few lines.
- `trap '...' ERR` (section @@ref:strict@@) names the line where `set -e` stopped the script.
- `declare -p NAME` shows a variable with its kind (`-a` an array, `-x` exported); `declare -f NAME`
  shows a function as bash read it; `type NAME` tells whether a name is a function, a builtin or a file.
- **shellcheck** reads a script and warns about most of the mistakes of this course: `local v=$(...)`,
  a `read` without `-r`, a variable without quotes, a `cd` without `|| exit`. It is not installed on
  the machines of this lab; on your own Debian machine it is the package `shellcheck`.
""")
            + info_subtitle(tr("What sh does not have"), tag="sh")
            + tr("""

On Debian `/bin/sh` is `dash`, a small and fast shell that follows the POSIX standard. A script that
starts with `#!/bin/sh`, a line of a `Makefile` and a command of cron are read by it. What this course
uses and dash does not have:

| bash | in `sh` (dash) | form that works in both |
|------|----------------|-------------------------|
| `[[ $a == b* ]]` | `[[: not found` | `case $a in b*) ... ;; esac` |
| `[ "$a" == "$b" ]` | `unexpected operator` | `[ "$a" = "$b" ]` |
| arrays: `a=(x y)`, `"${a[@]}"` | a syntax error | `set -- x y`, then `"$@"` |
| `${v,,}`, `${v//a/b}`, `${v:1:2}` | `Bad substitution` | `tr`, `sed`, `cut` |
| `((n++))` | `not found` | `n=$((n + 1))` |
| `source FILE` | `source: not found` | `. FILE` |
| `function f { ...; }` | a syntax error | `f() { ...; }` |
| `<<< "$text"`, `<(command)` | a syntax error | `printf '%s\\n' "$text" | ...`, a temporary file |
| `$'a\\tb'`, `{1..5}`, `echo -e` | left as they are | `printf 'a\\tb\\n'`, `seq 1 5` |
| `trap ... ERR`, `$RANDOM`, `declare` | unknown | |
| the `EXIT` trap when a TERM ends the script | not run | `trap 'exit 1' TERM` beside it |

`local`, `$((...))`, `${v%.*}`, `${v##*/}`, `${v:-default}`, `getopts`, `trap ... EXIT` and, in the dash
of Debian 13, `set -o pipefail` work in both.

The first line of a script says which shell reads it. A script that uses anything of the left column
starts with `#!/bin/bash`, and is run by its name or with `bash SCRIPT`, never with `sh SCRIPT`, which
does not look at the first line.
""")
            + info_subtitle(tr("Quick reference"), tag="reference")
            + tr("""

| goal | bash |
|------|------|
| a function | `name() { local v=$1; ...; }` |
| its status, its text | `return N`; `echo "$result"`, taken with `$(name ...)` |
| read a library | `. "${MYLIB:-/usr/local/lib/mylib.sh}"` |
| stop at the first error | `set -euo pipefail` |
| accept a failure, an unset variable | `command || true`, `"${NAME:-}"` |
| a temporary file, removed at the end | `work=$(mktemp)`, `trap 'rm -f "$work"' EXIT` |
| replace a file in one move | `new=$(mktemp "$file.XXXXXX")`, ..., `chmod 644 "$new"`, `mv "$new" "$file"` |
| one copy at a time | `exec 8> "$lock"`, `flock -n 8 || exit 1` |
| a line with a priority for the journal | `echo "<4>disk almost full"` |
| run a service now, read its lines | `systemctl start NAME.service`, `journalctl -t IDENTIFIER -n 5` |
| after a change of a unit file | `systemctl daemon-reload` |
| options | `while getopts ":vs:" option; do case $option in ... esac; done`, `shift $((OPTIND - 1))` |
| check, trace | `bash -n SCRIPT`, `bash -x SCRIPT` |
""")
        )

    # -- states ------------------------------------------------------------------

    @sre_state(user_allowed=False)
    def initial(self):
        """Addresses, the sample directories, bash-check and its expected outputs on each machine; the given
        script of batch with its two commands; the queue of timers and its environment file."""
        d = self.data
        for m, nc in self.net_config.items():
            set_net_config_entry(net_scheme=self, machine_name=m, nc_entry=nc)
            lock_root_password(self, m)
            self.file(m, HOSTS, "127.0.0.1\tlocalhost\n"
                      + "".join(f"{getattr(d.ips, x).ip}\t{x}\n" for x in MACHINES))
            self.file(m, CHECK, check_script(check_entries(d, m), command_name="bash-check",
                                             expected_dir=EXPECTED_DIR), permissions=0o755)
            for path, text in expected_files(d, m).items():
                self.file(m, path, text)
        for m in ("library", "batch"):
            set_ip_forward(net_scheme=self, machine_name=m, ip_forward=False)
        self.cmd("timers", "sysctl -w net.ipv4.ip_forward=0 >/dev/null")
        self.cmd("timers", "systemctl disable isc-dhcp-server >/dev/null 2>&1; systemctl reset-failed; true")
        for check in CHECKS:
            self.cmd(check.machine, sample_setup_cmd(d, check))
        for m in MACHINES:
            self.cmd(m, f"chown -R {OWNER} {SAMPLES} {EXPECTED_DIR}")
        # batch: the fragile script, the two commands it calls, the orders of the shop and yesterday's export
        self.file("batch", EXPORT, FRAGILE_EXPORT, permissions=0o755)
        self.file("batch", FETCH, FETCH_ORDERS, permissions=0o755)
        self.file("batch", CHECK_ORDERS, CHECK_ORDERS_PROGRAM, permissions=0o755)
        self.file("batch", SHOP_ORDERS, shop_orders(d))
        self.file("batch", f"{EXPORT_DIR}/orders.txt", previous_export(d))
        self.cmd("batch", f"chown -R {OWNER} {EXPORT_DIR}")
        # timers: the queue of the machine and the environment file of the service
        self.file("timers", QUEUE_ENV, queue_env(d))
        self.cmd("timers", f"mkdir -p {QUEUE_DIR} && touch " + " ".join(queue_files(d)))
        # the sysv start of isc-dhcp-server can fail after the reset above (as in linux-scheduling): once
        # systemd has finished booting, it is stopped, masked and its failure cleared
        self.cmd("timers", WAIT_FOR_SYSTEMD_CMD, timeout=45, step=2)
        self.cmd("timers", "systemctl stop isc-dhcp-server >/dev/null 2>&1; systemctl mask isc-dhcp-server "
                           ">/dev/null 2>&1; systemctl reset-failed isc-dhcp-server >/dev/null 2>&1; true", step=2)

    def _solve(self, part: str):
        d = self.data
        for name, (machine, path, mode, its_part) in SOLUTION_FILES.items():
            if its_part == part:
                self.file(machine, path, solution(name, d), permissions=mode)
        if part == "part3":
            self.cmd("timers", ENABLE_TIMER, step=2)

    @sre_state(user_allowed=False,
               description=tr("Part 1: solution (the library and the two scripts of library).",
                              fr="Partie 1 : solution (la bibliothèque et les deux scripts de la machine library)."))
    def solve_part1(self):
        self._solve("part1")

    @sre_state(user_allowed=False,
               description=tr("Part 2: solution (export-orders of batch after the four steps).",
                              fr="Partie 2 : solution (export-orders de la machine batch après les quatre étapes)."))
    def solve_part2(self):
        self._solve("part2")

    @sre_state(user_allowed=False,
               description=tr("Part 3: solution (queue-watch of timers, its service and its timer).",
                              fr="Partie 3 : solution (queue-watch de la machine timers, son service et son timer)."))
    def solve_part3(self):
        self._solve("part3")

    @sre_state(user_allowed=False, description=tr("Bonus: solution (mkreport of batch).",
                                                  fr="Bonus : solution (mkreport de la machine batch)."))
    def solve_bonus(self):
        self._solve("bonus")

    @sre_state(user_allowed=False, description=tr("Reference solution: every part and the bonus.",
                                                  fr="Solution de référence : toutes les parties et le bonus."))
    def final(self):
        for part in PARTS:
            self._solve(part)


# ---------------------------------------------------------------------------
# Grade
# ---------------------------------------------------------------------------

ELEMENT_CHECK = {name: check for name, _, _, check in ELEMENTS}
ELEMENT_PART = {name: part for name, _, part, _ in ELEMENTS}
SOURCE_LINE = '. "${SITE_LIB:-/usr/local/lib/site.sh}"'


class Grade(Grade0):
    def __init__(self, net_scheme):
        super().__init__(net_scheme=net_scheme)
        self.section_fmt = [("N", 1), ("N", 2), ("l", 3), ("N", 4)]

    def grade(self):
        d = self.get_data()

        # one test per machine for the hidden series, registered on every pass
        runs, cases = {}, {}
        for m in MACHINES:
            files, odd_files, setup, machine_cases_of, every = machine_cases(d, m)
            cases.update(machine_cases_of)
            output, _ = self.test(m, check_cmd(files, every, timeout=CASE_TIMEOUT, odd_files=odd_files, setup=setup),
                                  timeout=CHECK_TIMEOUT, allow_error=True)
            runs[m] = parse_runs(output)
        # part 3: the two units as systemd reads them, then the service started twice and its journal
        shown, _ = self.test("timers", systemctl_show_cmd((SERVICE, TIMER), UNIT_PROPERTIES), allow_error=True)
        units = parse_systemctl_show(shown)
        journal, _ = self.test("timers", journal_cmd(d), timeout=JOURNAL_TIMEOUT, allow_error=True)
        marked = parse_marked(journal)
        journal_passed = (int(journal_run(d, marked, "count", "first"))
                          + int(journal_run(d, marked, "filled", "second")))
        # part 2: what each of the two series of scenarios shows
        export = []
        for i in (1, 2):
            run = runs["batch"].get(f"export-orders.{i}")
            export.append(export_properties(parse_scenarios(run.out if run else ""), export_count(d, i),
                                            d.busy_status))

        def element(name, part, description, passed=None):
            """A grade element: its points when both series are right (*passed* 2), half for one."""
            if passed is None:
                check = CHECK_OF[ELEMENT_CHECK[name]]
                passed = cases_passed(runs[check.machine], cases[check.name])
            points = POINTS[name]
            self.add_grade_element(title=no_tr(name), max_grade=points, grade_part=part,
                                   grade=points * passed // 2, bonus=ELEMENT_PART[name] == "bonus",
                                   description=description)

        def export_element(name, part, description):
            element(name, part, description, passed=sum(1 for properties in export if properties[name]))

        def sol(name):
            return solution(name, d)

        def script_hint(name, check):
            machine, path, _, _ = SOLUTION_FILES[name]
            return hint(tr("""
**Hint 3.** On `{machine}`, in a root shell (`sudo -i`), in `{path}`:

```
{program}```

then `chmod +x {path}` and `bash-check {check}`.
""").format(machine=machine, path=path, program=sol(name), check=check), level=3)

        def library_hint(code, check):
            return hint(tr("""
**Hint 3.** On `library`, in a root shell (`sudo -i`), at the end of `{path}` (create the file when it does not exist):

```
{code}```

then `bash-check {check}`.
""").format(path=SITE_LIB, code=fill(code, d).lstrip("\n"), check=check), level=3)

        def library_solution(code):
            return fill(code, d).lstrip("\n")

        def export_hint(step):
            return hint(tr("""
**Hint 3.** The script with this step and the steps of the questions before it. On `batch`, in a
root shell (`sudo -i`), in `{path}`:

```
{program}```

then `bash-check export-orders`.
""").format(path=EXPORT, program=fill(EXPORT_STEPS[step], d)), level=3)

        self.question_dummy(
            title=tr("Organisation of the lab"),
            hash="efd09e105116d552",
            description=tr("""
Read the **Informations** tab first: it is the course of this lab, which follows the lab *Shell scripting
1* (arguments, tests, loops, expansions). Open a terminal on each machine.

**Logging in.** A terminal asks for a login: type `admin`, then the password `admin` (nothing is shown while
you type it). You work as the ordinary user `admin`, and `sudo` gives you the rights of root when a command
needs them (the usual sign: `Permission denied`). It asks for the password of `admin`:

- `sudo command` runs one command as root;
- `sudo -i` opens a **root shell**: the prompt ends with `#` instead of `$`, and `exit` closes it.

Here, root is needed to write in `/usr/local/bin`, `/usr/local/lib` and `/etc/systemd/system`, and to manage
the services of `timers`: edit these files with `sudo nano FILE`, or with the editor of your choice in a
root shell; run your scripts, and `bash-check`, as `admin`. The hints say when a root shell is needed.
Nobody can log in as root here: its password is locked.

Scripts are written in `/usr/local/bin`, start with the line `#!/bin/bash`, are executable (`chmod +x`) and are
run **by their name**.

| machine | address | work |
|---------|---------|------|
| `library` | {library} | part 1: the library `/usr/local/lib/site.sh`, then `disk-report` and `user-count` |
| `batch` | {batch} | part 2: the script `export-orders`, given, to harden; bonus: `mkreport` |
| `timers` | {timers} | part 3: `queue-watch`, its service and its timer (this machine runs systemd) |

The parts are independent: do them in any order.

**Checking your work.** On each machine, `bash-check` runs what you wrote several times, with the files
of the directory `/home/admin/samples/NAME`, and compares what it prints and its exit statuses with the expected
text (`/home/admin/expected/NAME.out`); `bash-check NAME` runs one check. The text of a check shows each run
after a line `== COMMAND`, followed by what the run printed and by a line `exit status N`; where the error
output is checked too, its lines follow `stderr: `. To try a run yourself, `cd /home/admin/samples/NAME` and
type the command. `bash-check` works in a directory of its own, which holds the same files: what you
change in the samples does not change its answer.

| machine | checks of `bash-check` |
|---------|------------------------|
| `library` | `log-die`, `is_number`, `join_by`, `disk-report`, `user-count` |
| `batch` | `export-orders`, `mkreport`, `mkreport-errors` |
| `timers` | `queue-watch` |

**The evaluation** does not use these samples. It runs each check in **two other series of runs**, with
other values, in directories written for the evaluation and removed afterwards; they hold the cases each
question names. A grade element gets its points when both series are right, half of them when one is.
Blanks at the end of a line and empty lines are not compared; a run that lasts more than {step} seconds
is stopped ({scenario} seconds for a scenario of `export-orders`). On `timers` the evaluation also reads
the service and the timer, and starts the service (part 3 tells how).

The values of your session: `log` starts its lines with **{tag}** and `die` ends a script with the exit
status **{die}**; a second copy of `export-orders` ends with the status **{busy}**; `queue-watch` takes
**{limit}** as its limit when none is given, its service writes in the journal under the identifier
**{id}** and its timer runs it every **{minutes}** minutes; `mkreport` shows **{count}** lines of each log
by default and ends a usage error with the status **{usage}**.
""").format(library=d.ips.library.ip, batch=d.ips.batch.ip, timers=d.ips.timers.ip, step=STEP_TIMEOUT,
            scenario=SCENARIO_TIMEOUT, tag=d.log_tag, die=d.die_status, busy=d.busy_status, limit=d.queue_limit,
            id=d.journal_id, minutes=d.timer_minutes, count=d.report_count, usage=d.usage_status)
            + instructor(tr("""
**For the instructor.** Each question ends with its reference text, written for the values of this
project. The states `solve_part1` to `solve_part3` and `solve_bonus` write the files of one part (and
enable the timer of part 3), `final` all of them. Each evaluation runs one test per machine: it makes a
directory `/tmp/sre-check.XXXXXX` with one sub-directory per series (the files and the stand-in commands
of the runs, drawn from the data of the project), runs each series with `bash -c`, each run under
`timeout`, reads the text (each run, its output and its exit status) and removes the directory. On
`timers` two more tests: `systemctl show` of the two units, and the two starts of the service with the
reading of the journal. Nothing is asked in a form.
""")),
        )

        # =====================================================================
        # Part 1: functions and a library (library)
        # =====================================================================
        part1 = self.add_grade_part(no_tr("part1"), tr("Part 1 - Functions and a library"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Functions and a library (on library)"),
            hash="c2101b37b9c0c963",
            description=tr("""
Sections @@ref:functions@@ and @@ref:library@@ of the Informations tab. On `library`:

- write the library `/usr/local/lib/site.sh`, which defines four functions: `log`, `die`, `is_number`
  and `join_by` (the three questions below). It is not a script: it needs no `#!` line, and nothing runs
  when it is read;
- then write two scripts in `/usr/local/bin`, `disk-report` and `user-count`, which read a library and
  use its functions.

`bash-check` tries each function in a new shell that reads your library:
`bash -c '. /usr/local/lib/site.sh; ...'`. You can do the same.
""")
            + hint(tr("""
**Hint 1.** How a function is written, what `local` and `return` do and how a function gives a text back
are in section @@ref:functions@@; how a script reads a library is in section @@ref:library@@. The texts
to obtain are in `/home/admin/expected`.
"""))
            + hint(tr("""
**Hint 2.**

- One mistake of syntax in the library breaks every function: `bash -n /usr/local/lib/site.sh` reads the
  file without running it and tells the line.
- Try a function by hand: `bash -c '. /usr/local/lib/site.sh; log hello world'`.
- Some runs of the checks end with a line `variables changed: none`: they compare the variables of the
  shell before and after a call. A name listed there is a variable your function set without `local`.
- A difference on a line `stderr: `: the line went to the standard output (`>&2` is missing), or its text
  differs.
"""), level=2)
            + hint(tr("""
**Hint 3.** Try these lines in a terminal of `library`:

```
cd /home/admin/samples/join_by
bash -c 'f() { v=changed; }; v=kept; f; echo "$v"'
bash -c 'f() { local v=changed; }; v=kept; f; echo "$v"'
bash -c 'f() { return 3; }; f; echo "status $?"'
bash -c 'f() { echo "one line"; }; text=$(f); echo "[$text]"'
bash -c '. ./vars.sh; watch_vars; count=1; changed_vars'
```

The first line prints `changed`: the function changed the variable of its caller; the second one prints
`kept`. The third shows the status a function returns, the fourth how its caller takes the text it
prints. The last one shows the helper of the checks (`vars.sh`, in the samples of the library): it names
the variable `count`, set between its two commands. Then, after each function, `bash-check NAME`.
"""), level=3)
            + instructor(tr("""
**For the instructor.** The hidden runs of `library`. The three checks of the library start a new shell
for each run (`bash -c '. /usr/local/lib/site.sh; ...'`): `log` with three words, then with two blanks
in a row, a `*` and an empty word (the error output is compared), and the variables of the caller;
`die` followed by an `echo` that must not run, `die` in a subshell (the caller goes on and reads the
status {die}), `die` with blanks and a `*`; `is_number` on numbers, `0`, zeros in front, a word, the
empty text, a sign, a dot, a letter after or before, a blank in front or inside, a `*`; `join_by` with
separators of one, two and three characters, `%s`, an empty word, a `*`, the word `-n`, one word, no
word, a call inside `$(...)`, and the variables of the caller. The two scripts run with
`SITE_LIB=lib/site.sh`, a stand-in library written for each series (its mark and the status of its `die`
are drawn; its `is_number` knows the limits of the runs and nothing else): their points do not depend on
the library of the student, and a script that carries its own copy of the functions fails.
""").format(die=d.die_status)),
        )

        self.question_dummy(
            section=self.section(1),
            title=tr("log and die: messages and the end of a script"),
            hash="9090abe81681f5af",
            description=tr("""
In `/usr/local/lib/site.sh`:

- `log WORD...` writes one line on the **error output**: `{tag}: `, then its arguments separated by one
  blank. For instance `log disk almost full` writes `{tag}: disk almost full`. It writes nothing on the
  standard output.
- `die WORD...` writes the same line as `log` does, then **ends the script** with the exit status
  **{die}**.

The arguments of the evaluation hold two blanks in a row, a `*` and an empty word: each one comes out as
it was given. Write `die` with `log`: a function calls another one as it calls a command.
""").format(tag=d.log_tag, die=d.die_status)
            + hint(tr("""
**Hint 1.** Section @@ref:functions@@: the arguments of a function, and what `exit` does in a function.
`>&2` at the end of a command sends what it prints to the error output.
"""))
            + hint(tr("""
**Hint 2.**

- `"$*"` is one word: all the arguments, with one blank between them. Between double quotes, a `*` and
  two blanks in a row stay as they are.
- Print with `printf '%s\\n' "..."` rather than `echo`: the first word may be `-n`.
- `die` passes its arguments on to `log` with `"$@"`, then calls `exit` with the status.
- In the check, `( die ... ); echo "the subshell ended with $?"` runs `die` between parentheses, in a
  copy of the shell: only the copy ends, and the line after it shows its status.
"""), level=2)
            + library_hint(LIB_LOG_DIE, "log-die")
            + instructor(tr("""
**Solution.** On `library`, in a root shell (`sudo -i`), at the end of `{path}`:

```
{code}```

`die` ends the shell that runs it: the script, or the subshell when it is called between parentheses, in
`$(...)` or in a pipeline.
""").format(path=SITE_LIB, code=library_solution(LIB_LOG_DIE))),
        )
        element("log_die", part1, tr("log and die: the line on the error output, the end of the script, its status"))

        self.question_dummy(
            section=self.section(1),
            title=tr("is_number: a function used as a test"),
            hash="c31942d6a3c4f709",
            description=tr("""
In `/usr/local/lib/site.sh`, `is_number VALUE` **returns** the status 0 when `VALUE` is a whole number
written with digits only (`0`, `42`, `007`), and the status 1 otherwise: the empty text, a word, `-5`,
`+3`, `4.2`, `12a`, `a12`, a number with a blank in front of it or inside it, a `*`. It prints nothing,
on either output.

It is used as the condition of a test: `if is_number "$1"; then ... fi`.
""")
            + hint(tr("""
**Hint 1.** Section @@ref:functions@@: a function returns a status with `return`, or the status of its
last command. The patterns of `case` are in the course of the first lab: `*` is any text, `[!0-9]` one
character that is not a digit.
"""))
            + hint(tr("""
**Hint 2.**

- A text is a number when it is not empty and holds no character other than a digit: two patterns of
  one `case`, `''` and `*[!0-9]*`, give the status 1.
- `return 0` and `return 1`, never `exit`: `exit` would end the script that asks the question.
- Put `$1` between double quotes wherever a command reads it: the value may be empty, hold a blank or
  be a `*`.
- `[ "$1" -ge 0 ]` is no answer: it writes an error message for a word, and accepts `+3`.
"""), level=2)
            + library_hint(LIB_IS_NUMBER, "is_number")
            + instructor(tr("""
**Solution.** On `library`, in a root shell (`sudo -i`), at the end of `{path}`:

```
{code}```

`[[ $1 =~ ^[0-9]+$ ]]` as the only command of the function is right too.
""").format(path=SITE_LIB, code=library_solution(LIB_IS_NUMBER))),
        )
        element("is_number", part1, tr("is_number: the status 0 for digits only, 1 otherwise, nothing printed"))

        self.question_dummy(
            section=self.section(1),
            title=tr("join_by: a function that gives a text back"),
            hash="37efc5c030a7c989",
            description=tr("""
In `/usr/local/lib/site.sh`, `join_by SEPARATOR [WORD...]` prints **one line**: the words, with the
separator between them. `join_by , a b c` prints `a,b,c`; `join_by ' | ' a b` prints `a | b`. With one
word it prints the word; with none, an empty line.

- The separator may have several characters, and may be `%s`.
- A word may be empty, hold a blank, or be `*` or `-n`: each one comes out as it was given.
- The function changes **no variable of its caller**: its working variables are `local`.

A caller takes the line with `$(...)`: `list=$(join_by , "$@")`.
""")
            + hint(tr("""
**Hint 1.** Section @@ref:functions@@: `local`, and how a function gives a text back. `shift` drops the
first argument once it is saved in a variable.
"""))
            + hint(tr("""
**Hint 2.**

- Save the separator (`local separator=$1`), `shift`, then loop over `"$@"` and build the line in a
  variable: the first word alone, then the separator and the word at each other turn.
- Declare every variable of the function on its `local` line, the variable of the `for` loop too.
- Print the line with `printf '%s\\n' "$line"`: `echo "$line"` prints nothing for the word `-n`, and a
  separator inside the format of `printf` breaks on `%s`.
- `local IFS=$1` with `"$*"` joins with the first character of the separator only: it fails `', '`.
"""), level=2)
            + library_hint(LIB_JOIN_BY, "join_by")
            + instructor(tr("""
**Solution.** On `library`, in a root shell (`sudo -i`), at the end of `{path}`:

```
{code}```

Without `local`, the runs that end with `variables changed:` name `separator`, `line`, `first` and
`word`.
""").format(path=SITE_LIB, code=library_solution(LIB_JOIN_BY))),
        )
        element("join_by", part1, tr("join_by: the words joined on one line, the variables of the caller kept"))

        self.question_dummy(
            section=self.section(1),
            title=tr("disk-report: a script that uses the library"),
            hash="ce1ba89add8c40b8",
            description=tr("""
Command: `disk-report LIMIT FILE`, in `/usr/local/bin/disk-report`. `FILE` holds one line per file
system: its mount point, a blank, its use in percent (a whole number, without `%`):

```
/ 71
/var 93
/home 12
```

The script starts by reading the library: the file the variable `SITE_LIB` names when it is set, else
`/usr/local/lib/site.sh`:

```
{source}
```

Then, **with the functions of the library** (the script holds no copy of them):

1. with another number of arguments than two: `die "usage: disk-report LIMIT FILE"`;
2. when `LIMIT` is not a number (`is_number`): `die "not a number: LIMIT"`, with the value given;
3. when `FILE` cannot be read: `die "cannot read FILE"`, with the name given;
4. it prints one line: the mount points whose use is `LIMIT` or more, in the order of the file, joined
   by `join_by ", "` (a comma and a blank). `join_by` is called even when there is none;
5. it ends with `log "N of M file systems at LIMIT% or more"`, N the number of mount points printed and
   M the number of lines of the file. Its exit status is 0.

With the file above and your library, `disk-report 90 FILE` prints `/var` and writes
`{tag}: 1 of 3 file systems at 90% or more` on the error output.

**How it is checked.** `bash-check` and the evaluation run the script with `SITE_LIB=lib/site.sh`, a
**stand-in library** (read `/home/admin/samples/disk-report/lib/site.sh`): its functions only write how they
were called, each line after a mark (a word such as `spy-cedar`), and its `is_number` knows the numbers
of the runs and no other. So the expected text shows the calls of your script: `MARK join_by: [, ]
[/var]`, `MARK log: 1 of 3 ...`, `MARK die: ...`. A script that carries its own copy of the functions,
or that reads `/usr/local/lib/site.sh` whatever `SITE_LIB` says, does not pass.
""").format(source=SOURCE_LINE, tag=d.log_tag)
            + hint(tr("""
**Hint 1.** Section @@ref:library@@ for the line that reads the library. The number of arguments, the
loop `while read` and the arrays are in the course of the first lab.
"""))
            + hint(tr("""
**Hint 2.**

- `die` ends the script: a check is one line, `[ "$#" -eq 2 ] || die "usage: disk-report LIMIT FILE"`.
- Read the file with `while read -r mount use; do ... done < "$file"`, compare with `-ge`, and count the
  lines in a variable.
- Collect the mount points in an array: `full=()` before the loop, `full+=("$mount")` in it.
- To try a run by hand: `cd /home/admin/samples/disk-report`, then copy a command from a line `== ...` of
  `/home/admin/expected/disk-report.out`. Without `SITE_LIB=lib/site.sh` in front, the script reads your own
  library.

After the loop, the array is given to `join_by`, one argument per mount point, and its number of elements
goes into the summary:

```
join_by ", " "${full[@]}"
echo "${#full[@]} file systems"
```
"""), level=2)
            + script_hint("disk-report", "disk-report")
            + instructor(tr("""
**Solution.** On `library`, in a root shell (`sudo -i`), in `{path}`:

```
{program}```

The stand-in `join_by` writes each argument between square brackets: mount points joined by hand, or
the array expanded with `[*]` in place of `[@]`, show as one argument.
""").format(path=SOLUTION_FILES["disk-report"][1], program=sol("disk-report"))),
        )
        element("disk_report", part1, tr("disk-report: the checks, the list and the summary through the library"))

        self.question_dummy(
            section=self.section(1),
            title=tr("user-count: a function of the script itself"),
            hash="6ef6267310ffd183",
            description=tr("""
Command: `user-count FILE SHELL...`, in `/usr/local/bin/user-count`. `FILE` has the format of
`/etc/passwd`: seven fields separated by `:`, the last one is the shell of the account. For each `SHELL`
given, in the order given, the script prints a line: the shell, a blank, and the number of accounts of
`FILE` whose shell is exactly this one. For instance `user-count FILE /bin/bash /usr/sbin/nologin`:

```
/bin/bash 4
/usr/sbin/nologin 2
```

- The script reads the library as `disk-report` does (`SITE_LIB`).
- With fewer than two arguments: `die "usage: user-count FILE SHELL..."`. When `FILE` cannot be read:
  `die "cannot read FILE"`, with the name given.
- The count is the work of **a function of the script**, `count_shell FILE SHELL`, which prints the
  number; the script calls it once per shell and takes what it prints with `$(...)`.
- A shell nobody has gives 0, and `/bin/sh` does not count the accounts whose shell is
  `/usr/local/bin/sh`.

The check uses a stand-in library, as the one of `disk-report` does.
""")
            + hint(tr("""
**Hint 1.** Section @@ref:functions@@: a function is defined before the line that calls it, gets its own
`$1` and `$2`, and gives a number back by printing it.
"""))
            + hint(tr("""
**Hint 2.**

- In the function: `local file=$1 shell=$2 count=0`, a loop `while IFS=: read -r name rest; do ... done
  < "$file"`, and `${rest##*:}` is what follows the last `:` of the line, the shell.
- Compare texts with `=`: `[ "$last" = "$shell" ]`.
- The function ends with `echo "$count"`; the script writes `echo "$shell $(count_shell "$file"
  "$shell")"` in a loop over `"$@"`, after a `shift` that drops the name of the file.
- `grep -c "$shell" "$file"` counts the lines that hold the text anywhere: `/bin/sh` would count
  `/usr/local/bin/sh`.
"""), level=2)
            + script_hint("user-count", "user-count")
            + instructor(tr("""
**Solution.** On `library`, in a root shell (`sudo -i`), in `{path}`:

```
{program}```

Only what the script prints is graded: a script that counts without a function gets the points too.
""").format(path=SOLUTION_FILES["user-count"][1], program=sol("user-count"))),
        )
        element("user_count", part1, tr("user-count: one line per shell with the number of its accounts"))

        # =====================================================================
        # Part 2: robust scripts (batch)
        # =====================================================================
        part2 = self.add_grade_part(no_tr("part2"), tr("Part 2 - Robust scripts"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Robust scripts (on batch)"),
            hash="93151880b6ef12a5",
            description=tr("""
Sections @@ref:strict@@ to @@ref:lock@@ of the Informations tab. On `batch`, the script
`/usr/local/bin/export-orders` is **given**: every night it writes the orders of the day, sorted by
customer, in the file `orders.txt` of the directory `$EXPORT_DIR`, which other programs read. It calls
two commands of the machine: `fetch-orders` prints the orders (lines `ID;CUSTOMER;AMOUNT`, and comment
lines that start with `#`), `check-orders FILE` checks them. Read the three of them, then try the script:

```
cat /srv/export/orders.txt
EXPORT_DIR=/srv/export ORDERS_DAY=2026-03-14 export-orders
cat /srv/export/orders.txt
```

It works **as long as nothing goes wrong**. The four questions below harden it, one property at a time;
each has its own points and none needs another. Keep the steps of the script and what it prints: the
same commands called the same way (`fetch-orders`, then `check-orders FILE` on the sorted orders), the
same line `export done: N orders`, the same content of `orders.txt`.

**How it is checked.** `/home/admin/samples/export-orders/scenario NAME` runs your script in one situation and
prints what it saw, one fact per line. It works in its own directory: `export/` is `EXPORT_DIR` (it
starts with the export of the day before), `tmp/` is `TMPDIR`, and `bin/` holds stand-ins of
`fetch-orders` and `check-orders`, which fail or wait when the scenario asks (read `scenario` and the two
stand-ins: they are short).

| scenario | situation |
|----------|-----------|
| `ok` | a normal day, run twice |
| `empty` | no order today: `fetch-orders` prints a comment only |
| `fetch-fails` | `fetch-orders` fails after two orders |
| `check-fails` | `check-orders` refuses the orders |
| `unset` | the variable `ORDERS_DAY` is not set |
| `killed` | the script gets the signal TERM (`kill`) while `check-orders` runs |
| `two-copies` | a second copy is started while the first one is in `check-orders` |
| `kill-9` | the script is killed with `kill -9` while `check-orders` runs, then run again |

`bash-check export-orders` runs the eight scenarios and compares their facts with those of a hardened
script (`/home/admin/expected/export-orders.out`). A property below counts only where the normal run (`ok`:
status 0, the line `export done`, the right `orders.txt`) is still right.
""")
            + hint(tr("""
**Hint 1.** One section of the course per question: @@ref:strict@@ (stopping at the first error),
@@ref:cleanup@@ (temporary files and traps), @@ref:atomic@@ (replacing a file in one move) and
@@ref:lock@@ (one copy at a time).
"""))
            + hint(tr("""
**Hint 2.**

- Keep a copy of the script as it was given: `cp /usr/local/bin/export-orders ~/export-orders.orig`.
- Run one scenario by hand: `cd /home/admin/samples/export-orders`, then `./scenario fetch-fails`. What your
  script printed in its last run is in `state/out` and `state/err`, what it left in `export/` and `tmp/`.
- In the answer of `bash-check export-orders`, a line that starts with `-` is the fact expected, the
  line with `+` under it is yours.
- Put every variable of the script between double quotes while you are at it.
"""), level=2)
            + hint(tr("""
**Hint 3.** Try these lines in a terminal of `batch`, before you change the script:

```
cd /home/admin/samples/export-orders
./scenario ok
./scenario fetch-fails
cat state/err
cat export/orders.txt
./scenario two-copies
```

`ok` shows a normal run. In `fetch-fails` the script ends with the status 0 and says `export done`
although `fetch-orders` failed (its message is in `state/err`), and `orders.txt` holds two orders only:
neither the new file nor the one of the day before. In `two-copies` the second copy runs to its end and
removes the work file that both copies use: the first one then says `export done:  orders`, without a
number.
"""), level=3)
            + instructor(tr("""
**For the instructor.** The evaluation runs the eight scenarios twice (two days, with their orders and
the export of the day before drawn from the data of the project) and reads their facts, not the whole
text; each of the five elements counts in a series only where the scenario `ok` is right there:

- `stops_on_error`: `empty` ends with the status 0, says `export done: 0 orders` and writes the first
  line alone; `fetch-fails`, `check-fails` and `unset` end with another status and do not say `export
  done`;
- `temp_files`: the work file given to `check-orders` is in `$TMPDIR` under another name at each run,
  and nothing is left in `tmp/` nor in `export/` (beside `orders.txt` and `orders.lock`) after `ok`,
  `empty`, the three failures and the TERM;
- `killed`: after the TERM, a status other than 0 and no `export done` (with nothing left and the work
  file in `$TMPDIR`: the given script, which a TERM stops too, does not get it);
- `output_atomic`: `orders.txt` has the mode 644 after `ok`; it is still the file of the day before
  while `check-orders` runs (`ok`, `killed`), after the TERM, and after each failure that the script
  stopped at;
- `one_at_a_time`: every fact of `two-copies` and of `kill-9`.

The given script gets none of them; each step of the reference gets its own without the others. The
stand-in `check-orders` waits for a file that the scenario creates, never for a delay, and a scenario
waits for the processes it started: a loaded host does not change a grade.
""")),
        )

        self.question_dummy(
            section=self.section(1),
            title=tr("Stopping at the first error"),
            hash="abb143ca4f233fd7",
            description=tr("""
Make `export-orders` stop as soon as one of its steps fails: when `fetch-orders` fails (although it is
the first command of a pipeline), when `check-orders` refuses the orders, and when the variable
`ORDERS_DAY` is not set. Its exit status is then not 0, and it does not print `export done`.

A day without any order is **not** an error: `fetch-orders` then prints a comment line only, and the
script writes an `orders.txt` that holds its first line alone, prints `export done: 0 orders` and ends
with the status 0.

Scenarios: `ok`, `empty`, `fetch-fails`, `check-fails` and `unset`, their lines `status`, `says` and
`says done`.
""")
            + hint(tr("""
**Hint 1.** Section @@ref:strict@@: the three options, the failures `set -e` does not see, and the
commands that fail although nothing is wrong.
"""))
            + hint(tr("""
**Hint 2.**

- `set -e` alone does not see `fetch-orders` fail: in a pipeline only the last command counts, unless
  `set -o pipefail` is set.
- `set -u` makes the missing `ORDERS_DAY` an error.
- Then `./scenario empty` fails: `grep -v '^#'` prints nothing that day, and a `grep` that prints nothing
  ends with the status 1, which now stops the script. Accept that status: `{ grep -v '^#' || true; }`.
"""), level=2)
            + export_hint(0)
            + instructor(tr("""
**Solution.** On `batch`, in a root shell (`sudo -i`), in `{path}`:

```
{program}```

`set -e` without `pipefail` misses `fetch-fails`; `pipefail` without the `|| true` of `grep` fails
`empty`; without `set -u` the scenario `unset` exports a file whose first line has no date.
""").format(path=EXPORT, program=fill(EXPORT_STEPS[0], d))),
        )
        export_element("stops_on_error", part2,
                       tr("export-orders stops at a failing step and at an unset variable; an empty day is fine"))

        self.question_dummy(
            section=self.section(1),
            title=tr("Temporary files that never stay"),
            hash="ecb81ad86958a62c",
            description=tr("""
The script keeps the sorted orders in `/tmp/export-orders.work`: a fixed name, which two runs would
share, and a file that stays when the script stops early. Make it:

- create its work file with `mktemp`: in the directory `$TMPDIR` names, under a new name at each run;
- leave **no file behind**, in `$TMPDIR` nor in `$EXPORT_DIR` (beside `orders.txt`, and the lock file
  `orders.lock` of the last question), however it ends: after a normal run, after a step that failed,
  and when `kill` stops it (the signal TERM) while `check-orders` runs. A script stopped by `kill` does
  not go on: a status other than 0, no `export done`.

Scenarios: the lines `work file` and `files left` of `ok`, `empty`, `fetch-fails`, `check-fails`,
`unset` and `killed` ({temp} points), and the lines `status` and `says done` of `killed` ({killed}
points).
""").format(temp=POINTS["temp_files"], killed=POINTS["killed"])
            + hint(tr("""
**Hint 1.** Section @@ref:cleanup@@: `mktemp`, the `EXIT` trap, and what bash does when a signal ends a
script.
"""))
            + hint(tr("""
**Hint 2.**

- `work=$(mktemp)`, and on the next line `trap 'rm -f "$work"' EXIT`, between single quotes.
- The `rm` at the end of the script is no longer needed: the trap runs at every end, the normal one too.
- Do not catch TERM yourself: bash already runs the `EXIT` trap when a `kill` ends the script. With
  `trap '...' TERM` and no `exit` in it, the script would go on after the signal.
- `./scenario killed`, then `ls tmp export` shows what a run left.
"""), level=2)
            + export_hint(1)
            + instructor(tr("""
**Solution.** On `batch`, in a root shell (`sudo -i`), in `{path}`:

```
{program}```

The two elements need neither `set -e` nor the other steps: the trap alone removes the work file at
every end, and bash runs it at once when the TERM arrives. A work file from `mktemp` removed by the last
line of the script, without a trap, gets neither: the TERM leaves the file.
""").format(path=EXPORT, program=fill(EXPORT_STEPS[1], d))),
        )
        export_element("temp_files", part2,
                       tr("export-orders: a work file from mktemp, nothing left after a normal or a failed run"))
        export_element("killed", part2, tr("export-orders stopped by kill: it ends there and leaves nothing"))

        self.question_dummy(
            section=self.section(1),
            title=tr("Replacing orders.txt in one move"),
            hash="16d1c4a2dd6afa76",
            description=tr("""
Other programs read `orders.txt` at any time. Make the script build the new content in **another file of
`$EXPORT_DIR`**, created with `mktemp`, and give it the name `orders.txt` with `mv` once it is complete
and checked. So:

- while the script runs, and after a run that failed or was killed, `orders.txt` is still the file of
  the day before, whole;
- after a run that succeeded it is the new one, and everybody may read it: mode 644.

Scenarios: the lines `orders.txt while the export ran` and `mode of orders.txt` of `ok`, and the line
`orders.txt` of `fetch-fails`, `check-fails`, `unset` and `killed`.
""")
            + hint(tr("""
**Hint 1.** Section @@ref:atomic@@: why the new file is created beside the old one, and the mode
`mktemp` gives it.
"""))
            + hint(tr("""
**Hint 2.**

- `new=$(mktemp "$EXPORT_DIR/orders.txt.XXXXXX")`; the first line and the orders go into `"$new"`.
- `chmod 644 "$new"`, then `mv "$new" "$EXPORT_DIR/orders.txt"`: the `mv` is the last step, after
  `check-orders`.
- A run that fails before the `mv` must not leave the new file: when the script has an `EXIT` trap, add
  `"$new"` to its `rm -f`.
"""), level=2)
            + export_hint(2)
            + instructor(tr("""
**Solution.** On `batch`, in a root shell (`sudo -i`), in `{path}`:

```
{program}```

A new file made in `/tmp` and moved to `$EXPORT_DIR` passes here (one file system in the machine) but
is a copy between two file systems on a real server; a new file without `chmod` leaves `orders.txt` in
mode 600.
""").format(path=EXPORT, program=fill(EXPORT_STEPS[2], d))),
        )
        export_element("output_atomic", part2,
                       tr("orders.txt replaced in one move: the file of the day before until then, mode 644 after"))

        self.question_dummy(
            section=self.section(1),
            title=tr("One copy at a time"),
            hash="df239976ae1e4001",
            description=tr("""
The export is started by a timer, and by hand when somebody is in a hurry: two copies must never work at
once. Make the script take a lock with `flock` on the file `orders.lock` of `$EXPORT_DIR`, **before any
other work**.

- A copy that finds the lock taken writes a message on the error output and ends at once with the exit
  status **{busy}**: it calls neither `fetch-orders` nor any other step, changes nothing and does not
  print `export done`.
- The copy that holds the lock finishes its work normally.
- The lock ends with the script, however it ends: after a `kill -9`, the next run works.

Scenarios: `two-copies` and `kill-9`.
""").format(busy=d.busy_status)
            + hint(tr("""
**Hint 1.** Section @@ref:lock@@: `exec` with a descriptor, `flock -n`, and why a file that the script
creates and removes is not a lock.
"""))
            + hint(tr("""
**Hint 2.**

- At the top of the script, before `mktemp` and before the first `echo`: `exec 9> "$EXPORT_DIR/orders.lock"`,
  then `if ! flock -n 9; then ... fi` with the message (`>&2`) and `exit {busy}`.
- Never remove `orders.lock`: the lock is on the open file, not on its name.
- `./scenario kill-9` shows why a file "I am running", removed by a trap, is no answer: no trap runs
  after a `kill -9`, the file stays and every later run gives up.
""").format(busy=d.busy_status), level=2)
            + export_hint(3)
            + instructor(tr("""
**Solution.** On `batch`, in a root shell (`sudo -i`), in `{path}`:

```
{program}```

`flock 9` without `-n` waits for the first copy and then exports a second time: the scenario stops it
after 15 seconds. The commands the script starts inherit the descriptor 9: after a `kill -9`, the lock
lasts until the `check-orders` it was running has ended, which the scenario waits for.
""").format(path=EXPORT, program=fill(EXPORT_STEPS[3], d))),
        )
        export_element("one_at_a_time", part2,
                       tr("export-orders: a second copy refused at once, the first one finishes, no lock left"))

        # =====================================================================
        # Part 3: a script run by a timer (timers)
        # =====================================================================
        part3 = self.add_grade_part(no_tr("part3"), tr("Part 3 - A script run by a timer"))
        self.question_dummy(
            section=self.section(0),
            title=tr("A script run by a timer (on timers)"),
            hash="03828504eddd7aac",
            description=tr("""
Section @@ref:unattended@@ of the Informations tab. `timers` runs systemd. Jobs wait in a queue, a
directory with one file `NAME.job` per job; on this machine the queue is `{queue}`, and the file
`{env}`, given, holds its settings:

```
QUEUE_DIR={queue}
QUEUE_LIMIT={slimit}
```

You write a script that tells how many jobs wait, a service that runs it once with these settings, and a
timer that starts the service regularly: the three questions below, in this order.
""").format(queue=QUEUE_DIR, env=QUEUE_ENV, slimit=d.service_limit)
            + hint(tr("""
**Hint 1.** Section @@ref:unattended@@: the environment of a script that nobody starts by hand, the
prefixes `<N>` of the journal, the unit of a service and the unit of a timer.
"""))
            + hint(tr("""
**Hint 2.**

- After each change of a unit file: `systemctl daemon-reload`.
- `systemctl status queue-watch.service` shows the last run of the service and its exit status;
  `journalctl -t {id} -n 5` its last lines in the journal; `systemctl list-timers` the timers.
- A unit file takes no comment at the end of a line.
""").format(id=d.journal_id), level=2)
            + hint(tr("""
**Hint 3.** Try these lines in a terminal of `timers`, in a root shell (`sudo -i`):

```
echo "a plain line" | systemd-cat -t demo
echo "<4>a line with a prefix" | systemd-cat -t demo
journalctl -t demo -n 2 --no-pager
journalctl -t demo -p warning -n 2 --no-pager
journalctl -t demo -n 1 -o verbose --no-pager | grep -E 'PRIORITY|SYSLOG_IDENTIFIER|MESSAGE'
```

`systemd-cat` sends what it reads to the journal, as systemd does with what a service prints. The first
`journalctl` shows the two lines, without the prefix; the second one shows the warning alone; the last
one shows the fields of an entry.
"""), level=3)
            + instructor(tr("""
**For the instructor.** The hidden runs of `queue-watch` give the queue and the limit in the environment:
a queue under its limit beside other files (a `README`, a `.tmp`, a `job.txt`), the limit reached
exactly, an empty directory, names with blanks, the default limit ({limit}) missed by one then reached,
and a directory that does not exist (status 1). The service and the timer are read with `systemctl
show`. Then the evaluation starts the service twice, the queue of the machine as it is and after it has
added files `{jobs}-N.job` up to the limit ({slimit}), which it removes; after each start the last entry
of `{id}` in the journal (JSON) must hold the right message, its priority, the identifier and the unit.
""").format(limit=d.queue_limit, jobs=GRADER_JOBS, slimit=d.service_limit, id=d.journal_id)),
        )

        self.question_dummy(
            section=self.section(1),
            title=tr("queue-watch: a script that writes for the journal"),
            hash="942a72b0dc635232",
            description=tr("""
Command: `queue-watch`, in `/usr/local/bin/queue-watch`. It takes no argument: its settings come from
its **environment**.

- `QUEUE_DIR`: the directory of the queue; `{default}` when the variable is not set.
- `QUEUE_LIMIT`: the number of waiting jobs from which there are too many; **{limit}** when the variable
  is not set.

It counts the files of the directory whose name ends with `.job` (the other files do not count; the
name of a file, and of the directory, may hold blanks) and prints **one line**, made for the journal of
systemd:

| situation | line | exit status |
|-----------|------|-------------|
| fewer jobs than the limit | `<6>N jobs waiting in DIR` | 0 |
| as many as the limit, or more | `<4>N jobs waiting in DIR, limit LIMIT` | 0 |
| the directory does not exist | `<3>no queue directory DIR` | 1 |

`DIR` is the directory as it was given. For instance `QUEUE_DIR={queue} QUEUE_LIMIT=3 queue-watch`
prints `<4>5 jobs waiting in {queue}, limit 3` when five jobs wait there.
""").format(default=QUEUE_DEFAULT_DIR, limit=d.queue_limit, queue=QUEUE_DIR)
            + hint(tr("""
**Hint 1.** Section @@ref:unattended@@: a script takes its settings from its environment, with defaults
of its own, and a line that starts with `<N>` gets a priority in the journal. The value a variable
takes when it is not set (the form with `:-`) is in the course of the first lab.
"""))
            + hint(tr("""
**Hint 2.** The settings first, each with its default; the directory:

```
dir=${QUEUE_DIR:-/var/spool/queue}
```

and the same for the limit. Then:

- Test the directory: `[ -d "$dir" ]`.
- Count with a loop over `"$dir"/*.job` and a test `[ -e "$job" ]` in it: when no name matches, the
  pattern stays as it is and the loop turns once on a file that does not exist.
- The prefix is plain text at the start of the line: `echo "<6>$count jobs waiting in $dir"`.
- By hand: `QUEUE_DIR=/srv/queue queue-watch; echo "status $?"`, then `bash-check queue-watch`.
"""), level=2)
            + script_hint("queue-watch", "queue-watch")
            + instructor(tr("""
**Solution.** On `timers`, in a root shell (`sudo -i`), in `{path}`:

```
{program}```

`ls "$dir"/*.job | wc -l` writes an error when the queue is empty; a limit compared with `-gt` misses
the run where the count equals the limit.
""").format(path=QUEUE_WATCH, program=sol("queue-watch"))),
        )
        element("queue_watch", part3, tr("queue-watch: the count, the line with its prefix and the exit status"))

        self.question_dummy(
            section=self.section(1),
            title=tr("The service and its lines in the journal"),
            hash="c4b1404f4dbeec64",
            description=tr("""
Write `/etc/systemd/system/{service}`: a service that runs `/usr/local/bin/queue-watch` once and ends
(`Type=oneshot`), with

- the settings of the machine: `EnvironmentFile={env}`;
- the identifier **{id}** for its lines in the journal (`SyslogIdentifier=`).

Then, in a root shell, `systemctl daemon-reload`, and run it: `systemctl start {service}`. The journal now
holds its line, with its priority and without the prefix: `journalctl -t {id} -n 1` shows `N jobs waiting in {queue}`,
and `journalctl -t {id} -p warning` shows nothing as long as fewer than {slimit} jobs wait.

**The evaluation** reads the service as systemd sees it ({service_points} points), then starts it twice
and reads the journal ({journal_points} points, half for each start): once with the queue as it is, once
after it has added files `{jobs}-N.job` to reach the limit, which it removes afterwards. After each
start, the last line of `{id}` in the journal must be the right message, with its priority (6, then 4),
written by `{service}`. The warnings these starts leave in the journal at each evaluation are normal.
""").format(service=SERVICE, env=QUEUE_ENV, id=d.journal_id, queue=QUEUE_DIR, slimit=d.service_limit,
            service_points=POINTS["service"], journal_points=POINTS["journal"], jobs=GRADER_JOBS)
            + hint(tr("""
**Hint 1.** Section @@ref:unattended@@: the example of a service that runs a script once, with its
environment file and its identifier.
"""))
            + hint(tr("""
**Hint 2.**

- Two sections: `[Unit]` with a `Description=`, and `[Service]` with `Type=`, `EnvironmentFile=`,
  `SyslogIdentifier=` and `ExecStart=`, which takes the full path of the script. No `[Install]` section:
  the timer will start the service.
- `systemctl status {service}` after a start: `status=0/SUCCESS`, and the line of the script.
- The fields of the last line: `journalctl -t {id} -n 1 -o verbose`.
- To see a warning, add jobs, in a root shell: `for i in 1 2 3 4 5 6 7 8; do touch {queue}/test-$i.job; done`, start the
  service, read `journalctl -t {id} -p warning -n 1`, then `rm {queue}/test-*.job`.
""").format(service=SERVICE, id=d.journal_id, queue=QUEUE_DIR), level=2)
            + hint(tr("""
**Hint 3.** On `timers`, in a root shell (`sudo -i`), in `{path}`:

```
{unit}```

On `timers`, in a root shell (`sudo -i`), run:

```
systemctl daemon-reload
systemctl start {service}
journalctl -t {id} -n 1 --no-pager
```
""").format(path=SERVICE_FILE, unit=sol(SERVICE), service=SERVICE, id=d.journal_id), level=3)
            + instructor(tr("""
**Solution.** On `timers`, in a root shell (`sudo -i`), in `{path}`:

```
{unit}```

On `timers`, in a root shell (`sudo -i`), run:

```
systemctl daemon-reload
systemctl start {service}
```

Without `EnvironmentFile=` the script looks at `{default}`, which does not exist: the service fails with
a line of priority 3. Without `SyslogIdentifier=` the lines are filed under `queue-watch`.
""").format(path=SERVICE_FILE, unit=sol(SERVICE), service=SERVICE, default=QUEUE_DEFAULT_DIR)),
        )
        element("service", part3, tr("queue-watch.service: oneshot, the environment file, the identifier, the script"),
                passed=2 if service_ok(d, units.get(SERVICE, {})) else 0)
        element("journal", part3, tr("the journal after a start of the service: the message and its priority"),
                passed=journal_passed)

        self.question_dummy(
            section=self.section(1),
            title=tr("The timer"),
            hash="4128a50f00343961",
            description=tr("""
Write `/etc/systemd/system/{timer}`: it starts `{service}` a first time **one minute after the timer
itself is started**, then **every {minutes} minutes**, counted from the last start of the service.
Enable the timer and start it: `systemctl is-enabled {timer}` answers `enabled`, `systemctl is-active
{timer}` answers `active`, and `systemctl list-timers` shows its next run.
""").format(timer=TIMER, service=SERVICE, minutes=d.timer_minutes)
            + hint(tr("""
**Hint 1.** Section @@ref:unattended@@: the example of a timer, its two settings, and the commands that
follow a new unit file.
"""))
            + hint(tr("""
**Hint 2.**

- `[Timer]` with `OnActiveSec=` for the first run and `OnUnitActiveSec=` for the next ones; a value such
  as `90s`, `5min` or `2h`.
- `[Install]` with `WantedBy=timers.target`, so that `enable` has something to do.
- `systemctl daemon-reload`, then `systemctl enable --now {timer}`.
- `systemctl list-timers {timer}` shows the next run; `systemctl show {timer} -p TimersMonotonic` what
  systemd read.
""").format(timer=TIMER), level=2)
            + hint(tr("""
**Hint 3.** On `timers`, in a root shell (`sudo -i`), in `{path}`:

```
{unit}```

On `timers`, in a root shell (`sudo -i`), run:

```
systemctl daemon-reload
systemctl enable --now {timer}
systemctl list-timers {timer} --no-pager
```
""").format(path=TIMER_FILE, unit=sol(TIMER), timer=TIMER), level=3)
            + instructor(tr("""
**Solution.** On `timers`, in a root shell (`sudo -i`), in `{path}`:

```
{unit}```

On `timers`, in a root shell (`sudo -i`), run:

```
systemctl daemon-reload
systemctl enable --now {timer}
```

The evaluation accepts `OnBootSec=` or `OnStartupSec=` for the first run, whatever its value, and
`OnUnitInactiveSec=` for the period. A timer with the period alone never starts a service that has not
run yet: it does not pass.
""").format(path=TIMER_FILE, unit=sol(TIMER), timer=TIMER)),
        )
        element("timer", part3, tr("queue-watch.timer: enabled and started, a first run, then the period"),
                passed=2 if timer_ok(d, units.get(TIMER, {})) else 0)

        # =====================================================================
        # Bonus: options with getopts (batch)
        # =====================================================================
        bonus = self.add_grade_part(no_tr("bonus"), tr("Bonus - Options with getopts"))
        self.question_dummy(
            section=self.section(0),
            title=tr("Bonus: options with getopts (on batch)"),
            hash="c48d72179fd21a59",
            description=tr("""
Section @@ref:getopts@@ of the Informations tab. On `batch`, write `/usr/local/bin/mkreport`:

```
mkreport [-v] [-n COUNT] [-o FILE] NAME...
```

For each `NAME`, in the order given, it prints a line `[NAME]`, then the last `COUNT` lines of the file
`NAME.log` of the current directory.

| option | effect |
|--------|--------|
| `-n COUNT` | the number of lines of each log; **{count}** without the option |
| `-o FILE` | the report goes into `FILE`, and nothing to the standard output |
| `-v` | once the report is written, the line `mkreport: N names, COUNT lines each` on the error output |

The options are read with `getopts`: in any order, glued (`-vn 2`, `-n2`), and `--` ends them, so that a
name may start with a dash (`mkreport -- -old`). A name may hold a blank.

**Errors** ({errors} points). An unknown option writes `mkreport: unknown option -x`, with its letter;
an option without its value writes `mkreport: option -n needs a value`. Then, and also when no `NAME` is
given, the script writes the line `usage: mkreport [-v] [-n COUNT] [-o FILE] NAME...`. All of it on the
error output, nothing on the standard output, and the exit status **{usage}**.

Two checks: `bash-check mkreport mkreport-errors`.
""").format(count=d.report_count, errors=POINTS["errors"], usage=d.usage_status)
            + hint(tr("""
**Hint 1.** Section @@ref:getopts@@: the list of the letters, the `:` in front of it, `$OPTARG` and
`$OPTIND`. The texts to obtain are in `/home/admin/expected`.
"""))
            + hint(tr("""
**Hint 2.**

- `while getopts ":vn:o:" option`: with the `:` in front, getopts writes no message of its own; the
  option is then `:` for a missing value and `?` for an unknown letter, and the letter is in `$OPTARG`.
- After the loop, `shift $((OPTIND - 1))`: `"$@"` holds the names, and `$#` their number.
- `exec > "$output"` sends everything the script prints after it into the file.
- A name may start with a dash: `tail -n "$count" -- "$name.log"`.
- The line of `-v` comes after the report and goes to the error output.
"""), level=2)
            + script_hint("mkreport", "mkreport mkreport-errors")
            + instructor(tr("""
**Solution.** On `batch`, in a root shell (`sudo -i`), in `{path}`:

```
{program}```

The hidden runs: no option, `-n`, `-v -n`, `-o` followed by the file shown, a name with a blank, `-vn
2`, `-n1`, `--` before a name that starts with a dash, `-v -o FILE --` ({options} points); an unknown
letter, no argument, options without a name, `-n` and `-o` without their value, `-v` alone ({errors}
points). A script that reads its options by hand usually fails the glued forms and `--`.
""").format(path=MKREPORT, program=sol("mkreport"), options=POINTS["options"], errors=POINTS["errors"])),
        )
        element("options", bonus, tr("mkreport: the report with its options, glued or not, and -- before a name"))
        element("errors", bonus, tr("mkreport: the messages and the status of an unknown option and a missing value"))


_TRANSLATIONS = {'fr': {
    "Shell scripting 2: functions, robust scripts and scheduled runs": "Scripts shell 2 : fonctions, scripts robustes et exécutions planifiées",
    "**Contents**\n": """**Sommaire**
""",
    "Functions": "Fonctions",
    """

A **function** is a group of commands with a name. It is called like a command, with arguments:

```
greet() {
    echo "Hello, $1"
}

greet world
```

- In a function, `$1`, `$2`, `$#` and `"$@"` are the arguments **of the function**; those of the script
  are back when it returns.
- A function is defined before the line that calls it: a script starts with its functions.
- A variable set in a function is a variable of the whole script, unless the function declares it with
  **`local`**: `local count=0 name`. Declare every working variable of a function `local`: a function
  that changes `i`, `line` or `IFS` behind the back of its caller is a bug that takes hours to find.
- A function **returns a status**, as a command does: `return N` (0 to 255), or else the status of its
  last command. So `is_root() { [ "$(id -u)" -eq 0 ]; }` is used as `if is_root; then ... fi`.
- A function **gives a text back by printing it**; its caller takes it with `$(...)`:
  `today=$(timestamp)`.
- `exit` in a function ends the **script**. But a function called inside `$(...)` or in a pipeline runs
  in a copy of the shell (a subshell): there `exit` only ends the copy, and a variable it sets is lost.

| what you write | what happens |
|----------------|--------------|
| `local v=$(command)` | the status is the one of `local`, always 0: write `local v`, then `v=$(command)` |
| a function whose last line is `[ -n "$x" ] && echo "$x"` | it returns 1 when `$x` is empty: use `if`, or end with `return 0` |
| `return 300` | the status is 44: only 0 to 255 count |
| `f() { echo x }` on one line | a syntax error: a `;` is needed before `}` |
""": """

Une **fonction** est un groupe de commandes qui porte un nom. Elle s'appelle comme une commande, avec des
arguments :

```
greet() {
    echo "Hello, $1"
}

greet world
```

- Dans une fonction, `$1`, `$2`, `$#` et `"$@"` sont les arguments **de la fonction** ; ceux du script
  reviennent quand elle se termine.
- Une fonction est définie avant la ligne qui l'appelle : un script commence par ses fonctions.
- Une variable définie dans une fonction est une variable de tout le script, sauf si la fonction la déclare
  avec **`local`** : `local count=0 name`. Déclarez `local` toutes les variables de travail d'une fonction :
  une fonction qui modifie `i`, `line` ou `IFS` dans le dos de son appelant est un bogue qui prend des heures
  à trouver.
- Une fonction **renvoie un code de retour**, comme une commande : `return N` (de 0 à 255), ou sinon le code
  de retour de sa dernière commande. Ainsi `is_root() { [ "$(id -u)" -eq 0 ]; }` s'utilise dans
  `if is_root; then ... fi`.
- Une fonction **rend un texte en l'affichant** ; son appelant le récupère avec `$(...)` :
  `today=$(timestamp)`.
- `exit` dans une fonction termine le **script**. Mais une fonction appelée dans `$(...)` ou dans un tube
  s'exécute dans une copie du shell (un sous-shell) : là, `exit` ne termine que la copie, et une variable
  qu'elle définit est perdue.

| ce que vous écrivez | ce qui se passe |
|----------------|--------------|
| `local v=$(commande)` | le code de retour est celui de `local`, toujours 0 : écrivez `local v`, puis `v=$(commande)` |
| une fonction dont la dernière ligne est `[ -n "$x" ] && echo "$x"` | elle renvoie 1 quand `$x` est vide : utilisez `if`, ou terminez par `return 0` |
| `return 300` | le code de retour est 44 : seules les valeurs de 0 à 255 comptent |
| `f() { echo x }` sur une seule ligne | une erreur de syntaxe : il faut un `;` avant `}` |
""",
    "A library of functions": "Une bibliothèque de fonctions",
    """

Functions that several scripts need go into one file, which each script **reads into itself** with `.`
(a dot; bash also says `source`):

```
# /usr/local/lib/mylib.sh
is_root() { [ "$(id -u)" -eq 0 ]; }
timestamp() { date +%Y-%m-%dT%H:%M:%S; }
```

```
#!/bin/bash
. /usr/local/lib/mylib.sh

if ! is_root; then
    echo "run me as root" >&2
    exit 1
fi
echo "$(timestamp) start"
```

- The file is read **by the shell of the script**, not run as another program: its functions and its
  variables stay. It needs neither a `#!` line nor the execute bit.
- A library only **defines** functions and a few constants. It prints nothing, sets no option of the
  shell and never calls `exit` outside a function: an `exit` in a file read with `.` ends the script
  that reads it.
- When the file is missing, `.` fails with a message and the script goes on without the functions,
  unless it stops at the first error (section @@ref:strict@@).
- A script can let its user name another copy of the library, for a test:
  `. "${MYLIB:-/usr/local/lib/mylib.sh}"` reads the file that the variable `MYLIB` names, and the
  usual one when it is not set.
- Try a function in a shell of its own: `bash -c '. /usr/local/lib/mylib.sh; is_root; echo $?'`.
""": """

Les fonctions dont plusieurs scripts ont besoin vont dans un seul fichier, que chaque script **charge en
lui-même** avec `.` (un point ; bash dit aussi `source`) :

```
# /usr/local/lib/mylib.sh
is_root() { [ "$(id -u)" -eq 0 ]; }
timestamp() { date +%Y-%m-%dT%H:%M:%S; }
```

```
#!/bin/bash
. /usr/local/lib/mylib.sh

if ! is_root; then
    echo "run me as root" >&2
    exit 1
fi
echo "$(timestamp) start"
```

- Le fichier est lu **par le shell du script**, et non exécuté comme un autre programme : ses fonctions et
  ses variables restent. Il n'a besoin ni d'une ligne `#!` ni du droit d'exécution.
- Une bibliothèque ne fait que **définir** des fonctions et quelques constantes. Elle n'affiche rien, n'active
  aucune option du shell et n'appelle jamais `exit` hors d'une fonction : un `exit` dans un fichier chargé
  avec `.` termine le script qui le charge.
- Quand le fichier manque, `.` échoue avec un message et le script continue sans les fonctions, sauf s'il
  s'arrête à la première erreur (section @@ref:strict@@).
- Un script peut laisser son utilisateur désigner une autre copie de la bibliothèque, pour un test :
  `. "${MYLIB:-/usr/local/lib/mylib.sh}"` charge le fichier que désigne la variable `MYLIB`, et le fichier
  habituel quand elle n'est pas définie.
- Essayez une fonction dans un shell à part : `bash -c '. /usr/local/lib/mylib.sh; is_root; echo $?'`.
""",
    "Stopping at the first error": "S'arrêter à la première erreur",
    """

By default a script **goes on after a command that failed**: `cd "$dir"` fails, and the next line,
`rm -rf ./*`, runs in the wrong directory. Three options, set at the top of the script, change that:

```
#!/bin/bash
set -euo pipefail
```

| option | effect |
|--------|--------|
| `set -e` | the script ends as soon as a command fails (a status other than 0), with that status |
| `set -u` | a variable that was never set is an error (`NAME: unbound variable`, status 1), not an empty text |
| `set -o pipefail` | a pipeline fails when **any** of its commands fails; by default only the last one counts: `false | true` succeeds |

`set -e` does not look at every command. It **ignores** a failure:

- in the condition of `if`, `while` and `until`, and after `!`;
- on the left of `&&` or `||`: `grep -q x FILE || echo "no x"` is a way to say "this may fail";
- of every command of a pipeline but the last one (hence `pipefail`);
- inside a function called in one of these places: in `if check_all; then`, nothing in `check_all`
  stops the script.

And some commands "fail" although nothing is wrong:

| command | when | usual cure |
|---------|------|------------|
| `grep PATTERN` | no line matches: status 1 (2 is a real error) | `grep ... || true`; in a pipeline `{ grep ... || true; }` |
| `((count++))` | the value was 0: status 1 | `count=$((count + 1))` |
| `[ -n "$x" ] && echo "$x"` | `$x` is empty: status 1 | `if [ -n "$x" ]; then ... fi` |
| `local v=$(command)` | the failure of `command` is hidden | `local v`, then `v=$(command)` |
| `command | head -n 1` under `pipefail` | `command` is cut short: status 141 | `command | head -n 1 || true` |
| `"$1"` under `set -u`, without argument | unbound variable | `"${1:-}"`, or test `$#` first |

- `command || true` accepts a failure; `${NAME:-}` accepts a variable that is not set; `${NAME:?message}`
  demands it, with a message of yours.
- `set -e` is a safety net, not a way to handle errors: where a failure is expected, test it
  (`if ! command; then ... fi`).
- `trap 'echo "error line $LINENO: $BASH_COMMAND" >&2' ERR` tells where a script stopped.
""": """

Par défaut, un script **continue après une commande qui a échoué** : `cd "$dir"` échoue, et la ligne
suivante, `rm -rf ./*`, s'exécute dans le mauvais répertoire. Trois options, placées en tête du script,
changent cela :

```
#!/bin/bash
set -euo pipefail
```

| option | effet |
|--------|--------|
| `set -e` | le script se termine dès qu'une commande échoue (un code de retour différent de 0), avec ce code |
| `set -u` | une variable qui n'a jamais été définie est une erreur (`NAME: unbound variable`, code de retour 1), et non un texte vide |
| `set -o pipefail` | un tube échoue quand **l'une quelconque** de ses commandes échoue ; par défaut seule la dernière compte : `false | true` réussit |

`set -e` ne regarde pas toutes les commandes. Il **ignore** un échec :

- dans la condition de `if`, de `while` et de `until`, et après `!` ;
- à gauche de `&&` ou de `||` : `grep -q x FICHIER || echo "no x"` est une façon de dire « ceci peut échouer » ;
- de toute commande d'un tube sauf la dernière (d'où `pipefail`) ;
- à l'intérieur d'une fonction appelée à l'un de ces endroits : dans `if check_all; then`, rien dans
  `check_all` n'arrête le script.

Et certaines commandes « échouent » alors que tout va bien :

| commande | quand | remède habituel |
|---------|------|------------|
| `grep MOTIF` | aucune ligne ne correspond : code de retour 1 (2 est une vraie erreur) | `grep ... || true` ; dans un tube `{ grep ... || true; }` |
| `((count++))` | la valeur était 0 : code de retour 1 | `count=$((count + 1))` |
| `[ -n "$x" ] && echo "$x"` | `$x` est vide : code de retour 1 | `if [ -n "$x" ]; then ... fi` |
| `local v=$(commande)` | l'échec de `commande` est masqué | `local v`, puis `v=$(commande)` |
| `commande | head -n 1` sous `pipefail` | `commande` est interrompue avant sa fin : code de retour 141 | `commande | head -n 1 || true` |
| `"$1"` sous `set -u`, sans argument | variable non définie | `"${1:-}"`, ou testez d'abord `$#` |

- `commande || true` accepte un échec ; `${NAME:-}` accepte une variable non définie ; `${NAME:?message}`
  l'exige, avec un message de votre choix.
- `set -e` est un filet de sécurité, pas une façon de traiter les erreurs : là où un échec est attendu,
  testez-le (`if ! commande; then ... fi`).
- `trap 'echo "error line $LINENO: $BASH_COMMAND" >&2' ERR` dit où un script s'est arrêté.
""",
    "Temporary files and traps": "Fichiers temporaires et trap",
    """

A fixed name such as `/tmp/myscript.tmp` is wrong twice: two runs at the same time write into the same
file, and anybody can create that name first. **`mktemp`** creates a new file, with a name nobody could
guess, and prints the name:

```
work=$(mktemp)
dir=$(mktemp -d)
page=$(mktemp /srv/www/index.html.XXXXXX)
```

- `mktemp` alone creates a file such as `/tmp/tmp.Xk3vB9qZ2a`; `-d` a directory; with a path, the file
  is created there and the `X` are replaced.
- Without a path, the file is created in the directory the variable **`TMPDIR`** names, `/tmp` when it
  is not set.
- The file has the mode 600 (a directory 700): only its owner reads it.

A temporary file must go **however the script ends**. `trap 'COMMANDS' EXIT` gives bash commands to run
when the script ends: after its last line, at an `exit`, when `set -e` stops it:

```
work=$(mktemp)
trap 'rm -f "$work"' EXIT
```

- The commands are between **single quotes**: `$work` is read when the trap runs.
- Set the trap right after the file is created. Under `set -u`, every variable it names must be set by
  then.
- The exit status of the script is kept.
- A new `trap ... EXIT` replaces the one before: one trap that removes everything is the simplest.

**Signals.** `kill PID` sends the signal TERM, Ctrl-C sends INT; `kill -9 PID` sends KILL, which no
program can catch.

- bash runs the `EXIT` trap when a TERM ends the script: `trap ... EXIT` alone covers a `kill`. It does
  so at once, even while a command of the script is running (that command is left running).
- `trap 'COMMANDS' TERM` replaces the effect of the signal: bash runs the commands once the command it
  is waiting for has ended, and then **the script goes on**, unless the commands end with `exit`.
- After a KILL nothing runs: the files of the script stay; its locks (section @@ref:lock@@) are given
  back by the kernel.
""": """

Un nom fixe comme `/tmp/myscript.tmp` a deux défauts : deux exécutions simultanées écrivent dans le même
fichier, et n'importe qui peut créer ce nom le premier. **`mktemp`** crée un nouveau fichier, avec un nom que
personne ne pouvait deviner, et affiche ce nom :

```
work=$(mktemp)
dir=$(mktemp -d)
page=$(mktemp /srv/www/index.html.XXXXXX)
```

- `mktemp` seul crée un fichier comme `/tmp/tmp.Xk3vB9qZ2a` ; `-d` un répertoire ; avec un chemin, le fichier
  est créé à cet endroit et les `X` sont remplacés.
- Sans chemin, le fichier est créé dans le répertoire que désigne la variable **`TMPDIR`**, `/tmp` quand elle
  n'est pas définie.
- Le fichier a le mode 600 (un répertoire 700) : seul son propriétaire le lit.

Un fichier temporaire doit disparaître **quelle que soit la façon dont le script se termine**.
`trap 'COMMANDES' EXIT` donne à bash des commandes à exécuter quand le script se termine : après sa dernière
ligne, à un `exit`, quand `set -e` l'arrête :

```
work=$(mktemp)
trap 'rm -f "$work"' EXIT
```

- Les commandes sont entre **apostrophes** : `$work` est lu au moment où le `trap` s'exécute.
- Installez le `trap` juste après la création du fichier. Sous `set -u`, toutes les variables qu'il nomme
  doivent être définies à ce moment-là.
- Le code de retour du script est conservé.
- Un nouveau `trap ... EXIT` remplace le précédent : un seul `trap` qui supprime tout est le plus simple.

**Signaux.** `kill PID` envoie le signal TERM, Ctrl-C envoie INT ; `kill -9 PID` envoie KILL, qu'aucun
programme ne peut intercepter.

- bash exécute le `trap` de `EXIT` quand un TERM termine le script : `trap ... EXIT` seul couvre un `kill`.
  Il le fait aussitôt, même pendant qu'une commande du script s'exécute (cette commande est laissée en cours
  d'exécution).
- `trap 'COMMANDES' TERM` remplace l'effet du signal : bash exécute les commandes une fois terminée la commande
  qu'il attend, et ensuite **le script continue**, sauf si les commandes se terminent par `exit`.
- Après un KILL rien ne s'exécute : les fichiers du script restent ; ses verrous (section @@ref:lock@@) sont
  libérés par le noyau.
""",
    "Replacing a file in one move": "Remplacer un fichier en un seul déplacement",
    """

`command > report.txt` empties `report.txt` **first**, then fills it little by little: a program that
reads it meanwhile sees half a file, and when the command fails the old content is gone. The safe way is
to write a new file **beside** the old one, then give it the name:

```
new=$(mktemp /srv/www/index.html.XXXXXX)
build-page > "$new"
chmod 644 "$new"
mv "$new" /srv/www/index.html
```

- Inside one file system `mv` only changes a name: a reader sees the old file or the new one, never a
  mix. From `/tmp` to another file system `mv` copies, which is no longer one move: hence the new file
  in the directory of the old one.
- `mktemp` creates its files with the mode **600**, and `mv` keeps the mode: `chmod` before `mv` when
  others must read the result.
- Until the `mv` nothing has changed: a script that fails or is killed before it leaves the old file
  whole. Its trap removes the new file; after the `mv`, `rm -f` of the old name of the new file does
  nothing and says nothing.
""": """

`commande > report.txt` vide **d'abord** `report.txt`, puis le remplit petit à petit : un programme qui le lit
pendant ce temps voit un demi-fichier, et quand la commande échoue l'ancien contenu a disparu. La méthode sûre
consiste à écrire un nouveau fichier **à côté** de l'ancien, puis à lui donner le nom :

```
new=$(mktemp /srv/www/index.html.XXXXXX)
build-page > "$new"
chmod 644 "$new"
mv "$new" /srv/www/index.html
```

- À l'intérieur d'un même système de fichiers, `mv` ne change qu'un nom : un lecteur voit l'ancien fichier ou
  le nouveau, jamais un mélange. De `/tmp` vers un autre système de fichiers, `mv` copie, ce qui n'est plus un
  seul déplacement : d'où le nouveau fichier dans le répertoire de l'ancien.
- `mktemp` crée ses fichiers avec le mode **600**, et `mv` conserve le mode : `chmod` avant `mv` quand
  d'autres doivent lire le résultat.
- Jusqu'au `mv` rien n'a changé : un script qui échoue ou qui est tué avant laisse l'ancien fichier entier.
  Son `trap` supprime le nouveau fichier ; après le `mv`, le `rm -f` de l'ancien nom du nouveau fichier ne
  fait rien et ne dit rien.
""",
    "One copy at a time": "Une seule copie à la fois",
    """

A job started every five minutes that sometimes lasts ten ends up running twice at once. **`flock`**
makes the second copy give up (or wait), with a lock the kernel holds on an open file:

```
exec 8> /run/lock/nightly.lock
if ! flock -n 8; then
    echo "nightly: already running" >&2
    exit 1
fi
```

- `exec 8> FILE` opens `FILE` on the descriptor 8 for the rest of the script (a number of your choice
  from 3 to 9). `flock -n 8` takes the lock, or fails at once with the status 1 when another process
  holds it; without `-n` it waits.
- The lock belongs to the open file, not to its name: it ends when the script ends, **however it ends**,
  `kill -9` included. There is nothing to clean, and the lock file is never removed.
- A file "I am running" that the script creates at its start and removes at its end is not a lock: two
  copies can both find it missing, and a killed script leaves it for ever.
- The commands the script starts inherit the descriptor: the lock lasts until the last of them has
  ended.
- Take the lock **before any work**.
- For one command: `flock -n FILE COMMAND ARGUMENT...` (status 1 when the lock is taken; `-E N` chooses
  that status).
""": """

Une tâche lancée toutes les cinq minutes et qui dure parfois dix finit par s'exécuter deux fois en même temps.
**`flock`** fait renoncer (ou attendre) la deuxième copie, grâce à un verrou que le noyau tient sur un fichier
ouvert :

```
exec 8> /run/lock/nightly.lock
if ! flock -n 8; then
    echo "nightly: already running" >&2
    exit 1
fi
```

- `exec 8> FICHIER` ouvre `FICHIER` sur le descripteur 8 pour le reste du script (un numéro de votre choix, de 3
  à 9). `flock -n 8` prend le verrou, ou échoue aussitôt avec le code de retour 1 quand un autre processus le
  tient ; sans `-n` il attend.
- Le verrou appartient au fichier ouvert, pas à son nom : il prend fin quand le script se termine, **quelle
  que soit la façon dont il se termine**, `kill -9` compris. Il n'y a rien à nettoyer, et le fichier de verrou
  n'est jamais supprimé.
- Un fichier « je suis en cours d'exécution » que le script crée à son début et supprime à sa fin n'est pas
  un verrou : deux copies peuvent toutes les deux constater son absence, et un script tué le laisse pour
  toujours.
- Les commandes que le script lance héritent du descripteur : le verrou dure jusqu'à ce que la dernière
  d'entre elles soit terminée.
- Prenez le verrou **avant tout travail**.
- Pour une seule commande : `flock -n FICHIER COMMANDE ARGUMENT...` (code de retour 1 quand le verrou est pris ;
  `-E N` choisit ce code).
""",
    "Scripts that run unattended": "Les scripts qui s'exécutent sans surveillance",
    """

A script started by a systemd timer (or by cron) runs **without a terminal and without you**:

- its environment is not the one of your shell: a short `PATH`, none of the variables of your
  `.bashrc`. Give it what it needs in the unit (`Environment=`, `EnvironmentFile=`), and defaults in
  the script (`${NAME:-default}`);
- what it prints goes to the **journal**; nobody answers a question it asks;
- its **exit status** is all the system knows of it: a service whose script ends with a status other
  than 0 is `failed`.

A service that runs a script once, and the timer that starts it:

```
# /etc/systemd/system/cleanup.service
[Unit]
Description=Remove the old uploads

[Service]
Type=oneshot
EnvironmentFile=/etc/default/cleanup
SyslogIdentifier=cleanup
ExecStart=/usr/local/bin/cleanup-uploads
```

```
# /etc/systemd/system/cleanup.timer
[Unit]
Description=Remove the old uploads every hour

[Timer]
OnActiveSec=30s
OnUnitActiveSec=1h

[Install]
WantedBy=timers.target
```

- `Type=oneshot`: the service is a command that ends, not a daemon.
- `EnvironmentFile=` names a file of lines `NAME=value` (no `export`), which systemd reads: the settings
  of a machine stay out of the script and out of the unit.
- `SyslogIdentifier=` is the name the lines of the service carry in the journal (by default the name of
  the program): `journalctl -t cleanup`.
- A line the script prints that starts with **`<N>`** gets the priority N in the journal, and the
  prefix is removed: `<3>` an error, `<4>` a warning, `<5>` a notice, `<6>` information (the priority of
  a line without prefix), `<7>` debug. `journalctl -p warning` then shows the warnings and worse.
- `OnUnitActiveSec=1h` starts the service one hour after its last start; alone, it never starts a
  service that has never run: `OnActiveSec=` (counted from the start of the timer) or `OnBootSec=`
  gives the first run. A timer starts the service of the same name.
- No comment at the end of a line of a unit file: systemd takes it for a part of the value.
- Starting a service and reading the lines of the services in the journal need root: as an ordinary user,
  `journalctl` shows your own messages only, or nothing.
- After a unit file is written or changed: `systemctl daemon-reload`. A timer is enabled and started
  (`systemctl enable --now cleanup.timer`); its service is not enabled: the timer starts it.

| command | shows |
|---------|-------|
| `systemctl start cleanup.service` | runs the service now and waits for its end |
| `systemctl status cleanup.service` | its last run: the exit status, the last lines |
| `journalctl -u cleanup.service -n 20` | its last lines in the journal |
| `journalctl -t cleanup -p warning` | the lines of an identifier, by priority |
| `journalctl -t cleanup -n 1 -o verbose` | every field of the last line: `PRIORITY`, `SYSLOG_IDENTIFIER`, `_SYSTEMD_UNIT` |
| `systemctl list-timers` | the next and the last run of each timer |

Cron, the calendars of the timers and the journal are the subject of the lab *Scheduled tasks and logs*.
""": """

Un script lancé par un timer systemd (ou par cron) s'exécute **sans terminal et sans vous** :

- son environnement n'est pas celui de votre shell : un `PATH` court, aucune des variables de votre
  `.bashrc`. Donnez-lui ce dont il a besoin dans l'unité (`Environment=`, `EnvironmentFile=`), et des valeurs
  par défaut dans le script (`${NAME:-default}`) ;
- ce qu'il affiche va dans le **journal** ; personne ne répond à une question qu'il pose ;
- son **code de retour** est tout ce que le système sait de lui : un service dont le script se termine avec
  un code de retour différent de 0 est `failed`.

Un service qui exécute un script une fois, et le timer qui le démarre :

```
# /etc/systemd/system/cleanup.service
[Unit]
Description=Remove the old uploads

[Service]
Type=oneshot
EnvironmentFile=/etc/default/cleanup
SyslogIdentifier=cleanup
ExecStart=/usr/local/bin/cleanup-uploads
```

```
# /etc/systemd/system/cleanup.timer
[Unit]
Description=Remove the old uploads every hour

[Timer]
OnActiveSec=30s
OnUnitActiveSec=1h

[Install]
WantedBy=timers.target
```

- `Type=oneshot` : le service est une commande qui se termine, pas un démon.
- `EnvironmentFile=` désigne un fichier de lignes `NOM=valeur` (sans `export`), que systemd lit : les réglages
  d'une machine restent hors du script et hors de l'unité.
- `SyslogIdentifier=` est le nom que portent les lignes du service dans le journal (par défaut le nom du
  programme) : `journalctl -t cleanup`.
- Une ligne affichée par le script qui commence par **`<N>`** reçoit la priorité N dans le journal, et le
  préfixe est retiré : `<3>` une erreur, `<4>` un avertissement, `<5>` un avis, `<6>` une information (la
  priorité d'une ligne sans préfixe), `<7>` du débogage. `journalctl -p warning` montre alors les
  avertissements et ce qui est plus grave.
- `OnUnitActiveSec=1h` démarre le service une heure après son dernier démarrage ; seul, il ne démarre jamais
  un service qui ne s'est jamais exécuté : `OnActiveSec=` (compté à partir du démarrage du timer) ou
  `OnBootSec=` donne la première exécution. Un timer démarre le service du même nom.
- Pas de commentaire à la fin d'une ligne d'un fichier d'unité : systemd le prend pour une partie de la
  valeur.
- Démarrer un service et lire les lignes des services dans le journal demandent les droits de root : pour un
  utilisateur ordinaire, `journalctl` ne montre que ses propres messages, ou rien.
- Après l'écriture ou la modification d'un fichier d'unité : `systemctl daemon-reload`. Un timer est activé
  et démarré (`systemctl enable --now cleanup.timer`) ; son service n'est pas activé : c'est le timer qui le
  démarre.

| commande | montre |
|---------|-------|
| `systemctl start cleanup.service` | exécute le service maintenant et attend sa fin |
| `systemctl status cleanup.service` | sa dernière exécution : le code de retour, les dernières lignes |
| `journalctl -u cleanup.service -n 20` | ses dernières lignes dans le journal |
| `journalctl -t cleanup -p warning` | les lignes d'un identifiant, par priorité |
| `journalctl -t cleanup -n 1 -o verbose` | tous les champs de la dernière ligne : `PRIORITY`, `SYSLOG_IDENTIFIER`, `_SYSTEMD_UNIT` |
| `systemctl list-timers` | la prochaine et la dernière exécution de chaque timer |

Cron, les calendriers des timers et le journal sont le sujet du TP *Tâches planifiées et journaux*.
""",
    "Options: getopts": "Options : getopts",
    """

`getopts` reads the options of a script the way the commands of the system read theirs: `-v`, `-s 5`,
`-s5`, `-vs 5`, and `--` to end the options.

```
verbose=0
size=10
while getopts ":vs:" option; do
    case $option in
        v) verbose=1 ;;
        s) size=$OPTARG ;;
        :) echo "option -$OPTARG needs a value" >&2; exit 1 ;;
        *) echo "unknown option -$OPTARG" >&2; exit 1 ;;
    esac
done
shift $((OPTIND - 1))
```

- The first argument of `getopts` lists the letters; a letter followed by `:` takes a value, which the
  loop finds in `$OPTARG`.
- With a `:` **in front** of the list, getopts prints nothing itself and reports the mistakes to the
  loop: the option is `?` for an unknown letter and `:` for a missing value, with the letter in
  `$OPTARG`. Without that `:`, getopts prints its own message (`illegal option -- x`), the option is `?`
  in both cases and `$OPTARG` is not set.
- `$OPTIND` is the number of the next argument to read: after the loop, `shift $((OPTIND - 1))` drops
  the options, and the `--` that ended them; `"$@"` then holds the other arguments.
- The options come first: getopts stops at the first argument that is not an option.
- A value that looks like an option is taken as the value: in `-s -v`, the size is `-v`.
- No long options: getopts reads `--verbose` as the letters `-`, `v`, `e`, `r`...
- After `--` a name may start with a dash; the command it is given to must be told as well:
  `tail -n 3 -- "$file"`.
- In a function, declare `local OPTIND` before the loop: else a second call starts where the first one
  stopped.
""": """

`getopts` lit les options d'un script comme les commandes du système lisent les leurs : `-v`, `-s 5`,
`-s5`, `-vs 5`, et `--` pour terminer les options.

```
verbose=0
size=10
while getopts ":vs:" option; do
    case $option in
        v) verbose=1 ;;
        s) size=$OPTARG ;;
        :) echo "option -$OPTARG needs a value" >&2; exit 1 ;;
        *) echo "unknown option -$OPTARG" >&2; exit 1 ;;
    esac
done
shift $((OPTIND - 1))
```

- Le premier argument de `getopts` donne la liste des lettres ; une lettre suivie de `:` prend une valeur,
  que la boucle trouve dans `$OPTARG`.
- Avec un `:` **en tête** de la liste, getopts n'affiche rien lui-même et signale les erreurs à la boucle :
  l'option vaut `?` pour une lettre inconnue et `:` pour une valeur manquante, avec la lettre dans `$OPTARG`.
  Sans ce `:`, getopts affiche son propre message (`illegal option -- x`), l'option vaut `?` dans les deux cas
  et `$OPTARG` n'est pas définie.
- `$OPTIND` est le numéro du prochain argument à lire : après la boucle, `shift $((OPTIND - 1))` retire les
  options, et le `--` qui les terminait ; `"$@"` contient alors les autres arguments.
- Les options viennent en premier : getopts s'arrête au premier argument qui n'est pas une option.
- Une valeur qui ressemble à une option est prise comme valeur : dans `-s -v`, la taille est `-v`.
- Pas d'options longues : getopts lit `--verbose` comme les lettres `-`, `v`, `e`, `r`...
- Après `--`, un nom peut commencer par un tiret ; il faut le dire aussi à la commande à laquelle on le
  donne : `tail -n 3 -- "$file"`.
- Dans une fonction, déclarez `local OPTIND` avant la boucle : sinon un deuxième appel reprend là où le
  premier s'est arrêté.
""",
    "Debugging": "Débogage",
    """

- `bash -n SCRIPT` reads a script without running it: the syntax errors, with a line number (often the
  end of the file for an `if` or a quote that was never closed).
- `bash -x SCRIPT ARGUMENTS` prints each command after a `+`, with its values, before running it.
  `set -x` and `set +x` in the script do it for a few lines.
- `trap '...' ERR` (section @@ref:strict@@) names the line where `set -e` stopped the script.
- `declare -p NAME` shows a variable with its kind (`-a` an array, `-x` exported); `declare -f NAME`
  shows a function as bash read it; `type NAME` tells whether a name is a function, a builtin or a file.
- **shellcheck** reads a script and warns about most of the mistakes of this course: `local v=$(...)`,
  a `read` without `-r`, a variable without quotes, a `cd` without `|| exit`. It is not installed on
  the machines of this lab; on your own Debian machine it is the package `shellcheck`.
""": """

- `bash -n SCRIPT` lit un script sans l'exécuter : les erreurs de syntaxe, avec un numéro de ligne (souvent
  la fin du fichier pour un `if` ou un guillemet jamais fermé).
- `bash -x SCRIPT ARGUMENTS` affiche chaque commande après un `+`, avec ses valeurs, avant de l'exécuter.
  `set -x` et `set +x` dans le script le font pour quelques lignes.
- `trap '...' ERR` (section @@ref:strict@@) donne la ligne où `set -e` a arrêté le script.
- `declare -p NOM` montre une variable avec son type (`-a` un tableau, `-x` exportée) ; `declare -f NOM`
  montre une fonction telle que bash l'a lue ; `type NOM` dit si un nom est une fonction, une commande
  interne ou un fichier.
- **shellcheck** lit un script et signale la plupart des erreurs de ce cours : `local v=$(...)`, un `read`
  sans `-r`, une variable sans guillemets, un `cd` sans `|| exit`. Il n'est pas installé sur les machines de
  ce TP ; sur votre propre machine Debian, c'est le paquet `shellcheck`.
""",
    "What sh does not have": "Ce que sh n'a pas",
    """

On Debian `/bin/sh` is `dash`, a small and fast shell that follows the POSIX standard. A script that
starts with `#!/bin/sh`, a line of a `Makefile` and a command of cron are read by it. What this course
uses and dash does not have:

| bash | in `sh` (dash) | form that works in both |
|------|----------------|-------------------------|
| `[[ $a == b* ]]` | `[[: not found` | `case $a in b*) ... ;; esac` |
| `[ "$a" == "$b" ]` | `unexpected operator` | `[ "$a" = "$b" ]` |
| arrays: `a=(x y)`, `"${a[@]}"` | a syntax error | `set -- x y`, then `"$@"` |
| `${v,,}`, `${v//a/b}`, `${v:1:2}` | `Bad substitution` | `tr`, `sed`, `cut` |
| `((n++))` | `not found` | `n=$((n + 1))` |
| `source FILE` | `source: not found` | `. FILE` |
| `function f { ...; }` | a syntax error | `f() { ...; }` |
| `<<< "$text"`, `<(command)` | a syntax error | `printf '%s\\n' "$text" | ...`, a temporary file |
| `$'a\\tb'`, `{1..5}`, `echo -e` | left as they are | `printf 'a\\tb\\n'`, `seq 1 5` |
| `trap ... ERR`, `$RANDOM`, `declare` | unknown | |
| the `EXIT` trap when a TERM ends the script | not run | `trap 'exit 1' TERM` beside it |

`local`, `$((...))`, `${v%.*}`, `${v##*/}`, `${v:-default}`, `getopts`, `trap ... EXIT` and, in the dash
of Debian 13, `set -o pipefail` work in both.

The first line of a script says which shell reads it. A script that uses anything of the left column
starts with `#!/bin/bash`, and is run by its name or with `bash SCRIPT`, never with `sh SCRIPT`, which
does not look at the first line.
""": """

Sous Debian, `/bin/sh` est `dash`, un shell petit et rapide qui suit la norme POSIX. Un script qui commence
par `#!/bin/sh`, une ligne d'un `Makefile` et une commande de cron sont lus par lui. Ce que ce cours utilise
et que dash n'a pas :

| bash | dans `sh` (dash) | forme qui fonctionne dans les deux |
|------|----------------|-------------------------|
| `[[ $a == b* ]]` | `[[: not found` | `case $a in b*) ... ;; esac` |
| `[ "$a" == "$b" ]` | `unexpected operator` | `[ "$a" = "$b" ]` |
| les tableaux : `a=(x y)`, `"${a[@]}"` | une erreur de syntaxe | `set -- x y`, puis `"$@"` |
| `${v,,}`, `${v//a/b}`, `${v:1:2}` | `Bad substitution` | `tr`, `sed`, `cut` |
| `((n++))` | `not found` | `n=$((n + 1))` |
| `source FICHIER` | `source: not found` | `. FICHIER` |
| `function f { ...; }` | une erreur de syntaxe | `f() { ...; }` |
| `<<< "$text"`, `<(commande)` | une erreur de syntaxe | `printf '%s\\n' "$text" | ...`, un fichier temporaire |
| `$'a\\tb'`, `{1..5}`, `echo -e` | laissés tels quels | `printf 'a\\tb\\n'`, `seq 1 5` |
| `trap ... ERR`, `$RANDOM`, `declare` | inconnus | |
| le `trap` de `EXIT` quand un TERM termine le script | non exécuté | `trap 'exit 1' TERM` à côté |

`local`, `$((...))`, `${v%.*}`, `${v##*/}`, `${v:-default}`, `getopts`, `trap ... EXIT` et, dans le dash de
Debian 13, `set -o pipefail` fonctionnent dans les deux.

La première ligne d'un script dit quel shell le lit. Un script qui utilise quoi que ce soit de la colonne de
gauche commence par `#!/bin/bash`, et se lance par son nom ou avec `bash SCRIPT`, jamais avec `sh SCRIPT`,
qui ne regarde pas la première ligne.
""",
    "Quick reference": "Aide-mémoire",
    """

| goal | bash |
|------|------|
| a function | `name() { local v=$1; ...; }` |
| its status, its text | `return N`; `echo "$result"`, taken with `$(name ...)` |
| read a library | `. "${MYLIB:-/usr/local/lib/mylib.sh}"` |
| stop at the first error | `set -euo pipefail` |
| accept a failure, an unset variable | `command || true`, `"${NAME:-}"` |
| a temporary file, removed at the end | `work=$(mktemp)`, `trap 'rm -f "$work"' EXIT` |
| replace a file in one move | `new=$(mktemp "$file.XXXXXX")`, ..., `chmod 644 "$new"`, `mv "$new" "$file"` |
| one copy at a time | `exec 8> "$lock"`, `flock -n 8 || exit 1` |
| a line with a priority for the journal | `echo "<4>disk almost full"` |
| run a service now, read its lines | `systemctl start NAME.service`, `journalctl -t IDENTIFIER -n 5` |
| after a change of a unit file | `systemctl daemon-reload` |
| options | `while getopts ":vs:" option; do case $option in ... esac; done`, `shift $((OPTIND - 1))` |
| check, trace | `bash -n SCRIPT`, `bash -x SCRIPT` |
""": """

| but | bash |
|------|------|
| une fonction | `nom() { local v=$1; ...; }` |
| son code de retour, son texte | `return N` ; `echo "$result"`, récupéré avec `$(nom ...)` |
| charger une bibliothèque | `. "${MYLIB:-/usr/local/lib/mylib.sh}"` |
| s'arrêter à la première erreur | `set -euo pipefail` |
| accepter un échec, une variable non définie | `commande || true`, `"${NAME:-}"` |
| un fichier temporaire, supprimé à la fin | `work=$(mktemp)`, `trap 'rm -f "$work"' EXIT` |
| remplacer un fichier en un seul déplacement | `new=$(mktemp "$file.XXXXXX")`, ..., `chmod 644 "$new"`, `mv "$new" "$file"` |
| une seule copie à la fois | `exec 8> "$lock"`, `flock -n 8 || exit 1` |
| une ligne avec une priorité pour le journal | `echo "<4>disk almost full"` |
| exécuter un service maintenant, lire ses lignes | `systemctl start NOM.service`, `journalctl -t IDENTIFIANT -n 5` |
| après la modification d'un fichier d'unité | `systemctl daemon-reload` |
| les options | `while getopts ":vs:" option; do case $option in ... esac; done`, `shift $((OPTIND - 1))` |
| vérifier, tracer | `bash -n SCRIPT`, `bash -x SCRIPT` |
""",
    "Part 1: solution (the library and the two scripts of library).": "Partie 1 : solution (la bibliothèque et les deux scripts de la machine library).",
    "Part 2: solution (export-orders of batch after the four steps).": "Partie 2 : solution (export-orders de la machine batch après les quatre étapes).",
    "Part 3: solution (queue-watch of timers, its service and its timer).": "Partie 3 : solution (queue-watch de la machine timers, son service et son timer).",
    "Bonus: solution (mkreport of batch).": "Bonus : solution (mkreport de la machine batch).",
    "Reference solution: every part and the bonus.": "Solution de référence : toutes les parties et le bonus.",
    """
**Hint 3.** On `{machine}`, in a root shell (`sudo -i`), in `{path}`:

```
{program}```

then `chmod +x {path}` and `bash-check {check}`.
""": """
**Indice 3.** Sur `{machine}`, dans un shell root (`sudo -i`), dans `{path}` :

```
{program}```

puis `chmod +x {path}` et `bash-check {check}`.
""",
    """
**Hint 3.** On `library`, in a root shell (`sudo -i`), at the end of `{path}` (create the file when it does not exist):

```
{code}```

then `bash-check {check}`.
""": """
**Indice 3.** Sur `library`, dans un shell root (`sudo -i`), à la fin de `{path}` (créez le fichier s'il n'existe pas) :

```
{code}```

puis `bash-check {check}`.
""",
    """
**Hint 3.** The script with this step and the steps of the questions before it. On `batch`, in a
root shell (`sudo -i`), in `{path}`:

```
{program}```

then `bash-check export-orders`.
""": """
**Indice 3.** Le script avec cette étape et les étapes des questions précédentes. Sur `batch`, dans
un shell root (`sudo -i`), dans `{path}` :

```
{program}```

puis `bash-check export-orders`.
""",
    "Organisation of the lab": "Organisation du TP",
    """
Read the **Informations** tab first: it is the course of this lab, which follows the lab *Shell scripting
1* (arguments, tests, loops, expansions). Open a terminal on each machine.

**Logging in.** A terminal asks for a login: type `admin`, then the password `admin` (nothing is shown while
you type it). You work as the ordinary user `admin`, and `sudo` gives you the rights of root when a command
needs them (the usual sign: `Permission denied`). It asks for the password of `admin`:

- `sudo command` runs one command as root;
- `sudo -i` opens a **root shell**: the prompt ends with `#` instead of `$`, and `exit` closes it.

Here, root is needed to write in `/usr/local/bin`, `/usr/local/lib` and `/etc/systemd/system`, and to manage
the services of `timers`: edit these files with `sudo nano FILE`, or with the editor of your choice in a
root shell; run your scripts, and `bash-check`, as `admin`. The hints say when a root shell is needed.
Nobody can log in as root here: its password is locked.

Scripts are written in `/usr/local/bin`, start with the line `#!/bin/bash`, are executable (`chmod +x`) and are
run **by their name**.

| machine | address | work |
|---------|---------|------|
| `library` | {library} | part 1: the library `/usr/local/lib/site.sh`, then `disk-report` and `user-count` |
| `batch` | {batch} | part 2: the script `export-orders`, given, to harden; bonus: `mkreport` |
| `timers` | {timers} | part 3: `queue-watch`, its service and its timer (this machine runs systemd) |

The parts are independent: do them in any order.

**Checking your work.** On each machine, `bash-check` runs what you wrote several times, with the files
of the directory `/home/admin/samples/NAME`, and compares what it prints and its exit statuses with the expected
text (`/home/admin/expected/NAME.out`); `bash-check NAME` runs one check. The text of a check shows each run
after a line `== COMMAND`, followed by what the run printed and by a line `exit status N`; where the error
output is checked too, its lines follow `stderr: `. To try a run yourself, `cd /home/admin/samples/NAME` and
type the command. `bash-check` works in a directory of its own, which holds the same files: what you
change in the samples does not change its answer.

| machine | checks of `bash-check` |
|---------|------------------------|
| `library` | `log-die`, `is_number`, `join_by`, `disk-report`, `user-count` |
| `batch` | `export-orders`, `mkreport`, `mkreport-errors` |
| `timers` | `queue-watch` |

**The evaluation** does not use these samples. It runs each check in **two other series of runs**, with
other values, in directories written for the evaluation and removed afterwards; they hold the cases each
question names. A grade element gets its points when both series are right, half of them when one is.
Blanks at the end of a line and empty lines are not compared; a run that lasts more than {step} seconds
is stopped ({scenario} seconds for a scenario of `export-orders`). On `timers` the evaluation also reads
the service and the timer, and starts the service (part 3 tells how).

The values of your session: `log` starts its lines with **{tag}** and `die` ends a script with the exit
status **{die}**; a second copy of `export-orders` ends with the status **{busy}**; `queue-watch` takes
**{limit}** as its limit when none is given, its service writes in the journal under the identifier
**{id}** and its timer runs it every **{minutes}** minutes; `mkreport` shows **{count}** lines of each log
by default and ends a usage error with the status **{usage}**.
""": """
Lisez d'abord l'onglet **Informations** : c'est le cours de ce TP, qui fait suite au TP *Scripts shell 1*
(arguments, tests, boucles, développements). Ouvrez un terminal sur chaque machine.

**Se connecter.** Un terminal demande un nom d'utilisateur (`login:`) : tapez `admin`, puis le mot de passe
`admin` (rien ne s'affiche pendant la saisie). Vous travaillez sous le compte ordinaire `admin`, et `sudo`
vous donne les droits de root quand une commande en a besoin (le signe habituel : `Permission denied`). Il
demande le mot de passe d'`admin` :

- `sudo commande` lance une commande en root ;
- `sudo -i` ouvre un **shell root** : l'invite se termine par `#` au lieu de `$`, et `exit` le ferme.

Ici, root est nécessaire pour écrire dans `/usr/local/bin`, `/usr/local/lib` et `/etc/systemd/system`, et
pour gérer les services de `timers` : modifiez ces fichiers avec `sudo nano FICHIER`, ou avec l'éditeur de
votre choix dans un shell root ; lancez vos scripts, ainsi que `bash-check`, sous le compte `admin`. Les
indices disent quand un shell root est nécessaire. Personne ne peut se connecter en root ici : son mot de
passe est verrouillé.

Les scripts s'écrivent dans `/usr/local/bin`, commencent par la ligne `#!/bin/bash`, sont
exécutables (`chmod +x`) et sont lancés **par leur nom**.

| machine | adresse | travail |
|---------|---------|------|
| `library` | {library} | partie 1 : la bibliothèque `/usr/local/lib/site.sh`, puis `disk-report` et `user-count` |
| `batch` | {batch} | partie 2 : le script `export-orders`, fourni, à durcir ; bonus : `mkreport` |
| `timers` | {timers} | partie 3 : `queue-watch`, son service et son timer (cette machine tourne avec systemd) |

Les parties sont indépendantes : faites-les dans l'ordre que vous voulez.

**Vérifier votre travail.** Sur chaque machine, `bash-check` lance plusieurs fois ce que vous avez écrit,
avec les fichiers du répertoire `/home/admin/samples/NOM`, et compare ce qui est affiché et les codes de retour
avec le texte attendu (`/home/admin/expected/NOM.out`) ; `bash-check NOM` lance une seule vérification. Le texte
d'une vérification montre chaque exécution après une ligne `== COMMANDE`, suivie de ce que l'exécution a
affiché et d'une ligne `exit status N` ; là où la sortie d'erreur est vérifiée aussi, ses lignes suivent
`stderr: `. Pour essayer une exécution vous-même, faites `cd /home/admin/samples/NOM` et tapez la commande.
`bash-check` travaille dans un répertoire à lui, qui contient les mêmes fichiers : ce que vous modifiez dans
les exemples ne change pas sa réponse.

| machine | vérifications de `bash-check` |
|---------|------------------------|
| `library` | `log-die`, `is_number`, `join_by`, `disk-report`, `user-count` |
| `batch` | `export-orders`, `mkreport`, `mkreport-errors` |
| `timers` | `queue-watch` |

**L'évaluation** n'utilise pas ces exemples. Elle lance chaque vérification dans **deux autres séries
d'exécutions**, avec d'autres valeurs, dans des répertoires écrits pour l'évaluation et supprimés ensuite ;
ils contiennent les cas que cite chaque question. Un élément de notation obtient ses points quand les deux
séries sont justes, la moitié quand une seule l'est. Les blancs en fin de ligne et les lignes vides ne sont
pas comparés ; une exécution qui dure plus de {step} secondes est arrêtée ({scenario} secondes pour un
scénario de `export-orders`). Sur `timers`, l'évaluation lit aussi le service et le timer, et démarre le
service (la partie 3 dit comment).

Les valeurs de votre session : `log` commence ses lignes par **{tag}** et `die` termine un script avec le
code de retour **{die}** ; une deuxième copie de `export-orders` se termine avec le code de retour
**{busy}** ; `queue-watch` prend **{limit}** comme limite quand aucune n'est donnée, son service écrit dans
le journal sous l'identifiant **{id}** et son timer l'exécute toutes les **{minutes}** minutes ; `mkreport`
montre par défaut **{count}** lignes de chaque journal et se termine, sur une erreur d'usage, avec le code de
retour **{usage}**.
""",
    """
**For the instructor.** Each question ends with its reference text, written for the values of this
project. The states `solve_part1` to `solve_part3` and `solve_bonus` write the files of one part (and
enable the timer of part 3), `final` all of them. Each evaluation runs one test per machine: it makes a
directory `/tmp/sre-check.XXXXXX` with one sub-directory per series (the files and the stand-in commands
of the runs, drawn from the data of the project), runs each series with `bash -c`, each run under
`timeout`, reads the text (each run, its output and its exit status) and removes the directory. On
`timers` two more tests: `systemctl show` of the two units, and the two starts of the service with the
reading of the journal. Nothing is asked in a form.
""": """
**Pour l'enseignant.** Chaque question se termine par son texte de référence, écrit pour les valeurs de ce
projet. Les états `solve_part1` à `solve_part3` et `solve_bonus` écrivent les fichiers d'une partie (et
activent le timer de la partie 3), `final` tous les fichiers. Chaque évaluation lance un test par machine :
il crée un répertoire `/tmp/sre-check.XXXXXX` avec un sous-répertoire par série (les fichiers et les
commandes factices des exécutions, tirés des données du projet), lance chaque série avec `bash -c`, chaque
exécution sous `timeout`, lit le texte (chaque exécution, sa sortie et son code de retour) et supprime le
répertoire. Sur `timers`, deux tests de plus : `systemctl show` des deux unités, et les deux démarrages du
service avec la lecture du journal. Rien n'est demandé dans un formulaire.
""",
    "Part 1 - Functions and a library": "Partie 1 - Fonctions et bibliothèque",
    "Functions and a library (on library)": "Fonctions et bibliothèque (sur library)",
    """
Sections @@ref:functions@@ and @@ref:library@@ of the Informations tab. On `library`:

- write the library `/usr/local/lib/site.sh`, which defines four functions: `log`, `die`, `is_number`
  and `join_by` (the three questions below). It is not a script: it needs no `#!` line, and nothing runs
  when it is read;
- then write two scripts in `/usr/local/bin`, `disk-report` and `user-count`, which read a library and
  use its functions.

`bash-check` tries each function in a new shell that reads your library:
`bash -c '. /usr/local/lib/site.sh; ...'`. You can do the same.
""": """
Sections @@ref:functions@@ et @@ref:library@@ de l'onglet Informations. Sur `library` :

- écrivez la bibliothèque `/usr/local/lib/site.sh`, qui définit quatre fonctions : `log`, `die`, `is_number`
  et `join_by` (les trois questions ci-dessous). Ce n'est pas un script : elle n'a pas besoin de ligne `#!`,
  et rien ne s'exécute quand elle est chargée ;
- écrivez ensuite deux scripts dans `/usr/local/bin`, `disk-report` et `user-count`, qui chargent une
  bibliothèque et utilisent ses fonctions.

`bash-check` essaie chaque fonction dans un nouveau shell qui charge votre bibliothèque :
`bash -c '. /usr/local/lib/site.sh; ...'`. Vous pouvez faire de même.
""",
    """
**Hint 1.** How a function is written, what `local` and `return` do and how a function gives a text back
are in section @@ref:functions@@; how a script reads a library is in section @@ref:library@@. The texts
to obtain are in `/home/admin/expected`.
""": """
**Indice 1.** Comment s'écrit une fonction, ce que font `local` et `return` et comment une fonction rend un
texte : tout cela est dans la section @@ref:functions@@ ; comment un script charge une bibliothèque, dans la
section @@ref:library@@. Les textes à obtenir sont dans `/home/admin/expected`.
""",
    """
**Hint 2.**

- One mistake of syntax in the library breaks every function: `bash -n /usr/local/lib/site.sh` reads the
  file without running it and tells the line.
- Try a function by hand: `bash -c '. /usr/local/lib/site.sh; log hello world'`.
- Some runs of the checks end with a line `variables changed: none`: they compare the variables of the
  shell before and after a call. A name listed there is a variable your function set without `local`.
- A difference on a line `stderr: `: the line went to the standard output (`>&2` is missing), or its text
  differs.
""": """
**Indice 2.**

- Une seule erreur de syntaxe dans la bibliothèque casse toutes les fonctions :
  `bash -n /usr/local/lib/site.sh` lit le fichier sans l'exécuter et indique la ligne.
- Essayez une fonction à la main : `bash -c '. /usr/local/lib/site.sh; log hello world'`.
- Certaines exécutions des vérifications se terminent par une ligne `variables changed: none` : elles
  comparent les variables du shell avant et après un appel. Un nom cité là est une variable que votre fonction
  a définie sans `local`.
- Une différence sur une ligne `stderr: ` : la ligne est partie sur la sortie standard (il manque `>&2`), ou
  son texte diffère.
""",
    """
**Hint 3.** Try these lines in a terminal of `library`:

```
cd /home/admin/samples/join_by
bash -c 'f() { v=changed; }; v=kept; f; echo "$v"'
bash -c 'f() { local v=changed; }; v=kept; f; echo "$v"'
bash -c 'f() { return 3; }; f; echo "status $?"'
bash -c 'f() { echo "one line"; }; text=$(f); echo "[$text]"'
bash -c '. ./vars.sh; watch_vars; count=1; changed_vars'
```

The first line prints `changed`: the function changed the variable of its caller; the second one prints
`kept`. The third shows the status a function returns, the fourth how its caller takes the text it
prints. The last one shows the helper of the checks (`vars.sh`, in the samples of the library): it names
the variable `count`, set between its two commands. Then, after each function, `bash-check NAME`.
""": """
**Indice 3.** Essayez ces lignes dans un terminal de `library` :

```
cd /home/admin/samples/join_by
bash -c 'f() { v=changed; }; v=kept; f; echo "$v"'
bash -c 'f() { local v=changed; }; v=kept; f; echo "$v"'
bash -c 'f() { return 3; }; f; echo "status $?"'
bash -c 'f() { echo "one line"; }; text=$(f); echo "[$text]"'
bash -c '. ./vars.sh; watch_vars; count=1; changed_vars'
```

La première ligne affiche `changed` : la fonction a modifié la variable de son appelant ; la deuxième
affiche `kept`. La troisième montre le code de retour que renvoie une fonction, la quatrième comment son
appelant récupère le texte qu'elle affiche. La dernière montre l'outil auxiliaire des vérifications
(`vars.sh`, dans les exemples de la bibliothèque) : il nomme la variable `count`, définie entre ses deux
commandes. Ensuite, après chaque fonction, `bash-check NOM`.
""",
    """
**For the instructor.** The hidden runs of `library`. The three checks of the library start a new shell
for each run (`bash -c '. /usr/local/lib/site.sh; ...'`): `log` with three words, then with two blanks
in a row, a `*` and an empty word (the error output is compared), and the variables of the caller;
`die` followed by an `echo` that must not run, `die` in a subshell (the caller goes on and reads the
status {die}), `die` with blanks and a `*`; `is_number` on numbers, `0`, zeros in front, a word, the
empty text, a sign, a dot, a letter after or before, a blank in front or inside, a `*`; `join_by` with
separators of one, two and three characters, `%s`, an empty word, a `*`, the word `-n`, one word, no
word, a call inside `$(...)`, and the variables of the caller. The two scripts run with
`SITE_LIB=lib/site.sh`, a stand-in library written for each series (its mark and the status of its `die`
are drawn; its `is_number` knows the limits of the runs and nothing else): their points do not depend on
the library of the student, and a script that carries its own copy of the functions fails.
""": """
**Pour l'enseignant.** Les exécutions cachées de `library`. Les trois vérifications de la bibliothèque
démarrent un nouveau shell pour chaque exécution (`bash -c '. /usr/local/lib/site.sh; ...'`) : `log` avec
trois mots, puis avec deux blancs de suite, un `*` et un mot vide (la sortie d'erreur est comparée), et les
variables de l'appelant ; `die` suivi d'un `echo` qui ne doit pas s'exécuter, `die` dans un sous-shell
(l'appelant continue et lit le code de retour {die}), `die` avec des blancs et un `*` ; `is_number` sur des
nombres, `0`, des zéros en tête, un mot, le texte vide, un signe, un point, une lettre après ou avant, un
blanc en tête ou à l'intérieur, un `*` ; `join_by` avec des séparateurs d'un, deux et trois caractères, `%s`,
un mot vide, un `*`, le mot `-n`, un seul mot, aucun mot, un appel dans `$(...)`, et les variables de
l'appelant. Les deux scripts s'exécutent avec `SITE_LIB=lib/site.sh`, une bibliothèque factice écrite pour
chaque série (sa marque et le code de retour de son `die` sont tirés ; son `is_number` connaît les limites
des exécutions et rien d'autre) : leurs points ne dépendent pas de la bibliothèque de l'étudiant, et un script
qui embarque sa propre copie des fonctions échoue.
""",
    "log and die: messages and the end of a script": "log et die : les messages et la fin d'un script",
    """
In `/usr/local/lib/site.sh`:

- `log WORD...` writes one line on the **error output**: `{tag}: `, then its arguments separated by one
  blank. For instance `log disk almost full` writes `{tag}: disk almost full`. It writes nothing on the
  standard output.
- `die WORD...` writes the same line as `log` does, then **ends the script** with the exit status
  **{die}**.

The arguments of the evaluation hold two blanks in a row, a `*` and an empty word: each one comes out as
it was given. Write `die` with `log`: a function calls another one as it calls a command.
""": """
Dans `/usr/local/lib/site.sh` :

- `log MOT...` écrit une ligne sur la **sortie d'erreur** : `{tag}: `, puis ses arguments séparés par un
  blanc. Par exemple `log disk almost full` écrit `{tag}: disk almost full`. Elle n'écrit rien sur la sortie
  standard.
- `die MOT...` écrit la même ligne que `log`, puis **termine le script** avec le code de retour
  **{die}**.

Les arguments de l'évaluation contiennent deux blancs de suite, un `*` et un mot vide : chacun ressort tel
qu'il a été donné. Écrivez `die` avec `log` : une fonction en appelle une autre comme elle appelle une
commande.
""",
    """
**Hint 1.** Section @@ref:functions@@: the arguments of a function, and what `exit` does in a function.
`>&2` at the end of a command sends what it prints to the error output.
""": """
**Indice 1.** Section @@ref:functions@@ : les arguments d'une fonction, et ce que fait `exit` dans une
fonction. `>&2` à la fin d'une commande envoie ce qu'elle affiche sur la sortie d'erreur.
""",
    """
**Hint 2.**

- `"$*"` is one word: all the arguments, with one blank between them. Between double quotes, a `*` and
  two blanks in a row stay as they are.
- Print with `printf '%s\\n' "..."` rather than `echo`: the first word may be `-n`.
- `die` passes its arguments on to `log` with `"$@"`, then calls `exit` with the status.
- In the check, `( die ... ); echo "the subshell ended with $?"` runs `die` between parentheses, in a
  copy of the shell: only the copy ends, and the line after it shows its status.
""": """
**Indice 2.**

- `"$*"` est un seul mot : tous les arguments, avec un blanc entre eux. Entre guillemets doubles, un `*` et
  deux blancs de suite restent tels quels.
- Affichez avec `printf '%s\\n' "..."` plutôt qu'avec `echo` : le premier mot peut être `-n`.
- `die` transmet ses arguments à `log` avec `"$@"`, puis appelle `exit` avec le code de retour.
- Dans la vérification, `( die ... ); echo "the subshell ended with $?"` exécute `die` entre parenthèses,
  dans une copie du shell : seule la copie se termine, et la ligne suivante montre son code de retour.
""",
    """
**Solution.** On `library`, in a root shell (`sudo -i`), at the end of `{path}`:

```
{code}```

`die` ends the shell that runs it: the script, or the subshell when it is called between parentheses, in
`$(...)` or in a pipeline.
""": """
**Solution.** Sur `library`, dans un shell root (`sudo -i`), à la fin de `{path}` :

```
{code}```

`die` termine le shell qui l'exécute : le script, ou le sous-shell quand elle est appelée entre parenthèses,
dans `$(...)` ou dans un tube.
""",
    "log and die: the line on the error output, the end of the script, its status": "log et die : la ligne sur la sortie d'erreur, la fin du script, son code de retour",
    "is_number: a function used as a test": "is_number : une fonction utilisée comme test",
    """
In `/usr/local/lib/site.sh`, `is_number VALUE` **returns** the status 0 when `VALUE` is a whole number
written with digits only (`0`, `42`, `007`), and the status 1 otherwise: the empty text, a word, `-5`,
`+3`, `4.2`, `12a`, `a12`, a number with a blank in front of it or inside it, a `*`. It prints nothing,
on either output.

It is used as the condition of a test: `if is_number "$1"; then ... fi`.
""": """
Dans `/usr/local/lib/site.sh`, `is_number VALEUR` **renvoie** le code de retour 0 quand `VALEUR` est un nombre
entier écrit avec des chiffres seulement (`0`, `42`, `007`), et le code de retour 1 sinon : le texte vide, un
mot, `-5`, `+3`, `4.2`, `12a`, `a12`, un nombre avec un blanc devant lui ou à l'intérieur, un `*`. Elle
n'affiche rien, sur aucune des deux sorties.

Elle s'utilise comme condition d'un test : `if is_number "$1"; then ... fi`.
""",
    """
**Hint 1.** Section @@ref:functions@@: a function returns a status with `return`, or the status of its
last command. The patterns of `case` are in the course of the first lab: `*` is any text, `[!0-9]` one
character that is not a digit.
""": """
**Indice 1.** Section @@ref:functions@@ : une fonction renvoie un code de retour avec `return`, ou le code
de retour de sa dernière commande. Les motifs de `case` sont dans le cours du premier TP : `*` est n'importe
quel texte, `[!0-9]` un caractère qui n'est pas un chiffre.
""",
    """
**Hint 2.**

- A text is a number when it is not empty and holds no character other than a digit: two patterns of
  one `case`, `''` and `*[!0-9]*`, give the status 1.
- `return 0` and `return 1`, never `exit`: `exit` would end the script that asks the question.
- Put `$1` between double quotes wherever a command reads it: the value may be empty, hold a blank or
  be a `*`.
- `[ "$1" -ge 0 ]` is no answer: it writes an error message for a word, and accepts `+3`.
""": """
**Indice 2.**

- Un texte est un nombre quand il n'est pas vide et ne contient aucun caractère autre qu'un chiffre : deux
  motifs d'un même `case`, `''` et `*[!0-9]*`, donnent le code de retour 1.
- `return 0` et `return 1`, jamais `exit` : `exit` terminerait le script qui pose la question.
- Mettez `$1` entre guillemets doubles partout où une commande le lit : la valeur peut être vide, contenir un
  blanc ou être un `*`.
- `[ "$1" -ge 0 ]` n'est pas une réponse : il écrit un message d'erreur pour un mot, et accepte `+3`.
""",
    """
**Solution.** On `library`, in a root shell (`sudo -i`), at the end of `{path}`:

```
{code}```

`[[ $1 =~ ^[0-9]+$ ]]` as the only command of the function is right too.
""": """
**Solution.** Sur `library`, dans un shell root (`sudo -i`), à la fin de `{path}` :

```
{code}```

`[[ $1 =~ ^[0-9]+$ ]]` comme seule commande de la fonction convient aussi.
""",
    "is_number: the status 0 for digits only, 1 otherwise, nothing printed": "is_number : le code de retour 0 pour des chiffres seulement, 1 sinon, rien d'affiché",
    "join_by: a function that gives a text back": "join_by : une fonction qui rend un texte",
    """
In `/usr/local/lib/site.sh`, `join_by SEPARATOR [WORD...]` prints **one line**: the words, with the
separator between them. `join_by , a b c` prints `a,b,c`; `join_by ' | ' a b` prints `a | b`. With one
word it prints the word; with none, an empty line.

- The separator may have several characters, and may be `%s`.
- A word may be empty, hold a blank, or be `*` or `-n`: each one comes out as it was given.
- The function changes **no variable of its caller**: its working variables are `local`.

A caller takes the line with `$(...)`: `list=$(join_by , "$@")`.
""": """
Dans `/usr/local/lib/site.sh`, `join_by SÉPARATEUR [MOT...]` affiche **une seule ligne** : les mots, avec le
séparateur entre eux. `join_by , a b c` affiche `a,b,c` ; `join_by ' | ' a b` affiche `a | b`. Avec un seul
mot, elle affiche le mot ; sans aucun mot, une ligne vide.

- Le séparateur peut avoir plusieurs caractères, et peut être `%s`.
- Un mot peut être vide, contenir un blanc, ou être `*` ou `-n` : chacun ressort tel qu'il a été donné.
- La fonction ne modifie **aucune variable de son appelant** : ses variables de travail sont `local`.

Un appelant récupère la ligne avec `$(...)` : `list=$(join_by , "$@")`.
""",
    """
**Hint 1.** Section @@ref:functions@@: `local`, and how a function gives a text back. `shift` drops the
first argument once it is saved in a variable.
""": """
**Indice 1.** Section @@ref:functions@@ : `local`, et comment une fonction rend un texte. `shift` retire le
premier argument une fois qu'il est rangé dans une variable.
""",
    """
**Hint 2.**

- Save the separator (`local separator=$1`), `shift`, then loop over `"$@"` and build the line in a
  variable: the first word alone, then the separator and the word at each other turn.
- Declare every variable of the function on its `local` line, the variable of the `for` loop too.
- Print the line with `printf '%s\\n' "$line"`: `echo "$line"` prints nothing for the word `-n`, and a
  separator inside the format of `printf` breaks on `%s`.
- `local IFS=$1` with `"$*"` joins with the first character of the separator only: it fails `', '`.
""": """
**Indice 2.**

- Rangez le séparateur dans une variable (`local separator=$1`), faites `shift`, puis bouclez sur `"$@"` et
  construisez la ligne dans une variable : le premier mot seul, puis le séparateur et le mot à chacun des
  autres tours.
- Déclarez toutes les variables de la fonction sur sa ligne `local`, la variable de la boucle `for` aussi.
- Affichez la ligne avec `printf '%s\\n' "$line"` : `echo "$line"` n'affiche rien pour le mot `-n`, et un
  séparateur placé dans le format de `printf` échoue sur `%s`.
- `local IFS=$1` avec `"$*"` ne joint qu'avec le premier caractère du séparateur : cela échoue sur `', '`.
""",
    """
**Solution.** On `library`, in a root shell (`sudo -i`), at the end of `{path}`:

```
{code}```

Without `local`, the runs that end with `variables changed:` name `separator`, `line`, `first` and
`word`.
""": """
**Solution.** Sur `library`, dans un shell root (`sudo -i`), à la fin de `{path}` :

```
{code}```

Sans `local`, les exécutions qui se terminent par `variables changed:` nomment `separator`, `line`, `first`
et `word`.
""",
    "join_by: the words joined on one line, the variables of the caller kept": "join_by : les mots joints sur une seule ligne, les variables de l'appelant conservées",
    "disk-report: a script that uses the library": "disk-report : un script qui utilise la bibliothèque",
    """
Command: `disk-report LIMIT FILE`, in `/usr/local/bin/disk-report`. `FILE` holds one line per file
system: its mount point, a blank, its use in percent (a whole number, without `%`):

```
/ 71
/var 93
/home 12
```

The script starts by reading the library: the file the variable `SITE_LIB` names when it is set, else
`/usr/local/lib/site.sh`:

```
{source}
```

Then, **with the functions of the library** (the script holds no copy of them):

1. with another number of arguments than two: `die "usage: disk-report LIMIT FILE"`;
2. when `LIMIT` is not a number (`is_number`): `die "not a number: LIMIT"`, with the value given;
3. when `FILE` cannot be read: `die "cannot read FILE"`, with the name given;
4. it prints one line: the mount points whose use is `LIMIT` or more, in the order of the file, joined
   by `join_by ", "` (a comma and a blank). `join_by` is called even when there is none;
5. it ends with `log "N of M file systems at LIMIT% or more"`, N the number of mount points printed and
   M the number of lines of the file. Its exit status is 0.

With the file above and your library, `disk-report 90 FILE` prints `/var` and writes
`{tag}: 1 of 3 file systems at 90% or more` on the error output.

**How it is checked.** `bash-check` and the evaluation run the script with `SITE_LIB=lib/site.sh`, a
**stand-in library** (read `/home/admin/samples/disk-report/lib/site.sh`): its functions only write how they
were called, each line after a mark (a word such as `spy-cedar`), and its `is_number` knows the numbers
of the runs and no other. So the expected text shows the calls of your script: `MARK join_by: [, ]
[/var]`, `MARK log: 1 of 3 ...`, `MARK die: ...`. A script that carries its own copy of the functions,
or that reads `/usr/local/lib/site.sh` whatever `SITE_LIB` says, does not pass.
""": """
Commande : `disk-report LIMITE FICHIER`, dans `/usr/local/bin/disk-report`. `FICHIER` contient une ligne par
système de fichiers : son point de montage, un blanc, son taux d'occupation en pourcentage (un nombre entier,
sans `%`) :

```
/ 71
/var 93
/home 12
```

Le script commence par charger la bibliothèque : le fichier que désigne la variable `SITE_LIB` quand elle est
définie, sinon `/usr/local/lib/site.sh` :

```
{source}
```

Ensuite, **avec les fonctions de la bibliothèque** (le script n'en contient aucune copie) :

1. avec un nombre d'arguments différent de deux : `die "usage: disk-report LIMIT FILE"` ;
2. quand `LIMITE` n'est pas un nombre (`is_number`) : `die "not a number: LIMITE"`, avec la valeur donnée ;
3. quand `FICHIER` ne peut pas être lu : `die "cannot read FICHIER"`, avec le nom donné ;
4. il affiche une ligne : les points de montage dont le taux d'occupation vaut `LIMITE` ou plus, dans l'ordre
   du fichier, joints par `join_by ", "` (une virgule et un blanc). `join_by` est appelée même quand il n'y
   en a aucun ;
5. il termine par `log "N of M file systems at LIMITE% or more"`, N étant le nombre de points de montage
   affichés et M le nombre de lignes du fichier. Son code de retour est 0.

Avec le fichier ci-dessus et votre bibliothèque, `disk-report 90 FICHIER` affiche `/var` et écrit
`{tag}: 1 of 3 file systems at 90% or more` sur la sortie d'erreur.

**Comment c'est vérifié.** `bash-check` et l'évaluation lancent le script avec `SITE_LIB=lib/site.sh`, une
**bibliothèque factice** (lisez `/home/admin/samples/disk-report/lib/site.sh`) : ses fonctions écrivent seulement
comment elles ont été appelées, chaque ligne après une marque (un mot comme `spy-cedar`), et son `is_number`
connaît les nombres des exécutions et aucun autre. Le texte attendu montre donc les appels de votre script :
`MARQUE join_by: [, ] [/var]`, `MARQUE log: 1 of 3 ...`, `MARQUE die: ...`. Un script qui embarque sa propre copie
des fonctions, ou qui charge `/usr/local/lib/site.sh` quoi que dise `SITE_LIB`, ne passe pas.
""",
    """
**Hint 1.** Section @@ref:library@@ for the line that reads the library. The number of arguments, the
loop `while read` and the arrays are in the course of the first lab.
""": """
**Indice 1.** Section @@ref:library@@ pour la ligne qui charge la bibliothèque. Le nombre d'arguments, la
boucle `while read` et les tableaux sont dans le cours du premier TP.
""",
    """
**Hint 2.**

- `die` ends the script: a check is one line, `[ "$#" -eq 2 ] || die "usage: disk-report LIMIT FILE"`.
- Read the file with `while read -r mount use; do ... done < "$file"`, compare with `-ge`, and count the
  lines in a variable.
- Collect the mount points in an array: `full=()` before the loop, `full+=("$mount")` in it.
- To try a run by hand: `cd /home/admin/samples/disk-report`, then copy a command from a line `== ...` of
  `/home/admin/expected/disk-report.out`. Without `SITE_LIB=lib/site.sh` in front, the script reads your own
  library.

After the loop, the array is given to `join_by`, one argument per mount point, and its number of elements
goes into the summary:

```
join_by ", " "${full[@]}"
echo "${#full[@]} file systems"
```
""": """
**Indice 2.**

- `die` termine le script : un contrôle tient en une ligne,
  `[ "$#" -eq 2 ] || die "usage: disk-report LIMIT FILE"`.
- Lisez le fichier avec `while read -r mount use; do ... done < "$file"`, comparez avec `-ge`, et comptez les
  lignes dans une variable.
- Rassemblez les points de montage dans un tableau : `full=()` avant la boucle, `full+=("$mount")` dans la
  boucle.
- Pour essayer une exécution à la main : `cd /home/admin/samples/disk-report`, puis copiez une commande d'une ligne
  `== ...` de `/home/admin/expected/disk-report.out`. Sans `SITE_LIB=lib/site.sh` devant, le script charge votre
  propre bibliothèque.

Après la boucle, le tableau est donné à `join_by`, un argument par point de montage, et son nombre d'éléments
va dans le résumé :

```
join_by ", " "${full[@]}"
echo "${#full[@]} file systems"
```
""",
    """
**Solution.** On `library`, in a root shell (`sudo -i`), in `{path}`:

```
{program}```

The stand-in `join_by` writes each argument between square brackets: mount points joined by hand, or
the array expanded with `[*]` in place of `[@]`, show as one argument.
""": """
**Solution.** Sur `library`, dans un shell root (`sudo -i`), dans `{path}` :

```
{program}```

Le `join_by` factice écrit chaque argument entre crochets : des points de montage joints à la main, ou le
tableau développé avec `[*]` à la place de `[@]`, apparaissent comme un seul argument.
""",
    "disk-report: the checks, the list and the summary through the library": "disk-report : les contrôles, la liste et le résumé au moyen de la bibliothèque",
    "user-count: a function of the script itself": "user-count : une fonction du script lui-même",
    """
Command: `user-count FILE SHELL...`, in `/usr/local/bin/user-count`. `FILE` has the format of
`/etc/passwd`: seven fields separated by `:`, the last one is the shell of the account. For each `SHELL`
given, in the order given, the script prints a line: the shell, a blank, and the number of accounts of
`FILE` whose shell is exactly this one. For instance `user-count FILE /bin/bash /usr/sbin/nologin`:

```
/bin/bash 4
/usr/sbin/nologin 2
```

- The script reads the library as `disk-report` does (`SITE_LIB`).
- With fewer than two arguments: `die "usage: user-count FILE SHELL..."`. When `FILE` cannot be read:
  `die "cannot read FILE"`, with the name given.
- The count is the work of **a function of the script**, `count_shell FILE SHELL`, which prints the
  number; the script calls it once per shell and takes what it prints with `$(...)`.
- A shell nobody has gives 0, and `/bin/sh` does not count the accounts whose shell is
  `/usr/local/bin/sh`.

The check uses a stand-in library, as the one of `disk-report` does.
""": """
Commande : `user-count FICHIER SHELL...`, dans `/usr/local/bin/user-count`. `FICHIER` a le format de
`/etc/passwd` : sept champs séparés par `:`, le dernier est le shell du compte. Pour chaque `SHELL` donné,
dans l'ordre donné, le script affiche une ligne : le shell, un blanc, et le nombre de comptes de `FICHIER` dont
le shell est exactement celui-là. Par exemple `user-count FICHIER /bin/bash /usr/sbin/nologin` :

```
/bin/bash 4
/usr/sbin/nologin 2
```

- Le script charge la bibliothèque comme le fait `disk-report` (`SITE_LIB`).
- Avec moins de deux arguments : `die "usage: user-count FILE SHELL..."`. Quand `FICHIER` ne peut pas être lu :
  `die "cannot read FICHIER"`, avec le nom donné.
- Le comptage est le travail d'**une fonction du script**, `count_shell FICHIER SHELL`, qui affiche le nombre ;
  le script l'appelle une fois par shell et récupère ce qu'elle affiche avec `$(...)`.
- Un shell que personne n'a donne 0, et `/bin/sh` ne compte pas les comptes dont le shell est
  `/usr/local/bin/sh`.

La vérification utilise une bibliothèque factice, comme celle de `disk-report`.
""",
    """
**Hint 1.** Section @@ref:functions@@: a function is defined before the line that calls it, gets its own
`$1` and `$2`, and gives a number back by printing it.
""": """
**Indice 1.** Section @@ref:functions@@ : une fonction est définie avant la ligne qui l'appelle, reçoit ses
propres `$1` et `$2`, et rend un nombre en l'affichant.
""",
    """
**Hint 2.**

- In the function: `local file=$1 shell=$2 count=0`, a loop `while IFS=: read -r name rest; do ... done
  < "$file"`, and `${rest##*:}` is what follows the last `:` of the line, the shell.
- Compare texts with `=`: `[ "$last" = "$shell" ]`.
- The function ends with `echo "$count"`; the script writes `echo "$shell $(count_shell "$file"
  "$shell")"` in a loop over `"$@"`, after a `shift` that drops the name of the file.
- `grep -c "$shell" "$file"` counts the lines that hold the text anywhere: `/bin/sh` would count
  `/usr/local/bin/sh`.
""": """
**Indice 2.**

- Dans la fonction : `local file=$1 shell=$2 count=0`, une boucle
  `while IFS=: read -r name rest; do ... done < "$file"`, et `${rest##*:}` est ce qui suit le dernier `:` de
  la ligne, le shell.
- Comparez des textes avec `=` : `[ "$last" = "$shell" ]`.
- La fonction se termine par `echo "$count"` ; le script écrit
  `echo "$shell $(count_shell "$file" "$shell")"` dans une boucle sur `"$@"`, après un `shift` qui retire le
  nom du fichier.
- `grep -c "$shell" "$file"` compte les lignes qui contiennent le texte n'importe où : `/bin/sh` compterait
  `/usr/local/bin/sh`.
""",
    """
**Solution.** On `library`, in a root shell (`sudo -i`), in `{path}`:

```
{program}```

Only what the script prints is graded: a script that counts without a function gets the points too.
""": """
**Solution.** Sur `library`, dans un shell root (`sudo -i`), dans `{path}` :

```
{program}```

Seul ce que le script affiche est noté : un script qui compte sans fonction obtient aussi les points.
""",
    "user-count: one line per shell with the number of its accounts": "user-count : une ligne par shell avec le nombre de ses comptes",
    "Part 2 - Robust scripts": "Partie 2 - Scripts robustes",
    "Robust scripts (on batch)": "Scripts robustes (sur batch)",
    """
Sections @@ref:strict@@ to @@ref:lock@@ of the Informations tab. On `batch`, the script
`/usr/local/bin/export-orders` is **given**: every night it writes the orders of the day, sorted by
customer, in the file `orders.txt` of the directory `$EXPORT_DIR`, which other programs read. It calls
two commands of the machine: `fetch-orders` prints the orders (lines `ID;CUSTOMER;AMOUNT`, and comment
lines that start with `#`), `check-orders FILE` checks them. Read the three of them, then try the script:

```
cat /srv/export/orders.txt
EXPORT_DIR=/srv/export ORDERS_DAY=2026-03-14 export-orders
cat /srv/export/orders.txt
```

It works **as long as nothing goes wrong**. The four questions below harden it, one property at a time;
each has its own points and none needs another. Keep the steps of the script and what it prints: the
same commands called the same way (`fetch-orders`, then `check-orders FILE` on the sorted orders), the
same line `export done: N orders`, the same content of `orders.txt`.

**How it is checked.** `/home/admin/samples/export-orders/scenario NAME` runs your script in one situation and
prints what it saw, one fact per line. It works in its own directory: `export/` is `EXPORT_DIR` (it
starts with the export of the day before), `tmp/` is `TMPDIR`, and `bin/` holds stand-ins of
`fetch-orders` and `check-orders`, which fail or wait when the scenario asks (read `scenario` and the two
stand-ins: they are short).

| scenario | situation |
|----------|-----------|
| `ok` | a normal day, run twice |
| `empty` | no order today: `fetch-orders` prints a comment only |
| `fetch-fails` | `fetch-orders` fails after two orders |
| `check-fails` | `check-orders` refuses the orders |
| `unset` | the variable `ORDERS_DAY` is not set |
| `killed` | the script gets the signal TERM (`kill`) while `check-orders` runs |
| `two-copies` | a second copy is started while the first one is in `check-orders` |
| `kill-9` | the script is killed with `kill -9` while `check-orders` runs, then run again |

`bash-check export-orders` runs the eight scenarios and compares their facts with those of a hardened
script (`/home/admin/expected/export-orders.out`). A property below counts only where the normal run (`ok`:
status 0, the line `export done`, the right `orders.txt`) is still right.
""": """
Sections @@ref:strict@@ à @@ref:lock@@ de l'onglet Informations. Sur `batch`, le script
`/usr/local/bin/export-orders` est **fourni** : chaque nuit, il écrit les commandes clients du jour, triées
par client, dans le fichier `orders.txt` du répertoire `$EXPORT_DIR`, que d'autres programmes lisent. Il
appelle deux commandes de la machine : `fetch-orders` affiche les commandes clients (des lignes
`ID;CLIENT;MONTANT`, et des lignes de commentaire qui commencent par `#`), `check-orders FICHIER` les vérifie.
Lisez les trois, puis essayez le script :

```
cat /srv/export/orders.txt
EXPORT_DIR=/srv/export ORDERS_DAY=2026-03-14 export-orders
cat /srv/export/orders.txt
```

Il fonctionne **tant que rien ne se passe mal**. Les quatre questions ci-dessous le durcissent, une propriété
à la fois ; chacune a ses propres points et aucune n'a besoin d'une autre. Conservez les étapes du script et
ce qu'il affiche : les mêmes commandes appelées de la même façon (`fetch-orders`, puis `check-orders FICHIER`
sur les commandes clients triées), la même ligne `export done: N orders`, le même contenu de `orders.txt`.

**Comment c'est vérifié.** `/home/admin/samples/export-orders/scenario NOM` lance votre script dans une situation
et affiche ce qu'il a constaté, un fait par ligne. Il travaille dans son propre répertoire : `export/` est
`EXPORT_DIR` (il contient au départ l'export de la veille), `tmp/` est `TMPDIR`, et `bin/` contient des
versions factices de `fetch-orders` et de `check-orders`, qui échouent ou attendent quand le scénario le
demande (lisez `scenario` et les deux commandes factices : ils sont courts).

| scénario | situation |
|----------|-----------|
| `ok` | un jour normal, lancé deux fois |
| `empty` | aucune commande client aujourd'hui : `fetch-orders` n'affiche qu'un commentaire |
| `fetch-fails` | `fetch-orders` échoue après deux commandes clients |
| `check-fails` | `check-orders` refuse les commandes clients |
| `unset` | la variable `ORDERS_DAY` n'est pas définie |
| `killed` | le script reçoit le signal TERM (`kill`) pendant que `check-orders` s'exécute |
| `two-copies` | une deuxième copie est lancée pendant que la première est dans `check-orders` |
| `kill-9` | le script est tué avec `kill -9` pendant que `check-orders` s'exécute, puis relancé |

`bash-check export-orders` lance les huit scénarios et compare leurs faits avec ceux d'un script durci
(`/home/admin/expected/export-orders.out`). Une propriété ci-dessous ne compte que là où l'exécution normale (`ok` :
code de retour 0, la ligne `export done`, le bon `orders.txt`) est encore juste.
""",
    """
**Hint 1.** One section of the course per question: @@ref:strict@@ (stopping at the first error),
@@ref:cleanup@@ (temporary files and traps), @@ref:atomic@@ (replacing a file in one move) and
@@ref:lock@@ (one copy at a time).
""": """
**Indice 1.** Une section du cours par question : @@ref:strict@@ (s'arrêter à la première erreur),
@@ref:cleanup@@ (fichiers temporaires et `trap`), @@ref:atomic@@ (remplacer un fichier en un seul
déplacement) et @@ref:lock@@ (une seule copie à la fois).
""",
    """
**Hint 2.**

- Keep a copy of the script as it was given: `cp /usr/local/bin/export-orders ~/export-orders.orig`.
- Run one scenario by hand: `cd /home/admin/samples/export-orders`, then `./scenario fetch-fails`. What your
  script printed in its last run is in `state/out` and `state/err`, what it left in `export/` and `tmp/`.
- In the answer of `bash-check export-orders`, a line that starts with `-` is the fact expected, the
  line with `+` under it is yours.
- Put every variable of the script between double quotes while you are at it.
""": """
**Indice 2.**

- Gardez une copie du script tel qu'il a été fourni :
  `cp /usr/local/bin/export-orders ~/export-orders.orig`.
- Lancez un scénario à la main : `cd /home/admin/samples/export-orders`, puis `./scenario fetch-fails`. Ce que
  votre script a affiché à sa dernière exécution est dans `state/out` et `state/err`, ce qu'il a laissé dans
  `export/` et `tmp/`.
- Dans la réponse de `bash-check export-orders`, une ligne qui commence par `-` est le fait attendu, la ligne
  avec `+` en dessous est le vôtre.
- Mettez toutes les variables du script entre guillemets doubles tant que vous y êtes.
""",
    """
**Hint 3.** Try these lines in a terminal of `batch`, before you change the script:

```
cd /home/admin/samples/export-orders
./scenario ok
./scenario fetch-fails
cat state/err
cat export/orders.txt
./scenario two-copies
```

`ok` shows a normal run. In `fetch-fails` the script ends with the status 0 and says `export done`
although `fetch-orders` failed (its message is in `state/err`), and `orders.txt` holds two orders only:
neither the new file nor the one of the day before. In `two-copies` the second copy runs to its end and
removes the work file that both copies use: the first one then says `export done:  orders`, without a
number.
""": """
**Indice 3.** Essayez ces lignes dans un terminal de `batch`, avant de modifier le script :

```
cd /home/admin/samples/export-orders
./scenario ok
./scenario fetch-fails
cat state/err
cat export/orders.txt
./scenario two-copies
```

`ok` montre une exécution normale. Dans `fetch-fails`, le script se termine avec le code de retour 0 et dit
`export done` alors que `fetch-orders` a échoué (son message est dans `state/err`), et `orders.txt` ne
contient que deux commandes clients : ni le nouveau fichier ni celui de la veille. Dans `two-copies`, la
deuxième copie va jusqu'au bout et supprime le fichier de travail que les deux copies utilisent : la première
dit alors `export done:  orders`, sans nombre.
""",
    """
**For the instructor.** The evaluation runs the eight scenarios twice (two days, with their orders and
the export of the day before drawn from the data of the project) and reads their facts, not the whole
text; each of the five elements counts in a series only where the scenario `ok` is right there:

- `stops_on_error`: `empty` ends with the status 0, says `export done: 0 orders` and writes the first
  line alone; `fetch-fails`, `check-fails` and `unset` end with another status and do not say `export
  done`;
- `temp_files`: the work file given to `check-orders` is in `$TMPDIR` under another name at each run,
  and nothing is left in `tmp/` nor in `export/` (beside `orders.txt` and `orders.lock`) after `ok`,
  `empty`, the three failures and the TERM;
- `killed`: after the TERM, a status other than 0 and no `export done` (with nothing left and the work
  file in `$TMPDIR`: the given script, which a TERM stops too, does not get it);
- `output_atomic`: `orders.txt` has the mode 644 after `ok`; it is still the file of the day before
  while `check-orders` runs (`ok`, `killed`), after the TERM, and after each failure that the script
  stopped at;
- `one_at_a_time`: every fact of `two-copies` and of `kill-9`.

The given script gets none of them; each step of the reference gets its own without the others. The
stand-in `check-orders` waits for a file that the scenario creates, never for a delay, and a scenario
waits for the processes it started: a loaded host does not change a grade.
""": """
**Pour l'enseignant.** L'évaluation lance les huit scénarios deux fois (deux jours, avec leurs commandes
clients et l'export de la veille tirés des données du projet) et lit leurs faits, pas le texte entier ;
chacun des cinq éléments ne compte dans une série que là où le scénario `ok` y est juste :

- `stops_on_error` : `empty` se termine avec le code de retour 0, dit `export done: 0 orders` et écrit la
  première ligne seule ; `fetch-fails`, `check-fails` et `unset` se terminent avec un autre code de retour et
  ne disent pas `export done` ;
- `temp_files` : le fichier de travail donné à `check-orders` est dans `$TMPDIR` sous un autre nom à chaque
  exécution, et rien ne reste dans `tmp/` ni dans `export/` (à part `orders.txt` et `orders.lock`) après
  `ok`, `empty`, les trois échecs et le TERM ;
- `killed` : après le TERM, un code de retour différent de 0 et pas de `export done` (avec rien de laissé et
  le fichier de travail dans `$TMPDIR` : le script fourni, qu'un TERM arrête aussi, ne l'obtient pas) ;
- `output_atomic` : `orders.txt` a le mode 644 après `ok` ; c'est encore le fichier de la veille pendant que
  `check-orders` s'exécute (`ok`, `killed`), après le TERM, et après chaque échec auquel le script s'est
  arrêté ;
- `one_at_a_time` : tous les faits de `two-copies` et de `kill-9`.

Le script fourni n'en obtient aucun ; chaque étape de la référence obtient le sien sans les autres. La
commande factice `check-orders` attend un fichier que le scénario crée, jamais un délai, et un scénario
attend les processus qu'il a lancés : un hôte chargé ne change pas une note.
""",
    """
Make `export-orders` stop as soon as one of its steps fails: when `fetch-orders` fails (although it is
the first command of a pipeline), when `check-orders` refuses the orders, and when the variable
`ORDERS_DAY` is not set. Its exit status is then not 0, and it does not print `export done`.

A day without any order is **not** an error: `fetch-orders` then prints a comment line only, and the
script writes an `orders.txt` that holds its first line alone, prints `export done: 0 orders` and ends
with the status 0.

Scenarios: `ok`, `empty`, `fetch-fails`, `check-fails` and `unset`, their lines `status`, `says` and
`says done`.
""": """
Faites en sorte que `export-orders` s'arrête dès que l'une de ses étapes échoue : quand `fetch-orders` échoue
(bien que ce soit la première commande d'un tube), quand `check-orders` refuse les commandes clients, et quand
la variable `ORDERS_DAY` n'est pas définie. Son code de retour est alors différent de 0, et il n'affiche pas
`export done`.

Un jour sans aucune commande client n'est **pas** une erreur : `fetch-orders` n'affiche alors qu'une ligne de
commentaire, et le script écrit un `orders.txt` qui ne contient que sa première ligne, affiche
`export done: 0 orders` et se termine avec le code de retour 0.

Scénarios : `ok`, `empty`, `fetch-fails`, `check-fails` et `unset`, leurs lignes `status`, `says` et
`says done`.
""",
    """
**Hint 1.** Section @@ref:strict@@: the three options, the failures `set -e` does not see, and the
commands that fail although nothing is wrong.
""": """
**Indice 1.** Section @@ref:strict@@ : les trois options, les échecs que `set -e` ne voit pas, et les
commandes qui échouent alors que tout va bien.
""",
    """
**Hint 2.**

- `set -e` alone does not see `fetch-orders` fail: in a pipeline only the last command counts, unless
  `set -o pipefail` is set.
- `set -u` makes the missing `ORDERS_DAY` an error.
- Then `./scenario empty` fails: `grep -v '^#'` prints nothing that day, and a `grep` that prints nothing
  ends with the status 1, which now stops the script. Accept that status: `{ grep -v '^#' || true; }`.
""": """
**Indice 2.**

- `set -e` seul ne voit pas `fetch-orders` échouer : dans un tube, seule la dernière commande compte, sauf si
  `set -o pipefail` est activé.
- `set -u` fait de l'absence de `ORDERS_DAY` une erreur.
- Ensuite `./scenario empty` échoue : `grep -v '^#'` n'affiche rien ce jour-là, et un `grep` qui n'affiche
  rien se termine avec le code de retour 1, qui arrête maintenant le script. Acceptez ce code de retour :
  `{ grep -v '^#' || true; }`.
""",
    """
**Solution.** On `batch`, in a root shell (`sudo -i`), in `{path}`:

```
{program}```

`set -e` without `pipefail` misses `fetch-fails`; `pipefail` without the `|| true` of `grep` fails
`empty`; without `set -u` the scenario `unset` exports a file whose first line has no date.
""": """
**Solution.** Sur `batch`, dans un shell root (`sudo -i`), dans `{path}` :

```
{program}```

`set -e` sans `pipefail` ne voit pas l'échec de `fetch-fails` ; `pipefail` sans le `|| true` de `grep` fait
échouer `empty` ; sans `set -u`, le scénario `unset` exporte un fichier dont la première ligne n'a pas de
date.
""",
    "export-orders stops at a failing step and at an unset variable; an empty day is fine": "export-orders s'arrête à une étape qui échoue et à une variable non définie ; un jour vide est accepté",
    "Temporary files that never stay": "Des fichiers temporaires qui ne restent jamais",
    """
The script keeps the sorted orders in `/tmp/export-orders.work`: a fixed name, which two runs would
share, and a file that stays when the script stops early. Make it:

- create its work file with `mktemp`: in the directory `$TMPDIR` names, under a new name at each run;
- leave **no file behind**, in `$TMPDIR` nor in `$EXPORT_DIR` (beside `orders.txt`, and the lock file
  `orders.lock` of the last question), however it ends: after a normal run, after a step that failed,
  and when `kill` stops it (the signal TERM) while `check-orders` runs. A script stopped by `kill` does
  not go on: a status other than 0, no `export done`.

Scenarios: the lines `work file` and `files left` of `ok`, `empty`, `fetch-fails`, `check-fails`,
`unset` and `killed` ({temp} points), and the lines `status` and `says done` of `killed` ({killed}
points).
""": """
Le script garde les commandes clients triées dans `/tmp/export-orders.work` : un nom fixe, que deux exécutions
partageraient, et un fichier qui reste quand le script s'arrête prématurément. Faites en sorte qu'il :

- crée son fichier de travail avec `mktemp` : dans le répertoire que désigne `$TMPDIR`, sous un nouveau nom à
  chaque exécution ;
- ne laisse **aucun fichier derrière lui**, ni dans `$TMPDIR` ni dans `$EXPORT_DIR` (à part `orders.txt`, et
  le fichier de verrou `orders.lock` de la dernière question), quelle que soit la façon dont il se termine :
  après une exécution normale, après une étape qui a échoué, et quand `kill` l'arrête (le signal TERM) pendant
  que `check-orders` s'exécute. Un script arrêté par `kill` ne continue pas : un code de retour différent
  de 0, pas de `export done`.

Scénarios : les lignes `work file` et `files left` de `ok`, `empty`, `fetch-fails`, `check-fails`, `unset` et
`killed` ({temp} points), et les lignes `status` et `says done` de `killed` ({killed} points).
""",
    """
**Hint 1.** Section @@ref:cleanup@@: `mktemp`, the `EXIT` trap, and what bash does when a signal ends a
script.
""": """
**Indice 1.** Section @@ref:cleanup@@ : `mktemp`, le `trap` de `EXIT`, et ce que fait bash quand un signal
termine un script.
""",
    """
**Hint 2.**

- `work=$(mktemp)`, and on the next line `trap 'rm -f "$work"' EXIT`, between single quotes.
- The `rm` at the end of the script is no longer needed: the trap runs at every end, the normal one too.
- Do not catch TERM yourself: bash already runs the `EXIT` trap when a `kill` ends the script. With
  `trap '...' TERM` and no `exit` in it, the script would go on after the signal.
- `./scenario killed`, then `ls tmp export` shows what a run left.
""": """
**Indice 2.**

- `work=$(mktemp)`, et sur la ligne suivante `trap 'rm -f "$work"' EXIT`, entre apostrophes.
- Le `rm` à la fin du script n'est plus nécessaire : le `trap` s'exécute à chaque fin, la fin normale aussi.
- N'interceptez pas TERM vous-même : bash exécute déjà le `trap` de `EXIT` quand un `kill` termine le script.
  Avec `trap '...' TERM` sans `exit` dedans, le script continuerait après le signal.
- `./scenario killed`, puis `ls tmp export` montre ce qu'une exécution a laissé.
""",
    """
**Solution.** On `batch`, in a root shell (`sudo -i`), in `{path}`:

```
{program}```

The two elements need neither `set -e` nor the other steps: the trap alone removes the work file at
every end, and bash runs it at once when the TERM arrives. A work file from `mktemp` removed by the last
line of the script, without a trap, gets neither: the TERM leaves the file.
""": """
**Solution.** Sur `batch`, dans un shell root (`sudo -i`), dans `{path}` :

```
{program}```

Les deux éléments n'ont besoin ni de `set -e` ni des autres étapes : le `trap` seul supprime le fichier de
travail à chaque fin, et bash l'exécute aussitôt quand le TERM arrive. Un fichier de travail créé par `mktemp`
et supprimé par la dernière ligne du script, sans `trap`, n'obtient ni l'un ni l'autre : le TERM laisse le
fichier.
""",
    "export-orders: a work file from mktemp, nothing left after a normal or a failed run": "export-orders : un fichier de travail créé par mktemp, rien de laissé après une exécution normale ou en échec",
    "export-orders stopped by kill: it ends there and leaves nothing": "export-orders arrêté par kill : il se termine là et ne laisse rien",
    "Replacing orders.txt in one move": "Remplacer orders.txt en un seul déplacement",
    """
Other programs read `orders.txt` at any time. Make the script build the new content in **another file of
`$EXPORT_DIR`**, created with `mktemp`, and give it the name `orders.txt` with `mv` once it is complete
and checked. So:

- while the script runs, and after a run that failed or was killed, `orders.txt` is still the file of
  the day before, whole;
- after a run that succeeded it is the new one, and everybody may read it: mode 644.

Scenarios: the lines `orders.txt while the export ran` and `mode of orders.txt` of `ok`, and the line
`orders.txt` of `fetch-fails`, `check-fails`, `unset` and `killed`.
""": """
D'autres programmes lisent `orders.txt` à tout moment. Faites en sorte que le script construise le nouveau
contenu dans **un autre fichier de `$EXPORT_DIR`**, créé avec `mktemp`, et lui donne le nom `orders.txt` avec
`mv` une fois qu'il est complet et vérifié. Ainsi :

- pendant que le script s'exécute, et après une exécution qui a échoué ou a été tuée, `orders.txt` est encore
  le fichier de la veille, entier ;
- après une exécution réussie, c'est le nouveau, et tout le monde peut le lire : mode 644.

Scénarios : les lignes `orders.txt while the export ran` et `mode of orders.txt` de `ok`, et la ligne
`orders.txt` de `fetch-fails`, `check-fails`, `unset` et `killed`.
""",
    """
**Hint 1.** Section @@ref:atomic@@: why the new file is created beside the old one, and the mode
`mktemp` gives it.
""": """
**Indice 1.** Section @@ref:atomic@@ : pourquoi le nouveau fichier est créé à côté de l'ancien, et le mode
que `mktemp` lui donne.
""",
    """
**Hint 2.**

- `new=$(mktemp "$EXPORT_DIR/orders.txt.XXXXXX")`; the first line and the orders go into `"$new"`.
- `chmod 644 "$new"`, then `mv "$new" "$EXPORT_DIR/orders.txt"`: the `mv` is the last step, after
  `check-orders`.
- A run that fails before the `mv` must not leave the new file: when the script has an `EXIT` trap, add
  `"$new"` to its `rm -f`.
""": """
**Indice 2.**

- `new=$(mktemp "$EXPORT_DIR/orders.txt.XXXXXX")` ; la première ligne et les commandes clients vont dans
  `"$new"`.
- `chmod 644 "$new"`, puis `mv "$new" "$EXPORT_DIR/orders.txt"` : le `mv` est la dernière étape, après
  `check-orders`.
- Une exécution qui échoue avant le `mv` ne doit pas laisser le nouveau fichier : quand le script a un `trap`
  de `EXIT`, ajoutez `"$new"` à son `rm -f`.
""",
    """
**Solution.** On `batch`, in a root shell (`sudo -i`), in `{path}`:

```
{program}```

A new file made in `/tmp` and moved to `$EXPORT_DIR` passes here (one file system in the machine) but
is a copy between two file systems on a real server; a new file without `chmod` leaves `orders.txt` in
mode 600.
""": """
**Solution.** Sur `batch`, dans un shell root (`sudo -i`), dans `{path}` :

```
{program}```

Un nouveau fichier créé dans `/tmp` et déplacé vers `$EXPORT_DIR` passe ici (un seul système de fichiers dans
la machine) mais c'est une copie entre deux systèmes de fichiers sur un vrai serveur ; un nouveau fichier sans
`chmod` laisse `orders.txt` en mode 600.
""",
    "orders.txt replaced in one move: the file of the day before until then, mode 644 after": "orders.txt remplacé en un seul déplacement : le fichier de la veille jusque-là, le mode 644 ensuite",
    """
The export is started by a timer, and by hand when somebody is in a hurry: two copies must never work at
once. Make the script take a lock with `flock` on the file `orders.lock` of `$EXPORT_DIR`, **before any
other work**.

- A copy that finds the lock taken writes a message on the error output and ends at once with the exit
  status **{busy}**: it calls neither `fetch-orders` nor any other step, changes nothing and does not
  print `export done`.
- The copy that holds the lock finishes its work normally.
- The lock ends with the script, however it ends: after a `kill -9`, the next run works.

Scenarios: `two-copies` and `kill-9`.
""": """
L'export est lancé par un timer, et à la main quand quelqu'un est pressé : deux copies ne doivent jamais
travailler en même temps. Faites en sorte que le script prenne un verrou avec `flock` sur le fichier
`orders.lock` de `$EXPORT_DIR`, **avant tout autre travail**.

- Une copie qui trouve le verrou pris écrit un message sur la sortie d'erreur et se termine aussitôt avec le
  code de retour **{busy}** : elle n'appelle ni `fetch-orders` ni aucune autre étape, ne modifie rien et
  n'affiche pas `export done`.
- La copie qui tient le verrou finit son travail normalement.
- Le verrou prend fin avec le script, quelle que soit la façon dont il se termine : après un `kill -9`,
  l'exécution suivante fonctionne.

Scénarios : `two-copies` et `kill-9`.
""",
    """
**Hint 1.** Section @@ref:lock@@: `exec` with a descriptor, `flock -n`, and why a file that the script
creates and removes is not a lock.
""": """
**Indice 1.** Section @@ref:lock@@ : `exec` avec un descripteur, `flock -n`, et pourquoi un fichier que le
script crée et supprime n'est pas un verrou.
""",
    """
**Hint 2.**

- At the top of the script, before `mktemp` and before the first `echo`: `exec 9> "$EXPORT_DIR/orders.lock"`,
  then `if ! flock -n 9; then ... fi` with the message (`>&2`) and `exit {busy}`.
- Never remove `orders.lock`: the lock is on the open file, not on its name.
- `./scenario kill-9` shows why a file "I am running", removed by a trap, is no answer: no trap runs
  after a `kill -9`, the file stays and every later run gives up.
""": """
**Indice 2.**

- En tête du script, avant `mktemp` et avant le premier `echo` : `exec 9> "$EXPORT_DIR/orders.lock"`, puis
  `if ! flock -n 9; then ... fi` avec le message (`>&2`) et `exit {busy}`.
- Ne supprimez jamais `orders.lock` : le verrou est sur le fichier ouvert, pas sur son nom.
- `./scenario kill-9` montre pourquoi un fichier « je suis en cours d'exécution », supprimé par un `trap`,
  n'est pas une réponse : aucun `trap` ne s'exécute après un `kill -9`, le fichier reste et toutes les
  exécutions suivantes renoncent.
""",
    """
**Solution.** On `batch`, in a root shell (`sudo -i`), in `{path}`:

```
{program}```

`flock 9` without `-n` waits for the first copy and then exports a second time: the scenario stops it
after 15 seconds. The commands the script starts inherit the descriptor 9: after a `kill -9`, the lock
lasts until the `check-orders` it was running has ended, which the scenario waits for.
""": """
**Solution.** Sur `batch`, dans un shell root (`sudo -i`), dans `{path}` :

```
{program}```

`flock 9` sans `-n` attend la première copie puis exporte une deuxième fois : le scénario l'arrête au bout de
15 secondes. Les commandes que le script lance héritent du descripteur 9 : après un `kill -9`, le verrou dure
jusqu'à la fin du `check-orders` qu'il exécutait, ce que le scénario attend.
""",
    "export-orders: a second copy refused at once, the first one finishes, no lock left": "export-orders : une deuxième copie refusée aussitôt, la première termine, aucun verrou laissé",
    "Part 3 - A script run by a timer": "Partie 3 - Un script lancé par un timer",
    "A script run by a timer (on timers)": "Un script lancé par un timer (sur timers)",
    """
Section @@ref:unattended@@ of the Informations tab. `timers` runs systemd. Jobs wait in a queue, a
directory with one file `NAME.job` per job; on this machine the queue is `{queue}`, and the file
`{env}`, given, holds its settings:

```
QUEUE_DIR={queue}
QUEUE_LIMIT={slimit}
```

You write a script that tells how many jobs wait, a service that runs it once with these settings, and a
timer that starts the service regularly: the three questions below, in this order.
""": """
Section @@ref:unattended@@ de l'onglet Informations. `timers` tourne avec systemd. Des tâches attendent dans une
file d'attente, un répertoire avec un fichier `NOM.job` par tâche ; sur cette machine, la file d'attente est
`{queue}`, et le fichier `{env}`, fourni, contient ses réglages :

```
QUEUE_DIR={queue}
QUEUE_LIMIT={slimit}
```

Vous écrivez un script qui dit combien de tâches attendent, un service qui l'exécute une fois avec ces
réglages, et un timer qui démarre le service régulièrement : les trois questions ci-dessous, dans cet ordre.
""",
    """
**Hint 1.** Section @@ref:unattended@@: the environment of a script that nobody starts by hand, the
prefixes `<N>` of the journal, the unit of a service and the unit of a timer.
""": """
**Indice 1.** Section @@ref:unattended@@ : l'environnement d'un script que personne ne lance à la main, les
préfixes `<N>` du journal, l'unité d'un service et l'unité d'un timer.
""",
    """
**Hint 2.**

- After each change of a unit file: `systemctl daemon-reload`.
- `systemctl status queue-watch.service` shows the last run of the service and its exit status;
  `journalctl -t {id} -n 5` its last lines in the journal; `systemctl list-timers` the timers.
- A unit file takes no comment at the end of a line.
""": """
**Indice 2.**

- Après chaque modification d'un fichier d'unité : `systemctl daemon-reload`.
- `systemctl status queue-watch.service` montre la dernière exécution du service et son code de retour ;
  `journalctl -t {id} -n 5` ses dernières lignes dans le journal ; `systemctl list-timers` les timers.
- Un fichier d'unité n'accepte pas de commentaire à la fin d'une ligne.
""",
    """
**Hint 3.** Try these lines in a terminal of `timers`, in a root shell (`sudo -i`):

```
echo "a plain line" | systemd-cat -t demo
echo "<4>a line with a prefix" | systemd-cat -t demo
journalctl -t demo -n 2 --no-pager
journalctl -t demo -p warning -n 2 --no-pager
journalctl -t demo -n 1 -o verbose --no-pager | grep -E 'PRIORITY|SYSLOG_IDENTIFIER|MESSAGE'
```

`systemd-cat` sends what it reads to the journal, as systemd does with what a service prints. The first
`journalctl` shows the two lines, without the prefix; the second one shows the warning alone; the last
one shows the fields of an entry.
""": """
**Indice 3.** Essayez ces lignes dans un terminal de `timers`, dans un shell root (`sudo -i`) :

```
echo "a plain line" | systemd-cat -t demo
echo "<4>a line with a prefix" | systemd-cat -t demo
journalctl -t demo -n 2 --no-pager
journalctl -t demo -p warning -n 2 --no-pager
journalctl -t demo -n 1 -o verbose --no-pager | grep -E 'PRIORITY|SYSLOG_IDENTIFIER|MESSAGE'
```

`systemd-cat` envoie ce qu'il lit au journal, comme systemd le fait de ce qu'un service affiche. Le premier
`journalctl` montre les deux lignes, sans le préfixe ; le deuxième montre l'avertissement seul ; le dernier
montre les champs d'une entrée.
""",
    """
**For the instructor.** The hidden runs of `queue-watch` give the queue and the limit in the environment:
a queue under its limit beside other files (a `README`, a `.tmp`, a `job.txt`), the limit reached
exactly, an empty directory, names with blanks, the default limit ({limit}) missed by one then reached,
and a directory that does not exist (status 1). The service and the timer are read with `systemctl
show`. Then the evaluation starts the service twice, the queue of the machine as it is and after it has
added files `{jobs}-N.job` up to the limit ({slimit}), which it removes; after each start the last entry
of `{id}` in the journal (JSON) must hold the right message, its priority, the identifier and the unit.
""": """
**Pour l'enseignant.** Les exécutions cachées de `queue-watch` donnent la file d'attente et la limite dans
l'environnement : une file d'attente sous sa limite à côté d'autres fichiers (un `README`, un `.tmp`, un
`job.txt`), la limite atteinte exactement, un répertoire vide, des noms avec des blancs, la limite par défaut
({limit}) manquée d'une unité puis atteinte, et un répertoire qui n'existe pas (code de retour 1). Le service
et le timer sont lus avec `systemctl show`. Ensuite l'évaluation démarre le service deux fois, la file
d'attente de la machine telle qu'elle est, puis après y avoir ajouté des fichiers `{jobs}-N.job` jusqu'à la
limite ({slimit}), qu'elle supprime ; après chaque démarrage, la dernière entrée de `{id}` dans le journal
(JSON) doit contenir le bon message, sa priorité, l'identifiant et l'unité.
""",
    "queue-watch: a script that writes for the journal": "queue-watch : un script qui écrit pour le journal",
    """
Command: `queue-watch`, in `/usr/local/bin/queue-watch`. It takes no argument: its settings come from
its **environment**.

- `QUEUE_DIR`: the directory of the queue; `{default}` when the variable is not set.
- `QUEUE_LIMIT`: the number of waiting jobs from which there are too many; **{limit}** when the variable
  is not set.

It counts the files of the directory whose name ends with `.job` (the other files do not count; the
name of a file, and of the directory, may hold blanks) and prints **one line**, made for the journal of
systemd:

| situation | line | exit status |
|-----------|------|-------------|
| fewer jobs than the limit | `<6>N jobs waiting in DIR` | 0 |
| as many as the limit, or more | `<4>N jobs waiting in DIR, limit LIMIT` | 0 |
| the directory does not exist | `<3>no queue directory DIR` | 1 |

`DIR` is the directory as it was given. For instance `QUEUE_DIR={queue} QUEUE_LIMIT=3 queue-watch`
prints `<4>5 jobs waiting in {queue}, limit 3` when five jobs wait there.
""": """
Commande : `queue-watch`, dans `/usr/local/bin/queue-watch`. Il ne prend aucun argument : ses réglages
viennent de son **environnement**.

- `QUEUE_DIR` : le répertoire de la file d'attente ; `{default}` quand la variable n'est pas définie.
- `QUEUE_LIMIT` : le nombre de tâches en attente à partir duquel il y en a trop ; **{limit}** quand la
  variable n'est pas définie.

Il compte les fichiers du répertoire dont le nom se termine par `.job` (les autres fichiers ne comptent pas ;
le nom d'un fichier, et celui du répertoire, peuvent contenir des blancs) et affiche **une seule ligne**,
faite pour le journal de systemd :

| situation | ligne | code de retour |
|-----------|------|-------------|
| moins de tâches que la limite | `<6>N jobs waiting in RÉPERTOIRE` | 0 |
| autant que la limite, ou plus | `<4>N jobs waiting in RÉPERTOIRE, limit LIMITE` | 0 |
| le répertoire n'existe pas | `<3>no queue directory RÉPERTOIRE` | 1 |

`RÉPERTOIRE` est le répertoire tel qu'il a été donné. Par exemple `QUEUE_DIR={queue} QUEUE_LIMIT=3 queue-watch`
affiche `<4>5 jobs waiting in {queue}, limit 3` quand cinq tâches y attendent.
""",
    """
**Hint 1.** Section @@ref:unattended@@: a script takes its settings from its environment, with defaults
of its own, and a line that starts with `<N>` gets a priority in the journal. The value a variable
takes when it is not set (the form with `:-`) is in the course of the first lab.
""": """
**Indice 1.** Section @@ref:unattended@@ : un script prend ses réglages dans son environnement, avec des
valeurs par défaut qui lui sont propres, et une ligne qui commence par `<N>` reçoit une priorité dans le
journal. La valeur que prend une variable quand elle n'est pas définie (la forme avec `:-`) est dans le cours
du premier TP.
""",
    """
**Hint 2.** The settings first, each with its default; the directory:

```
dir=${QUEUE_DIR:-/var/spool/queue}
```

and the same for the limit. Then:

- Test the directory: `[ -d "$dir" ]`.
- Count with a loop over `"$dir"/*.job` and a test `[ -e "$job" ]` in it: when no name matches, the
  pattern stays as it is and the loop turns once on a file that does not exist.
- The prefix is plain text at the start of the line: `echo "<6>$count jobs waiting in $dir"`.
- By hand: `QUEUE_DIR=/srv/queue queue-watch; echo "status $?"`, then `bash-check queue-watch`.
""": """
**Indice 2.** D'abord les réglages, chacun avec sa valeur par défaut ; le répertoire :

```
dir=${QUEUE_DIR:-/var/spool/queue}
```

et de même pour la limite. Ensuite :

- Testez le répertoire : `[ -d "$dir" ]`.
- Comptez avec une boucle sur `"$dir"/*.job` et un test `[ -e "$job" ]` dans la boucle : quand aucun nom ne
  correspond, le motif reste tel quel et la boucle fait un tour sur un fichier qui n'existe pas.
- Le préfixe est du texte ordinaire au début de la ligne : `echo "<6>$count jobs waiting in $dir"`.
- À la main : `QUEUE_DIR=/srv/queue queue-watch; echo "status $?"`, puis `bash-check queue-watch`.
""",
    """
**Solution.** On `timers`, in a root shell (`sudo -i`), in `{path}`:

```
{program}```

`ls "$dir"/*.job | wc -l` writes an error when the queue is empty; a limit compared with `-gt` misses
the run where the count equals the limit.
""": """
**Solution.** Sur `timers`, dans un shell root (`sudo -i`), dans `{path}` :

```
{program}```

`ls "$dir"/*.job | wc -l` écrit une erreur quand la file d'attente est vide ; une limite comparée avec `-gt`
manque l'exécution où le nombre est égal à la limite.
""",
    "queue-watch: the count, the line with its prefix and the exit status": "queue-watch : le comptage, la ligne avec son préfixe et le code de retour",
    "The service and its lines in the journal": "Le service et ses lignes dans le journal",
    """
Write `/etc/systemd/system/{service}`: a service that runs `/usr/local/bin/queue-watch` once and ends
(`Type=oneshot`), with

- the settings of the machine: `EnvironmentFile={env}`;
- the identifier **{id}** for its lines in the journal (`SyslogIdentifier=`).

Then, in a root shell, `systemctl daemon-reload`, and run it: `systemctl start {service}`. The journal now
holds its line, with its priority and without the prefix: `journalctl -t {id} -n 1` shows `N jobs waiting in {queue}`,
and `journalctl -t {id} -p warning` shows nothing as long as fewer than {slimit} jobs wait.

**The evaluation** reads the service as systemd sees it ({service_points} points), then starts it twice
and reads the journal ({journal_points} points, half for each start): once with the queue as it is, once
after it has added files `{jobs}-N.job` to reach the limit, which it removes afterwards. After each
start, the last line of `{id}` in the journal must be the right message, with its priority (6, then 4),
written by `{service}`. The warnings these starts leave in the journal at each evaluation are normal.
""": """
Écrivez `/etc/systemd/system/{service}` : un service qui exécute `/usr/local/bin/queue-watch` une fois et se
termine (`Type=oneshot`), avec

- les réglages de la machine : `EnvironmentFile={env}` ;
- l'identifiant **{id}** pour ses lignes dans le journal (`SyslogIdentifier=`).

Puis, dans un shell root, `systemctl daemon-reload`, et exécutez-le : `systemctl start {service}`. Le journal
contient maintenant sa ligne, avec sa priorité et sans le préfixe : `journalctl -t {id} -n 1` montre
`N jobs waiting in {queue}`, et `journalctl -t {id} -p warning` ne montre rien tant que moins de {slimit}
tâches attendent.

**L'évaluation** lit le service tel que systemd le voit ({service_points} points), puis le démarre deux fois
et lit le journal ({journal_points} points, la moitié pour chaque démarrage) : une fois avec la file d'attente
telle qu'elle est, une fois après y avoir ajouté des fichiers `{jobs}-N.job` pour atteindre la limite, qu'elle
supprime ensuite. Après chaque démarrage, la dernière ligne de `{id}` dans le journal doit être le bon
message, avec sa priorité (6, puis 4), écrit par `{service}`. Les avertissements que ces démarrages laissent
dans le journal à chaque évaluation sont normaux.
""",
    """
**Hint 1.** Section @@ref:unattended@@: the example of a service that runs a script once, with its
environment file and its identifier.
""": """
**Indice 1.** Section @@ref:unattended@@ : l'exemple d'un service qui exécute un script une fois, avec son
fichier d'environnement et son identifiant.
""",
    """
**Hint 2.**

- Two sections: `[Unit]` with a `Description=`, and `[Service]` with `Type=`, `EnvironmentFile=`,
  `SyslogIdentifier=` and `ExecStart=`, which takes the full path of the script. No `[Install]` section:
  the timer will start the service.
- `systemctl status {service}` after a start: `status=0/SUCCESS`, and the line of the script.
- The fields of the last line: `journalctl -t {id} -n 1 -o verbose`.
- To see a warning, add jobs, in a root shell: `for i in 1 2 3 4 5 6 7 8; do touch {queue}/test-$i.job; done`, start the
  service, read `journalctl -t {id} -p warning -n 1`, then `rm {queue}/test-*.job`.
""": """
**Indice 2.**

- Deux sections : `[Unit]` avec un `Description=`, et `[Service]` avec `Type=`, `EnvironmentFile=`,
  `SyslogIdentifier=` et `ExecStart=`, qui prend le chemin complet du script. Pas de section `[Install]` :
  c'est le timer qui démarrera le service.
- `systemctl status {service}` après un démarrage : `status=0/SUCCESS`, et la ligne du script.
- Les champs de la dernière ligne : `journalctl -t {id} -n 1 -o verbose`.
- Pour voir un avertissement, ajoutez des tâches, dans un shell root :
  `for i in 1 2 3 4 5 6 7 8; do touch {queue}/test-$i.job; done`, démarrez le service, lisez
  `journalctl -t {id} -p warning -n 1`, puis `rm {queue}/test-*.job`.
""",
    """
**Hint 3.** On `timers`, in a root shell (`sudo -i`), in `{path}`:

```
{unit}```

On `timers`, in a root shell (`sudo -i`), run:

```
systemctl daemon-reload
systemctl start {service}
journalctl -t {id} -n 1 --no-pager
```
""": """
**Indice 3.** Sur `timers`, dans un shell root (`sudo -i`), dans `{path}` :

```
{unit}```

Sur `timers`, dans un shell root (`sudo -i`), exécutez :

```
systemctl daemon-reload
systemctl start {service}
journalctl -t {id} -n 1 --no-pager
```
""",
    """
**Solution.** On `timers`, in a root shell (`sudo -i`), in `{path}`:

```
{unit}```

On `timers`, in a root shell (`sudo -i`), run:

```
systemctl daemon-reload
systemctl start {service}
```

Without `EnvironmentFile=` the script looks at `{default}`, which does not exist: the service fails with
a line of priority 3. Without `SyslogIdentifier=` the lines are filed under `queue-watch`.
""": """
**Solution.** Sur `timers`, dans un shell root (`sudo -i`), dans `{path}` :

```
{unit}```

Sur `timers`, dans un shell root (`sudo -i`), exécutez :

```
systemctl daemon-reload
systemctl start {service}
```

Sans `EnvironmentFile=`, le script regarde `{default}`, qui n'existe pas : le service échoue avec une ligne de
priorité 3. Sans `SyslogIdentifier=`, les lignes sont rangées sous `queue-watch`.
""",
    "queue-watch.service: oneshot, the environment file, the identifier, the script": "queue-watch.service : oneshot, le fichier d'environnement, l'identifiant, le script",
    "the journal after a start of the service: the message and its priority": "le journal après un démarrage du service : le message et sa priorité",
    "The timer": "Le timer",
    """
Write `/etc/systemd/system/{timer}`: it starts `{service}` a first time **one minute after the timer
itself is started**, then **every {minutes} minutes**, counted from the last start of the service.
Enable the timer and start it: `systemctl is-enabled {timer}` answers `enabled`, `systemctl is-active
{timer}` answers `active`, and `systemctl list-timers` shows its next run.
""": """
Écrivez `/etc/systemd/system/{timer}` : il démarre `{service}` une première fois **une minute après le
démarrage du timer lui-même**, puis **toutes les {minutes} minutes**, comptées à partir du dernier démarrage
du service. Activez le timer et démarrez-le : `systemctl is-enabled {timer}` répond `enabled`,
`systemctl is-active {timer}` répond `active`, et `systemctl list-timers` montre sa prochaine exécution.
""",
    """
**Hint 1.** Section @@ref:unattended@@: the example of a timer, its two settings, and the commands that
follow a new unit file.
""": """
**Indice 1.** Section @@ref:unattended@@ : l'exemple d'un timer, ses deux réglages, et les commandes qui
suivent un nouveau fichier d'unité.
""",
    """
**Hint 2.**

- `[Timer]` with `OnActiveSec=` for the first run and `OnUnitActiveSec=` for the next ones; a value such
  as `90s`, `5min` or `2h`.
- `[Install]` with `WantedBy=timers.target`, so that `enable` has something to do.
- `systemctl daemon-reload`, then `systemctl enable --now {timer}`.
- `systemctl list-timers {timer}` shows the next run; `systemctl show {timer} -p TimersMonotonic` what
  systemd read.
""": """
**Indice 2.**

- `[Timer]` avec `OnActiveSec=` pour la première exécution et `OnUnitActiveSec=` pour les suivantes ; une
  valeur comme `90s`, `5min` ou `2h`.
- `[Install]` avec `WantedBy=timers.target`, pour que `enable` ait quelque chose à faire.
- `systemctl daemon-reload`, puis `systemctl enable --now {timer}`.
- `systemctl list-timers {timer}` montre la prochaine exécution ; `systemctl show {timer} -p TimersMonotonic`
  ce que systemd a lu.
""",
    """
**Hint 3.** On `timers`, in a root shell (`sudo -i`), in `{path}`:

```
{unit}```

On `timers`, in a root shell (`sudo -i`), run:

```
systemctl daemon-reload
systemctl enable --now {timer}
systemctl list-timers {timer} --no-pager
```
""": """
**Indice 3.** Sur `timers`, dans un shell root (`sudo -i`), dans `{path}` :

```
{unit}```

Sur `timers`, dans un shell root (`sudo -i`), exécutez :

```
systemctl daemon-reload
systemctl enable --now {timer}
systemctl list-timers {timer} --no-pager
```
""",
    """
**Solution.** On `timers`, in a root shell (`sudo -i`), in `{path}`:

```
{unit}```

On `timers`, in a root shell (`sudo -i`), run:

```
systemctl daemon-reload
systemctl enable --now {timer}
```

The evaluation accepts `OnBootSec=` or `OnStartupSec=` for the first run, whatever its value, and
`OnUnitInactiveSec=` for the period. A timer with the period alone never starts a service that has not
run yet: it does not pass.
""": """
**Solution.** Sur `timers`, dans un shell root (`sudo -i`), dans `{path}` :

```
{unit}```

Sur `timers`, dans un shell root (`sudo -i`), exécutez :

```
systemctl daemon-reload
systemctl enable --now {timer}
```

L'évaluation accepte `OnBootSec=` ou `OnStartupSec=` pour la première exécution, quelle que soit sa valeur,
et `OnUnitInactiveSec=` pour la période. Un timer avec la période seule ne démarre jamais un service qui ne
s'est pas encore exécuté : il ne passe pas.
""",
    "queue-watch.timer: enabled and started, a first run, then the period": "queue-watch.timer : activé et démarré, une première exécution, puis la période",
    "Bonus - Options with getopts": "Bonus - Options avec getopts",
    "Bonus: options with getopts (on batch)": "Bonus : options avec getopts (sur batch)",
    """
Section @@ref:getopts@@ of the Informations tab. On `batch`, write `/usr/local/bin/mkreport`:

```
mkreport [-v] [-n COUNT] [-o FILE] NAME...
```

For each `NAME`, in the order given, it prints a line `[NAME]`, then the last `COUNT` lines of the file
`NAME.log` of the current directory.

| option | effect |
|--------|--------|
| `-n COUNT` | the number of lines of each log; **{count}** without the option |
| `-o FILE` | the report goes into `FILE`, and nothing to the standard output |
| `-v` | once the report is written, the line `mkreport: N names, COUNT lines each` on the error output |

The options are read with `getopts`: in any order, glued (`-vn 2`, `-n2`), and `--` ends them, so that a
name may start with a dash (`mkreport -- -old`). A name may hold a blank.

**Errors** ({errors} points). An unknown option writes `mkreport: unknown option -x`, with its letter;
an option without its value writes `mkreport: option -n needs a value`. Then, and also when no `NAME` is
given, the script writes the line `usage: mkreport [-v] [-n COUNT] [-o FILE] NAME...`. All of it on the
error output, nothing on the standard output, and the exit status **{usage}**.

Two checks: `bash-check mkreport mkreport-errors`.
""": """
Section @@ref:getopts@@ de l'onglet Informations. Sur `batch`, écrivez `/usr/local/bin/mkreport` :

```
mkreport [-v] [-n NOMBRE] [-o FICHIER] NOM...
```

Pour chaque `NOM`, dans l'ordre donné, il affiche une ligne `[NOM]`, puis les `NOMBRE` dernières lignes du
fichier `NOM.log` du répertoire courant.

| option | effet |
|--------|--------|
| `-n NOMBRE` | le nombre de lignes de chaque journal ; **{count}** sans l'option |
| `-o FICHIER` | le rapport va dans `FICHIER`, et rien sur la sortie standard |
| `-v` | une fois le rapport écrit, la ligne `mkreport: N names, NOMBRE lines each` sur la sortie d'erreur |

Les options sont lues avec `getopts` : dans n'importe quel ordre, collées (`-vn 2`, `-n2`), et `--` les
termine, de sorte qu'un nom peut commencer par un tiret (`mkreport -- -old`). Un nom peut contenir un blanc.

**Erreurs** ({errors} points). Une option inconnue écrit `mkreport: unknown option -x`, avec sa lettre ; une
option sans sa valeur écrit `mkreport: option -n needs a value`. Ensuite, et aussi quand aucun `NOM` n'est
donné, le script écrit la ligne `usage: mkreport [-v] [-n COUNT] [-o FILE] NAME...`. Le tout sur la sortie
d'erreur, rien sur la sortie standard, et le code de retour **{usage}**.

Deux vérifications : `bash-check mkreport mkreport-errors`.
""",
    """
**Hint 1.** Section @@ref:getopts@@: the list of the letters, the `:` in front of it, `$OPTARG` and
`$OPTIND`. The texts to obtain are in `/home/admin/expected`.
""": """
**Indice 1.** Section @@ref:getopts@@ : la liste des lettres, le `:` placé devant elle, `$OPTARG` et
`$OPTIND`. Les textes à obtenir sont dans `/home/admin/expected`.
""",
    """
**Hint 2.**

- `while getopts ":vn:o:" option`: with the `:` in front, getopts writes no message of its own; the
  option is then `:` for a missing value and `?` for an unknown letter, and the letter is in `$OPTARG`.
- After the loop, `shift $((OPTIND - 1))`: `"$@"` holds the names, and `$#` their number.
- `exec > "$output"` sends everything the script prints after it into the file.
- A name may start with a dash: `tail -n "$count" -- "$name.log"`.
- The line of `-v` comes after the report and goes to the error output.
""": """
**Indice 2.**

- `while getopts ":vn:o:" option` : avec le `:` en tête, getopts n'écrit aucun message lui-même ; l'option
  vaut alors `:` pour une valeur manquante et `?` pour une lettre inconnue, et la lettre est dans `$OPTARG`.
- Après la boucle, `shift $((OPTIND - 1))` : `"$@"` contient les noms, et `$#` leur nombre.
- `exec > "$output"` envoie dans le fichier tout ce que le script affiche ensuite.
- Un nom peut commencer par un tiret : `tail -n "$count" -- "$name.log"`.
- La ligne de `-v` vient après le rapport et va sur la sortie d'erreur.
""",
    """
**Solution.** On `batch`, in a root shell (`sudo -i`), in `{path}`:

```
{program}```

The hidden runs: no option, `-n`, `-v -n`, `-o` followed by the file shown, a name with a blank, `-vn
2`, `-n1`, `--` before a name that starts with a dash, `-v -o FILE --` ({options} points); an unknown
letter, no argument, options without a name, `-n` and `-o` without their value, `-v` alone ({errors}
points). A script that reads its options by hand usually fails the glued forms and `--`.
""": """
**Solution.** Sur `batch`, dans un shell root (`sudo -i`), dans `{path}` :

```
{program}```

Les exécutions cachées : sans option, `-n`, `-v -n`, `-o` suivi de l'affichage du fichier, un nom avec un
blanc, `-vn 2`, `-n1`, `--` avant un nom qui commence par un tiret, `-v -o FICHIER --` ({options} points) ; une
lettre inconnue, aucun argument, des options sans nom, `-n` et `-o` sans leur valeur, `-v` seul ({errors}
points). Un script qui lit ses options à la main échoue en général sur les formes collées et sur `--`.
""",
    "mkreport: the report with its options, glued or not, and -- before a name": "mkreport : le rapport avec ses options, collées ou non, et -- avant un nom",
    "mkreport: the messages and the status of an unknown option and a missing value": "mkreport : les messages et le code de retour d'une option inconnue et d'une valeur manquante",
}}
