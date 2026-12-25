#!/usr/bin/env python3
"""
Mock sre-wrapper for exam-mode integration tests.

Replaces the real sre-wrapper (set via SRE_WRAPPER env var) so that tests
can run without Docker/Kathara. Manipulates exam.json and project directories
directly to simulate the effects of pre-start-exam, start-exam, end-exam.

Environment variables:
  SRE_PUB_DIR     base pub dir (default: /var/lib/sre)
  MOCK_USERNAME   student username for running_lab_name construction
  MOCK_LAB_LIST   comma-separated list of lab CLI args that can be started
"""

import contextlib
import datetime
import fcntl
import json
import os
import shutil
import sys
from pathlib import Path

SRE_PUB_DIR = Path(os.environ.get("SRE_PUB_DIR", "/var/lib/sre"))
PROJECTS_DIR = SRE_PUB_DIR / "projects"
EXAM_JSON = SRE_PUB_DIR / "exam.json"
MOCK_USERNAME = os.environ.get("MOCK_USERNAME", "student")
MOCK_LAB_LIST = [l for l in os.environ.get("MOCK_LAB_LIST", "").split(",") if l]
LOG_FILE = SRE_PUB_DIR / "mock_wrapper.log"


def _log(msg: str):
    try:
        with open(LOG_FILE, "a") as f:
            f.write(f"{datetime.datetime.now().isoformat()} [{os.getuid()}] {msg}\n")
    except Exception:
        pass

INFO_JSON_NAME = "info.json"
SEP = "@@@"

#: seconds before `start_after` from which the real `sre pre-start-exam` serves a student
#: (params.max_duration_between_exam_pre_start_and_start)
PRE_START_WINDOW = 60
#: what a line of the log starts with, after its date, when a command came before its time
REFUSED = "REFUSED"
NOT_OPEN = "you're not allowed to run this command before the time of the exam"
TIME_UNREADABLE = "the time of the exam cannot be read"
NOT_OVER = "you're not allowed to run this command before the end of the exam"
#: minutes of an exam whose file gives no duration (params.default_exam_duration)
DEFAULT_DURATION = 90
#: the owners whose projects a student may use beside their own (root, params.sre_user)
SHARED_OWNERS = ("root", "sre")


class Refused(Exception):
    """The real `sre` would end this command of a student with an error."""


def refusal(exam_data, pre_start: bool, now: datetime.datetime | None = None) -> str:
    """Why the real `sre` refuses `pre-start-exam` (*pre_start*) or `start-exam` to a student for
    the exam of *exam_data*, '' when it does not: the rule of `utils.exam_start_refusal()` written
    again (this script imports nothing of SRE; tests/test_exam_start_time.py keeps the two
    equal).  The GUI is meant never to run a command that is refused: a series whose log has a
    refused call fails."""
    if not isinstance(exam_data, dict):
        return TIME_UNREADABLE
    if "started_at" in exam_data or "start_after" not in exam_data:
        return ''
    if pre_start and exam_data.get("pre_start_date"):
        return ''
    try:
        opens_at = datetime.datetime.fromisoformat(exam_data["start_after"])
        if opens_at.tzinfo is not None:
            opens_at = opens_at.astimezone().replace(tzinfo=None)
    except (ValueError, TypeError):
        return TIME_UNREADABLE
    if pre_start:
        opens_at -= datetime.timedelta(seconds=PRE_START_WINDOW)
    return NOT_OPEN if (now or datetime.datetime.now()) < opens_at else ''


def _not_before_the_exam(exam_data, pre_start: bool):
    reason = refusal(exam_data, pre_start)
    if reason:
        raise Refused(reason)


def _time(exam_data: dict, key: str):
    try:
        value = datetime.datetime.fromisoformat(exam_data[key])
        return value.astimezone().replace(tzinfo=None) if value.tzinfo is not None else value
    except (KeyError, ValueError, TypeError, OverflowError, OSError):
        return None


def end_refusal(exam_data, now: datetime.datetime | None = None) -> str:
    """Why the real `sre` refuses `end-exam` to a student for the exam of *exam_data*, '' when
    it does not: the rule of `utils.exam_end_refusal()` written again (tests/test_exam_end_time.py
    keeps the two equal).  It is the "ended" phase of the GUI, which is meant never to run a
    command that is refused."""
    if not isinstance(exam_data, dict):
        return TIME_UNREADABLE
    now = now or datetime.datetime.now()
    start_after = _time(exam_data, "start_after")
    if start_after is not None and now < start_after and "started_at" not in exam_data:
        return NOT_OVER
    end_before = _time(exam_data, "end_before")
    if end_before is not None and now >= end_before:
        return ''
    started_at = _time(exam_data, "started_at")
    if started_at is not None:
        try:
            duration = int(exam_data["duration"])
        except (KeyError, ValueError, TypeError, OverflowError):
            duration = DEFAULT_DURATION
        try:
            if now >= started_at + datetime.timedelta(minutes=duration):
                return ''
        except OverflowError:
            pass
    return NOT_OVER


def _owner(project_dir: Path) -> str:
    return project_dir.name.rsplit(SEP, 1)[-1]


def _of_the_caller(project_dir: Path) -> bool:
    """The real commands act, for a student, on their own projects and on those of root and of
    the sre user: never on the project of another user of the host."""
    return _owner(project_dir) in (MOCK_USERNAME, *SHARED_OWNERS)


def refused_calls(log_text: str) -> list[str]:
    """The lines of the log *log_text* that tell a command refused."""
    return [line for line in log_text.splitlines() if f"] {REFUSED} " in line]


def _read_exam() -> dict:
    return json.loads(EXAM_JSON.read_text())


def _write_exam(data: dict):
    tmp = EXAM_JSON.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(data, indent=4))
    tmp.rename(EXAM_JSON)


@contextlib.contextmanager
def _one_exam_command_at_a_time():
    """The commands rewriting exam.json, one after the other (a lock on SRE_PUB_DIR).

    The GUI launches `pre-start-exam` and `start-exam` in the same tick when the exam is already
    running the moment its file appears and its projects are there (a file removed without a
    close, then set again). The real commands rewrite the file in place, `pre-start-exam` reading
    it again just before; this mock reads it once and replaces it through one temporary name, so
    two commands at once lost the write of one of them, or the rename of one failed."""
    fd = os.open(SRE_PUB_DIR, os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _lab_name_from_cli_arg(lab: str) -> str:
    return lab.replace("/", "@")


def _get_running_projects(of_the_caller: bool = False) -> dict[str, list[Path]]:
    """Return {lab_name: [project_dir, ...]} for all running projects (*of_the_caller*: for
    those a student may use)."""
    result: dict[str, list[Path]] = {}
    if not PROJECTS_DIR.exists():
        return result
    for d in PROJECTS_DIR.iterdir():
        if not d.is_dir() or (of_the_caller and not _of_the_caller(d)):
            continue
        info_file = d / INFO_JSON_NAME
        if not info_file.exists():
            continue
        try:
            info = json.loads(info_file.read_text())
            lab_name = info["lab_name"]
            result.setdefault(lab_name, []).append(d)
        except Exception:
            continue
    return result


def _create_project(lab_cli_arg: str):
    """Create a stub project directory for the given lab CLI arg."""
    lab_name = _lab_name_from_cli_arg(lab_cli_arg)
    ts = datetime.datetime.now().strftime("%Y%m%d%H%M%S")
    project_name = f"{ts}{SEP}{lab_name}{SEP}{MOCK_USERNAME}"
    project_dir = PROJECTS_DIR / project_name
    project_dir.mkdir(parents=True, exist_ok=True)
    info = {
        "lab_name": lab_name,
        "lab_hash": "mock",
        "title": lab_cli_arg,
    }
    (project_dir / INFO_JSON_NAME).write_text(json.dumps(info, indent=4))


def _stop_project(project_dir: Path):
    if project_dir.is_dir():
        shutil.rmtree(project_dir)


def cmd_pre_start_exam():
    exam_data = _read_exam()
    _not_before_the_exam(exam_data, pre_start=True)
    labs = exam_data.get("labs", [])
    # labs entries are [lab_cli_arg, flavor] pairs (flavor may be None)
    lab_cli_args = [entry[0] if isinstance(entry, list) else entry for entry in labs]
    allowed = {_lab_name_from_cli_arg(lab) for lab in lab_cli_args}

    PROJECTS_DIR.mkdir(parents=True, exist_ok=True)
    running = _get_running_projects(of_the_caller=True)

    # Stop the caller's projects that are not in the allowed set (the project of another user is
    # left alone, whatever its lab)
    for lab_name, dirs in running.items():
        if lab_name not in allowed:
            for d in dirs:
                _stop_project(d)

    # Start one instance for each lab that isn't already running for the caller
    running = _get_running_projects(of_the_caller=True)
    for lab_cli_arg in lab_cli_args:
        lab_name = _lab_name_from_cli_arg(lab_cli_arg)
        if lab_name not in running:
            _create_project(lab_cli_arg)

    # Record pre-start execution date
    dates = exam_data.get("pre_start_date", [])
    dates.append(datetime.datetime.now().isoformat())
    exam_data["pre_start_date"] = dates
    _write_exam(exam_data)


def cmd_start_exam():
    exam_data = _read_exam()
    _not_before_the_exam(exam_data, pre_start=False)
    if "started_at" in exam_data:
        return
    if "pre_start_date" not in exam_data:
        cmd_pre_start_exam()
        exam_data = _read_exam()
    exam_data["started_at"] = datetime.datetime.now().isoformat()
    _write_exam(exam_data)


def cmd_end_exam():
    exam_data = _read_exam()
    reason = end_refusal(exam_data)
    if reason:
        raise Refused(reason)
    exam_data["ended_at"] = datetime.datetime.now().isoformat()
    _write_exam(exam_data)


def cmd_eval_exam():
    pass  # no-op in tests


def cmd_stop(running_lab: str):
    d = PROJECTS_DIR / running_lab
    if d.is_dir():
        shutil.rmtree(d)


def cmd_stop_all():
    """`sre stop-all` (the GUI's Close All Projects): the projects of MOCK_USERNAME and of root /
    sre, what the real command stops in user mode."""
    if PROJECTS_DIR.exists():
        for d in PROJECTS_DIR.iterdir():
            if d.is_dir() and _of_the_caller(d):
                shutil.rmtree(d)


def cmd_wipe():
    """Privileged only in the real sre; kept for the harness."""
    if PROJECTS_DIR.exists():
        for d in PROJECTS_DIR.iterdir():
            if d.is_dir():
                shutil.rmtree(d)


def main():
    if len(sys.argv) < 2:
        print("Usage: mock_sre_wrapper.py <subcommand> [args...]", file=sys.stderr)
        sys.exit(1)

    subcommand = sys.argv[1]
    _log(f"called: {' '.join(sys.argv[1:])}  SRE_PUB_DIR={SRE_PUB_DIR}")

    try:
        if subcommand == "pre-start-exam":
            with _one_exam_command_at_a_time():
                cmd_pre_start_exam()
        elif subcommand == "start-exam":
            with _one_exam_command_at_a_time():
                cmd_start_exam()
        elif subcommand == "end-exam":
            with _one_exam_command_at_a_time():
                cmd_end_exam()
        elif subcommand == "eval-exam":
            cmd_eval_exam()
        elif subcommand == "stop" and len(sys.argv) >= 3:
            cmd_stop(sys.argv[2])
        elif subcommand == "stop-all":
            cmd_stop_all()
        elif subcommand == "wipe":
            cmd_wipe()
        else:
            _log(f"unknown subcommand: {subcommand!r}")
            print(f"mock_sre_wrapper: unknown subcommand {subcommand!r}", file=sys.stderr)
            sys.exit(1)
        _log(f"done: {subcommand}")
    except Refused as e:
        _log(f"{REFUSED} {subcommand}: {e}")
        print(f"sre: {e}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        _log(f"ERROR in {subcommand}: {e}")


if __name__ == "__main__":
    main()
