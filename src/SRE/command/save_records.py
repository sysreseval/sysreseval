import os
import sys
import tarfile
from datetime import datetime
from pathlib import Path

from .. import params
from ..archive_summary import day_directories
from ..params import SRE
from ..utils import user_not_allowed, error_quit, set_lab_dir_and_import_module, dedup_preserve_order


_archive_suffix = "__records.tar.gz"


def _archive_pattern(running_lab_name: str) -> str:
    return f"__{running_lab_name}{_archive_suffix}"


def _record_dirs(dest, running_lab_name, date, suffixes=True) -> tuple[Path, list, list[Path]]:
    """``(base, names, earlier)`` for one destination of the records of a project: its directory,
    the subdirectories (each inside the one before) its archive is written in, and the
    directories that may hold its earlier archives (the one it is written in included).

    A plain directory: itself, no subdirectory.  An entry of archive_dirs with suffixes
    (params.split_archive_dir; never with suffixes=False, a directory named on the command
    line): the subdirectories the archive of an evaluation made at *date* gets
    (params.archive_write_levels: the day, the project), and, when there is one per day, those
    of the days since the project started (the day its running lab name starts with), so that
    a project still running after midnight keeps one archive and its save interval."""
    where = params.split_archive_dir(dest) if suffixes else None
    if where is None or not where.structured:
        return Path(dest), [], [Path(dest)]
    base = Path(where.directory)
    names = params.archive_write_levels(dest, date, running_lab_name)[1]
    write_dir = base.joinpath(*names)
    earlier = []
    if where.by_day:
        day = names[0]
        started = params.archive_day_of_name(running_lab_name)
        since = min(started, day) if started else day
        earlier = [Path(p).joinpath(*names[1:]) for p in day_directories(str(base), since)]
    if write_dir not in earlier:
        earlier.append(write_dir)
    return base, names, earlier


def save_records_for_project(running_lab_name, dest_dirs, only_last_record=True, ts=None,
                              strict=False, suffixes=True) -> bool:
    """Archive the records/ dir of one running project into each of `dest_dirs`.

    With strict=False (default), per-dir failures (mkdir, write) are caught and
    logged so the remaining dirs are still attempted — this is what exam-mode
    auto-saving wants. With strict=True the first OSError raises, preserving
    the original `sre save-records` CLI behavior.
    A destination that is an entry of archive_dirs with suffixes gets the archive in the
    subdirectory the evaluation made at `ts` gets (the day, the project: see _record_dirs);
    suffixes=False takes every destination as the directory it names.
    Returns True if at least one archive was written.
    """
    records_path = Path(params.records_dir(running_lab_name))
    if not records_path.is_dir():
        return False

    if ts is None:
        ts = params.datetime_to_string(datetime.now())
    try:
        date = params.string_to_datetime(ts)
    except (TypeError, ValueError):
        date = datetime.now()

    archive_basename = f"{ts}__{running_lab_name}{_archive_suffix}"
    written_any = False

    for dest in dest_dirs:
        try:
            dest_dir, names, earlier = _record_dirs(dest, running_lab_name, date, suffixes)
        except ValueError as e:     # a running lab name that names no directory
            if strict:
                raise
            print(f"warning: cannot save the records in {dest}: {e}", file=sys.stderr)
            continue
        try:
            dest_dir.mkdir(parents=True, exist_ok=True)
            for name in names:
                dest_dir = dest_dir / name
                try:
                    os.mkdir(dest_dir, 0o700)   # as Grade0.save_tests() makes it
                except FileExistsError:
                    pass
        except OSError as e:
            if strict:
                raise
            print(f"warning: cannot create directory {dest_dir}: {e.strerror}", file=sys.stderr)
            continue

        archive_path = dest_dir / archive_basename
        try:
            with tarfile.open(archive_path, 'w:gz') as tar:
                tar.add(records_path, arcname=params.records_dir_name)
        except OSError as e:
            if strict:
                raise
            print(f"warning: cannot write {archive_path}: {e.strerror}", file=sys.stderr)
            continue

        written_any = True

        if only_last_record:
            suffix = _archive_pattern(running_lab_name)
            for directory in earlier:
                try:
                    for old in directory.iterdir():
                        if old.name.endswith(suffix) and old != archive_path:
                            old.unlink(missing_ok=True)
                except FileNotFoundError:
                    continue    # a day that has no directory of this project: nothing of it there
                except OSError as e:
                    if strict:
                        raise
                    print(f"warning: cannot prune old archives in {directory}: {e.strerror}", file=sys.stderr)

    return written_any


def _latest_archive_age_seconds(running_lab_name, dest_dirs) -> float | None:
    """Return the age (seconds) of the most recent archive for `running_lab_name`
    across all `dest_dirs` (for an entry of archive_dirs with suffixes: the
    subdirectories of the project, of the days since it started, see _record_dirs),
    or None if none exist. Filenames whose timestamp prefix can't be parsed are skipped."""
    suffix = _archive_pattern(running_lab_name)
    most_recent = None
    now = datetime.now()
    for dest_dir in (d for dest in dest_dirs for d in _record_dirs(dest, running_lab_name, now)[2]):
        if not dest_dir.is_dir():
            continue
        try:
            entries = list(dest_dir.iterdir())
        except OSError:
            continue
        for entry in entries:
            if not entry.name.endswith(suffix):
                continue
            ts_str = entry.name.split('__', 1)[0]
            if len(ts_str) != 14 or not ts_str.isdigit():
                continue
            try:
                dt = params.string_to_datetime(ts_str)
            except ValueError:
                continue
            if most_recent is None or dt > most_recent:
                most_recent = dt
    if most_recent is None:
        return None
    return (datetime.now() - most_recent).total_seconds()


def save_exam_records_for_project(running_lab_name, force=False) -> None:
    """Archive a running exam project's records into params.archive_dirs +
    the project's own archive_dirs, throttled by save_record_interval_during_exams.
    Setting the interval to 0 disables archiving (even when force=True).
    Failures are caught and logged so they never abort the surrounding exam loop.
    """
    try:
        module, _lab_name, _running, _src = set_lab_dir_and_import_module(
            running_lab_name=running_lab_name)

        interval = getattr(module, 'save_record_interval_during_exams',
                           params.default_save_record_interval_during_exams)
        if interval == 0:
            return

        dest_dirs = dedup_preserve_order(
            list(params.archive_dirs) + list(getattr(module, 'archive_dirs', [])))
        if not dest_dirs:
            return

        if not force:
            age = _latest_archive_age_seconds(running_lab_name, dest_dirs)
            if age is not None and age < interval:
                return

        save_records_for_project(running_lab_name, dest_dirs, only_last_record=True)
    except Exception as e:
        print(f"warning: failed to save records for {running_lab_name}: {e}", file=sys.stderr)


def action_save_records():
    user_not_allowed()
    dest_dir = Path(SRE.args.directory)
    try:
        dest_dir.mkdir(parents=True, exist_ok=True)
    except OSError as e:
        error_quit(f"cannot create directory {dest_dir}: {e.strerror}")

    projects_dir = Path(params.sre_projects_dir)
    if not projects_dir.exists():
        return

    running_lab_names = [
        d.name
        for d in sorted(projects_dir.iterdir())
        if d.is_dir() and '@@@' in d.name and (d / params.info_json_name).exists()
    ]

    ts = params.datetime_to_string(datetime.now())

    for running_lab_name in running_lab_names:
        try:
            save_records_for_project(
                running_lab_name,
                [str(dest_dir)],
                only_last_record=SRE.args.only_last_record,
                ts=ts,
                strict=True,
                suffixes=False,  # the directory named on the command line, as it is named
            )
        except OSError as e:
            error_quit(f"cannot write archive for {running_lab_name}: {e.strerror}")
