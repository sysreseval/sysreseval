#!/usr/bin/env python3
"""archives-by-project: give an archive directory one subdirectory per project.  The archives found
directly in each DIRECTORY (what ``archive_dirs`` of ``params.py`` gives without suffix) are moved
where an entry ending with ``@@@start`` writes them:

    <directory>/<date>_<project>.zst                  ->  <directory>/<project>/<date>_<project>.zst
    <directory>/<date>__<project>__records.tar.gz     ->  <directory>/<project>/... (exam recordings)

    /opt/sre/scripts/archives-by-project.py [--dry-run] [--verbose] DIRECTORY...

Put the suffix in ``params.py`` first (and restart ``sre-agent``): a web agent that still has the
entry without suffix does not enter the subdirectories.  Evaluations may go on meanwhile, and a run
that was interrupted is finished by running it again.

Only files are moved, and only by a rename: nothing is copied, changed or deleted.  An archive whose
name is already in the directory of its project is left where it is and reported.  Everything else
stays: other files, links, and the subdirectories (those of ``@@@day`` included, which are not
entered).  A new subdirectory has mode 0700, belongs to the owner of DIRECTORY, and has the time of
its last archive, so that the agent does not take old archives for new ones.  Run it as root or as
the owner of DIRECTORY; root takes the identity of that owner for the work.

Exit status: 0, 1 when something could not be moved (the reason on stderr; the rest is still done),
2 on a usage error (a DIRECTORY that is none: nothing is moved anywhere).
"""
import argparse
import contextlib
import os
import re
import sys
from pathlib import Path

try:
    from SRE import params              # installed: the Debian package
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'src'))    # a checkout: ../src
    from SRE import params

# the recordings of an exam, as SRE/command/save_records.py names them
RECORDS_NAME_PATTERN = r'(\d{14})__(.+)__records\.tar\.gz'


def project_of(name: str) -> str | None:
    """The running lab name in the name of an archive or of a recording; None for another file."""
    for pattern in (RECORDS_NAME_PATTERN, params.archive_name_match_pattern):
        match = re.fullmatch(pattern, name, re.ASCII)
        if match and re.fullmatch(params.archive_project_dir_match_pattern, match.group(2), re.ASCII):
            return match.group(2)
    return None


def files_by_project(directory: str) -> tuple[dict, int]:
    """``({project: [names]}, others)``: the archives directly in *directory*, and the number of
    its other entries that are no directory."""
    projects: dict = {}
    others = 0
    with os.scandir(directory) as entries:
        for entry in entries:
            if entry.is_dir(follow_symlinks=False):
                continue
            project = project_of(entry.name) if entry.is_file(follow_symlinks=False) else None
            if project is None:
                others += 1
            else:
                projects.setdefault(project, []).append(entry.name)
    return projects, others


@contextlib.contextmanager
def as_owner_of(directory: str):
    """Root works as the owner of *directory*: what is made belongs to that account, and a link
    it would have put there leads nowhere it could not go itself."""
    if os.geteuid() != 0:
        yield
        return
    st = os.stat(directory)
    uid, gid, groups = os.geteuid(), os.getegid(), os.getgroups()
    if st.st_uid == uid:
        yield
        return
    try:
        os.setgroups([])
        os.setegid(st.st_gid)
        os.seteuid(st.st_uid)
        yield
    finally:
        os.seteuid(uid)
        os.setegid(gid)
        os.setgroups(groups)


def move_project(directory: str, project: str, names: list, report) -> int:
    """Move the files *names* of *directory* into the subdirectory of *project*; the number
    moved.  *report* is called with the text of each failure."""
    target = os.path.join(directory, project)
    try:
        os.mkdir(target, 0o700)
        before = None
    except FileExistsError:
        if os.path.islink(target) or not os.path.isdir(target):
            report(f"{target}: not a directory; {len(names)} file(s) left in {directory}")
            return 0
        before = os.stat(target).st_mtime
    known = set(os.listdir(target))
    newest = before
    moved = 0
    for name in sorted(names):
        if name in known:
            report(f"{os.path.join(directory, name)}: left there, {project}/ already has a file of that name")
            continue
        source = os.path.join(directory, name)
        try:
            mtime = os.stat(source, follow_symlinks=False).st_mtime
            os.rename(source, os.path.join(target, name))
        except FileNotFoundError:
            continue        # an exam keeps one recording per project: this one was replaced meanwhile
        except OSError as e:
            report(f"{source}: {e.strerror}")
            continue
        known.add(name)
        moved += 1
        newest = mtime if newest is None else max(newest, mtime)
    if not moved:
        if before is None:
            with contextlib.suppress(OSError):
                os.rmdir(target)        # made for nothing (only when it is empty)
        return 0
    try:
        os.utime(target, (newest, newest))
        if not known.issuperset(os.listdir(target)):
            os.utime(target)            # an evaluation wrote there meanwhile: the time is now
    except OSError as e:
        report(f"{target}: cannot set its time: {e.strerror}")
    return moved


def convert(directory: str, *, dry_run: bool = False, verbose: bool = False) -> bool:
    """Convert one directory and print what was done; whether everything could be moved."""
    failures = 0

    def report(text):
        nonlocal failures
        failures += 1
        print(f"archives-by-project: {text}", file=sys.stderr)

    moved = done = 0
    try:
        with as_owner_of(directory):
            projects, others = files_by_project(directory)
            for project in sorted(projects):
                names = projects[project]
                try:
                    n = len(names) if dry_run else move_project(directory, project, names, report)
                except OSError as e:
                    report(f"{os.path.join(directory, project)}: {e.strerror}")
                    continue
                moved += n
                done += bool(n)
                if verbose and n:
                    print(f"{os.path.join(directory, project)}: {n}")
    except OSError as e:
        report(f"{directory}: {e.strerror}")
        return False
    print(f"{directory}: {moved} file(s) of {done} project(s) {'to move' if dry_run else 'moved'}"
          + (f", {others} other file(s) left alone" if others else ''))
    return not failures


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog='archives-by-project',
        description="Move the archives found directly in each DIRECTORY into one subdirectory per project "
                    "(the layout of an entry of archive_dirs ending with @@@start).")
    parser.add_argument('directories', nargs='+', metavar='DIRECTORY', help="an archive directory, without suffix")
    parser.add_argument('-n', '--dry-run', action='store_true', help="tell what would be moved, change nothing")
    parser.add_argument('-v', '--verbose', action='store_true', help="one line per project")
    args = parser.parse_args(argv)
    for directory in args.directories:
        if not os.path.isdir(directory):
            parser.error(f"{directory}: not a directory")
        if not args.dry_run and os.geteuid() not in (0, os.stat(directory).st_uid):
            parser.error(f"{directory}: run this as root or as the owner of the directory")
    # every directory is done, whatever happened to the one before
    results = [convert(directory, dry_run=args.dry_run, verbose=args.verbose) for directory in args.directories]
    return 0 if all(results) else 1


if __name__ == '__main__':
    sys.exit(main())
