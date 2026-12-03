from pathlib import Path
import multiprocessing

from . import params, project_files
from .engine import ENGINES_THAT_NEED_ROOT, engine_names_in_use, get_engine
from .utils import error_quit, cannot_remove_message
from .utils_privileges import drop_privileges_permanently, drop_privileges_temporarily, gain_privileges, \
    root_only_at_entry

_KATHARA_WIPE_TIMEOUT = 30  # seconds

#: Entries of `params.sre_user_public_dir` that are never SRE's to remove (the directory may be
#: a filesystem of its own).
_KEEP_IN_USER_PUBLIC_DIR = frozenset({'lost+found'})


def _docker_wipe(engine_name: str | None = None):
    get_engine(engine_name).force_wipe()


def _kathara_wipe_worker(engine_name: str | None = None):
    try:
        get_engine(engine_name).wipe_all()
    except Exception:
        raise SystemExit(1)


def remove_lab_leftovers(lab_hash: str, errors: list[str], engine=None) -> list[str]:
    """Force-remove the containers, then the networks, still carrying *lab_hash*, whatever their
    `user` label, and return their names: the last resort for what the undeploy could not see
    (the engine's `remove_leftovers()` says why some are left).  *engine*: the engine of the
    project (the default one of the host without it).  Each object that cannot be removed is
    appended to *errors*; one already gone is simply skipped."""
    return (engine or get_engine()).remove_leftovers(lab_hash, errors)


def _remove_entries(base: Path, errors: list[str], keep: frozenset = frozenset()) -> None:
    """Remove every entry of *base* and go on after a failure: each entry that cannot be removed
    is appended to *errors*.  The names in *keep* and the mount points are left alone: as root,
    the removal would otherwise empty a mounted filesystem.  *base* is a directory of the
    account: it is reached and emptied by descriptors, no link followed (`project_files`)."""
    project_files.remove_entries(str(base), errors, keep=keep)


def _forced_wipe(engine_name: str | None = None) -> str:
    """The last resort of the engine when its own wipe hung or failed; what went wrong, `''`
    when nothing did."""
    try:
        _docker_wipe(engine_name)
    except Exception as e:
        return str(e) or type(e).__name__
    return ''


def _wipe_engine(engine_name: str) -> str:
    """Stop and remove everything the engine *engine_name* runs, in a process of its own that
    is given `_KATHARA_WIPE_TIMEOUT` seconds, then by the shortest way when that hung or
    failed; what went wrong, `''` when nothing did."""
    proc = multiprocessing.Process(target=_kathara_wipe_worker, args=(engine_name,))
    proc.start()
    proc.join(timeout=_KATHARA_WIPE_TIMEOUT)
    if proc.is_alive():
        proc.kill()
        proc.join()
        return _forced_wipe(engine_name)
    if proc.exitcode != 0:
        # sometimes with privileged containers an error occurs
        return _forced_wipe(engine_name)
    return ''


def wipe():
    """Undeploy every container of every engine of the host (those it allows, and those the
    projects still there record: `engine_names_in_use()`), then remove every project dir and
    every user public dir while still root: the containers run as host root and leave
    root-owned files in `shared/` and the volume dirs that the sre user cannot delete.
    Privileges are dropped permanently afterwards, before the entries left behind (if any) are
    reported.

    The two directories are the sre account's: root removes what they hold through
    descriptors, never by a path, and stays on their filesystem (`project_files`).  On a host
    where root is given up before the code of a lab (`root_only_at_entry`), an engine that
    needs no root is wiped with the effective uid lowered.

    An engine that cannot even force its wipe (at a shutdown, what it needs may be gone
    already) does not keep the other engines from being wiped nor the directories from being
    removed: a host must not come back with the projects of the day before.  It is reported at
    the end, with exit status 1."""
    errors: list[str] = []
    engine_errors: list[str] = []
    engine_names = engine_names_in_use()    # read before the records of the projects go
    only_at_entry = root_only_at_entry()
    try:
        if not only_at_entry:
            gain_privileges()
        for engine_name in engine_names:
            if only_at_entry:
                # on a host where root is given up before the code of a lab, an engine that needs
                # no root is not given any (one a project still there records, and that needs
                # it, is): root is raised for the directories alone
                if engine_name in ENGINES_THAT_NEED_ROOT:
                    gain_privileges()
                else:
                    drop_privileges_temporarily()
            engine_error = _wipe_engine(engine_name)
            if engine_error:
                engine_errors.append(engine_error if len(engine_names) == 1 else f"{engine_name}: {engine_error}")
        if only_at_entry:
            gain_privileges()
        _remove_entries(Path(params.sre_projects_dir), errors)
        _remove_entries(Path(params.sre_user_public_dir), errors, keep=_KEEP_IN_USER_PUBLIC_DIR)
    finally:
        drop_privileges_permanently()
    messages = [f"the machines of the projects may still run: {'; '.join(engine_errors)}"] if engine_errors else []
    if errors:
        messages.append(cannot_remove_message(errors))
    if messages:
        error_quit("\n".join(messages))
