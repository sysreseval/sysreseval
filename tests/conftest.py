"""
Shared fixtures for the SRE test suite.

Run with:
    source venv/bin/activate && python -m pytest tests/ -v
"""
import errno
import os
import random
import signal
import stat
import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest

# Make src/ and lib/ importable without installing.
sys.path.insert(0, str(Path(__file__).parent.parent / 'src'))
sys.path.insert(0, str(Path(__file__).parent.parent / 'lib'))

# A suite started in the background of a script (`pytest … &`) inherits SIGINT ignored, and so does every process it
# starts: the tests that interrupt one would wait for it in vain.
if signal.getsignal(signal.SIGINT) == signal.SIG_IGN:
    signal.signal(signal.SIGINT, signal.default_int_handler)

# Stub out Kathara before any SRE import so tests work without Docker/pkg_resources.
for _mod in [
    'Kathara', 'Kathara.manager', 'Kathara.manager.Kathara',
    'Kathara.model', 'Kathara.model.Lab',
    'Kathara.event', 'Kathara.event.EventDispatcher',
]:
    if _mod not in sys.modules:
        sys.modules[_mod] = MagicMock()
sys.modules['Kathara.manager.Kathara'].Kathara = MagicMock()
sys.modules['Kathara.model.Lab'].Lab = MagicMock()


# The random draws.  Every test file starts from a seed of its own, made of the seed of the run and of the name of the
# file: what a file draws does not depend on the files that ran before it (many fix the seed of the shared generator and
# leave it so), and another run draws something else.  SRE_TEST_SEED=<the seed a run names> replays its draws, for the
# whole suite or for one whole file (`SRE_TEST_SEED=… make test FILE=…`).
SEED_VARIABLE = 'SRE_TEST_SEED'
_run_seed = os.environ.get(SEED_VARIABLE) or str(random.SystemRandom().randrange(10 ** 9))


def pytest_configure(config):
    random.seed(_run_seed)      # what a file would draw while it is imported


def pytest_report_header(config):
    return f"random draws: {SEED_VARIABLE}={_run_seed}"


def pytest_terminal_summary(terminalreporter):
    if terminalreporter.stats.get('failed') or terminalreporter.stats.get('error'):
        terminalreporter.write_line(f"random draws of this run: {SEED_VARIABLE}={_run_seed}")


@pytest.fixture(autouse=True, scope='module')
def draws_of_the_file(request):
    """Autouse and of the module: set up before the other fixtures of the file, so one that fixes its own seed
    keeps its values."""
    tests, path = Path(__file__).parent, Path(request.node.path)
    name = path.relative_to(tests).as_posix() if path.is_relative_to(tests) else path.name
    random.seed(f"{_run_seed} {name}")


@pytest.fixture(autouse=True)
def mock_sre_args():
    """Set a minimal SRE.args so utils helpers that inspect it don't crash."""
    from SRE import params
    mock = MagicMock()
    mock.user = False
    mock.debug = False
    mock.instructor_mode = False
    mock.debug_web_project = False     # getattr(mock, name, False) would give a truthy child mock
    mock.full_images = False           # `sre save --full-images`, `sre restore --full-images`
    mock.engine = None                 # `--engine`: a child mock would be taken for the name of an engine
    mock.from_other_stores = False     # `sre preload-images --from-other-stores`
    mock.uid_ranges = 0                # `sre preload-images --uid-ranges N`
    mock.min_free_space = 0            # `sre preload-images --min-free-space SIZE`
    mock.prune = False                 # `sre preload-images --prune`: images would be removed
    mock.prune_only = False            # `sre preload-images --prune-only`
    mock.keep_labs = None              # `sre preload-images --keep-labs PATH`
    mock.dry_run = False               # `sre preload-images --dry-run`: no removal would be made
    mock.update_web = False            # `sre re-eval --update-web` would write under /var/lib/sre
    mock.store = None                  # `sre save --store` / `sre restore --store ID`: the saved projects, not a file
    mock.comment = None                # ... and what goes with it
    mock.owner = None
    params.SRE.args = mock
    yield mock
    params.SRE.args = None


@pytest.fixture(autouse=True)
def host_log():
    """What the code under test told the system log of the host (`utils.log_to_host()`), one
    `(priority, message)` per line: nothing of a test reaches the real log.

    Its patches are its own, not those of the `monkeypatch` of the test: the automatic fixtures
    are set up in the order of their names, and `monkeypatch` must come after
    `ids_of_the_process_kept` below, which reads the ids of the process once the patches of the
    test are undone (a test that replaces `os.getgroups` would be told it changed the groups)."""
    import syslog
    lines = []
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(syslog, 'openlog', lambda *args, **kwargs: None)
        patch.setattr(syslog, 'syslog', lambda *args: lines.append(args))
        yield lines


@pytest.fixture(autouse=True)
def kathara_engine_selected(monkeypatch):
    """The engine of the tests is the Kathara one (stubbed above), whatever the host and its site
    parameters say; a test of the choice sets the two parameters itself.  A module read at
    collection (before any fixture) still sees the choice of the host."""
    from SRE import params
    monkeypatch.setattr(params, 'container_engine', params.container_engine_kathara)
    monkeypatch.setattr(params, 'container_engine_by_host', {})
    monkeypatch.setattr(params, 'container_engines_allowed', None)
    monkeypatch.setattr(params, 'container_engines_allowed_by_host', {})
    monkeypatch.setattr(params, 'images_from_other_stores', False)
    monkeypatch.setattr(params, 'images_never_copied_from', ())
    monkeypatch.setattr(params, 'images_kept_by_prune', ())
    monkeypatch.setattr(params, 'agent_preload_engines', None)
    monkeypatch.setattr(params, 'agent_preload_engines_by_host', {})


@pytest.fixture(autouse=True)
def root_never_given_up_for_good(monkeypatch):
    """`utils_privileges._drop_permanently()` does nothing in the tests.  The suite is also run
    as root, and a command gives root up for good in many places (before the file of a lab is
    imported on a host whose engines need no root, after a start...): done for real, the test
    process would be the sre account for every test after it.  A test of the function itself
    asks for `real_permanent_drop` and replaces the system calls it makes."""
    from SRE import utils_privileges
    _REAL.setdefault('drop', utils_privileges._drop_permanently)
    monkeypatch.setattr(utils_privileges, '_drop_permanently', lambda: None)


_REAL = {}      # 'drop': the function of SRE, as it was before the first test


@pytest.fixture
def real_permanent_drop(monkeypatch):
    """The real `utils_privileges._drop_permanently()` back: for a test that replaced
    `os.seteuid`, `os.setgroups`, `os.setgid` and `os.setuid`."""
    from SRE import utils_privileges
    monkeypatch.setattr(utils_privileges, '_drop_permanently', _REAL['drop'])


def _ids_of_the_process():
    return {'uids': os.getresuid(), 'gids': os.getresgid(), 'groups': sorted(os.getgroups())}


@pytest.fixture(autouse=True)
def ids_of_the_process_kept():
    """A test run as root that calls a privilege function for real (one of
    `SRE.utils_privileges` left as it is) lowers the ids of the test process itself, and every
    test after it fails on a file it may no longer write.  Such a test is told by name, and
    the ids are put back when they still can be (a drop that keeps root in reserve)."""
    if not hasattr(os, 'getresuid'):    # macOS: the tests are never root there
        yield
        return
    before = _ids_of_the_process()
    yield
    after = _ids_of_the_process()
    if after == before:
        return
    try:
        os.seteuid(before['uids'][2])       # the saved uid, to be allowed the rest
        os.setegid(before['gids'][1])
        os.setgroups(before['groups'])
        os.seteuid(before['uids'][1])
    except OSError:
        pass
    pytest.fail(f"this test changed the ids of the test process: {before} -> {after}"
                + ("" if _ids_of_the_process() == before else " (for good: the tests after it are run with them)"))


@pytest.fixture(autouse=True)
def reset_instructor_context():
    """instructor() follows a thread-local flag set by NetScheme0 / Grade0: every test starts
    and ends outside the instructor mode."""
    from SRE.instructor_text import set_instructor_context
    set_instructor_context(False)
    yield
    set_instructor_context(False)


@pytest.fixture
def tmp_lab_dir(tmp_path, monkeypatch):
    """Patch params.lab_dir to a fresh temp directory."""
    from SRE import params
    lab_dir = tmp_path / 'lab'
    lab_dir.mkdir()
    monkeypatch.setattr(params, 'lab_dir', str(lab_dir))
    return lab_dir


@pytest.fixture
def tmp_pub_dir(tmp_path, monkeypatch):
    """Patch params.sre_pub_dir and related paths to a fresh temp directory."""
    from SRE import params
    pub = tmp_path / 'pub'
    pub.mkdir()
    monkeypatch.setattr(params, 'sre_pub_dir', str(pub))
    monkeypatch.setattr(params, 'sre_projects_dir', str(pub / 'projects'))
    monkeypatch.setattr(params, 'self_grade_timestamp_dir', str(pub / 'last_self_grades'))
    monkeypatch.setattr(params, 'save_tmp_dir', str(pub / 'tmp'))
    # beside the public directory, as on a host: never the state directory of the agent of the
    # machine the tests run on (a root run would read it)
    monkeypatch.setattr(params, 'agent_state_dir', str(pub) + '-agent')
    monkeypatch.setattr(params, 'web_updates_dir', str(pub / params.web_updates_dir_name))
    return pub


@pytest.fixture
def other_filesystem(monkeypatch):
    """Directories that look like mount points: add paths to the returned list, their status
    then names another device."""
    paths = []
    real_stat, real_fstat = os.stat, os.fstat

    def elsewhere(st):
        inodes = {real_stat(path).st_ino for path in paths if os.path.lexists(path)}
        if st.st_ino not in inodes or not stat.S_ISDIR(st.st_mode):
            return st
        return os.stat_result((st.st_mode, st.st_ino, st.st_dev + 1, st.st_nlink, st.st_uid, st.st_gid,
                               st.st_size, st.st_atime, st.st_mtime, st.st_ctime))

    monkeypatch.setattr(os, 'stat', lambda *args, **kwargs: elsewhere(real_stat(*args, **kwargs)))
    monkeypatch.setattr(os, 'fstat', lambda fd: elsewhere(real_fstat(fd)))
    return paths


@pytest.fixture
def unremovable(monkeypatch):
    """Names of the files that `os.unlink` refuses (PermissionError) whatever the uid of the test
    process: what the content of a root-owned directory looks like to the sre user (`rmtree`
    then also fails to rmdir the parents, which stay non-empty).  Add names to the returned set."""
    names = set()
    real_unlink = os.unlink

    def unlink(path, *, dir_fd=None):
        if os.path.basename(os.fspath(path)) in names:
            raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), os.fspath(path))
        return real_unlink(path, dir_fd=dir_fd)

    monkeypatch.setattr(os, 'unlink', unlink)
    return names
