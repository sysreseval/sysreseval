"""
Shared fixtures for the SRE test suite.

Run with:
    source venv/bin/activate && python -m pytest tests/ -v
"""
import errno
import os
import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest

# Make src/ and lib/ importable without installing.
sys.path.insert(0, str(Path(__file__).parent.parent / 'src'))
sys.path.insert(0, str(Path(__file__).parent.parent / 'lib'))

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


@pytest.fixture(autouse=True)
def mock_sre_args():
    """Set a minimal SRE.args so utils helpers that inspect it don't crash."""
    from SRE import params
    mock = MagicMock()
    mock.user = False
    mock.debug = False
    mock.instructor_mode = False
    mock.debug_web_project = False     # getattr(mock, name, False) would give a truthy child mock
    mock.engine = None                 # `--engine`: a child mock would be taken for the name of an engine
    mock.from_other_stores = False     # `sre preload-images --from-other-stores`
    mock.update_web = False            # `sre re-eval --update-web` would write under /var/lib/sre
    mock.store = None                  # `sre save --store` / `sre restore --store ID`: the saved projects, not a file
    mock.comment = None                # ... and what goes with it
    mock.owner = None
    params.SRE.args = mock
    yield mock
    params.SRE.args = None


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
    monkeypatch.setattr(params, 'web_updates_dir', str(pub / params.web_updates_dir_name))
    return pub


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
