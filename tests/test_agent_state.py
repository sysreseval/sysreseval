"""The state directory of the web agent (``SRE/agent_state.py``).

The agent is root and wrote its state files in ``<sre_pub_dir>/web-agent``, inside the directory
of the ``sre`` account: a link put at the name of a state file made root write the file the link
named (the audit of 2026-12-03).  The directory is now one only root changes; these tests are
about the three things that follow: the check of a place, the state files of the directory of
before taken over once, and what ``sre save`` reads while an agent of before still runs.

The checks ask for root on a host.  Here they ask for the user who runs the tests and stop at
the directory of the test (``place``): they are then real ones, for a user and for root alike.
"""
import json
import os
import stat

import pytest

from SRE import agent_state, params

ALICE, BOB = '20260101000000@@@x@lab.py@@@alice', '20260101000001@@@x@lab.py@@@bob'
EXAM = {'idle_timeout': None, 'owner': 'alice', 'exam': {'id': 'e1'}}
PLAIN = {'idle_timeout': 600.0, 'owner': 'bob'}


@pytest.fixture
def place(tmp_path, monkeypatch):
    monkeypatch.setattr(agent_state, 'OWNER', os.geteuid())
    monkeypatch.setattr(agent_state, 'TOP', str(tmp_path))
    monkeypatch.setattr(params, 'agent_state_dir', str(tmp_path / 'lib' / 'sre-agent'))
    monkeypatch.setattr(params, 'sre_pub_dir', str(tmp_path / 'lib' / 'sre'))
    (tmp_path / 'lib').mkdir()
    (tmp_path / 'lib' / 'sre').mkdir()
    return tmp_path


def closed(directory, **files):
    """A directory as the agent makes its own (mode 700), with state files."""
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    directory.chmod(0o700)
    for name, state in files.items():
        (directory / f'{name}.json').write_text(json.dumps(state))
    return directory


def states(directory) -> dict:
    return {f.name[:-len('.json')]: json.loads(f.read_text()) for f in directory.glob('*.json')}


class TestAPlaceOnlyRootChanges:
    def test_a_directory_of_the_owner_closed_to_the_writes_of_others(self, place):
        (place / 'lib' / 'state').mkdir(mode=0o700)
        assert agent_state.only_root_changes(str(place / 'lib' / 'state')) is None
        (place / 'lib' / 'state').chmod(0o755)          # read by others: their business
        assert agent_state.only_root_changes(str(place / 'lib' / 'state')) is None

    def test_a_directory_that_is_not_there_yet(self, place):
        assert agent_state.only_root_changes(str(place / 'lib' / 'state')) is None
        # the directories above it are not made by anybody
        assert agent_state.only_root_changes(str(place / 'none' / 'state')) == f"{place / 'none'} is not there"

    @pytest.mark.parametrize('mode', [0o775, 0o757, 0o777, 0o1777])
    def test_a_directory_others_write_in(self, place, mode):
        (place / 'lib' / 'state').mkdir()
        (place / 'lib' / 'state').chmod(mode)
        assert agent_state.only_root_changes(str(place / 'lib' / 'state')) \
            == f"{place / 'lib' / 'state'} can be written by others"

    def test_a_directory_above_it_others_write_in(self, place):
        (place / 'lib' / 'state').mkdir(mode=0o700)
        (place / 'lib').chmod(0o777)
        assert agent_state.only_root_changes(str(place / 'lib' / 'state')) == f"{place / 'lib'} can be written by others"

    def test_somebody_elses_directory(self, place, monkeypatch):
        (place / 'lib' / 'state').mkdir(mode=0o700)
        monkeypatch.setattr(agent_state, 'OWNER', os.geteuid() + 1)
        assert agent_state.only_root_changes(str(place / 'lib' / 'state')) \
            == f"{place / 'lib' / 'state'} is not of uid {os.geteuid() + 1}"
        monkeypatch.setattr(agent_state, 'OWNER', 0)
        if os.geteuid() != 0:
            assert agent_state.only_root_changes(str(place / 'lib' / 'state')) == f"{place / 'lib' / 'state'} is not root's"

    @pytest.mark.skipif(os.geteuid() != 0, reason="giving a directory to another user asks for root")
    def test_the_directory_of_the_account(self, place):
        """What the default was: a directory root made, in the directory of another user."""
        os.chown(place / 'lib' / 'sre', 65534, 65534)
        state = place / 'lib' / 'sre' / 'web-agent'
        state.mkdir(mode=0o700)
        assert agent_state.only_root_changes(str(state)) == f"{place / 'lib' / 'sre'} is not root's"

    def test_a_file(self, place):
        (place / 'lib' / 'state').write_text('')
        assert agent_state.only_root_changes(str(place / 'lib' / 'state')) == f"{place / 'lib' / 'state'} is not a directory"

    def test_a_link_is_judged_where_it_leads_too(self, place):
        (place / 'open').mkdir()
        (place / 'open').chmod(0o777)
        (place / 'open' / 'state').mkdir(mode=0o700)
        (place / 'lib' / 'state').symlink_to(place / 'open' / 'state')
        assert agent_state.only_root_changes(str(place / 'lib' / 'state')) == f"{place / 'open'} can be written by others"
        # a link of the owner to a place of the owner is the owner's choice
        (place / 'kept').mkdir()
        (place / 'kept' / 'state').mkdir(mode=0o700)
        (place / 'lib' / 'other').symlink_to(place / 'kept' / 'state')
        assert agent_state.only_root_changes(str(place / 'lib' / 'other')) is None

    def test_the_check_stops_at_the_top(self, place, monkeypatch):
        (place / 'lib' / 'state').mkdir(mode=0o700)
        place.chmod(0o777)
        try:
            assert agent_state.only_root_changes(str(place / 'lib' / 'state')) == f"{place} can be written by others"
            monkeypatch.setattr(agent_state, 'TOP', str(place / 'lib'))
            assert agent_state.only_root_changes(str(place / 'lib' / 'state')) is None
        finally:
            place.chmod(0o700)


class TestTheDirectoryUsed:
    def test_the_default_one(self, place):
        assert agent_state.directory('') == (params.agent_state_dir, None)
        assert agent_state.directory(params.agent_state_dir + '/') == (params.agent_state_dir, None)

    def test_the_one_the_configuration_names(self, place):
        (place / 'run').mkdir()
        assert agent_state.directory(str(place / 'run' / 'state')) == (str(place / 'run' / 'state'), None)

    def test_one_that_is_not_in_a_place_of_the_owner_is_not_used(self, place):
        """What the documentation gave until now: the directory in the one of the account."""
        (place / 'lib' / 'sre').chmod(0o777)
        configured = str(place / 'lib' / 'sre' / 'web-agent')
        used, problem = agent_state.directory(configured)
        assert used == params.agent_state_dir
        assert problem == (f"state_dir {configured} is not used ({place / 'lib' / 'sre'} can be written by others): "
                           f"{params.agent_state_dir} is")

    def test_no_state_where_the_default_one_fails_too(self, place):
        (place / 'lib').chmod(0o777)
        try:
            assert agent_state.directory('') == ('', f"no state is kept: {place / 'lib'} can be written by others")
            assert agent_state.directory(str(place / 'lib' / 'sre' / 'web-agent'))[0] == ''
        finally:
            (place / 'lib').chmod(0o755)

    def test_asked_of_the_owner_only(self, place, monkeypatch):
        """An agent a developer runs as themself keeps its state where it is told to."""
        (place / 'lib' / 'sre').chmod(0o777)
        configured = str(place / 'lib' / 'sre' / 'web-agent')
        assert agent_state.directory(configured, check=False) == (configured, None)
        monkeypatch.setattr(agent_state, 'OWNER', os.geteuid() + 1)
        assert agent_state.directory(configured) == (configured, None)
        assert agent_state.directory(configured, check=True)[0] == ''


class TestTheStateOfBeforeTakenOver:
    def test_the_files_of_a_closed_directory(self, place):
        former, new = closed(place / 'lib' / 'sre' / 'web-agent', **{ALICE: EXAM, BOB: PLAIN}), place / 'lib' / 'sre-agent'
        assert agent_state.take_over(str(former), str(new)) == (2, None)
        assert states(new) == {ALICE: EXAM, BOB: PLAIN}
        assert stat.S_IMODE(new.stat().st_mode) == 0o700
        assert all(stat.S_IMODE(f.stat().st_mode) == 0o600 for f in new.iterdir())
        assert sorted(f.name for f in new.iterdir()) == [f'{ALICE}.json', f'{BOB}.json']       # no temporary file left
        assert not former.exists()
        # ... once
        assert agent_state.take_over(str(former), str(new)) == (0, None)
        assert states(new) == {ALICE: EXAM, BOB: PLAIN}

    def test_a_file_the_new_directory_already_has_stays(self, place):
        former = closed(place / 'lib' / 'sre' / 'web-agent', **{ALICE: PLAIN, BOB: PLAIN})
        new = closed(place / 'lib' / 'sre-agent', **{ALICE: EXAM})
        assert agent_state.take_over(str(former), str(new)) == (1, None)
        assert states(new) == {ALICE: EXAM, BOB: PLAIN}
        assert not former.exists()

    @pytest.mark.parametrize('mode', [0o755, 0o750, 0o701, 0o777])
    def test_nothing_from_a_directory_open_to_others(self, place, mode):
        """Not as the agent makes it: what is in it may be anybody's."""
        former, new = closed(place / 'lib' / 'sre' / 'web-agent', **{ALICE: EXAM}), place / 'lib' / 'sre-agent'
        former.chmod(mode)
        taken, problem = agent_state.take_over(str(former), str(new))
        assert (taken, problem) == (0, 'open to others')
        assert states(former) == {ALICE: EXAM} and not new.exists()

    def test_nothing_from_somebody_elses_directory(self, place, monkeypatch):
        former, new = closed(place / 'lib' / 'sre' / 'web-agent', **{ALICE: EXAM}), place / 'lib' / 'sre-agent'
        monkeypatch.setattr(agent_state, 'OWNER', os.geteuid() + 1)
        assert agent_state.take_over(str(former), str(new)) == (0, f"not of uid {os.geteuid() + 1}")
        assert states(former) == {ALICE: EXAM} and not new.exists()

    def test_nothing_through_a_link(self, place):
        """The name of the directory is in the directory of the account: a link there may lead
        to any closed directory of root's."""
        elsewhere = closed(place / 'root', **{ALICE: EXAM})
        former, new = place / 'lib' / 'sre' / 'web-agent', place / 'lib' / 'sre-agent'
        former.symlink_to(elsewhere)
        taken, problem = agent_state.take_over(str(former), str(new))
        assert taken == 0 and problem
        assert states(elsewhere) == {ALICE: EXAM} and not new.exists() and former.is_symlink()

    def test_what_is_no_state_file_stays(self, place):
        outside = place / 'outside.json'
        outside.write_text(json.dumps(EXAM))
        former, new = closed(place / 'lib' / 'sre' / 'web-agent', **{BOB: PLAIN}), place / 'lib' / 'sre-agent'
        (former / '1@@@x@lab.py@@@link.json').symlink_to(outside)
        os.mkfifo(former / '2@@@x@lab.py@@@fifo.json')
        (former / '3@@@x@lab.py@@@dir.json').mkdir()
        (former / '4@@@x@lab.py@@@list.json').write_text('[1]')
        (former / '5@@@x@lab.py@@@text.json').write_text('{not json')
        (former / '6@@@x@lab.py@@@deep.json').write_text('[' * 200000)
        (former / f'.{ALICE}.json.tmp').write_text(json.dumps(EXAM))
        before = set(os.listdir('/dev/fd'))
        assert agent_state.take_over(str(former), str(new)) == (1, None)
        assert set(os.listdir('/dev/fd')) == before
        assert states(new) == {BOB: PLAIN}
        assert len(list(former.iterdir())) == 7 and outside.exists()

    def test_no_directory_of_before(self, place):
        new = place / 'lib' / 'sre-agent'
        assert agent_state.take_over(str(place / 'lib' / 'sre' / 'web-agent'), str(new)) == (0, None)
        assert not new.exists()
        assert agent_state.take_over(str(new), str(new) + '/') == (0, None)

    def test_the_directory_of_before_by_default(self, place):
        assert agent_state.former_directory() == str(place / 'lib' / 'sre' / 'web-agent')
        assert agent_state.former_directory('/srv/pub') == '/srv/pub/web-agent'


class TestWhatACommandReads:
    """``sre save`` refuses the save of an exam project by its owner: the marks are read in the
    directory of the agent and, while an agent of before still runs, in the one of before."""

    def test_both_directories(self, place):
        new = closed(place / 'lib' / 'sre-agent', **{ALICE: EXAM, BOB: PLAIN})
        former = closed(place / 'lib' / 'sre' / 'web-agent', **{BOB: EXAM})
        assert agent_state.projects_with('exam', str(new)) == {ALICE}
        assert agent_state.projects_with('exam', str(new), str(former)) == {ALICE, BOB}
        assert agent_state.projects_with('exam', '', str(former)) == {BOB}
        assert agent_state.projects_with('exam', str(place / 'none'), str(place / 'nothing')) == frozenset()

    def test_a_directory_of_before_that_is_not_the_agents(self, place):
        new = closed(place / 'lib' / 'sre-agent', **{ALICE: EXAM})
        former = closed(place / 'lib' / 'sre' / 'web-agent', **{BOB: EXAM})
        former.chmod(0o755)
        assert agent_state.projects_with('exam', str(new), str(former)) == {ALICE}
        former.chmod(0o700)
        (place / 'lib' / 'sre' / 'link').symlink_to(former)
        assert agent_state.projects_with('exam', str(new), str(place / 'lib' / 'sre' / 'link')) == {ALICE}

    def test_a_state_file_that_is_no_file(self, place):
        outside = place / 'outside.json'
        outside.write_text(json.dumps(EXAM))
        new = closed(place / 'lib' / 'sre-agent', **{ALICE: EXAM})
        (new / f'{BOB}.json').symlink_to(outside)
        os.mkfifo(new / '2@@@x@lab.py@@@fifo.json')
        before = set(os.listdir('/dev/fd'))
        assert agent_state.projects_with('exam', str(new)) == {ALICE}
        assert set(os.listdir('/dev/fd')) == before
