"""The saved projects of the web site used from the host itself (`SRE/save_store.py`, `sre save
--store`, `sre restore --store`, `sre saves`), with the real helper program on a store in a
temporary directory; and the lab parameter `allow_local_save_restore`.

The account of the store is the user running the tests (``params.sre_uid`` is set to it): the
helper is then run without a change of user, as it is by a command that has dropped root."""
import dataclasses
import io
import json
import os
import platform
import pwd
from pathlib import Path

import pytest

from SRE import agent_state, params, save_store, utils
from SRE.command import restore as restore_cmd
from SRE.command import save as save_cmd
from SRE.command import saves as saves_cmd
from SRE.command.restore import action_restore, do_action_restore
from SRE.command.save import action_save, do_action_save
from SRE.command.saves import action_saves
from SRE.command.start import do_action_start
from sreweb import savestore
from sreweb.config import ConfigError, SavesConfig
from sreweb.config import read_config as agent_read_config
from test_functional import (  # noqa: F401  (functional_env, save_restore_env: fixtures)
    _LAB_PATH, _project_dirs, functional_env, save_restore_env)

LAB = 'x/lab.py'
ME = pwd.getpwuid(os.getuid()).pw_name
HEADER = {'lab_name': 'x@lab.py', 'username': 'testuser', 'format_version': 1}


def projects() -> list:
    """The running projects (none before the first start: the directory is not there yet)."""
    return _project_dirs() if os.path.isdir(params.sre_projects_dir) else []


def save_bytes(payload: bytes = b'x' * 3000, header: dict = HEADER) -> bytes:
    return savestore.MAGIC + json.dumps(header).encode() + b'\n' + payload


@pytest.fixture
def store_dir(tmp_path):
    directory = tmp_path / 'saves'
    directory.mkdir()
    (directory / savestore.MARKER).touch()
    return directory


@pytest.fixture
def configure(tmp_path, store_dir, monkeypatch):
    """``configure(**saves)``: write the configuration of an agent whose ``[saves]`` table names
    the store (*saves* changes or adds keys; ``top`` = the keys above the table) and read it as
    ``sre.py`` does; the store of the host."""
    monkeypatch.setattr(params, 'sre_uid', os.getuid())
    # the state files of the agent: those of the test, never the ones of the machine it runs on.
    # Their place is checked as on a host, for the user who runs the tests where a host asks for
    # root, and up to the directory of the test (above it, /tmp is everybody's)
    monkeypatch.setattr(agent_state, 'OWNER', os.geteuid())
    monkeypatch.setattr(agent_state, 'TOP', str(tmp_path))
    monkeypatch.setattr(params, 'agent_state_dir', str(tmp_path / 'state of the agent'))
    monkeypatch.setattr(agent_state, 'former_directory', lambda pub_dir=None: str(tmp_path / 'state of before'))
    path = tmp_path / 'agent.toml'

    def write(top: dict | None = None, **saves) -> save_store.HostStore:
        table = {'dir': str(store_dir), 'user': ME, 'min_free_mb': 0, **saves}
        lines = [f"{key} = {json.dumps(value)}" for key, value in (top or {}).items()]
        lines += ['[saves]'] + [f"{key} = {json.dumps(value)}" for key, value in table.items() if value is not None]
        path.write_text('\n'.join(lines) + '\n')
        return save_store.load(str(path))

    yield write
    save_store.host = save_store.HostStore()


@pytest.fixture
def lab_of_the_list(save_restore_env, tmp_lab_dir, monkeypatch):
    """The fixture lab as a lab of the lab directory (``x/lab.py``: a project started from a
    path is not kept in the saved projects); ``start(text=None)`` starts it, the running lab name."""
    lab = tmp_lab_dir / 'x' / 'lab.py'
    lab.parent.mkdir()
    lab.write_text(_LAB_PATH.read_text())
    monkeypatch.setattr(params, 'authorized_src_dir', params.authorized_src_dir + [str(tmp_lab_dir)])

    def start(extra: str = '') -> str:
        if extra:
            lab.write_text(_LAB_PATH.read_text() + '\n' + extra + '\n')
        before = set(projects())
        do_action_start(lab_cli_arg=LAB)
        (new,) = set(projects()) - before
        return new
    return start


def as_user(args, monkeypatch, login='testuser'):
    args.user = True
    monkeypatch.setattr(params.SRE, 'username', login)


def refused(action, capsys) -> str:
    """The one line of a command that ends refusing."""
    capsys.readouterr()
    with pytest.raises(SystemExit) as e:
        action()
    assert e.value.code == 1
    return capsys.readouterr().err.strip().splitlines()[-1]


def save_to_store(args, capsys, rln, comment=None) -> dict:
    args.running_lab, args.store, args.comment, args.output, args.full_images = rln, True, comment, None, False
    capsys.readouterr()
    action_save()
    args.store = None
    return json.loads(capsys.readouterr().out)


def listed(args, capsys) -> dict:
    args.saves_action, args.json, args.save_id = 'list', True, None
    capsys.readouterr()
    action_saves()
    return json.loads(capsys.readouterr().out)


def restore_from_store(args, save_id) -> str:
    args.store, args.save_file = save_id, None
    before = set(_project_dirs())
    try:
        action_restore()
    finally:
        args.store = None
    (new,) = set(_project_dirs()) - before
    return new


# ---------------------------------------------------------------------------------------------
# what the host says of the saved projects
# ---------------------------------------------------------------------------------------------

class TestTheStoreOfTheHost:
    def test_the_defaults_are_those_of_the_agent(self):
        agent = dataclasses.asdict(SavesConfig())
        assert {key: agent[key] for key in save_store.DEFAULTS} == save_store.DEFAULTS

    def test_the_helper_is_the_program_of_the_web_front_end(self, configure):
        store = configure()
        assert store.usable and store.reason == ''
        assert os.path.samefile(store.helper, savestore.__file__)
        assert store.keys.KEY_OWNER == savestore.KEY_OWNER and store.keys.EXIT_REFUSED == savestore.EXIT_REFUSED
        assert store.keys is not savestore              # loaded by its path, not imported as sreweb
        assert (store.max_bytes, store.max_per_user, store.max_per_instructor, store.timeout) == (512 << 20, 5, 0, 30.0)

    def test_a_host_without_agent_or_without_directory_has_none(self, tmp_path, configure):
        store = save_store.load(str(tmp_path / 'nothing.toml'))
        assert (store.configured, store.usable, store.reason) == (False, False, save_store.NOT_CONFIGURED)
        store = configure(dir='')
        assert (store.configured, store.usable, store.reason) == (False, False, save_store.NOT_CONFIGURED)

    def test_a_store_kept_for_the_web_site(self, configure):
        """`local = false`: no saved projects for the commands of the host, which say why; the
        GUI is answered as on a host without any."""
        store = configure(local=False)
        assert (store.configured, store.usable, store.reason) == (False, False, save_store.NOT_LOCAL)

    @pytest.mark.parametrize('saves, reason', [
        ({'dir': 'relative'}, save_store.NOT_READABLE), ({'max_size_mb': 0}, save_store.NOT_READABLE),
        ({'local_max_per_user': -1}, save_store.NOT_READABLE), ({'local': 'yes'}, save_store.NOT_READABLE),
        ({'timeout': 'soon'}, save_store.NOT_READABLE), ({'timeout': 0}, save_store.NOT_READABLE),
        ({'user': 'nobody-of-that-name'}, save_store.NOT_THIS_ACCOUNT),
    ])
    def test_a_store_the_commands_of_the_host_cannot_use(self, configure, saves, reason):
        store = configure(**saves)
        assert (store.configured, store.usable, store.reason) == (True, False, reason)
        with pytest.raises(save_store.StoreRefused) as e:
            store.require()
        assert e.value.message == reason

    def test_the_account_of_the_store_must_be_the_one_of_the_commands(self, configure, monkeypatch):
        """The commands work as the sre account once they have dropped root."""
        store = configure()
        assert store.usable
        monkeypatch.setattr(params, 'sre_uid', os.getuid() + 1)
        store = save_store.HostStore()
        store.read(str(Path(save_store.host.root).parent / 'agent.toml'))
        assert (store.configured, store.reason) == (True, save_store.NOT_THIS_ACCOUNT)

    def test_a_file_that_is_no_configuration(self, tmp_path):
        path = tmp_path / 'agent.toml'
        path.write_text('[saves\n')
        assert save_store.load(str(path)).reason == save_store.NOT_READABLE

    def test_a_host_without_the_web_front_end(self, configure, tmp_path):
        configure()
        store = save_store.load(str(tmp_path / 'agent.toml'), helper=str(tmp_path / 'no' / 'savestore.py'))
        assert (store.configured, store.reason) == (True, save_store.NOT_INSTALLED)

    def test_durations_as_the_agent_writes_them(self, configure):
        assert configure(timeout='45s').timeout == 45.0
        assert configure(timeout='2m').timeout == 120.0
        assert configure(timeout=7).timeout == 7.0

    def test_the_exam_projects_the_agent_marks(self, tmp_path, configure):
        state = tmp_path / 'state'
        state.mkdir()
        (state / '1@@@x@lab.py@@@alice.json').write_text(json.dumps({'owner': 'alice', 'exam': {'id': 'e1'}}))
        (state / '2@@@x@lab.py@@@bob.json').write_text(json.dumps({'owner': 'bob'}))
        (state / '3@@@x@lab.py@@@carol.json').write_text('{not json')
        (state / '.4@@@x@lab.py@@@dan.json.tmp').write_text(json.dumps({'exam': {}}))
        assert save_store.exam_projects(str(state)) == {'1@@@x@lab.py@@@alice'}
        assert save_store.exam_projects(str(tmp_path / 'none')) == frozenset()
        # read with the configuration, whether or not the host has a store
        assert configure(top={'state_dir': str(state)}).exam_projects == {'1@@@x@lab.py@@@alice'}
        assert configure(top={'state_dir': str(state)}, dir='').exam_projects == {'1@@@x@lab.py@@@alice'}
        assert configure(top={'state_dir': 5}).exam_projects == frozenset()     # no path: the default one

    def test_the_default_directory_of_the_agent(self, tmp_path, configure):
        default = tmp_path / 'state of the agent'
        default.mkdir()
        (default / '1@@@x@lab.py@@@alice.json').write_text(json.dumps({'owner': 'alice', 'exam': {'id': 'e1'}}))
        assert params.agent_state_dir == str(default)
        assert configure().exam_projects == {'1@@@x@lab.py@@@alice'}
        assert configure(top={'state_dir': ''}).exam_projects == {'1@@@x@lab.py@@@alice'}

    def test_a_state_directory_that_is_not_in_a_place_of_roots_is_not_read(self, tmp_path, configure):
        """The agent does not use it either (``agent_state.directory``): what is in it may be
        anybody's, and a project of an exam would be saved for a file somebody removed there."""
        (tmp_path / 'account').mkdir()
        (tmp_path / 'account').chmod(0o777)
        state = tmp_path / 'account' / 'web-agent'
        state.mkdir()
        (state / '1@@@x@lab.py@@@alice.json').write_text(json.dumps({'owner': 'alice', 'exam': {'id': 'e1'}}))
        assert configure(top={'state_dir': str(state)}).exam_projects == frozenset()
        default = tmp_path / 'state of the agent'
        default.mkdir()
        (default / '2@@@x@lab.py@@@bob.json').write_text(json.dumps({'owner': 'bob', 'exam': {'id': 'e1'}}))
        assert configure(top={'state_dir': str(state)}).exam_projects == {'2@@@x@lab.py@@@bob'}

    def test_the_directory_of_an_agent_of_before_is_read_while_it_is_the_agents(self, tmp_path, configure):
        """The agent of the host was started before the directory changed and still writes the
        one of before: made by root, closed to everybody else."""
        former = tmp_path / 'state of before'
        former.mkdir(mode=0o700)
        former.chmod(0o700)
        (former / '1@@@x@lab.py@@@alice.json').write_text(json.dumps({'owner': 'alice', 'exam': {'id': 'e1'}}))
        default = tmp_path / 'state of the agent'
        default.mkdir()
        (default / '2@@@x@lab.py@@@bob.json').write_text(json.dumps({'owner': 'bob', 'exam': {'id': 'e1'}}))
        assert configure().exam_projects == {'1@@@x@lab.py@@@alice', '2@@@x@lab.py@@@bob'}
        former.chmod(0o755)
        assert configure().exam_projects == {'2@@@x@lab.py@@@bob'}

    def test_the_helper_runs_as_the_account_of_the_store(self, configure, monkeypatch):
        """A command that still has root (its effective ids lowered to sre meanwhile) raises
        them for the spawn alone and names the account; one that gave root up for good is
        that account already; any other caller is refused."""
        store = configure()
        store.uid, store.gid = 1100, 1100       # an account that is not the one running the tests (root, maybe)
        steps, spawned = [], []

        def popen(argv, **kwargs):
            steps.append('spawn')
            spawned.append((argv, kwargs))

        monkeypatch.setattr(save_store.subprocess, 'Popen', popen)
        monkeypatch.setattr(save_store.os, 'seteuid', lambda uid: steps.append(('euid', uid)))
        monkeypatch.setattr(save_store.os, 'setegid', lambda gid: steps.append(('egid', gid)))
        monkeypatch.setattr(save_store.os, 'getuid', lambda: 0)
        monkeypatch.setattr(save_store.os, 'geteuid', lambda: 1100)
        monkeypatch.setattr(save_store.os, 'getegid', lambda: 988)
        store.spawn('list', store.request('alice'), stdin=None)
        assert steps == [('euid', 0), ('egid', 0), 'spawn', ('egid', 988), ('euid', 1100)]
        argv, kwargs = spawned[-1]
        assert argv[1:5] == ['-I', '-B', store.helper, 'list'] and json.loads(argv[5]) == {
            'root': store.root, 'owner': 'alice'}
        assert (kwargs['user'], kwargs['group'], kwargs['extra_groups']) == (store.uid, store.gid, [])
        assert kwargs['umask'] == 0o077 and kwargs['cwd'] == '/' and 'HOME' not in kwargs['env']
        # root given up for good: the command is the account of the store
        steps.clear()
        monkeypatch.setattr(save_store.os, 'getuid', lambda: store.uid)
        store.spawn('list', store.request('alice'), stdin=None)
        assert steps == ['spawn'] and 'user' not in spawned[-1][1]
        monkeypatch.setattr(save_store.os, 'getuid', lambda: store.uid + 1)
        with pytest.raises(save_store.StoreRefused) as e:
            store.spawn('list', store.request('alice'), stdin=None)
        assert e.value.message == save_store.NOT_THIS_ACCOUNT

    def test_who_is_an_instructor(self, monkeypatch):
        me = pwd.getpwuid(os.getuid())
        monkeypatch.setattr(params, 'admin_uids', [])
        monkeypatch.setattr(params, 'admin_gids', [])
        assert not save_store.is_instructor(ME)
        monkeypatch.setattr(params, 'admin_gids', [me.pw_gid])
        assert save_store.is_instructor(ME)
        monkeypatch.setattr(params, 'admin_gids', [])
        monkeypatch.setattr(params, 'admin_uids', [me.pw_uid])
        assert save_store.is_instructor(ME)
        assert not save_store.is_instructor('nobody-of-that-name')

    def test_the_limit_of_a_user(self, configure, monkeypatch):
        store = configure(local_max_per_user=3, local_max_per_instructor=0)
        monkeypatch.setattr(save_store, 'is_instructor', lambda login: login == 'prof')
        assert (store.limit_of('alice'), store.limit_of('prof')) == (3, 0)


def write_files(directory: Path, files: dict) -> str:
    """Write *files* (``{relative name: text}``) under *directory*; the path of its agent.toml."""
    for name, text in files.items():
        path = directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return str(directory / 'agent.toml')


#: configurations of an agent that imports other files, as the agent accepts them...
IMPORTS_ACCEPTED = {
    'a directory': {
        'agent.toml': 'import = ["agent.d"]\n[saves]\ndir = "/s"\n',
        'agent.d/10-limits.toml': '[saves]\nlocal_max_per_user = 2\n',
        'agent.d/20-state.toml': 'state_dir = "/state"\ntoken = "t"\n',
        'agent.d/notes.txt': 'not a file of the configuration'},
    'one file, named by a string': {
        'agent.toml': 'import = "more/saves.toml"\nstate_dir = "/state"\n',
        'more/saves.toml': '[saves]\ndir = "/s"\nuser = "sre"\n'},
    'a pattern that matches nothing': {'agent.toml': 'import = ["agent.d/*.toml"]\n[saves]\ndir = "/s"\n'},
    'a file named twice': {
        'agent.toml': 'import = ["agent.d", "agent.d/a.toml"]\n',
        'agent.d/a.toml': '[saves]\ndir = "/s"\n'},
    'no import': {'agent.toml': 'state_dir = "/state"\n[saves]\ndir = "/s"\n'},
    'neither of the two': {'agent.toml': 'import = ["a.toml"]\ntoken = "t"\n', 'a.toml': 'listen = "127.0.0.1:1"\n'},
}
#: ... and as it refuses them (it does not start)
IMPORTS_REFUSED = {
    'a key of the table given twice': {
        'agent.toml': 'import = ["a.toml"]\n[saves]\ndir = "/s"\n', 'a.toml': '[saves]\ndir = "/t"\n'},
    'the state directory given twice': {
        'agent.toml': 'import = ["a.toml"]\nstate_dir = "/state"\n', 'a.toml': 'state_dir = "/other"\n'},
    'a table against a value': {'agent.toml': 'import = ["a.toml"]\nsaves = 5\n', 'a.toml': '[saves]\ndir = "/s"\n'},
    'an imported file that is missing': {'agent.toml': 'import = ["missing.toml"]\n'},
    'an import in an imported file': {'agent.toml': 'import = ["a.toml"]\n', 'a.toml': 'import = []\n'},
    'the file itself': {'agent.toml': 'import = ["agent.toml"]\n'},
    'an import that is no path': {'agent.toml': 'import = 5\n'},
    'an imported file that is no TOML': {'agent.toml': 'import = ["a.toml"]\n', 'a.toml': '[saves\n'},
}


class TestTheFilesTheConfigurationImports:
    """``import`` of agent.toml: the table of the saved projects, or the state directory, may be
    in another file, and the commands of the host must see what the agent sees."""

    @pytest.mark.parametrize('files', IMPORTS_ACCEPTED.values(), ids=IMPORTS_ACCEPTED.keys())
    def test_read_as_the_agent_reads_them(self, tmp_path, files):
        path = write_files(tmp_path, files)
        agent = agent_read_config(path)
        assert save_store.read_config(path) == {key: agent[key] for key in ('state_dir', 'saves') if key in agent}

    @pytest.mark.parametrize('files', IMPORTS_REFUSED.values(), ids=IMPORTS_REFUSED.keys())
    def test_refused_as_the_agent_refuses_them(self, tmp_path, files):
        path = write_files(tmp_path, files)
        with pytest.raises(ConfigError):
            agent_read_config(path)
        with pytest.raises(ValueError):
            save_store.read_config(path)
        store = save_store.load(path)
        assert (store.usable, store.reason) == (False, save_store.NOT_READABLE)
        save_store.host = save_store.HostStore()

    def test_a_store_and_a_state_directory_told_by_imported_files(self, tmp_path, configure, store_dir):
        state = tmp_path / 'state'
        state.mkdir()
        (state / '1@@@x@lab.py@@@alice.json').write_text(json.dumps({'owner': 'alice', 'exam': {'id': 'e1'}}))
        write_files(tmp_path, {'agent.d/10-limits.toml': '[saves]\nlocal_max_per_user = 2\n',
                               'agent.d/20-state.toml': f'state_dir = {json.dumps(str(state))}\n'})
        store = configure(top={'import': ['agent.d']})
        assert store.usable and store.root == str(store_dir)
        assert store.max_per_user == 2
        assert store.exam_projects == {'1@@@x@lab.py@@@alice'}
        assert store.list()[save_store.ANSWER_SAVES] == []

    def test_the_whole_table_in_an_imported_file(self, tmp_path, configure, store_dir):
        configure()                         # the account of the store is the one of the tests
        path = write_files(tmp_path, {
            'agent.toml': 'import = "agent.d"\n',
            'agent.d/saves.toml': f'[saves]\ndir = {json.dumps(str(store_dir))}\nuser = {json.dumps(ME)}\n'})
        store = save_store.load(path)
        assert (store.configured, store.usable, store.root) == (True, True, str(store_dir))


def what_was_read(store: save_store.HostStore) -> dict:
    """Everything a `HostStore` keeps, the helper module told by its file."""
    values = dict(vars(store))
    values['keys'] = None if store.keys is None else os.path.realpath(store.keys.__file__)
    return values


class TestTheConfigurationReadApart:
    """On a host where the code of a lab runs in a child of the command without root
    (`utils_privileges.lab_part`), that child starts with a copy of the memory of the command.
    The files the configuration of the agent imports hold its secrets: the command has them
    read by another child, which hands back what the commands use of them and ends."""

    @pytest.fixture
    def state(self, tmp_path):
        directory = tmp_path / 'state'
        directory.mkdir()
        (directory / '1@@@x@lab.py@@@alice.json').write_text(json.dumps({'owner': 'alice', 'exam': {'id': 'e1'}}))
        (directory / '2@@@x@lab.py@@@bob.json').write_text(json.dumps({'owner': 'bob', 'exam': {'id': 'e1'}}))
        return directory

    @pytest.mark.parametrize('saves', [
        {}, {'local': False}, {'dir': ''}, {'dir': 'relative'}, {'timeout': '45s', 'local_max_per_user': 2},
        {'max_size_mb': 3, 'min_free_mb': 7, 'local_max_per_instructor': 4}, {'user': 'nobody-of-that-name'}],
        ids=['usable', 'kept for the web site', 'no directory', 'not readable', 'limits', 'sizes', 'another account'])
    def test_the_same_store_as_read_in_the_command(self, configure, state, tmp_path, saves):
        here = what_was_read(configure(top={'state_dir': str(state)}, **saves))
        apart = save_store.load(str(tmp_path / 'agent.toml'), apart=True)
        assert apart is save_store.host and what_was_read(apart) == here
        assert len(apart.exam_projects) == 2 and isinstance(apart.exam_projects, frozenset)

    def test_a_host_without_agent(self, tmp_path):
        here = what_was_read(save_store.load(str(tmp_path / 'nothing.toml')))
        assert what_was_read(save_store.load(str(tmp_path / 'nothing.toml'), apart=True)) == here
        save_store.host = save_store.HostStore()

    def test_a_host_without_the_web_front_end(self, configure, tmp_path):
        configure()
        path, helper = str(tmp_path / 'agent.toml'), str(tmp_path / 'no' / 'savestore.py')
        here = what_was_read(save_store.load(path, helper=helper))
        apart = save_store.load(path, helper=helper, apart=True)
        assert what_was_read(apart) == here and apart.reason == save_store.NOT_INSTALLED

    def test_the_store_read_apart_works(self, configure, store_dir, tmp_path):
        configure()
        store = save_store.load(str(tmp_path / 'agent.toml'), apart=True)
        entry = committed(store_dir, owner='alice')
        assert [e[savestore.KEY_ID] for e in store.list('alice')[save_store.ANSWER_SAVES]] == [entry[savestore.KEY_ID]]

    def test_everything_a_store_keeps_is_handed_over(self):
        """(A value added to `HostStore` and left out of what the child hands back would be
        its default on the hosts concerned, and what the file says on the others.)"""
        handed = set(save_store.HostStore._PLAIN) | {save_store._EXAM_PROJECTS, save_store._HAS_KEYS}
        assert handed == set(vars(save_store.HostStore()))
        assert set(save_store.HostStore().plain()) == handed
        json.dumps(save_store.HostStore().plain())

    def test_no_file_of_the_configuration_is_read_in_the_command(self, configure, tmp_path, monkeypatch):
        """Nor the files it imports: what they hold never is in the memory of the command."""
        write_files(tmp_path, {'agent.d/secret.toml': 'token = "the secret of the agent"\n'})
        configure(top={'import': ['agent.d']})
        readers = tmp_path / 'readers'
        toml = save_store._toml

        def read(path):
            with open(readers, 'a') as f:
                f.write(f"{os.getpid()} {os.path.basename(path)}\n")
            return toml(path)
        monkeypatch.setattr(save_store, '_toml', read)
        store = save_store.load(str(tmp_path / 'agent.toml'), apart=True)
        assert store.usable
        lines = [line.split(' ', 1) for line in readers.read_text().splitlines()]
        assert sorted(name for _, name in lines) == ['agent.toml', 'secret.toml']
        assert {int(pid) for pid, _ in lines}.isdisjoint({os.getpid()})
        assert 'the secret of the agent' not in json.dumps(store.plain())

    @pytest.mark.parametrize('ending', ['an error', 'killed', 'exits', 'no answer'])
    def test_a_reader_that_does_not_end_well(self, configure, tmp_path, monkeypatch, ending):
        """The store cannot be used, and says the configuration was not read; no process is left."""
        configure()

        def read(self, config_file, helper=None):
            if ending == 'an error':
                raise RuntimeError('no')
            if ending == 'killed':
                os.kill(os.getpid(), 9)
            if ending == 'exits':
                raise SystemExit(0)
            os._exit(0)
        monkeypatch.setattr(save_store.HostStore, 'read', read)
        store = save_store.load(str(tmp_path / 'agent.toml'), apart=True)
        assert (store.usable, store.configured, store.reason) == (False, False, save_store.NOT_READABLE)
        with pytest.raises(ChildProcessError):
            os.waitpid(-1, os.WNOHANG)

    def test_an_answer_without_end_is_not_kept(self, configure, tmp_path, monkeypatch):
        configure()
        monkeypatch.setattr(save_store, '_PLAIN_LIMIT', 64)
        store = save_store.load(str(tmp_path / 'agent.toml'), apart=True)
        assert (store.usable, store.reason) == (False, save_store.NOT_READABLE)

    @pytest.mark.parametrize('values', [None, [], 'text', {}, {'configured': True}, 5])
    def test_what_is_no_answer(self, values):
        store = save_store.HostStore()
        store.take(values)
        assert (store.usable, store.configured, store.reason) == (False, False, save_store.NOT_READABLE)

    def test_an_answer_that_misses_one_value(self, configure):
        plain = configure().plain()
        for name in plain:
            store = save_store.HostStore()
            store.take({key: value for key, value in plain.items() if key != name})
            assert (store.usable, store.reason) == (False, save_store.NOT_READABLE), name


class TestTheStateFilesOfTheAgent:
    """Read by root at entry, in a directory that is under one of the sre account: only regular
    files, never through a link, never waiting."""

    def test_a_link_is_not_followed(self, tmp_path):
        state, outside = tmp_path / 'state', tmp_path / 'outside.json'
        state.mkdir()
        outside.write_text(json.dumps({'exam': {'id': 'e1'}}))
        (state / '1@@@x@lab.py@@@alice.json').symlink_to(outside)
        assert save_store.exam_projects(str(state)) == frozenset()

    def test_a_fifo_is_not_waited_for(self, tmp_path):
        state = tmp_path / 'state'
        state.mkdir()
        os.mkfifo(state / '1@@@x@lab.py@@@alice.json')
        (state / '2@@@x@lab.py@@@bob.json').write_text(json.dumps({'exam': {'id': 'e1'}}))
        assert save_store.exam_projects(str(state)) == {'2@@@x@lab.py@@@bob'}

    def test_a_directory_and_a_file_without_end(self, tmp_path, monkeypatch):
        state = tmp_path / 'state'
        state.mkdir()
        (state / '1@@@x@lab.py@@@alice.json').mkdir()
        (state / '2@@@x@lab.py@@@bob.json').write_text(json.dumps({'exam': {'id': 'e1'}, 'more': 'x' * 4096}))
        (state / '3@@@x@lab.py@@@carol.json').write_text(json.dumps({'exam': {'id': 'e1'}}))
        monkeypatch.setattr(agent_state, 'STATE_FILE_LIMIT', 1024)
        before = set(os.listdir('/dev/fd'))
        assert save_store.exam_projects(str(state)) == {'3@@@x@lab.py@@@carol'}
        assert set(os.listdir('/dev/fd')) == before         # the directory refused is closed too

    def test_what_is_no_text(self, tmp_path):
        state = tmp_path / 'state'
        state.mkdir()
        (state / '1@@@x@lab.py@@@alice.json').write_bytes(b'\xff\xfe{"exam": {}}')
        (state / '2@@@x@lab.py@@@bob.json').write_text('[{"exam": {}}]')
        assert save_store.exam_projects(str(state)) == frozenset()


class _HelperOfTheTest:
    """What a `SaveReader` asks of the process of the helper."""

    def __init__(self, content: bytes, returncode: int = 0, stderr: bytes = b''):
        self.stdout, self.returncode, self._stderr = io.BytesIO(content), returncode, stderr
        self.heard = 0

    def communicate(self, timeout=None):
        self.heard += 1
        return b'', self._stderr


class TestASaveReadByAChildOfTheCommand:
    """The part of a restore that runs the lab reads the save, in a child of the command; the
    helper of the store is the command's child, and is the command's to hear out."""

    def test_the_child_reads_and_leaves_the_helper_to_the_command(self, configure, monkeypatch):
        store = configure()
        helper = _HelperOfTheTest(b'what the save holds')
        source = save_store.SaveReader(store, helper)
        monkeypatch.setattr(save_store.os, 'getpid', lambda: source._pid + 1)       # in the child
        assert source.read() == b'what the save holds' and source.read() == b''
        assert source.ended and helper.heard == 0

    def test_the_command_then_hears_it(self, configure):
        """(The command has its own object: the child's ended in the child.)"""
        store = configure()
        helper = _HelperOfTheTest(b'', returncode=savestore.EXIT_REFUSED, stderr=b'{"error": "damaged"}')
        source = save_store.SaveReader(store, helper)
        with pytest.raises(save_store.StoreRefused):
            source.drain()
        assert helper.heard == 1 and source.ended

    def test_a_real_child(self, configure, store_dir, tmp_path):
        """A save of the store read whole by a forked child; the command hears the helper end."""
        store = configure()
        entry = committed(store_dir, owner='alice')
        source = store.reader('alice', entry[savestore.KEY_ID])
        result = tmp_path / 'read by the child'
        pid = os.fork()
        if pid == 0:
            status = 1
            try:
                content = b''
                while piece := source.read(1024):
                    content += piece
                result.write_bytes(content + (b'' if source.ended else b' (not ended)'))
                status = 0
            finally:
                os._exit(status)
        assert os.waitpid(pid, 0)[1] == 0
        assert result.read_bytes() == save_bytes()
        assert not source.ended
        source.drain()
        assert source.ended and source.proc.returncode == 0 and source.refusal() is None


# ---------------------------------------------------------------------------------------------
# the operations, through the helper
# ---------------------------------------------------------------------------------------------

def committed(root, owner='alice', data=None, **sidecar) -> dict:
    """A save put in the store as the web agent does; its entry."""
    save_id = savestore.new_id()
    written = savestore.put(str(root), owner, save_id, io.BytesIO(data if data is not None else save_bytes()))
    return savestore.commit(str(root), owner, save_id, {**sidecar, savestore.KEY_SHA256: written[savestore.KEY_SHA256]})


class TestThroughTheHelper:
    def test_list_get_and_delete(self, configure, store_dir):
        store = configure()
        mine, other = committed(store_dir, comment='one'), committed(store_dir, owner='bob')
        listing = store.list('alice')
        assert [e[savestore.KEY_ID] for e in listing[save_store.ANSWER_SAVES]] == [mine[savestore.KEY_ID]]
        assert isinstance(listing['free_mb'], int)
        assert len(store.list()[save_store.ANSWER_SAVES]) == 2
        assert store.get('alice', mine[savestore.KEY_ID])[savestore.KEY_COMMENT] == 'one'
        with pytest.raises(save_store.StoreRefused) as e:
            store.get('alice', other[savestore.KEY_ID])                    # bob's
        assert e.value.message == save_store.UNKNOWN
        store.delete('alice', mine[savestore.KEY_ID])
        assert store.list('alice')[save_store.ANSWER_SAVES] == []
        assert not (store_dir / 'alice').exists() and (store_dir / 'bob').is_dir()

    @pytest.mark.parametrize('owner, save_id', [('..', None), ('a/b', None), ('alice', '../x'), ('alice', 'nope')])
    def test_names_are_checked_before_any_process(self, configure, owner, save_id, monkeypatch):
        store = configure()
        monkeypatch.setattr(store, 'spawn', lambda *a, **kw: pytest.fail("the helper was run"))
        with pytest.raises(save_store.StoreRefused):
            store.get(owner, save_id or savestore.new_id())

    def test_a_save_written_then_committed(self, configure, store_dir):
        store = configure()
        entry = store.save('alice', lambda stream: stream.write(save_bytes()),
                           {savestore.KEY_COMMENT: ' before exercise 3 ', savestore.KEY_PROJECT: 'p'})
        assert entry[savestore.KEY_OWNER] == 'alice' and entry[savestore.KEY_LAB] == LAB
        assert entry[savestore.KEY_COMMENT] == 'before exercise 3' and entry[savestore.KEY_SIZE] == len(save_bytes())
        assert entry[savestore.KEY_ARCH] == platform.machine() and entry[savestore.KEY_SRE_VERSION] == params.sre_version
        assert entry[savestore.KEY_SHA256] and entry[savestore.KEY_HOST] and entry[savestore.KEY_SAVED_AT]
        assert sorted(p.suffix for p in (store_dir / 'alice').iterdir()) == ['.json', '.sre']
        # what the web site lists is the same entry
        assert savestore.list_saves(str(store_dir), 'alice') == [entry]

    def test_a_project_too_large_leaves_nothing(self, configure, store_dir):
        store = configure(max_size_mb=1)

        def write(stream):
            for _ in range(3):
                stream.write(save_bytes(b'x' * (1 << 20)))

        with pytest.raises(save_store.StoreRefused) as e:
            store.save('alice', write, {})
        assert e.value.code == savestore.CODE_TOO_LARGE and 'too large' in e.value.message
        assert not (store_dir / 'alice').exists()

    def test_a_save_that_fails_leaves_nothing_and_tells_its_own_reason(self, configure, store_dir):
        store = configure()

        def write(stream):
            raise SystemExit(1)                         # an error_quit of `sre save`, already told

        with pytest.raises(SystemExit):
            store.save('alice', write, {})
        assert not (store_dir / 'alice').exists()
        with pytest.raises(save_store.StoreRefused) as e:   # what was written is no save file
            store.save('alice', lambda stream: stream.write(b'hello'), {})
        assert e.value.code == savestore.CODE_NOT_A_SAVE and not (store_dir / 'alice').exists()

    def test_a_save_read_back(self, configure, store_dir):
        store = configure()
        entry = committed(store_dir, data=save_bytes(b'y' * 200000))
        reader = store.reader('alice', entry[savestore.KEY_ID])
        assert reader.read(len(savestore.MAGIC)) == savestore.MAGIC
        assert json.loads(reader.readline()) == HEADER
        assert reader.read(100) == b'y' * 100
        reader.drain()
        assert reader.ended and reader.refusal() is None
        reader.close()

    def test_a_damaged_save_is_refused_when_its_stream_ends(self, configure, store_dir):
        store = configure()
        entry = committed(store_dir, data=save_bytes(b'y' * 200000))
        path = store_dir / 'alice' / (entry[savestore.KEY_ID] + savestore.SAVE_SUFFIX)
        data = bytearray(path.read_bytes())
        data[-10] ^= 0xff
        path.write_bytes(bytes(data))
        reader = store.reader('alice', entry[savestore.KEY_ID])
        with pytest.raises(save_store.StoreRefused) as e:
            reader.drain()
        assert 'damaged' in e.value.message and reader.refusal() is e.value

    def test_a_save_that_is_gone(self, configure, store_dir):
        store = configure()
        reader = store.reader('alice', savestore.new_id())
        with pytest.raises(save_store.StoreRefused) as e:
            reader.read(9)
        assert e.value.message == save_store.UNKNOWN

    def test_a_reader_given_up_half_way(self, configure, store_dir):
        store = configure()
        entry = committed(store_dir, data=save_bytes(b'y' * (3 << 20)))
        reader = store.reader('alice', entry[savestore.KEY_ID])
        reader.read(10)
        assert reader.refusal() is None                 # still writing: no refusal
        reader.close()
        assert reader.proc.poll() is not None

    def test_a_volume_that_is_not_mounted(self, configure, store_dir):
        store = configure()
        (store_dir / savestore.MARKER).unlink()
        with pytest.raises(save_store.StoreRefused) as e:
            store.list('alice')
        assert 'marker' in e.value.message and e.value.code == savestore.CODE_UNAVAILABLE

    def test_room_for_a_save(self, configure):
        configure().check_space()
        with pytest.raises(save_store.StoreRefused) as e:
            configure(min_free_mb=1 << 40).check_space()
        assert 'free space' in e.value.message


# ---------------------------------------------------------------------------------------------
# the commands
# ---------------------------------------------------------------------------------------------

class TestTheCommands:
    def test_saved_listed_restored_deleted(self, configure, store_dir, lab_of_the_list, mock_sre_args,
                                           monkeypatch, capsys):
        configure()
        rln = lab_of_the_list()
        as_user(mock_sre_args, monkeypatch)
        entry = save_to_store(mock_sre_args, capsys, rln, comment='before exercise 3')
        assert (entry['owner'], entry['lab'], entry['comment'], entry['project'], entry['project_owner']) == (
            'testuser', LAB, 'before exercise 3', rln, 'testuser')
        assert entry['size'] > 0 and entry['arch'] == platform.machine() and entry['exam'] is False
        assert sorted(p.suffix for p in (store_dir / 'testuser').iterdir()) == ['.json', '.sre']

        answer = listed(mock_sre_args, capsys)
        assert (answer['configured'], answer['available'], answer['reason']) == (True, True, '')
        (row,) = answer['saves']
        assert row['id'] == entry['id'] and row['restorable'] is True and row['why_not'] == ''
        assert answer['quota'] == {'max': 5, 'used': 1}

        new = restore_from_store(mock_sre_args, entry['id'])
        assert new != rln and params.get_username_from_running_lab_name(new) == 'testuser'
        assert params.get_lab_name_from_running_lab_name(new) == 'x@lab.py'

        mock_sre_args.saves_action, mock_sre_args.save_id, mock_sre_args.json = 'delete', entry['id'], False
        action_saves()
        assert listed(mock_sre_args, capsys)['saves'] == [] and not (store_dir / 'testuser').exists()

    def test_the_newest_first(self, configure, store_dir, lab_of_the_list, mock_sre_args, monkeypatch, capsys):
        configure()
        old = committed(store_dir, owner='testuser', saved_at='2026-11-01T10:00:00+00:00', lab=LAB)
        new = committed(store_dir, owner='testuser', saved_at='2026-11-30T10:00:00+00:00', lab=LAB)
        as_user(mock_sre_args, monkeypatch)
        assert [row['id'] for row in listed(mock_sre_args, capsys)['saves']] == [new['id'], old['id']]

    def test_the_limit_counts_the_saves_of_the_web_site_too(self, configure, store_dir, lab_of_the_list,
                                                             mock_sre_args, monkeypatch, capsys):
        configure(local_max_per_user=2)
        rln = lab_of_the_list()
        committed(store_dir, owner='testuser', lab=LAB)             # made on the web site
        as_user(mock_sre_args, monkeypatch)
        save_to_store(mock_sre_args, capsys, rln)
        mock_sre_args.store = True
        assert refused(action_save, capsys) == "sre: the limit of saved projects is reached (2 of 2): delete one first"
        assert len(list((store_dir / 'testuser').glob('*.sre'))) == 2
        # an instructor of the host has the limit of the instructors: none by default
        monkeypatch.setattr(save_store, 'is_instructor', lambda login: True)
        save_to_store(mock_sre_args, capsys, rln)
        assert listed(mock_sre_args, capsys)['quota'] == {'max': 0, 'used': 3}

    def test_a_user_sees_and_touches_their_own_saves_only(self, configure, store_dir, lab_of_the_list,
                                                         mock_sre_args, monkeypatch, capsys):
        configure()
        rln = lab_of_the_list()
        as_user(mock_sre_args, monkeypatch)
        entry = save_to_store(mock_sre_args, capsys, rln)
        as_user(mock_sre_args, monkeypatch, 'other')
        assert listed(mock_sre_args, capsys)['saves'] == []
        mock_sre_args.store, mock_sre_args.save_file = entry['id'], None
        assert refused(action_restore, capsys) == "sre: unknown saved project"
        mock_sre_args.store = None
        mock_sre_args.saves_action, mock_sre_args.save_id = 'delete', entry['id']
        assert refused(action_saves, capsys) == "sre: unknown saved project"
        mock_sre_args.owner = 'testuser'
        assert refused(action_saves, capsys) == "sre: --owner is only available to privileged users"
        assert len(_project_dirs()) == 1 and (store_dir / 'testuser').is_dir()

    def test_a_privileged_caller_names_the_owner_or_nobody(self, configure, store_dir, lab_of_the_list,
                                                         mock_sre_args, monkeypatch, capsys):
        configure(local_max_per_user=1)
        rln = lab_of_the_list()                                     # a project of testuser
        committed(store_dir, owner='bob', lab=LAB)
        first = save_to_store(mock_sre_args, capsys, rln)           # root: the save is the project owner's
        second = save_to_store(mock_sre_args, capsys, rln)          # ... and no limit
        assert first['owner'] == second['owner'] == 'testuser'
        mock_sre_args.owner = 'carol'
        assert save_to_store(mock_sre_args, capsys, rln)['owner'] == 'carol'
        mock_sre_args.owner = None
        assert sorted({row['owner'] for row in listed(mock_sre_args, capsys)['saves']}) == ['bob', 'carol', 'testuser']
        assert 'quota' not in listed(mock_sre_args, capsys)
        mock_sre_args.owner = 'carol'
        assert [row['owner'] for row in listed(mock_sre_args, capsys)['saves']] == ['carol']
        mock_sre_args.owner = None
        new = restore_from_store(mock_sre_args, first['id'])        # found by its id alone
        assert params.get_username_from_running_lab_name(new) == 'testuser'

    def test_the_options_that_go_together(self, configure, lab_of_the_list, mock_sre_args, capsys):
        configure()
        rln = lab_of_the_list()
        mock_sre_args.running_lab, mock_sre_args.store, mock_sre_args.output, mock_sre_args.full_images = (
            rln, True, '/tmp/x.sre', False)
        assert refused(action_save, capsys) == "sre: --store goes with neither -o/--output nor --full-images"
        mock_sre_args.store, mock_sre_args.output, mock_sre_args.comment = None, None, 'text'
        assert refused(action_save, capsys) == "sre: --comment and --owner go with --store"
        mock_sre_args.comment = None
        mock_sre_args.store, mock_sre_args.save_file = savestore.new_id(), 'file.sre'
        assert refused(action_restore, capsys) == "sre: --store names the saved project: no save file with it"
        mock_sre_args.store, mock_sre_args.save_file = None, None
        assert refused(action_restore, capsys).startswith("sre: which save file?")
        mock_sre_args.saves_action, mock_sre_args.save_id = 'delete', None
        assert refused(action_saves, capsys) == "sre: which saved project? (sre saves delete ID)"

    def test_a_host_without_store(self, tmp_path, lab_of_the_list, mock_sre_args, monkeypatch, capsys):
        save_store.load(str(tmp_path / 'nothing.toml'))
        rln = lab_of_the_list()
        as_user(mock_sre_args, monkeypatch)
        assert listed(mock_sre_args, capsys) == {'configured': False, 'available': False,
                                                 'reason': save_store.NOT_CONFIGURED, 'saves': []}
        mock_sre_args.json = False
        assert refused(action_saves, capsys) == f"sre: {save_store.NOT_CONFIGURED}"
        mock_sre_args.running_lab, mock_sre_args.store, mock_sre_args.output, mock_sre_args.full_images = (
            rln, True, None, False)
        assert refused(action_save, capsys) == f"sre: {save_store.NOT_CONFIGURED}"
        mock_sre_args.store, mock_sre_args.save_file = savestore.new_id(), None
        assert refused(action_restore, capsys) == f"sre: {save_store.NOT_CONFIGURED}"

    def test_a_store_that_does_not_answer_now(self, configure, store_dir, lab_of_the_list, mock_sre_args,
                                              monkeypatch, capsys):
        configure()
        rln = lab_of_the_list()
        (store_dir / savestore.MARKER).unlink()
        as_user(mock_sre_args, monkeypatch)
        answer = listed(mock_sre_args, capsys)
        assert (answer['configured'], answer['available'], answer['saves']) == (True, False, [])
        assert 'marker' in answer['reason']
        mock_sre_args.running_lab, mock_sre_args.store, mock_sre_args.output, mock_sre_args.full_images = (
            rln, True, None, False)
        assert 'marker' in refused(action_save, capsys)

    def test_a_project_started_from_a_path_is_not_kept(self, configure, save_restore_env, tmp_lab_dir,
                                                       mock_sre_args, capsys):
        configure()
        do_action_start(lab_cli_arg=str(_LAB_PATH), lab_cli_arg_is_path=True)
        (rln,) = _project_dirs()
        mock_sre_args.running_lab, mock_sre_args.store, mock_sre_args.output, mock_sre_args.full_images = (
            rln, True, None, False)
        assert refused(action_save, capsys) == (
            "sre: this project cannot go to the saved projects: its lab is not in the list of the labs")

    def test_what_cannot_be_restored_here_is_listed_with_its_reason(self, configure, store_dir, lab_of_the_list,
                                                                     mock_sre_args, monkeypatch, capsys):
        configure()
        lab_of_the_list()
        gone = committed(store_dir, owner='testuser', lab='x/gone.py', arch=platform.machine())
        other = committed(store_dir, owner='testuser', lab=LAB, arch='riscv128')
        exam = committed(store_dir, owner='testuser', lab=LAB, arch=platform.machine(), exam=True)
        as_user(mock_sre_args, monkeypatch)
        rows = {row['id']: (row['restorable'], row['why_not']) for row in listed(mock_sre_args, capsys)['saves']}
        assert rows == {gone['id']: (False, saves_cmd.NOT_LISTED),
                        other['id']: (False, "it was saved on another kind of machine (riscv128)"),
                        exam['id']: (False, saves_cmd.EXAM_SAVE)}
        for entry in (gone, other, exam):
            mock_sre_args.store, mock_sre_args.save_file = entry['id'], None
            assert refused(action_restore, capsys).startswith("sre: this saved project cannot be restored here: ")
        assert len(_project_dirs()) == 1

    def test_a_damaged_save_starts_nothing(self, configure, store_dir, lab_of_the_list, mock_sre_args,
                                           monkeypatch, capsys):
        configure()
        rln = lab_of_the_list()
        as_user(mock_sre_args, monkeypatch)
        entry = save_to_store(mock_sre_args, capsys, rln)
        path = store_dir / 'testuser' / (entry['id'] + savestore.SAVE_SUFFIX)
        data = bytearray(path.read_bytes())
        data[len(data) // 2] ^= 0xff
        path.write_bytes(bytes(data))
        mock_sre_args.store, mock_sre_args.save_file = entry['id'], None
        assert refused(action_restore, capsys) == "sre: the saved project is damaged"
        assert _project_dirs() == [rln]


class TestExams:
    def test_a_host_in_exam_mode(self, configure, lab_of_the_list, mock_sre_args, monkeypatch, capsys):
        """As for a save to a file and a restore from one: nothing of the saved projects either."""
        configure()
        rln = lab_of_the_list()
        Path(params.sre_pub_dir, params.exam_json_name).write_text('{}')
        as_user(mock_sre_args, monkeypatch)
        exam = "sre: you're not allowed to run this command in exam mode"
        mock_sre_args.running_lab, mock_sre_args.store, mock_sre_args.output, mock_sre_args.full_images = (
            rln, True, None, False)
        assert refused(action_save, capsys) == exam
        mock_sre_args.store, mock_sre_args.save_file = savestore.new_id(), None
        assert refused(action_restore, capsys) == exam
        for action in ('list', 'delete'):
            mock_sre_args.saves_action = action
            assert refused(action_saves, capsys) == exam

    def test_a_project_of_an_exam_of_the_web_site_is_not_saved_by_its_owner(self, configure, tmp_path, store_dir,
                                                                           lab_of_the_list, mock_sre_args,
                                                                           monkeypatch, capsys):
        rln = lab_of_the_list()
        state = tmp_path / 'state'
        state.mkdir()
        (state / f'{rln}.json').write_text(json.dumps({'owner': 'testuser', 'exam': {'id': 'e1'}}))
        configure(top={'state_dir': str(state)})
        as_user(mock_sre_args, monkeypatch)
        mock_sre_args.running_lab, mock_sre_args.output, mock_sre_args.full_images = rln, None, False
        for to_store in (None, True):                   # to a file as to the saved projects
            mock_sre_args.store = to_store
            assert refused(action_save, capsys) == "sre: an exam project cannot be saved"
        assert not (store_dir / 'testuser').exists()
        # a privileged caller saves it, marked; its owner does not restore it
        mock_sre_args.user = False
        entry = save_to_store(mock_sre_args, capsys, rln)
        assert entry['exam'] is True and entry['owner'] == 'testuser'
        as_user(mock_sre_args, monkeypatch)
        (row,) = listed(mock_sre_args, capsys)['saves']
        assert (row['restorable'], row['why_not']) == (False, saves_cmd.EXAM_SAVE)


class TestALabSavedInTheSavedProjectsOnly:
    """``allow_local_save_restore = False``: no file of the student, in either direction."""

    NO = 'allow_local_save_restore = False'

    @pytest.mark.parametrize('extra, allowed', [('', True), (NO, False)])
    def test_what_info_json_says(self, lab_of_the_list, extra, allowed):
        info = json.loads((Path(params.sre_projects_dir) / lab_of_the_list(extra) / 'info.json').read_text())
        assert info['allow_save_restore'] is True and info['allow_local_save_restore'] is allowed

    def test_an_info_json_of_before_the_parameter(self):
        from SRE.common import InfoLab
        fields = {f.name for f in dataclasses.fields(InfoLab)}
        assert 'allow_local_save_restore' in fields
        assert InfoLab.__dataclass_fields__['allow_local_save_restore'].default is True

    def test_no_file_for_a_student(self, configure, lab_of_the_list, mock_sre_args, monkeypatch, capsys, tmp_path):
        configure()
        rln = lab_of_the_list(self.NO)
        as_user(mock_sre_args, monkeypatch)
        mock_sre_args.running_lab, mock_sre_args.output, mock_sre_args.full_images = rln, None, False
        assert refused(action_save, capsys) == f"sre: {save_cmd.NO_LOCAL_SAVE}"
        # ... the saved projects take it, and give it back
        entry = save_to_store(mock_sre_args, capsys, rln)
        new = restore_from_store(mock_sre_args, entry['id'])
        assert params.get_lab_name_from_running_lab_name(new) == 'x@lab.py'
        # a file of that lab made by a privileged caller is not restored by a student
        mock_sre_args.user = False
        out = tmp_path / 'p.sre'
        do_action_save(rln, output=str(out))
        as_user(mock_sre_args, monkeypatch)
        with open(out, 'rb') as f:
            capsys.readouterr()
            with pytest.raises(SystemExit):
                do_action_restore(f, from_a_file_of_the_user=True)
        assert capsys.readouterr().err.strip() == f"sre: {save_cmd.NO_LOCAL_RESTORE}"
        assert len(_project_dirs()) == 2
        # ... and is by root
        mock_sre_args.user = False
        with open(out, 'rb') as f:
            do_action_restore(f)
        assert len(_project_dirs()) == 3

    def test_the_web_agent_is_not_a_file_of_the_student(self, configure, lab_of_the_list, mock_sre_args,
                                                        monkeypatch, capsysbinary):
        """The agent runs `sre --user save` and `sre --user restore -` for a browser user: the
        stream goes to the saved projects and comes from them."""
        rln = lab_of_the_list(self.NO)
        as_user(mock_sre_args, monkeypatch)
        monkeypatch.setattr(save_cmd, 'called_by_web_agent', lambda: True)
        monkeypatch.setattr(restore_cmd, 'called_by_web_agent', lambda: True)
        mock_sre_args.running_lab, mock_sre_args.output, mock_sre_args.full_images = rln, None, False
        action_save()
        data = capsysbinary.readouterr().out
        assert data.startswith(params.save_file_magic)
        monkeypatch.setattr(restore_cmd.sys, 'stdin', type('In', (), {'buffer': io.BytesIO(data)})())
        mock_sre_args.save_file = params.save_stdio_arg
        action_restore()
        assert len(_project_dirs()) == 2

    def test_a_lab_that_says_nothing_is_saved_to_a_file_as_before(self, lab_of_the_list, mock_sre_args,
                                                                  monkeypatch, capsysbinary):
        rln = lab_of_the_list()
        as_user(mock_sre_args, monkeypatch)
        mock_sre_args.running_lab, mock_sre_args.output, mock_sre_args.full_images = rln, None, False
        action_save()
        data = capsysbinary.readouterr().out
        assert data.startswith(params.save_file_magic)
        assert do_action_restore(io.BytesIO(data), from_a_file_of_the_user=True) != rln


class TestWhoCalls:
    def test_the_web_agent_names_itself_and_sudo_does_not_let_it_through(self, monkeypatch):
        monkeypatch.delenv('SUDO_COMMAND', raising=False)
        monkeypatch.delenv(params.sre_origin_env_variable, raising=False)
        monkeypatch.setenv('SUDO_USER', 'alice')            # what the agent and sudo both set
        assert not utils.called_by_web_agent()
        monkeypatch.setenv(params.sre_origin_env_variable, params.origin_web)
        assert utils.called_by_web_agent()
        # the student path: sudo ran sre, and what the environment says is the student's
        monkeypatch.setenv('SUDO_COMMAND', f'{params.sre_exe} --user save x')
        assert not utils.called_by_web_agent()
