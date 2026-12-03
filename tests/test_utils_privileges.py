"""
`src/SRE/utils_privileges.py`: when the commands keep root for a lab.  They do for a lab with
privileged machines on an engine that needs root for them (Kathara: it refuses such a machine to
anyone else).  With an engine that needs none (Podman: each of its commands becomes its account
by itself) every lab is handled like a plain one, and the code of a lab never runs as root.
"""
import socket
import sys
from types import SimpleNamespace

import pytest

from SRE import origin, params, utils, utils_privileges
from SRE.engine import Engine
from SRE.engine.kathara_engine import KatharaEngine
from SRE.engine.podman_engine import PodmanEngine


class _Lab:
    """What the helpers ask of the scheme of a project: whether its lab has privileged
    machines, and its engine (the one of the test, asked only when it is needed)."""
    engine_of_the_test = None

    def __init__(self, privileged):
        self._privileged = privileged

    def has_privileged_machines(self):
        return self._privileged

    @property
    def engine(self):
        return self.engine_of_the_test()


def lab(privileged):
    return _Lab(privileged)


@pytest.fixture
def as_root(monkeypatch):
    """The process is root: what the helpers do to its ids is recorded, not done."""
    done = []
    monkeypatch.setattr(utils_privileges.os, 'getuid', lambda: 0)
    monkeypatch.setattr(utils_privileges.os, 'seteuid', lambda uid: done.append(('seteuid', uid)))
    monkeypatch.setattr(utils_privileges.os, 'setegid', lambda gid: done.append(('setegid', gid)))
    monkeypatch.setattr(utils_privileges, '_drop_permanently', lambda: done.append('dropped for good'))
    return done


@pytest.fixture
def engine(monkeypatch):
    def choose(needs_root):
        monkeypatch.setattr(_Lab, 'engine_of_the_test', staticmethod(lambda: SimpleNamespace(needs_root=needs_root)))
    return choose


class TestTheEngines:
    def test_what_each_engine_says(self):
        assert KatharaEngine.needs_root is True and PodmanEngine.needs_root is False

    def test_it_is_part_of_the_contract(self):
        assert 'needs_root' in Engine.__abstractmethods__ and 'remove_files_of_machines' in Engine.__abstractmethods__


class TestRootNeeded:
    @pytest.mark.parametrize('privileged, needs_root, needed', [
        (True, True, True), (True, False, False), (False, True, False), (False, False, False)])
    def test_a_lab_with_privileged_machines_on_an_engine_that_needs_root(self, engine, privileged, needs_root, needed):
        engine(needs_root)
        assert utils_privileges.root_needed(lab(privileged)) is needed

    def test_the_engine_is_not_asked_for_a_plain_lab(self, monkeypatch):
        """A plain lab needs no engine to be told that: `sre check` runs without any."""
        monkeypatch.setattr(_Lab, 'engine_of_the_test', staticmethod(lambda: pytest.fail("the engine was asked")))
        assert utils_privileges.root_needed(lab(False)) is False


class TestTheHelpers:
    def test_root_is_raised_for_a_privileged_lab_of_an_engine_that_needs_it(self, as_root, engine):
        engine(True)
        utils_privileges.gain_privileges_if_needed(lab(True))
        utils_privileges.drop_privileges_permanently_if_not_needed(lab(True))
        assert as_root == [('seteuid', 0), ('setegid', 0)]

    def test_a_privileged_lab_of_an_engine_without_root_is_a_plain_lab(self, as_root, engine):
        engine(False)
        utils_privileges.gain_privileges_if_needed(lab(True))
        assert as_root == [], "root raised for an engine that needs none"
        utils_privileges.drop_privileges_permanently_if_not_needed(lab(True))
        assert as_root == ['dropped for good']

    @pytest.mark.parametrize('needs_root', [True, False])
    def test_a_plain_lab(self, as_root, engine, needs_root):
        engine(needs_root)
        utils_privileges.gain_privileges_if_needed(lab(False))
        utils_privileges.drop_privileges_permanently_if_not_needed(lab(False))
        assert as_root == ['dropped for good']

    def test_nothing_for_a_process_that_is_not_root(self, as_root, engine, monkeypatch):
        engine(False)
        monkeypatch.setattr(utils_privileges.os, 'getuid', lambda: 1100)
        utils_privileges.gain_privileges_if_needed(lab(True))
        utils_privileges.drop_privileges_permanently_if_not_needed(lab(True))
        assert as_root == []


@pytest.fixture
def ids(monkeypatch, real_permanent_drop):
    """The process is root: the calls that change its ids and its groups are recorded, not made
    (`refuse` names one that the kernel refuses).  The permanent drop is the real one here
    (the other tests have none: `conftest.py`)."""
    calls, refuse = [], set()

    def recorded(name):
        def call(value):
            if name in refuse:
                raise PermissionError(1, 'Operation not permitted')
            calls.append((name, value))
        return call
    monkeypatch.setattr(utils_privileges.os, 'getuid', lambda: 0)
    for name in ('seteuid', 'setgroups', 'setgid', 'setuid'):
        monkeypatch.setattr(utils_privileges.os, name, recorded(name))
    for name, value in THE_ACCOUNT.items():
        monkeypatch.setattr(utils_privileges.params, name, value)
    return SimpleNamespace(calls=calls, refuse=refuse)


#: The account of the tests: its own group is not the one that opens the Docker daemon.
THE_ACCOUNT = {'sre_uid': 1100, 'sre_gid': 1101, 'docker_gid': 988}

#: Becoming the sre account for good: the effective uid raised first (it may have been lowered,
#: and the calls after it need the rights of root), no supplementary group kept, then the group
#: and at last the uid (after which nothing more could be changed).  The group is the one that
#: opens the Docker daemon on a host that has an engine using it (the host of the tests)...
FOR_GOOD = [('seteuid', 0), ('setgroups', []), ('setgid', 988), ('setuid', 1100)]
#: ... and the own group of the account where root is given up before the code of a lab:
#: nothing that runs as the account may ask a Docker daemon there.
FOR_GOOD_WITHOUT_DOCKER = [('seteuid', 0), ('setgroups', []), ('setgid', 1101), ('setuid', 1100)]


class TestNoGroupOfRootIsKept:
    """`setgid()` and `setuid()` leave the supplementary groups as they are: a process that
    gives up root with them alone keeps the groups root had (group 0 under sudo) and reads or
    writes what those groups may.  Both places that become the sre account drop them."""

    def test_the_permanent_drop(self, ids):
        utils_privileges.drop_privileges_permanently()
        assert ids.calls == FOR_GOOD

    def test_the_permanent_drop_of_a_lab_that_needs_no_root(self, ids, engine):
        engine(False)
        utils_privileges.drop_privileges_permanently_if_not_needed(lab(True))
        assert ids.calls == FOR_GOOD

    def test_the_child_of_a_host_command(self, ids):
        utils_privileges.preexec_drop_to_sre()
        assert ids.calls == FOR_GOOD

    @pytest.mark.parametrize('refused, message', [
        ('setgroups', 'cannot drop the supplementary groups'),
        ('setgid', 'cannot drop gid to 988'),
        ('setuid', 'cannot drop uid to 1100')])
    def test_a_refused_step_ends_the_command(self, ids, refused, message):
        """Nothing goes on with part of root's rights: the command ends, and no later step is
        tried."""
        ids.refuse.add(refused)
        with pytest.raises(SystemExit) as e:
            utils_privileges.drop_privileges_permanently()
        assert message in str(e.value)
        assert ids.calls == FOR_GOOD[:[name for name, _ in FOR_GOOD].index(refused)]

    def test_a_refused_step_in_the_child_keeps_the_command_from_running(self, ids):
        """`subprocess` turns an exception of its preexec function into an error of the start:
        the host command is not run with the ids it had."""
        ids.refuse.add('setgroups')
        with pytest.raises(PermissionError):
            utils_privileges.preexec_drop_to_sre()
        assert ids.calls == [('seteuid', 0)]

    def test_nothing_for_a_process_that_is_not_root(self, ids, monkeypatch):
        monkeypatch.setattr(utils_privileges.os, 'getuid', lambda: 1100)
        utils_privileges.drop_privileges_permanently()
        utils_privileges.preexec_drop_to_sre()
        assert ids.calls == []


# ---------------------------------------------------------------------------
# Root only at entry: on a host none of whose engines needs root, a command gives root up for
# good before the code of a lab runs (the effective uid lowered is no boundary: the file of a
# lab and lib/ are the sre account's, and one call takes root back while the saved uid is 0).
# ---------------------------------------------------------------------------

@pytest.fixture
def host(monkeypatch):
    """The engines the host allows (its default first) and the parameter of the site."""
    def allows(*engines, only_at_entry=True):
        monkeypatch.setattr(params, 'container_engine', engines[0])
        monkeypatch.setattr(params, 'container_engines_allowed', engines)
        monkeypatch.setattr(params, 'root_only_at_entry', only_at_entry)
    return allows


class TestTheHostsConcerned:
    @pytest.mark.parametrize('engines, concerned', [
        (('podman',), True), (('kathara-kvm',), True), (('podman', 'kathara-kvm'), True),
        (('kathara-kvm', 'podman'), True),
        (('kathara',), False), (('podman', 'kathara'), False), (('kathara', 'podman'), False),
        (('kathara-kvm', 'kathara'), False), (('kathara', 'podman', 'kathara-kvm'), False)])
    def test_those_none_of_whose_engines_needs_root(self, host, engines, concerned):
        host(*engines)
        assert utils_privileges.root_only_at_entry() is concerned

    def test_the_site_may_turn_it_off(self, host):
        host('podman', only_at_entry=False)
        assert utils_privileges.root_only_at_entry() is False

    def test_the_engines_of_this_host_are_what_counts(self, monkeypatch):
        """One `params.py` for a whole site: the workstations it puts on Podman are concerned,
        the others are not."""
        here = socket.gethostname()
        monkeypatch.setattr(params, 'container_engine_by_host', {here: 'podman'})
        assert utils_privileges.root_only_at_entry() is True
        monkeypatch.setattr(params, 'container_engines_allowed_by_host', {here: ('podman', 'kathara')})
        assert utils_privileges.root_only_at_entry() is False
        monkeypatch.setattr(params, 'container_engine_by_host', {'another-host': 'podman'})
        monkeypatch.setattr(params, 'container_engines_allowed_by_host', {})
        assert utils_privileges.root_only_at_entry() is False

    @pytest.mark.parametrize('engine, allowed', [('lxc', None), ('podman', 'podman'), ('podman', ('kathara-kvm',))])
    def test_parameters_that_name_no_engine_concern_nobody(self, monkeypatch, engine, allowed):
        """(The command ends on the parameter, with its message: nothing is decided on it.)"""
        monkeypatch.setattr(params, 'container_engine', engine)
        monkeypatch.setattr(params, 'container_engines_allowed', allowed)
        assert utils_privileges.root_only_at_entry() is False

    def test_the_engines_that_need_root_are_those_that_say_so(self):
        """The question is answered from the parameters, before any engine is loaded (the
        software of an engine the host does not use need not be there): the names kept for it
        must be those of the classes that say `needs_root`."""
        from SRE import engine as engines
        from SRE.engine.kathara_kvm_engine import KatharaKvmEngine
        classes = {params.container_engine_kathara: KatharaEngine, params.container_engine_podman: PodmanEngine,
                   params.container_engine_kathara_kvm: KatharaKvmEngine}
        assert set(classes) == set(params.container_engines)
        need_root = {name for name, engine in classes.items() if engine.needs_root}
        assert engines.ENGINES_THAT_NEED_ROOT == set(params.container_engines_that_need_root) == need_root

    def test_a_command_that_is_not_root_has_no_lab_part_apart(self, host, monkeypatch):
        host('podman')
        monkeypatch.setattr(utils_privileges.os, 'getuid', lambda: 0)
        assert utils_privileges.lab_part_is_apart() is True
        monkeypatch.setattr(utils_privileges.os, 'getuid', lambda: 1100)
        assert utils_privileges.lab_part_is_apart() is False
        monkeypatch.setattr(utils_privileges.os, 'getuid', lambda: 0)
        host('podman', 'kathara')
        assert utils_privileges.lab_part_is_apart() is False


class TestTheGroupOfTheAccount:
    """Who asks a Docker daemon that runs as root is root.  The commands work with the group
    that opens it (`docker_gid`) where an engine of the host uses it, and nowhere else: on a
    host where root is given up before the code of a lab, with the own group of the account."""

    HOSTS = [(('kathara',), True, 988), (('podman', 'kathara'), True, 988), (('kathara', 'kathara-kvm'), True, 988),
             (('podman',), True, 1101), (('kathara-kvm',), True, 1101), (('podman', 'kathara-kvm'), True, 1101),
             # the parameter turned off gives everything of before back, that group included
             (('podman',), False, 988), (('kathara-kvm', 'podman'), False, 988)]

    @pytest.mark.parametrize('engines, only_at_entry, gid', HOSTS)
    def test_what_params_answers(self, host, monkeypatch, engines, only_at_entry, gid):
        for name, value in THE_ACCOUNT.items():
            monkeypatch.setattr(params, name, value)
        host(*engines, only_at_entry=only_at_entry)
        assert params.host_account_gid() == gid
        assert params.host_gives_root_up() is (gid == 1101) is utils_privileges.root_only_at_entry()

    @pytest.mark.parametrize('engines, only_at_entry, gid', HOSTS)
    def test_the_drops_for_good(self, ids, host, engines, only_at_entry, gid):
        host(*engines, only_at_entry=only_at_entry)
        for_good = [('seteuid', 0), ('setgroups', []), ('setgid', gid), ('setuid', 1100)]
        utils_privileges.drop_privileges_permanently()
        assert ids.calls == for_good
        del ids.calls[:]
        utils_privileges.preexec_drop_to_sre()
        assert ids.calls == for_good

    @pytest.mark.parametrize('engines, only_at_entry, gid', HOSTS)
    def test_the_effective_ids_lowered(self, as_root, host, monkeypatch, engines, only_at_entry, gid):
        for name, value in THE_ACCOUNT.items():
            monkeypatch.setattr(params, name, value)
        host(*engines, only_at_entry=only_at_entry)
        utils_privileges.drop_privileges_temporarily()
        assert as_root == [('setegid', gid), ('seteuid', 1100)]

    def test_the_engines_of_this_host_are_what_counts(self, monkeypatch):
        """One `params.py` for a whole site, which names the group of Docker once: a
        workstation it puts on Podman works without that group, the others with it."""
        for name, value in THE_ACCOUNT.items():
            monkeypatch.setattr(params, name, value)
        here = socket.gethostname()
        assert params.host_account_gid() == 988
        monkeypatch.setattr(params, 'container_engine_by_host', {here: 'podman'})
        assert params.host_account_gid() == 1101 and params.host_account_gid('another-host') == 988
        monkeypatch.setattr(params, 'container_engines_allowed_by_host', {here: ('podman', 'kathara')})
        assert params.host_account_gid() == 988

    @pytest.mark.parametrize('engine, allowed', [('lxc', None), ('podman', 'podman'), ('podman', ('kathara-kvm',))])
    def test_parameters_that_name_no_engine_change_nothing(self, monkeypatch, engine, allowed):
        for name, value in THE_ACCOUNT.items():
            monkeypatch.setattr(params, name, value)
        monkeypatch.setattr(params, 'container_engine', engine)
        monkeypatch.setattr(params, 'container_engines_allowed', allowed)
        assert params.host_account_gid() == 988

    def test_an_installation_without_docker_has_one_group(self, host, monkeypatch):
        """(The Debian package on a Podman host: `docker_gid` is then the group of the account.)"""
        for name, value in dict(THE_ACCOUNT, docker_gid=1101).items():
            monkeypatch.setattr(params, name, value)
        for engines in (('podman',), ('kathara',)):
            host(*engines)
            assert params.host_account_gid() == 1101


class TestBeforeTheCodeOfALab:
    def test_root_is_given_up_for_good(self, ids, host):
        host('podman')
        utils_privileges.before_lab_code()
        assert ids.calls == FOR_GOOD_WITHOUT_DOCKER

    @pytest.mark.parametrize('engines, only_at_entry', [
        (('kathara',), True), (('podman', 'kathara'), True), (('podman',), False), (('kathara-kvm',), False)])
    def test_nothing_on_the_other_hosts(self, ids, host, engines, only_at_entry):
        host(*engines, only_at_entry=only_at_entry)
        utils_privileges.before_lab_code()
        assert ids.calls == []

    def test_nothing_for_a_process_that_is_not_root(self, ids, host, monkeypatch):
        host('podman')
        monkeypatch.setattr(utils_privileges.os, 'getuid', lambda: 1100)
        utils_privileges.before_lab_code()
        assert ids.calls == []

    def test_a_refused_step_ends_the_command(self, ids, host):
        host('podman')
        ids.refuse.add('setuid')
        with pytest.raises(SystemExit) as e:
            utils_privileges.before_lab_code()
        assert 'cannot drop uid to 1100' in str(e.value)

    def test_afterwards_nothing_of_the_module_raises_root_again(self, host, engine, monkeypatch, real_permanent_drop):
        """The helpers the commands call around their engine and their files all look at the
        real uid: once it is the account's they do nothing, so the commands keep their shape."""
        host('podman')
        process = SimpleNamespace(uid=0, calls=[])

        def recorded(name):
            def call(value):
                process.calls.append((name, value))
                if name == 'setuid':
                    process.uid = value
            return call
        monkeypatch.setattr(utils_privileges.os, 'getuid', lambda: process.uid)
        for name in ('seteuid', 'setegid', 'setgroups', 'setgid', 'setuid'):
            monkeypatch.setattr(utils_privileges.os, name, recorded(name))
        for name, value in THE_ACCOUNT.items():
            monkeypatch.setattr(params, name, value)
        utils_privileges.before_lab_code()
        assert process.calls == FOR_GOOD_WITHOUT_DOCKER
        engine(True)
        utils_privileges.gain_privileges()
        utils_privileges.gain_privileges_if_needed(lab(True))
        utils_privileges.drop_privileges_temporarily()
        utils_privileges.drop_privileges_permanently()
        utils_privileges.drop_privileges_permanently_if_not_needed(lab(False))
        utils_privileges.preexec_drop_to_sre()
        utils_privileges.before_lab_code()
        assert process.calls == FOR_GOOD_WITHOUT_DOCKER


class TestTheImportOfALab:
    """`utils.set_lab_dir_and_import_module()` is where the commands import the file of a lab:
    root goes there, before the file is read and before `lib/`, which it imports from, can be."""

    @pytest.fixture
    def lab_file(self, tmp_path, monkeypatch):
        """A lab file and a module of `lib/` that each note, when imported, whether root had
        been given up; `before_lab_code` leaves a file and notes what it found."""
        lib = tmp_path / 'lib'
        lib.mkdir()
        given_up = tmp_path / 'root given up'
        noted = f"import os\nROOT_GIVEN_UP = os.path.exists({str(given_up)!r})\n"
        (lib / 'helper_of_this_test.py').write_text(noted)
        lab = tmp_path / 'labs' / 'lab.py'
        lab.parent.mkdir()
        lab.write_text(noted + "import helper_of_this_test\n")
        found = []

        def before_lab_code():
            found.append({'lib is importable': str(lib.resolve()) in sys.path,
                          'the helper is loaded': 'helper_of_this_test' in sys.modules})
            given_up.write_text('')
        monkeypatch.setattr(utils_privileges, 'before_lab_code', before_lab_code)
        monkeypatch.setattr(params, 'lib_dir', str(lib))
        monkeypatch.setattr(params, 'authorized_src_dir', [str(lab.parent)])
        monkeypatch.setattr(sys, 'path', list(sys.path))
        for name in ('srelab', 'helper_of_this_test'):      # as they were, after the test
            if name in sys.modules:
                monkeypatch.setitem(sys.modules, name, sys.modules[name])
            else:
                monkeypatch.setitem(sys.modules, name, None)
                monkeypatch.delitem(sys.modules, name)
        return SimpleNamespace(path=lab, found=found)

    def test_root_goes_before_the_file_and_before_lib(self, lab_file):
        module, _, _, _ = utils.set_lab_dir_and_import_module(start_projet=True, path=lab_file.path)
        assert lab_file.found == [{'lib is importable': False, 'the helper is loaded': False}]
        assert module.ROOT_GIVEN_UP is True and module.helper_of_this_test.ROOT_GIVEN_UP is True

    @pytest.mark.parametrize('refused', ['missing', 'outside', 'directory'])
    def test_a_file_that_is_refused_changes_nothing(self, lab_file, tmp_path, monkeypatch, refused):
        """(Root is not given up for a file that will not be imported: the command ends.)"""
        if refused == 'missing':
            lab_file.path.unlink()
        elif refused == 'outside':
            monkeypatch.setattr(params, 'authorized_src_dir', [str(tmp_path / 'elsewhere')])
        else:
            lab_file.path.unlink()
            lab_file.path.mkdir()
        with pytest.raises(SystemExit):
            utils.set_lab_dir_and_import_module(start_projet=True, path=lab_file.path)
        assert lab_file.found == []


class TestAProjectOfAnEngineGivenUp:
    """A host that ran Kathara and now allows engines without root only: a project still there
    has machines that are root's.  It can be closed (`stop`, `stop-all`, `wipe` import no lab);
    every command that would import its lab refuses it, without naming an engine."""

    RLN = '20260101000000@@@lab.py@@@em'

    @pytest.fixture
    def project(self, tmp_pub_dir, tmp_path, monkeypatch):
        def of(engine_name):
            private = tmp_pub_dir / 'projects' / self.RLN / params.private_dir_name
            private.mkdir(parents=True)
            lab = tmp_path / 'labs' / 'lab.py'
            lab.parent.mkdir()
            lab.write_text("raise RuntimeError('the lab was imported')\n")
            (private / 'srelab').symlink_to(lab)
            monkeypatch.setattr(params, 'authorized_src_dir', [str(lab.parent)])
            if engine_name is not None:
                origin.write_origin(params.origin_filename(self.RLN), params.origin_local, 'em', engine=engine_name)
        return of

    @pytest.mark.parametrize('recorded, engines, given_up', [
        ('kathara', ('podman',), True), ('kathara', ('kathara-kvm', 'podman'), True),
        ('podman', ('podman',), False), ('kathara-kvm', ('podman',), False), (None, ('podman',), False),
        ('kathara', ('kathara',), False), ('kathara', ('podman', 'kathara'), False)])
    def test_which_projects(self, project, host, recorded, engines, given_up):
        project(recorded)
        host(*engines)
        assert utils.project_of_an_engine_given_up(self.RLN) is given_up

    def test_not_with_the_parameter_off(self, project, host):
        project('kathara')
        host('podman', only_at_entry=False)
        assert utils.project_of_an_engine_given_up(self.RLN) is False

    def test_its_lab_is_not_imported_and_root_is_kept_for_what_can_still_be_done(self, project, host, monkeypatch,
                                                                                capsys):
        project('kathara')
        host('podman')
        dropped = []
        monkeypatch.setattr(utils_privileges, 'before_lab_code', lambda: dropped.append('root given up'))
        with pytest.raises(SystemExit) as ended:
            utils.set_lab_dir_and_import_module(running_lab_name=self.RLN)
        message = capsys.readouterr().err
        assert ended.value.code == 1 and utils.PROJECT_OF_ANOTHER_TIME in message
        assert dropped == []
        for engine_name in params.container_engines:
            assert engine_name not in message.lower().split()

    def test_a_project_of_an_engine_of_the_host_is_imported(self, project, host, monkeypatch):
        project('podman')
        host('podman')
        monkeypatch.setattr(utils_privileges, 'before_lab_code', lambda: None)
        with pytest.raises(RuntimeError, match='the lab was imported'):
            utils.set_lab_dir_and_import_module(running_lab_name=self.RLN)
