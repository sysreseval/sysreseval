"""The files of a project across `sre save` and `sre restore`: who they belong to afterwards,
with which modes, and what a save or a restore does when the student changes the tree while
root walks it.

Found with the Podman engine: after a restore a machine could not read a mode-600 file it had
itself written in shared/, nor write in a directory it had made there.  Everything came back
owned by the student, and the root of a Podman machine is an ordinary uid of the host.  A save
now records the owner of such a file as the machines see it, and the restore gives it to the
same user of the new machines.

Found while reading that code, with either engine: the restore made answers/ and shared/
open to everybody, then copied the saved files into them and changed their owners as root,
by path; and the save read the student's tree by path, as root.  A link planted at the right
moment sent the copy, the change of owner or the read somewhere else.

Since the Podman engine gives root up before the code of a lab runs, the directories of a
project may also be the work of a process that runs such code: the hand-over is given
descriptors of the project and of its public directory, and sets every owner and every mode
through a descriptor (`SRE/project_files.py`, whose own tests are tests/test_project_files.py).
"""
import io
import os
import pwd
import stat
import tarfile
from pathlib import Path

import pytest

from SRE import params, project_files, save_archive as sa
from SRE.command import restore as restore_cmd
from SRE.command import save as save_cmd
from SRE.command.start import ProjectSetup
from SRE.engine.base import MachineIds
from SRE.lib_sre import prepare_volume_directory

RLN = '20260101000000@@@sre@lab.py@@@alice'
# the machines of the restored project: their root is uid 20131073 of the host, their gids start elsewhere
NEW_MACHINES = MachineIds([(0, 20131073, 65536)], [(0, 30131073, 65536)])
# with Docker: the ids of the host
MACHINES_OF_DOCKER = MachineIds([(0, 0, 2 ** 32)], [(0, 0, 2 ** 32)])


def _mode(path) -> int:
    return stat.S_IMODE(os.lstat(path).st_mode)


# ---------------------------------------------------------------------------
# the save: what is recorded, and how the tree is read
# ---------------------------------------------------------------------------

@pytest.fixture
def tree(tmp_path):
    """shared/ of a project: a file and a directory of a machine, a file of the student."""
    public = tmp_path / 'public'
    (public / 'shared' / 'made_by_router').mkdir(parents=True)
    (public / 'shared' / 'made_by_router' / 'capture.pcap').write_bytes(b'\xd4\xc3\xb2\xa1')
    (public / 'shared' / 'key.pem').write_text('secret of the machine')
    (public / 'shared' / 'notes.txt').write_text('of the student')
    os.chmod(public / 'shared' / 'made_by_router', 0o700)
    os.chmod(public / 'shared' / 'key.pem', 0o600)
    os.chmod(public / 'shared' / 'notes.txt', 0o664)
    return public


def _payload(public, machine_owner=None, mnt=None, links_protected=None):
    """The payload of a save of a project whose user public directory is *public*."""
    work = public.parent / 'work'
    work.mkdir(exist_ok=True)
    (work / 'data.json').write_text('{}')
    (work / 'kathara.tar').write_bytes(b'x')
    buf = io.BytesIO()
    sa.write_payload(buf, str(work / 'data.json'), str(work / 'kathara.tar'), None, None, str(public),
                     str(mnt) if mnt else None, machine_owner=machine_owner, links_protected=links_protected)
    return buf.getvalue()


def _members(payload: bytes) -> dict:
    with tarfile.open(fileobj=io.BytesIO(payload)) as tar:
        return {m.name: m for m in tar.getmembers()}


class TestWhatASaveRecords:
    def test_the_engine_is_asked_with_the_owner_on_the_host(self, tree, tmp_path):
        """Once per file or directory of shared/ and of the volumes, never for the rest of the
        payload (answers, data.json: nothing of theirs is a machine's)."""
        mnt = tmp_path / 'mnt'
        (mnt / 'vol').mkdir(parents=True)
        (mnt / 'vol' / 'db').write_text('d')
        asked = []
        _payload(tree, lambda uid, gid: asked.append((uid, gid)), mnt=mnt)
        # shared, its directory and three files; vol and its file (the two top directories are not asked)
        assert asked == [(os.getuid(), os.lstat(tree / 'shared').st_gid)] * 5 + [(os.getuid(), os.lstat(mnt / 'vol').st_gid)] * 2

    def test_records_and_modes_come_back_from_the_save_file(self, tree, tmp_path):
        members = _members(_payload(tree, lambda uid, gid: (7, 8)))
        for name in ('user_public/shared', 'user_public/shared/key.pem', 'user_public/shared/made_by_router',
                     'user_public/shared/made_by_router/capture.pcap', 'user_public/shared/notes.txt'):
            assert members[name].pax_headers[params.save_machine_uid_record] == '7', name
            assert members[name].pax_headers[params.save_machine_gid_record] == '8', name
        assert params.save_machine_uid_record not in members[params.data_json_name].pax_headers
        saved = sa.extract_payload(io.BytesIO(_payload(tree, lambda uid, gid: (7, 8))), str(tmp_path / 'out'))
        assert saved['user_public/shared/key.pem'] == sa.SavedEntry(0o600, (7, 8))
        assert saved['user_public/shared/made_by_router'] == sa.SavedEntry(0o700, (7, 8))
        assert saved['user_public/shared/notes.txt'].mode == 0o664
        assert 'data.json' not in saved and 'kathara.tar' not in saved

    def test_a_file_that_is_not_a_machines_has_no_record(self, tree, tmp_path):
        payload = _payload(tree, lambda uid, gid: None)
        assert all(params.save_machine_uid_record not in m.pax_headers for m in _members(payload).values())
        saved = sa.extract_payload(io.BytesIO(payload), str(tmp_path / 'out'))
        assert saved['user_public/shared/key.pem'] == sa.SavedEntry(0o600, None)

    def test_a_save_file_made_before_the_records_existed(self, tree, tmp_path):
        saved = sa.extract_payload(io.BytesIO(_payload(tree)), str(tmp_path / 'out'))
        assert {entry.machine_ids for entry in saved.values()} == {None}
        assert saved['user_public/shared/made_by_router'].mode == 0o700      # the modes were always there

    @pytest.mark.parametrize('records', [
        {'SRE.machine_uid': '0'},                                   # one of the two only
        {'SRE.machine_uid': '-1', 'SRE.machine_gid': '0'},
        {'SRE.machine_uid': '0x10', 'SRE.machine_gid': '0'},
        {'SRE.machine_uid': '١٢', 'SRE.machine_gid': '0'},          # digits, not ASCII ones
        {'SRE.machine_uid': '0', 'SRE.machine_gid': str(2 ** 32)},
        {'SRE.machine_uid': '', 'SRE.machine_gid': '0'},
    ])
    def test_records_that_are_not_ids_are_not_believed(self, tmp_path, records):
        """A save file is the student's to write: such a file is restored as the student's."""
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode='w', format=tarfile.PAX_FORMAT) as tar:
            for name, content in (('data.json', b'{}'), ('kathara.tar', b'x')):
                info = tarfile.TarInfo(name)
                info.size = len(content)
                tar.addfile(info, io.BytesIO(content))
            info = tarfile.TarInfo('user_public/shared/f')
            info.size, info.mode, info.pax_headers = 1, 0o4755, records
            tar.addfile(info, io.BytesIO(b'x'))
        saved = sa.extract_payload(io.BytesIO(buf.getvalue()), str(tmp_path / 'out'))
        # and never a setuid bit, whatever the file says
        assert saved == {'user_public/shared/f': sa.SavedEntry(0o755, None)}

    def test_the_machine_owner_of_a_save(self, monkeypatch):
        """The engine translates; the files of the student and of the sre account are theirs on
        the host with any engine, also where the machines have the ids of the host (Docker)."""
        # a student of the test's own: the account that runs the tests may be root, whose files
        # are precisely the ones that stay the machines' (the end of this test)
        student = pwd.struct_passwd(('student', 'x', 4242, 4242, '', '/home/student', '/bin/sh'))
        real_getpwnam = pwd.getpwnam
        monkeypatch.setattr(pwd, 'getpwnam',
                            lambda name: student if name == student.pw_name else real_getpwnam(name))
        monkeypatch.setattr(params, 'sre_uid', 1100)
        every_id = MachineIds([(0, 0, 2 ** 32)], [(0, 0, 2 ** 32)])
        of_docker = save_cmd._machine_owner(every_id, student.pw_name)
        assert of_docker(0, 0) == (0, 0) and of_docker(33, 33) == (33, 33)
        assert of_docker(student.pw_uid, student.pw_gid) is None and of_docker(1100, 988) is None
        of_podman = save_cmd._machine_owner(MachineIds([(0, 20000001, 65536)], [(0, 20000001, 65536)]), 'no-such-user')
        assert of_podman(20000001, 20000001) == (0, 0) and of_podman(20000034, 20000001) == (33, 0)
        assert of_podman(student.pw_uid, student.pw_gid) is None and of_podman(0, 0) is None
        # a project of root (an instructor's): with Docker a file of root in shared/ is still the
        # machines' (seen live: such a save, restored with Podman, gave them to nobody the machines know)
        assert save_cmd._machine_owner(every_id, 'root')(0, 0) == (0, 0)
        assert save_cmd._machine_owner(every_id, 'root')(1100, 988) is None


class TestASaveNeverFollowsALink:
    """The save reads shared/ as root, and shared/ is the student's."""

    def test_links_are_stored_as_links(self, tree, tmp_path):
        outside = tmp_path / 'outside'
        outside.mkdir()
        (outside / 'secret.txt').write_text('ROOT ONLY')
        os.symlink(outside / 'secret.txt', tree / 'shared' / 'to_a_file')
        os.symlink(outside, tree / 'shared' / 'to_a_directory')
        payload = _payload(tree)
        members = _members(payload)
        assert members['user_public/shared/to_a_file'].issym() and members['user_public/shared/to_a_directory'].issym()
        assert 'user_public/shared/to_a_directory/secret.txt' not in members
        assert b'ROOT ONLY' not in payload

    def test_a_file_swapped_for_a_link_after_it_was_listed_is_not_read(self, tree, tmp_path, monkeypatch, capsys):
        """The race: the entry is a regular file when its status is read, a link to a file of
        root when it is opened.  The status is forged here, the link is real."""
        outside = tmp_path / 'outside'
        outside.mkdir()
        (outside / 'shadow').write_text('ROOT ONLY')
        os.symlink(outside / 'shadow', tree / 'shared' / 'victim')
        looks_regular = os.lstat(tree / 'shared' / 'notes.txt')
        real_stat = os.stat

        def forged(path, *args, **kwargs):
            if path == 'victim' and kwargs.get('dir_fd') is not None:
                return looks_regular
            return real_stat(path, *args, **kwargs)
        monkeypatch.setattr(os, 'stat', forged)
        payload = _payload(tree)
        monkeypatch.undo()
        assert b'ROOT ONLY' not in payload
        assert 'user_public/shared/victim' not in _members(payload)
        assert "skipping" in capsys.readouterr().err
        assert 'user_public/shared/notes.txt' in _members(payload)      # the rest is saved

    @pytest.mark.parametrize('swapped_for', ['a directory', 'a fifo'])
    def test_a_file_swapped_for_what_is_no_file_is_left_out(self, tree, monkeypatch, swapped_for):
        """The same race with a directory or a fifo: neither read nor waited for, and no
        descriptor of it is left open in the command (it reads one tree per volume, as root)."""
        victim = tree / 'shared' / 'victim'
        victim.mkdir() if swapped_for == 'a directory' else os.mkfifo(victim)
        looks_regular = os.lstat(tree / 'shared' / 'notes.txt')
        real_stat = os.stat

        def forged(path, *args, **kwargs):
            if path == 'victim' and kwargs.get('dir_fd') is not None:
                return looks_regular
            return real_stat(path, *args, **kwargs)
        monkeypatch.setattr(os, 'stat', forged)
        before = set(os.listdir('/dev/fd'))
        payload = _payload(tree)
        left_open = set(os.listdir('/dev/fd')) - before
        monkeypatch.undo()
        assert left_open == set()
        assert 'user_public/shared/victim' not in _members(payload)
        assert 'user_public/shared/notes.txt' in _members(payload)

    def test_a_tree_given_by_its_descriptor(self, tree, tmp_path):
        """What a command that reads a project as root gives: nothing is opened by a path."""
        (tmp_path / 'data.json').write_text('{}')
        (tmp_path / 'kathara.tar').write_bytes(b'x')
        fd = os.open(tree, os.O_RDONLY | os.O_DIRECTORY)
        os.rename(tree, tmp_path / 'moved')     # the name now leads nowhere: the descriptor is what is read
        try:
            buf = io.BytesIO()
            with open(tmp_path / 'data.json', 'rb') as data, open(tmp_path / 'kathara.tar', 'rb') as machines:
                sa.write_payload(buf, data, machines, None, None, fd, None)
        finally:
            os.close(fd)
        members = _members(buf.getvalue())
        assert 'user_public/shared/key.pem' in members and 'user_public/shared/made_by_router/capture.pcap' in members

    def test_a_file_with_another_name_is_not_read_where_hard_links_are_not_protected(self, tree, tmp_path, capsys):
        """A user may then give a file of the host a name in shared/: a regular file, that is
        only root's to read, and that a save made as root would put in the student's save file."""
        outside = tmp_path / 'outside'
        outside.mkdir()
        (outside / 'shadow').write_text('ROOT ONLY')
        os.link(outside / 'shadow', tree / 'shared' / 'mine')
        payload = _payload(tree, links_protected=False)
        assert b'ROOT ONLY' not in payload
        members = _members(payload)
        assert 'user_public/shared/mine' not in members and 'user_public/shared/notes.txt' in members
        assert "skipping" in capsys.readouterr().err
        # where the system refuses such a name to a user, a file with two names is one of the tree
        assert b'ROOT ONLY' in _payload(tree, links_protected=True)

    def test_hard_links_keep_their_record(self, tree, tmp_path):
        os.link(tree / 'shared' / 'key.pem', tree / 'shared' / 'key-again.pem')
        payload = _payload(tree, lambda uid, gid: (0, 0), links_protected=True)
        members = _members(payload)
        kinds = sorted((members[f'user_public/shared/{n}'].islnk(), n) for n in ('key.pem', 'key-again.pem'))
        assert [k for k, _ in kinds] == [False, True]
        saved = sa.extract_payload(io.BytesIO(payload), str(tmp_path / 'out'))
        assert saved['user_public/shared/key.pem'] == saved['user_public/shared/key-again.pem'] == sa.SavedEntry(0o600, (0, 0))

    def test_devices_fifos_and_sockets_are_left_out(self, tree, tmp_path):
        os.mkfifo(tree / 'shared' / 'pipe')
        members = _members(_payload(tree))
        assert 'user_public/shared/pipe' not in members and 'user_public/shared/notes.txt' in members


# ---------------------------------------------------------------------------
# the restore: owners, modes, and the walk
# ---------------------------------------------------------------------------

# the student of these tests: nobody of the host, so that every file given to the student changes owner
STUDENT = pwd.struct_passwd(('alice', 'x', 4242, 4243, '', '/home/alice', '/bin/sh'))


@pytest.fixture
def restored(tmp_pub_dir, tmp_path, monkeypatch):
    """The directories of a project a restore has just filled, still closed, as the sre account
    left them, with what the save file said (`saved`); the process believes it is root, and its
    changes of owner are recorded instead of made: `changed` those made through a descriptor of
    the entry, `by_name` those made by the name of an entry that has none (a link)."""
    real_getpwnam = pwd.getpwnam
    monkeypatch.setattr(pwd, 'getpwnam', lambda name: STUDENT if name == STUDENT.pw_name else real_getpwnam(name))
    monkeypatch.setattr(params.SRE, 'username', STUDENT.pw_name)
    monkeypatch.setattr(restore_cmd, 'gain_privileges', lambda: None)
    monkeypatch.setattr(restore_cmd, 'drop_privileges_temporarily', lambda: None)
    project = Path(params.public_lab_dir(RLN))
    answers = Path(params.answers_dir(RLN))
    answers.mkdir(parents=True)
    os.chmod(answers, 0o700)
    (answers / 'answers.json').write_text('{}')
    public = tmp_pub_dir / 'home' / 'lab'
    shared = public / 'shared'
    (shared / 'made_by_router').mkdir(parents=True)
    (shared / 'made_by_router' / 'capture.pcap').write_bytes(b'x')
    (shared / 'key.pem').write_text('k')
    (shared / 'notes.txt').write_text('n')
    (shared / 'of_a_daemon.log').write_text('l')
    (shared / 'too_far.txt').write_text('t')
    os.chmod(shared, 0o700)
    mnt = Path(params.private_mount_dir(RLN))
    (mnt / 'vol').mkdir(parents=True)
    (mnt / 'vol' / 'database').write_text('d')
    (mnt / 'vol' / 'kept_by_sre').write_text('s')
    outside = tmp_path / 'outside'          # a directory of the host: nothing of it may change
    outside.mkdir()
    (outside / 'passwd').write_text('root')
    os.chmod(outside / 'passwd', 0o644)
    os.chmod(outside, 0o755)
    saved = {
        'user_public/shared/made_by_router': sa.SavedEntry(0o700, (0, 0)),
        'user_public/shared/made_by_router/capture.pcap': sa.SavedEntry(0o640, (0, 0)),
        'user_public/shared/key.pem': sa.SavedEntry(0o600, (0, 0)),
        'user_public/shared/notes.txt': sa.SavedEntry(0o664, None),             # the student's
        'user_public/shared/of_a_daemon.log': sa.SavedEntry(0o644, (33, 4)),
        'user_public/shared/too_far.txt': sa.SavedEntry(0o644, (70000, 0)),      # no such user in a machine
        'mnt/vol/database': sa.SavedEntry(0o600, (999, 999)),
    }

    class Restored:
        student = (STUDENT.pw_uid, STUDENT.pw_gid)

        def __init__(self):
            self.saved, self.changed, self.by_name = saved, {}, {}
            self.project, self.answers, self.public, self.shared, self.mnt = project, answers, public, shared, mnt
            self.outside = outside

        def path_of(self, inode: int) -> Path:
            """The entry of the project, or of the directory of the host, that has *inode*."""
            for top in (project, public, outside):
                for directory, directories, files in os.walk(top):
                    for name in directories + files:
                        if os.lstat(os.path.join(directory, name)).st_ino == inode:
                            return Path(directory) / name
            raise AssertionError("an owner set on what these tests did not make")

        def owner(self, name: str):
            """Who *name* belongs to after the hand-over: the owner it was given, its own
            when none was (an entry that has its owner already is left)."""
            if name in self.changed:
                return self.changed[name]
            for top in (project, public):
                for directory, directories, files in os.walk(top):
                    if name in directories + files:
                        st = os.lstat(os.path.join(directory, name))
                        return st.st_uid, st.st_gid
            raise KeyError(name)

        def hand_over(self, machine_ids, **kwargs):
            before = len(os.listdir('/dev/fd'))
            project_fd = os.open(project, os.O_RDONLY | os.O_DIRECTORY)
            public_fd = os.open(public, os.O_RDONLY | os.O_DIRECTORY)
            try:
                restore_cmd._hand_over_restored_files(project_fd, public_fd, self.saved, machine_ids, **kwargs)
            finally:
                os.close(project_fd)
                os.close(public_fd)
            assert len(os.listdir('/dev/fd')) == before, "a descriptor of the project was left open"

        def untouched_outside(self) -> bool:
            names = {path.name for path in outside.rglob('*')} | {outside.name}
            return (_mode(outside / 'passwd') == 0o644 and _mode(outside) == 0o755
                    and not names & (set(self.changed) | set(self.by_name)))

    r = Restored()

    def fchown(fd, uid, gid):
        r.changed[r.path_of(os.fstat(fd).st_ino).name] = (uid, gid)

    def chown(name, uid, gid, *, dir_fd=None, follow_symlinks=True):
        assert dir_fd is not None and follow_symlinks is False, "an owner set by a path, or through a link"
        r.by_name[os.fspath(name)] = (uid, gid)

    monkeypatch.setattr(os, 'getuid', lambda: 0)
    monkeypatch.setattr(os, 'fchown', fchown)
    monkeypatch.setattr(os, 'chown', chown)
    return r


class TestTheFilesOfAMachineGoBackToTheMachines:
    def test_with_an_engine_whose_machines_have_ids_of_their_own(self, restored):
        r = restored
        r.hand_over(NEW_MACHINES)
        root_of_the_machines = (20131073, 30131073)
        assert r.owner('key.pem') == r.owner('made_by_router') == r.owner('capture.pcap') == root_of_the_machines
        assert r.owner('of_a_daemon.log') == (20131073 + 33, 30131073 + 4)
        assert r.owner('database') == (20131073 + 999, 30131073 + 999)
        # the student's, and what no machine can own: the student's
        assert r.owner('notes.txt') == r.owner('too_far.txt') == r.owner('answers.json') == r.owner('shared') == r.student
        # a volume keeps what the save says nothing of
        assert 'kept_by_sre' not in r.changed and 'vol' not in r.changed
        # every owner through a descriptor of the entry, none by a name
        assert r.by_name == {}
        # the modes of the save file, which the extraction had dropped
        assert _mode(r.shared / 'key.pem') == 0o600 and _mode(r.shared / 'made_by_router') == 0o700
        assert _mode(r.shared / 'made_by_router' / 'capture.pcap') == 0o640 and _mode(r.shared / 'notes.txt') == 0o664
        assert _mode(r.mnt / 'vol' / 'database') == 0o600

    def test_with_an_engine_whose_machines_have_the_ids_of_the_host(self, restored):
        """Docker: a file of the root of a machine is root's again, a file of www-data belongs to
        uid 33 again (everything went to the student, and www-data could no longer read its own
        640 file), and the modes of the save file come back."""
        r = restored
        r.hand_over(MACHINES_OF_DOCKER)
        assert r.owner('key.pem') == r.owner('made_by_router') == r.owner('capture.pcap') == (0, 0)
        assert r.owner('of_a_daemon.log') == (33, 4) and r.owner('database') == (999, 999)
        assert r.owner('too_far.txt') == (70000, 0)     # any id of the host may be a user of a Docker machine
        assert r.owner('notes.txt') == r.owner('answers.json') == r.owner('shared') == r.student
        assert 'kept_by_sre' not in r.changed and 'vol' not in r.changed
        assert _mode(r.shared / 'key.pem') == 0o600 and _mode(r.shared / 'made_by_router') == 0o700
        assert _mode(r.shared / 'notes.txt') == 0o664 and _mode(r.mnt / 'vol' / 'database') == 0o600

    def test_with_an_engine_that_cannot_tell(self, restored):
        """No ids: everything of shared/ to the student, the modes and the volumes as the
        extraction left them (what a restore did before the save files said who owned what)."""
        r = restored
        before = {p: _mode(p) for p in (r.shared / 'key.pem', r.shared / 'made_by_router', r.mnt / 'vol' / 'database')}
        r.hand_over(None)
        assert r.changed == {name: r.student for name in (
            'answers.json', 'shared', 'made_by_router', 'capture.pcap', 'key.pem', 'notes.txt', 'of_a_daemon.log',
            'too_far.txt')}
        assert {p: _mode(p) for p in before} == before

    @pytest.mark.parametrize('machine_ids', [NEW_MACHINES, MACHINES_OF_DOCKER, None])
    def test_the_project_is_opened_last(self, restored, machine_ids, monkeypatch):
        """answers/ and shared/ are closed while owners and modes are set, open afterwards."""
        r = restored
        during = []
        real = project_files.set_owners_and_modes

        def watched(top, choose, *args):
            during.append((_mode(r.answers), _mode(r.shared)))
            return real(top, choose, *args)
        monkeypatch.setattr(project_files, 'set_owners_and_modes', watched)
        r.hand_over(machine_ids)
        assert during == [(0o700, 0o700)] * 3
        assert _mode(r.answers) == 0o777 and _mode(r.answers / 'answers.json') == 0o666
        assert _mode(r.shared) == 0o777 and _mode(r.mnt / 'vol') == 0o777
        assert _mode(r.public) == 0o755

    def test_without_root_no_owner_is_changed(self, restored, monkeypatch):
        r = restored
        monkeypatch.setattr(os, 'getuid', lambda: 1000)
        r.hand_over(NEW_MACHINES)
        assert r.changed == {} and r.by_name == {}
        assert _mode(r.shared / 'key.pem') == 0o600 and _mode(r.shared) == 0o777

    def test_a_project_without_volume_or_public_directory(self, restored):
        r = restored
        (r.mnt / 'vol' / 'database').unlink()
        (r.mnt / 'vol' / 'kept_by_sre').unlink()
        (r.mnt / 'vol').rmdir()
        r.mnt.rmdir()
        project_fd = os.open(r.project, os.O_RDONLY | os.O_DIRECTORY)
        try:
            restore_cmd._hand_over_restored_files(project_fd, None, r.saved, NEW_MACHINES)
        finally:
            os.close(project_fd)
        assert r.changed == {'answers.json': r.student} and _mode(r.answers) == 0o777
        assert _mode(r.shared) == 0o700        # not the directory it was given: left as it is


class TestTheHandOverNeverLeavesTheProject:
    """The tree is the student's once a part of it is open, and on a host where root is given
    up before the code of a lab it was filled by a process that runs such code: whatever is
    put there, root changes nothing outside the two directories it was given."""

    @pytest.mark.parametrize('links_protected', [True, False])
    def test_links_in_the_tree(self, restored, links_protected, capsys):
        """A link has no descriptor: its own owner is set by its name, not followed, and only
        where the system keeps a user from giving a name there to a file of the host."""
        r = restored
        os.symlink(r.outside / 'passwd', r.shared / 'link_to_file')
        os.symlink(r.outside, r.shared / 'link_to_dir')
        r.hand_over(NEW_MACHINES, links_protected=links_protected)
        assert r.untouched_outside()
        assert r.owner('notes.txt') == r.student and r.owner('key.pem') == (20131073, 30131073)   # the rest is done
        messages = capsys.readouterr().err
        if links_protected:
            assert r.by_name == {'link_to_file': r.student, 'link_to_dir': r.student}
        else:
            assert r.by_name == {}
            for name in ('link_to_file', 'link_to_dir'):
                assert f"cannot set the owner or the mode of 'user_public/shared/{name}'" in messages

    def test_a_directory_swapped_for_a_link(self, restored):
        """shared/ itself: the link is an entry like another, nothing is entered through it
        and nothing it names is opened to everybody."""
        r = restored
        os.rename(r.shared, r.public / 'moved')
        os.symlink(r.outside, r.shared)
        r.hand_over(NEW_MACHINES, links_protected=True)
        assert r.untouched_outside()
        assert r.by_name == {'shared': r.student}

    def test_a_volume_swapped_for_a_link(self, restored):
        r = restored
        os.rename(r.mnt / 'vol', r.mnt / 'moved')
        os.symlink(r.outside, r.mnt / 'vol')
        r.hand_over(NEW_MACHINES, links_protected=True)
        assert r.untouched_outside()

    def test_a_file_of_the_host_given_a_name_in_the_tree(self, restored, capsys):
        """A hard link to a file outside: it is not given to anybody, and keeps its mode."""
        r = restored
        os.link(r.outside / 'passwd', r.shared / 'mine')
        r.saved['user_public/shared/mine'] = sa.SavedEntry(0o666, (0, 0))
        r.hand_over(NEW_MACHINES, links_protected=True)
        assert r.untouched_outside() and 'mine' not in r.changed
        assert "cannot set the owner or the mode of 'user_public/shared/mine'" in capsys.readouterr().err
        assert r.owner('key.pem') == (20131073, 30131073)

    def test_no_set_user_id_file_changes_owner_with_its_bit(self, restored):
        r = restored
        os.chmod(r.shared / 'notes.txt', 0o4755)
        del r.saved['user_public/shared/notes.txt']     # the save file says nothing of its mode
        (r.answers / 'tool').write_text('#!/bin/sh')
        os.chmod(r.answers / 'tool', 0o4755)
        r.hand_over(NEW_MACHINES)
        assert r.owner('notes.txt') == r.owner('tool') == r.student
        assert _mode(r.shared / 'notes.txt') == 0o755 and _mode(r.answers / 'tool') == 0o666

    def test_a_private_directory_swapped_for_a_link(self, restored):
        """`.private` named a directory of the host: its `mnt` is not looked for there."""
        r = restored
        private = r.project / params.private_dir_name
        os.rename(private, r.project / 'moved')
        (r.outside / params.private_mount_dir_name / 'vol').mkdir(parents=True)
        os.symlink(r.outside, private)
        r.hand_over(NEW_MACHINES, links_protected=True)
        assert r.untouched_outside() and _mode(r.outside / params.private_mount_dir_name / 'vol') != 0o777

    def test_an_answers_directory_that_is_a_link_stops_the_hand_over(self, restored):
        r = restored
        os.rename(r.answers, r.project / 'moved')
        os.symlink(r.outside, r.answers)
        with pytest.raises(OSError):
            r.hand_over(NEW_MACHINES, links_protected=True)
        assert r.untouched_outside() and r.changed == {} and r.by_name == {}
        assert _mode(r.shared) == 0o700        # and nothing was opened


# ---------------------------------------------------------------------------
# a save file is the student's to write: what it may not put in the new project
# ---------------------------------------------------------------------------

def _crafted(members: dict) -> bytes:
    """A payload with the members *members*: ``{name: bytes}`` a file, ``{name: ('sym', target)}``
    a symbolic link, ``{name: ('hard', name of another member)}`` a hard link; the directories
    they lie in are added."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w', format=tarfile.PAX_FORMAT) as tar:
        members = {'data.json': b'{}', 'kathara.tar': b'x', **members}
        for directory in sorted({str(p) for name in members for p in Path(name).parents if str(p) != '.'}):
            info = tarfile.TarInfo(directory)
            info.type, info.mode = tarfile.DIRTYPE, 0o755
            tar.addfile(info)
        for name, content in members.items():
            info = tarfile.TarInfo(name)
            if isinstance(content, bytes):
                info.size = len(content)
                tar.addfile(info, io.BytesIO(content))
            else:
                info.type = tarfile.SYMTYPE if content[0] == 'sym' else tarfile.LNKTYPE
                info.linkname = content[1]
                tar.addfile(info)
    return buf.getvalue()


class TestASaveFileCannotPlantALink:
    """The start of a restored project opens the directories of its volumes to the machines and
    mounts them, by their names under the public directory of the project and under
    `.private/mnt`; the commands of the lab that run on the host work in `.private/files`.  A
    link there, brought by the save file, was followed: `mnt/data -> ..` made the private
    directory of the project mode 0777 and the volume of the machine."""

    def test_links_are_skipped_where_sre_works_and_kept_where_the_machines_do(self, tmp_path, capsys):
        out = tmp_path / 'out'
        out.mkdir()
        sa.extract_payload(io.BytesIO(_crafted({
            'mnt/data': ('sym', '..'),                              # the private directory of the project
            'user_public/vol': ('sym', '../other'),                 # the public directory of another project
            'user_public/again': ('hard', 'data.json'),
            'files/key': ('sym', '../data.json'),
            'answers/answers.json': ('sym', '../data.json'),
            'files/real': b'kept',
            'user_public/README': b'a file the lab put there',
            'user_public/shared/link': ('sym', 'anywhere'),         # in shared/: the machines' own business
            'mnt/vol2/deep': ('sym', '..'),
        })), str(out))
        kept = sorted(str(p.relative_to(out)) for p in out.rglob('*') if not p.is_dir() or p.is_symlink())
        assert kept == ['data.json', 'files/real', 'kathara.tar', 'mnt/vol2/deep', 'user_public/README',
                        'user_public/shared/link']
        messages = capsys.readouterr().err
        for name in ('mnt/data', 'user_public/vol', 'user_public/again', 'files/key', 'answers/answers.json'):
            assert f"skipping '{name}'" in messages, name

    def test_the_volume_of_a_restored_project_is_a_directory_of_its_own(self, tmp_pub_dir, tmp_path):
        """The whole way: the save file, the copy, the volumes prepared as the start does."""
        extracted = tmp_path / 'extracted'
        extracted.mkdir()
        sa.extract_payload(io.BytesIO(_crafted({'mnt/data': ('sym', '..'), 'user_public/vol': ('sym', '../other')})),
                           str(extracted))
        private = Path(params.private_lab_dir(RLN))
        private.mkdir(parents=True)
        os.chmod(private, 0o700)
        Path(params.answers_dir(RLN)).mkdir()
        other = tmp_pub_dir / 'home' / 'other'
        other.mkdir(parents=True)
        os.chmod(other, 0o700)
        setup = ProjectSetup(running_lab_name=RLN)
        setup.user_public_dir = str(tmp_pub_dir / 'home' / 'lab')
        os.makedirs(setup.user_public_dir)
        restore_cmd._copy_saved_project_files(str(extracted), setup)
        data = prepare_volume_directory(params.private_mount_dir(RLN), 'data')
        vol = prepare_volume_directory(setup.user_public_dir, 'vol')
        for directory in (data, vol):
            assert not os.path.islink(directory) and _mode(directory) == 0o777
        assert os.path.realpath(data) == os.path.join(os.path.realpath(params.private_mount_dir(RLN)), 'data')
        assert _mode(private) == 0o700 and _mode(other) == 0o700


class TestVolumeDirectories:
    def test_made_and_opened_to_the_machines(self, tmp_path):
        base = tmp_path / 'project' / 'mnt'
        path = prepare_volume_directory(str(base), 'data')
        assert path == str(base / 'data') and _mode(base / 'data') == 0o777
        # again, and one that exists closed: opened
        (base / 'closed').mkdir(mode=0o700)
        assert prepare_volume_directory(str(base), 'data') == path
        prepare_volume_directory(str(base), 'closed')
        assert _mode(base / 'closed') == 0o777
        # a name with several parts: only the directory of the volume is opened
        prepare_volume_directory(str(base), 'a/b')
        assert _mode(base / 'a' / 'b') == 0o777 and _mode(base / 'a') != 0o777

    def test_one_that_is_open_already_is_left_as_it_is(self, tmp_path, monkeypatch):
        """After a restore the directory of a public volume belongs to the student, open to
        everybody: the sre account, which prepares the volumes, may not set its mode (EPERM),
        and has no need to."""
        base = tmp_path / 'public'
        path = prepare_volume_directory(str(base), 'data')

        def not_the_owner(fd, mode):
            raise PermissionError(1, 'Operation not permitted')
        monkeypatch.setattr(os, 'fchmod', not_the_owner)
        assert prepare_volume_directory(str(base), 'data') == path
        (base / 'closed').mkdir(mode=0o700)
        with pytest.raises(PermissionError):        # one that is not open still has to be
            prepare_volume_directory(str(base), 'closed')

    def test_a_link_in_the_place_of_the_volume_is_refused(self, tmp_path):
        target = tmp_path / 'private'
        target.mkdir(mode=0o700)
        base = tmp_path / 'mnt'
        base.mkdir()
        os.symlink(target, base / 'data')
        with pytest.raises(OSError):
            prepare_volume_directory(str(base), 'data')
        assert _mode(target) == 0o700

    def test_a_link_on_the_way_is_refused(self, tmp_path):
        elsewhere = tmp_path / 'elsewhere'
        elsewhere.mkdir(mode=0o700)
        base = tmp_path / 'public'
        base.mkdir()
        os.symlink(elsewhere, base / 'a')
        with pytest.raises(OSError):
            prepare_volume_directory(str(base), 'a/b')
        assert list(elsewhere.iterdir()) == [] and _mode(elsewhere) == 0o700

    def test_a_file_in_the_place_of_the_volume_is_refused(self, tmp_path):
        (tmp_path / 'data').write_text('x')
        with pytest.raises(OSError):
            prepare_volume_directory(str(tmp_path), 'data')
        assert _mode(tmp_path / 'data') != 0o777

    @pytest.mark.parametrize('name', ['', '.', '..', '../x', 'a/../../x', '/etc'])
    def test_names_that_are_not_under_the_base(self, tmp_path, name):
        with pytest.raises(OSError):
            prepare_volume_directory(str(tmp_path / 'base'), name)
        assert not (tmp_path / 'x').exists()
