"""What a privileged command does to the files of the directories of the account
(``SRE/project_files.py``): every name there may be a link, or become one between two calls.

Nothing here needs root: the functions work with the rights of the process.  A change of owner
that only root could make is recorded (``os.fchown`` / ``os.chown`` patched) instead of made.
"""
import errno
import os
import resource
import stat

import pytest

from SRE import params, project_files

OTHER = (54321, 54322)      # an owner that is not the one running the tests


@pytest.fixture
def account(tmp_path, monkeypatch):
    """The two directories of the account, in a temp directory; ``outside`` is not one."""
    pub, home, outside = tmp_path / 'pub', tmp_path / 'home', tmp_path / 'outside'
    for directory in (pub / 'projects', home, outside):
        directory.mkdir(parents=True)
    monkeypatch.setattr(params, 'sre_pub_dir', str(pub))
    monkeypatch.setattr(params, 'sre_projects_dir', str(pub / 'projects'))
    monkeypatch.setattr(params, 'sre_user_public_dir', str(home))
    return tmp_path


@pytest.fixture
def owners(monkeypatch):
    """The changes of owner asked for, recorded and not made: ``[(what, uid, gid)]``, *what*
    being the inode of a descriptor, or the name of an entry changed by its name."""
    asked = []

    def fchown(fd, uid, gid):
        asked.append((os.fstat(fd).st_ino, uid, gid))

    def chown(path, uid, gid, *, dir_fd=None, follow_symlinks=True):
        assert dir_fd is not None and follow_symlinks is False, "an owner set by a path, or through a link"
        asked.append((os.fspath(path), uid, gid))

    monkeypatch.setattr(os, 'fchown', fchown)
    monkeypatch.setattr(os, 'chown', chown)
    return asked


def tree_of(top) -> set:
    """Every entry under *top*, relative, links not followed."""
    found = set()
    for directory, directories, files in os.walk(top):
        for name in directories + files:
            found.add(os.path.relpath(os.path.join(directory, name), top))
    return found


class TestReachingADirectory:
    def test_a_directory_of_the_account_is_opened(self, account):
        (account / 'pub' / 'projects' / 'p' / '.private').mkdir(parents=True)
        fd = project_files.open_directory(str(account / 'pub' / 'projects' / 'p' / '.private'))
        try:
            assert os.path.samestat(os.fstat(fd), os.stat(account / 'pub' / 'projects' / 'p' / '.private'))
        finally:
            os.close(fd)

    def test_a_path_outside_the_account_is_refused(self, account):
        with pytest.raises(project_files.NotOfTheAccount):
            project_files.open_directory(str(account / 'outside'))
        with pytest.raises(project_files.NotOfTheAccount):
            project_files.open_directory(str(account / 'pub' / '..' / 'outside'))
        with pytest.raises(project_files.NotOfTheAccount):
            project_files.open_directory(str(account / 'pub-other'))

    @pytest.mark.parametrize('swapped', ['projects', 'projects/p', 'projects/p/.private'])
    def test_a_component_swapped_for_a_link_is_not_followed(self, account, swapped):
        """``projects`` itself, the directory of a project, its private directory: whichever
        the account makes a link, root does not go where it leads."""
        (account / 'outside' / 'p' / '.private').mkdir(parents=True)
        (account / 'pub' / 'projects' / 'p' / '.private').mkdir(parents=True)
        target = account / 'outside' / os.path.relpath(swapped, 'projects') if swapped != 'projects' \
            else account / 'outside'
        moved = account / 'pub' / swapped
        moved.rename(account / 'pub' / 'moved-away')
        moved.symlink_to(target)
        with pytest.raises(OSError) as refused:
            project_files.open_directory(str(account / 'pub' / 'projects' / 'p' / '.private'))
        assert not isinstance(refused.value, project_files.NotOfTheAccount)

    def test_the_outermost_directory_of_the_account_is_the_base(self, account, monkeypatch):
        """The fhs layout has the public directory inside the other one."""
        inner = account / 'pub' / 'home'
        inner.mkdir()
        monkeypatch.setattr(params, 'sre_user_public_dir', str(inner))
        assert project_files.base_of(str(inner / 'lab')) == str(account / 'pub')

    def test_a_file_is_read_whole_or_not_at_all(self, account):
        private = account / 'pub' / 'projects' / 'p'
        private.mkdir()
        (private / 'small').write_bytes(b'{"a": 1}')
        (private / 'large').write_bytes(b'x' * 101)
        assert project_files.read_file(str(private / 'small'), 100) == b'{"a": 1}'
        with pytest.raises(OSError) as too_large:
            project_files.read_file(str(private / 'large'), 100)
        assert too_large.value.errno == errno.EFBIG

    def test_what_is_put_in_the_place_of_a_file_is_not_read(self, account):
        private = account / 'pub' / 'projects' / 'p'
        private.mkdir()
        (account / 'outside' / 'secret').write_text('secret')
        (private / 'link').symlink_to(account / 'outside' / 'secret')
        os.mkfifo(private / 'fifo')
        (private / 'directory').mkdir()
        for name in ('link', 'fifo', 'directory', 'missing'):
            with pytest.raises(OSError):
                project_files.read_file(str(private / name), 100)     # (a fifo is not waited for)


class TestTheWalk:
    @pytest.fixture
    def top(self, account):
        top = account / 'pub' / 'projects' / 'p'
        (top / 'a' / 'deep').mkdir(parents=True)
        (top / 'b').mkdir()
        (top / 'a' / 'file').write_text('1')
        (top / 'a' / 'deep' / 'file').write_text('2')
        (top / 'z').write_text('3')
        (account / 'outside' / 'inside').write_text('not ours')
        (top / 'b' / 'link').symlink_to(account / 'outside')
        return top

    def walked(self, top, **options):
        fd = os.open(top, os.O_RDONLY)
        try:
            return [(relative, [name for name, _ in directories], [name for name, _ in others])
                    for relative, directories, others, _ in project_files.walk(fd, **options)]
        finally:
            os.close(fd)

    def test_a_directory_comes_before_what_it_holds(self, top):
        assert self.walked(top) == [('', ['a', 'b'], ['z']), ('a', ['deep'], ['file']), ('a/deep', [], ['file']),
                                    ('b', [], ['link'])]

    def test_or_after(self, top):
        assert [relative for relative, _, _ in self.walked(top, topdown=False)] == ['a/deep', 'a', 'b', '']

    def test_a_link_to_a_directory_is_an_entry_and_is_not_entered(self, top):
        assert ('b', [], ['link']) in self.walked(top)
        assert not any(relative.startswith('b/link') for relative, _, _ in self.walked(top))

    def test_a_directory_swapped_for_a_link_during_the_walk_is_not_entered(self, top, account):
        """The account replaces a directory by a link between its listing and its opening."""
        fd, errors, seen = os.open(top, os.O_RDONLY), [], []
        try:
            for relative, directories, others, _ in project_files.walk(fd, on_error=errors.append):
                seen.append(relative)
                if relative == '':
                    (top / 'a').rename(top / 'moved')
                    (top / 'a').symlink_to(account / 'outside')
        finally:
            os.close(fd)
        assert seen == ['', 'b']
        assert [error.filename for error in errors] == ['a']

    def test_a_mount_point_is_not_entered(self, top, other_filesystem):
        other_filesystem.append(str(top / 'a'))
        errors = []
        walked = self.walked(top, on_error=errors.append)
        assert [relative for relative, _, _ in walked] == ['', 'b']
        assert [(error.filename, error.errno) for error in errors] == [('a', errno.EXDEV)]

    def test_no_descriptor_is_left(self, top):
        before = set(os.listdir('/dev/fd'))
        fd = os.open(top, os.O_RDONLY)
        try:
            for relative, _, _, _ in project_files.walk(fd):
                if relative == 'a':
                    break       # given up in the middle
        finally:
            os.close(fd)
        assert set(os.listdir('/dev/fd')) == before


class TestADescriptorHeldWhileTheDirectoryIsFilled:
    """A restore whose lab part runs apart: the command makes the public directory of the new
    project and keeps its descriptor, another process fills it, the command hands the files
    over.  On btrfs a listing through that descriptor showed nothing made since it was opened
    or last rewound (live: the files a machine owned in ``shared/`` were left to the account)."""

    def test_what_was_made_since_is_listed(self, tmp_path):
        fd = os.open(tmp_path, os.O_RDONLY)
        try:
            assert project_files.names_in(fd) == []
            try:
                os.lseek(fd, 0, os.SEEK_END)    # where a reader that does not rewind leaves it
            except OSError:
                pass                            # a filesystem that has no such position
            (tmp_path / 'made-since').mkdir()
            assert project_files.names_in(fd) == ['made-since']
        finally:
            os.close(fd)

    def test_the_descriptor_is_rewound_before_the_reading(self, tmp_path, monkeypatch):
        """What the filesystems of the tests do not all show: the order of the two calls."""
        calls = []
        lseek, listdir = os.lseek, os.listdir
        fd = os.open(tmp_path, os.O_RDONLY)
        try:
            monkeypatch.setattr(project_files.os, 'lseek', lambda *a: calls.append(('lseek',) + a) or lseek(*a))
            monkeypatch.setattr(project_files.os, 'listdir', lambda *a: calls.append(('listdir',) + a) or listdir(*a))
            project_files.names_in(fd)
            monkeypatch.undo()
        finally:
            os.close(fd)
        assert calls == [('lseek', fd, 0, os.SEEK_SET), ('listdir', fd)]

    def test_the_walk_and_the_removal_see_it(self, account):
        top = account / 'pub' / 'projects' / 'p'
        top.mkdir()
        fd = os.open(top, os.O_RDONLY)
        try:
            assert list(project_files.walk(fd)) == [('', [], [], fd)]
            try:
                os.lseek(fd, 0, os.SEEK_END)
            except OSError:
                pass
            (top / 'shared').mkdir()
            (top / 'shared' / 'key').write_text('secret')
            assert [relative for relative, _, _, _ in project_files.walk(fd, topdown=False)] == ['shared', '']
            try:
                os.lseek(fd, 0, os.SEEK_END)
            except OSError:
                pass
            errors = []
            project_files.remove_content(fd, str(top), errors)
            assert (errors, list(top.iterdir())) == ([], [])
        finally:
            os.close(fd)


class TestOwnersAndModes:
    @pytest.fixture
    def top(self, account):
        top = account / 'pub' / 'home' / 'lab'
        (top / 'shared' / 'sub').mkdir(parents=True)
        (top / 'shared' / 'file').write_text('f')
        (top / 'shared' / 'sub' / 'file').write_text('g')
        return top

    def give(self, directory, name, owner=None, mode=None, links_protected=None, listed=None):
        fd = os.open(directory, os.O_RDONLY)
        try:
            listed = listed or os.stat(name, dir_fd=fd, follow_symlinks=False)
            project_files.give(name, fd, listed, owner, mode, links_protected)
        finally:
            os.close(fd)

    def test_a_file_and_a_directory_are_changed_through_a_descriptor(self, top, owners):
        self.give(top / 'shared', 'file', OTHER, 0o640)
        self.give(top / 'shared', 'sub', OTHER, 0o750)
        assert owners == [((top / 'shared' / 'file').stat().st_ino, *OTHER),
                          ((top / 'shared' / 'sub').stat().st_ino, *OTHER)]
        assert stat.S_IMODE((top / 'shared' / 'file').stat().st_mode) == 0o640
        assert stat.S_IMODE((top / 'shared' / 'sub').stat().st_mode) == 0o750

    def test_no_special_bit_is_given(self, top, owners):
        self.give(top / 'shared', 'file', None, 0o4755)
        assert stat.S_IMODE((top / 'shared' / 'file').stat().st_mode) == 0o755

    def test_a_set_user_id_file_loses_the_bit_before_it_changes_owner(self, top, monkeypatch):
        """A set-user-id program the account wrote must never be another user's, not for an
        instant: the bit goes first."""
        target = top / 'shared' / 'file'
        target.chmod(0o4755)
        modes_at_the_change = []
        monkeypatch.setattr(os, 'fchown', lambda fd, uid, gid: modes_at_the_change.append(
            stat.S_IMODE(os.fstat(fd).st_mode)))
        self.give(top / 'shared', 'file', OTHER)
        assert modes_at_the_change == [0o755]

    def test_an_entry_that_has_its_owner_already_is_left(self, top, owners):
        st = (top / 'shared' / 'file').stat()
        self.give(top / 'shared', 'file', (st.st_uid, st.st_gid))
        assert owners == []

    def test_a_file_that_has_another_name_is_not_given_away(self, top, account, owners):
        """The other name may be that of a file of the host: a hard link made in the tree to a
        file its maker cannot write, which a change of owner would hand over."""
        (account / 'outside' / 'of-the-host').write_text('root only')
        os.link(account / 'outside' / 'of-the-host', top / 'shared' / 'planted')
        with pytest.raises(OSError) as refused:
            self.give(top / 'shared', 'planted', OTHER)
        assert refused.value.errno == errno.EMLINK
        assert owners == []

    def test_an_entry_replaced_since_it_was_listed_is_left(self, top, owners):
        listed = os.stat(top / 'shared' / 'file')
        (top / 'shared' / 'file').unlink()
        (top / 'shared' / 'file').write_text('another one')
        if os.stat(top / 'shared' / 'file').st_ino == listed.st_ino:
            pytest.skip("the filesystem gave the new file the inode of the old one")
        with pytest.raises(OSError) as refused:
            self.give(top / 'shared', 'file', OTHER, 0o600, listed=listed)
        assert refused.value.errno == errno.ESTALE
        assert owners == []

    def test_a_file_replaced_by_a_link_is_not_followed(self, top, account, owners):
        listed = os.stat(top / 'shared' / 'file')
        (account / 'outside' / 'of-the-host').write_text('root only')
        (top / 'shared' / 'file').unlink()
        (top / 'shared' / 'file').symlink_to(account / 'outside' / 'of-the-host')
        with pytest.raises(OSError):
            self.give(top / 'shared', 'file', OTHER, 0o666, listed=listed)
        assert owners == []
        assert stat.S_IMODE((account / 'outside' / 'of-the-host').stat().st_mode) != 0o666

    @pytest.mark.parametrize('kind', ['link', 'fifo'])
    def test_what_has_no_descriptor_is_given_by_its_name_where_hard_links_are_protected(self, top, owners, kind):
        if kind == 'link':
            (top / 'shared' / 'entry').symlink_to('file')
        else:
            os.mkfifo(top / 'shared' / 'entry')
        self.give(top / 'shared', 'entry', OTHER, 0o600, links_protected=True)
        assert owners == [('entry', *OTHER)]

    def test_and_left_where_they_are_not(self, top, owners):
        """Without the protection, the name of a fifo may by then be a hard link to a file of
        the host: nothing is given by a name."""
        os.mkfifo(top / 'shared' / 'entry')
        with pytest.raises(OSError) as refused:
            self.give(top / 'shared', 'entry', OTHER, links_protected=False)
        assert refused.value.errno == errno.EPERM
        assert owners == []

    def test_whether_hard_links_are_protected_is_what_the_system_says(self, tmp_path, monkeypatch):
        said = tmp_path / 'protected_hardlinks'
        monkeypatch.setattr(project_files, '_PROTECTED_HARDLINKS', str(said))
        assert project_files.hard_links_protected() is False     # no such file: not Linux
        said.write_text('1\n')
        assert project_files.hard_links_protected() is True
        said.write_text('0\n')
        assert project_files.hard_links_protected() is False

    def test_a_tree_is_handed_over_from_the_bottom(self, top, owners):
        """The content of a directory before the directory: what is not yet the other user's
        cannot be changed by that user while the rest is handed over."""
        chosen = []

        def choose(relative, st):
            chosen.append(relative)
            return OTHER, (0o600 if stat.S_ISREG(st.st_mode) else None)

        fd = os.open(top, os.O_RDONLY)
        try:
            project_files.set_owners_and_modes(fd, choose, links_protected=True)
        finally:
            os.close(fd)
        assert chosen == ['shared/sub/file', 'shared/sub', 'shared/file', 'shared']
        assert len(owners) == 4
        assert stat.S_IMODE((top / 'shared' / 'sub' / 'file').stat().st_mode) == 0o600

    def test_what_cannot_be_done_is_told_and_the_rest_is_done(self, top, account, owners):
        (account / 'outside' / 'of-the-host').write_text('root only')
        os.link(account / 'outside' / 'of-the-host', top / 'shared' / 'planted')
        errors = []
        fd = os.open(top, os.O_RDONLY)
        try:
            project_files.set_owners_and_modes(fd, lambda relative, st: (OTHER, None), errors.append,
                                               links_protected=True)
        finally:
            os.close(fd)
        assert [(error.filename, error.errno) for error in errors] == [('shared/planted', errno.EMLINK)]
        assert len(owners) == 4

    def test_the_directories_of_the_first_level_are_opened(self, top):
        (top / 'data').mkdir(mode=0o700)
        (top / 'plain').write_text('x')
        (top / 'plain').chmod(0o600)
        fd = os.open(top, os.O_RDONLY)
        try:
            project_files.set_mode_of_directories(fd, 0o777)
            project_files.set_directory(fd, mode=0o755)
        finally:
            os.close(fd)
        assert stat.S_IMODE((top / 'data').stat().st_mode) == 0o777
        assert stat.S_IMODE((top / 'shared').stat().st_mode) == 0o777
        assert stat.S_IMODE((top / 'shared' / 'sub').stat().st_mode) != 0o777
        assert stat.S_IMODE((top / 'plain').stat().st_mode) == 0o600
        assert stat.S_IMODE(top.stat().st_mode) == 0o755


class TestSubordinateIds:
    def test_the_ranges_of_the_accounts(self, tmp_path):
        subuid = tmp_path / 'subuid'
        subuid.write_text("sre:20000000:2097152\nsomebody:100000:65536\nsre-kvm:300000:65536\n"
                          "sre:junk:1\nsre:5:0\n\nsre:0:65536\nbroken line\n")
        assert project_files.subordinate_ranges(str(subuid), ('sre', 'sre-kvm', None)) == [
            (20000000, 2097152), (300000, 65536)]
        assert project_files.subordinate_ranges(str(tmp_path / 'missing'), ('sre',)) == []

    def test_ids_are_inside_a_range_or_not(self):
        ranges = [(20000000, 2097152), (300000, 65536)]
        assert project_files.within_ranges(ranges, 20065536, 65536)
        assert project_files.within_ranges(ranges, 300000, 65536)
        assert not project_files.within_ranges(ranges, 0, 1)                    # root of the host
        assert not project_files.within_ranges(ranges, 1000, 1)                 # a user of the host
        assert not project_files.within_ranges(ranges, 22097151, 2)             # one id too many
        assert not project_files.within_ranges(ranges, 300000, 0)
        assert not project_files.within_ranges([], 300000, 1)


class TestRemoving:
    @pytest.fixture
    def project(self, account):
        project = account / 'pub' / 'projects' / 'p'
        (project / 'shared' / 'sub').mkdir(parents=True)
        (project / 'shared' / 'file').write_text('f')
        (project / 'shared' / 'sub' / 'file').write_text('g')
        (project / 'info.json').write_text('{}')
        (account / 'outside' / 'kept').write_text('kept')
        (account / 'outside' / 'directory').mkdir()
        (account / 'outside' / 'directory' / 'kept').write_text('kept')
        return project

    def test_a_tree_goes_with_all_it_holds(self, project):
        errors = []
        project_files.remove_tree(str(project), errors)
        assert errors == [] and not project.exists()

    def test_a_missing_one_is_nothing(self, account):
        errors = []
        project_files.remove_tree(str(account / 'pub' / 'projects' / 'missing'), errors)
        project_files.remove_tree(str(account / 'pub' / 'none' / 'missing'), errors)
        project_files.remove_entries(str(account / 'pub' / 'none'), errors)
        assert errors == []

    def test_a_link_goes_and_not_what_it_names(self, project, account):
        (project / 'shared' / 'to-a-file').symlink_to(account / 'outside' / 'kept')
        (project / 'shared' / 'to-a-directory').symlink_to(account / 'outside' / 'directory')
        errors = []
        project_files.remove_tree(str(project), errors)
        assert errors == [] and not project.exists()
        assert tree_of(account / 'outside') == {'kept', 'directory', 'directory/kept'}

    def test_a_project_directory_that_is_a_link_goes_itself(self, project, account):
        """The account put a link in the place of the directory of a project: the link is
        removed, the directory of the host it names is not emptied."""
        project.rename(account / 'pub' / 'moved-away')
        project.symlink_to(account / 'outside')
        errors = []
        project_files.remove_tree(str(project), errors)
        assert errors == [] and not os.path.lexists(project)
        assert tree_of(account / 'outside') == {'kept', 'directory', 'directory/kept'}

    def test_nothing_is_removed_through_a_link_on_the_way(self, project, account):
        """``projects`` itself replaced by a link to a directory of the host that has an entry
        with the name of the project."""
        (account / 'outside' / 'p').mkdir()
        (account / 'outside' / 'p' / 'kept').write_text('kept')
        (account / 'pub' / 'projects').rename(account / 'pub' / 'moved-away')
        (account / 'pub' / 'projects').symlink_to(account / 'outside')
        errors = []
        project_files.remove_tree(str(project), errors)
        assert len(errors) == 1 and errors[0].startswith(f"{project}: ")
        assert (account / 'outside' / 'p' / 'kept').exists()

    def test_a_path_outside_the_account_is_not_removed(self, project, account):
        errors = []
        project_files.remove_tree(str(account / 'outside' / 'directory'), errors)
        assert len(errors) == 1
        assert (account / 'outside' / 'directory' / 'kept').exists()

    def test_the_removal_goes_on_after_a_failure(self, project, unremovable):
        unremovable.add('file')
        errors = []
        project_files.remove_tree(str(project), errors)
        assert sorted(error.partition(': ')[0] for error in errors) == sorted(
            [str(project / 'shared' / 'file'), str(project / 'shared' / 'sub' / 'file'),
             str(project / 'shared' / 'sub'), str(project / 'shared'), str(project)])
        assert tree_of(project) == {'shared', 'shared/file', 'shared/sub', 'shared/sub/file'}

    @pytest.mark.skipif(os.geteuid() == 0, reason="root reads every directory")
    def test_a_directory_that_cannot_be_read(self, project):
        (project / 'empty').mkdir(mode=0o000)
        (project / 'shared' / 'sub').chmod(0o000)
        errors = []
        try:
            project_files.remove_tree(str(project), errors)
            assert not (project / 'empty').exists()
            assert [error.partition(': ')[0] for error in errors][0] == str(project / 'shared' / 'sub')
        finally:
            (project / 'shared' / 'sub').chmod(0o700)

    def test_a_mount_point_in_a_project_is_left_with_what_it_holds(self, project, other_filesystem):
        other_filesystem.append(str(project / 'shared' / 'sub'))
        errors = []
        project_files.remove_tree(str(project), errors)
        assert (project / 'shared' / 'sub' / 'file').exists()
        assert errors[0] == f"{project / 'shared' / 'sub'}: on another filesystem, left alone"
        assert not (project / 'shared' / 'file').exists() and not (project / 'info.json').exists()

    def test_the_entries_of_a_directory(self, project, account, other_filesystem):
        """`sre wipe`: everything in ``projects/``, but the names to keep and the mount points
        of the host, which are left without a word."""
        projects = account / 'pub' / 'projects'
        (projects / 'kept' / 'inside').mkdir(parents=True)
        (projects / 'mounted' / 'inside').mkdir(parents=True)
        (projects / 'stray').write_text('x')
        other_filesystem.append(str(projects / 'mounted'))
        errors = []
        project_files.remove_entries(str(projects), errors, keep=frozenset({'kept'}))
        assert errors == []
        assert tree_of(projects) == {'kept', 'kept/inside', 'mounted', 'mounted/inside'}

    def test_a_deep_tree(self, account, few_descriptors):
        """No recursion: a tree deeper than the stack of the interpreter allows, and deeper
        than the open files a process usually may have (a descriptor is held per level)."""
        top = deep_tree(account / 'pub' / 'projects' / 'deep', 1200)
        errors = []
        project_files.remove_tree(str(top), errors)
        assert errors == [] and not top.exists()
        assert resource.getrlimit(resource.RLIMIT_NOFILE)[0] == few_descriptors


def deep_tree(top, depth: int):
    """A directory *top* holding *depth* directories ``d``, each in the one before."""
    top.mkdir()
    fd = os.open(top, os.O_RDONLY)
    for _ in range(depth):
        os.mkdir('d', dir_fd=fd)
        below = os.open('d', os.O_RDONLY, dir_fd=fd)
        os.close(fd)
        fd = below
    os.close(fd)
    return top


@pytest.fixture
def few_descriptors():
    """The soft limit of open files of the test process lowered to what a command usually
    has or less (the tests may be run with a far larger one); the limit is returned."""
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    few = 256 if soft == resource.RLIM_INFINITY else min(soft, 256)
    resource.setrlimit(resource.RLIMIT_NOFILE, (few, hard))
    yield few
    resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))


class TestDeepTrees:
    """A walk holds a descriptor per level: the soft limit of open files is raised for its time."""

    def test_a_deep_tree_is_walked(self, account, few_descriptors):
        top = deep_tree(account / 'pub' / 'projects' / 'deep', 600)
        fd, errors = os.open(top, os.O_RDONLY), []
        try:
            assert sum(1 for _ in project_files.walk(fd, topdown=False, on_error=errors.append)) == 601
        finally:
            os.close(fd)
        assert errors == []
        assert resource.getrlimit(resource.RLIMIT_NOFILE)[0] == few_descriptors
        project_files.remove_tree(str(top), errors)
        assert errors == []

    @pytest.fixture
    def limits(self, monkeypatch):
        """The limits of the process as the test says them, and what is asked of them."""
        asked, state = [], {'limits': (1024, 524288), 'refused': False}

        def setrlimit(which, limits):
            asked.append(limits)
            if state['refused']:
                raise ValueError("not allowed to raise maximum limit")

        monkeypatch.setattr(resource, 'getrlimit', lambda which: state['limits'])
        monkeypatch.setattr(resource, 'setrlimit', setrlimit)
        return state, asked

    def test_raised_towards_the_hard_limit_and_put_back(self, limits):
        _, asked = limits
        with project_files.deep_trees():
            assert asked == [(65536, 524288)]
        assert asked == [(65536, 524288), (1024, 524288)]

    def test_never_above_the_hard_limit(self, limits):
        state, asked = limits
        state['limits'] = (1024, 4096)
        with project_files.deep_trees():
            pass
        assert asked == [(4096, 4096), (1024, 4096)]

    @pytest.mark.parametrize('there', [(65536, 524288), (1048576, 1048576), (4096, 4096)])
    def test_a_limit_that_is_enough_or_cannot_grow_is_left(self, limits, there):
        state, asked = limits
        state['limits'] = there
        with project_files.deep_trees():
            pass
        assert asked == []

    def test_no_limit_at_all(self, limits):
        state, asked = limits
        state['limits'] = (1024, resource.RLIM_INFINITY)
        with project_files.deep_trees():
            pass
        assert asked == [(65536, resource.RLIM_INFINITY), (1024, resource.RLIM_INFINITY)]
        asked.clear()
        state['limits'] = (resource.RLIM_INFINITY, resource.RLIM_INFINITY)
        with project_files.deep_trees():
            pass
        assert asked == []

    def test_a_raise_that_is_refused_changes_nothing(self, limits):
        state, asked = limits
        state['refused'] = True
        with project_files.deep_trees():
            pass
        assert asked == [(65536, 524288)]       # asked once, nothing to put back

    def test_inside_another_one(self, few_descriptors):
        with project_files.deep_trees():
            raised = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
            with project_files.deep_trees():
                pass
            assert resource.getrlimit(resource.RLIMIT_NOFILE)[0] == raised
        assert resource.getrlimit(resource.RLIMIT_NOFILE)[0] == few_descriptors

    def test_a_walk_that_ends_while_another_goes_on(self, account, few_descriptors):
        """The limit is the process's: the walk that began first and ends first does not put
        it back under the one still going on."""
        first = deep_tree(account / 'pub' / 'projects' / 'first', 3)
        second = deep_tree(account / 'pub' / 'projects' / 'second', 600)
        fds, errors = [os.open(first, os.O_RDONLY), os.open(second, os.O_RDONLY)], []
        try:
            walk_of_the_first = project_files.walk(fds[0], on_error=errors.append)
            next(walk_of_the_first)
            walk_of_the_second = project_files.walk(fds[1], on_error=errors.append)
            next(walk_of_the_second)
            assert sum(1 for _ in walk_of_the_first) == 3       # ended: the other one goes on
            assert sum(1 for _ in walk_of_the_second) == 600 and errors == []
        finally:
            for fd in fds:
                os.close(fd)
        assert resource.getrlimit(resource.RLIMIT_NOFILE)[0] == few_descriptors


class TestDirectoriesMadeForSomebodyElse:
    def test_a_made_directory_is_held_by_its_descriptor(self, account):
        parent = os.open(account / 'pub' / 'projects', os.O_RDONLY)
        try:
            fd = project_files.make_directory(parent, 'new', 0o755)
            try:
                made = account / 'pub' / 'projects' / 'new'
                assert os.path.samestat(os.fstat(fd), made.stat())
                assert stat.S_IMODE(made.stat().st_mode) == 0o755
                with pytest.raises(FileExistsError):
                    project_files.make_directory(parent, 'new', 0o755)
            finally:
                os.close(fd)
        finally:
            os.close(parent)

    def test_a_name_that_is_taken_by_a_link(self, account):
        (account / 'pub' / 'projects' / 'new').symlink_to(account / 'outside')
        parent = os.open(account / 'pub' / 'projects', os.O_RDONLY)
        try:
            with pytest.raises(FileExistsError):
                project_files.make_directory(parent, 'new', 0o755)
        finally:
            os.close(parent)

    def test_another_directory_put_under_the_name_is_not_taken_for_it(self, account, monkeypatch):
        """Between the making and the opening the account moves the new directory away and
        puts another one, with something in it, under its name."""
        real_mkdir = os.mkdir

        def mkdir(name, mode=0o777, *, dir_fd=None):
            real_mkdir(name, mode, dir_fd=dir_fd)
            os.rename(name, 'moved-away', src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            real_mkdir(name, dir_fd=dir_fd)
            os.close(os.open(os.path.join(name, 'planted'), os.O_CREAT | os.O_WRONLY, dir_fd=dir_fd))

        monkeypatch.setattr(os, 'mkdir', mkdir)
        parent = os.open(account / 'pub' / 'projects', os.O_RDONLY)
        try:
            with pytest.raises(OSError) as refused:
                project_files.make_directory(parent, 'new', 0o755)
            assert refused.value.errno == errno.ESTALE
        finally:
            os.close(parent)

    def test_a_made_directory_is_removed_with_what_was_put_in_it(self, account):
        projects = account / 'pub' / 'projects'
        parent = os.open(projects, os.O_RDONLY)
        try:
            fd = project_files.make_directory(parent, 'new', 0o755)
            try:
                (projects / 'new' / 'shared' / 'sub').mkdir(parents=True)
                (projects / 'new' / 'shared' / 'sub' / 'file').write_text('x')
                errors = []
                project_files.remove_made_directory(parent, 'new', fd, str(projects / 'new'), errors)
                assert errors == [] and not (projects / 'new').exists()
            finally:
                os.close(fd)
        finally:
            os.close(parent)

    def test_a_directory_put_under_its_name_meanwhile_is_not_removed(self, account):
        projects = account / 'pub' / 'projects'
        parent = os.open(projects, os.O_RDONLY)
        try:
            fd = project_files.make_directory(parent, 'new', 0o755)
            try:
                (projects / 'new' / 'file').write_text('x')
                (projects / 'new').rename(projects / 'moved-away')
                (projects / 'new').mkdir()
                errors = []
                project_files.remove_made_directory(parent, 'new', fd, str(projects / 'new'), errors)
                assert errors == []
                assert (projects / 'new').is_dir()                      # not this command's
                assert tree_of(projects / 'moved-away') == set()        # emptied through the descriptor
            finally:
                os.close(fd)
        finally:
            os.close(parent)

    def test_a_directory_is_made_sure_of(self, account, owners):
        tmp = account / 'pub' / 'tmp'
        me = (os.geteuid(), tmp.parent.stat().st_gid)
        project_files.ensure_directory(str(tmp), 0o700, owner=OTHER)
        assert tmp.is_dir() and owners == [(tmp.stat().st_ino, *OTHER)]
        del owners[:]
        project_files.ensure_directory(str(tmp), 0o700, owner=(tmp.stat().st_uid, tmp.stat().st_gid))
        assert owners == [] and me[0] == tmp.stat().st_uid

    def test_a_link_in_its_place_is_refused(self, account, owners):
        (account / 'pub' / 'tmp').symlink_to(account / 'outside')
        with pytest.raises(OSError):
            project_files.ensure_directory(str(account / 'pub' / 'tmp'), 0o700, owner=OTHER)
        assert owners == []


class TestThePublicDirectoryOfAProject:
    RLN = '20261202101500@@@sre@dhcp.py@@@alice'

    @pytest.fixture
    def private(self, account):
        private = account / 'pub' / 'projects' / self.RLN / params.private_dir_name
        private.mkdir(parents=True)
        (account / 'home' / 'dhcp').mkdir()
        (account / 'home' / 'dhcp_3').mkdir()
        return private

    def link(self, private, target):
        link = private / params.user_public_dir_name
        if os.path.lexists(link):
            link.unlink()
        link.symlink_to(target)

    @pytest.mark.parametrize('name', ['dhcp', 'dhcp_3', 'dhcp_12'])
    def test_what_a_start_makes_is_believed(self, private, account, name):
        self.link(private, account / 'home' / name)
        assert project_files.public_directory_of(self.RLN) == str(account / 'home' / name)

    @pytest.mark.parametrize('target', ['/etc', '/', '{home}', '{home}/', '{home}/dns', '{home}/dhcp_', '{home}/dhcp_x',
                                        '{home}/dhcp/sub', '{home}/../outside/dhcp', '{outside}/dhcp', 'dhcp',
                                        '../dhcp', '{home}/dhcp_3x', '{home}/dhcpd'])
    def test_anything_else_is_not(self, private, account, target):
        """The link is the account's to write: it never names a directory of the host to a
        command that is root."""
        (account / 'outside' / 'dhcp').mkdir()
        self.link(private, target.format(home=account / 'home', outside=account / 'outside'))
        assert project_files.public_directory_of(self.RLN) is None
        assert project_files.open_public_directory(self.RLN) is None

    def test_no_link_no_directory(self, private, account):
        assert project_files.public_directory_of(self.RLN) is None
        (private / params.user_public_dir_name).mkdir()         # a directory in the place of the link
        assert project_files.public_directory_of(self.RLN) is None
        assert project_files.public_directory_of('20261202101500@@@sre@dns.py@@@alice') is None   # no project

    def test_a_private_directory_that_is_a_link_is_not_read(self, private, account):
        (account / 'outside' / params.user_public_dir_name).symlink_to(account / 'home' / 'dhcp')
        private.rmdir()
        private.symlink_to(account / 'outside')
        assert project_files.public_directory_of(self.RLN) is None

    def test_it_is_opened_without_following_a_link(self, private, account):
        self.link(private, account / 'home' / 'dhcp')
        fd = project_files.open_public_directory(self.RLN)
        assert fd is not None
        os.close(fd)
        (account / 'home' / 'dhcp').rmdir()
        (account / 'home' / 'dhcp').symlink_to(account / 'outside')
        assert project_files.open_public_directory(self.RLN) is None
