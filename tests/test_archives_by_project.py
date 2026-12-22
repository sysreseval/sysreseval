"""scripts/archives-by-project.py: the archives of a flat directory moved where an entry of
archive_dirs ending with @@@start writes them."""
import importlib.util
import os
import subprocess
import sys
from datetime import datetime
from pathlib import Path

import pytest

from SRE import archive_summary, params

SCRIPT = Path(__file__).resolve().parent.parent / 'scripts' / 'archives-by-project.py'
ALICE = '20261220221500@@@sre@dhcp.py@@@alice'
BOB = '20261221080000@@@sre@my_lab__2.py@@@bob'
OLD = 1_700_000_000

spec = importlib.util.spec_from_file_location('archives_by_project', SCRIPT)
script = importlib.util.module_from_spec(spec)
spec.loader.exec_module(script)


def archive(rln, date):
    return f'{date}_{rln}.zst'


def recording(rln, date):
    return f'{date}__{rln}__records.tar.gz'


def put(directory, name, mtime=OLD, text=None):
    path = directory / name
    path.write_text(text or name)
    os.utime(path, (mtime, mtime))
    return path


def tree(directory):
    return sorted(str(p.relative_to(directory)) for p in directory.rglob('*') if not p.is_dir() or p.is_symlink())


@pytest.fixture
def flat(tmp_path):
    d = tmp_path / 'archives'
    d.mkdir()
    put(d, archive(ALICE, '20261220230000'), OLD + 10)
    put(d, archive(ALICE, '20261221003000'), OLD + 30)
    put(d, recording(ALICE, '20261220231500'), OLD + 20)
    put(d, archive(BOB, '20261221081000'), OLD + 40)
    return d


def test_each_file_goes_where_sre_writes_it(flat, capsys):
    """The place is the one the writer uses for the same entry with the suffix, the content and the
    time of the files are kept, and the readers find the same archives."""
    before = sorted(map(os.path.basename, archive_summary.scan_archive_dirs([str(flat)])))
    assert script.main([str(flat)]) == 0
    assert tree(flat) == sorted([
        f'{ALICE}/{archive(ALICE, "20261220230000")}', f'{ALICE}/{archive(ALICE, "20261221003000")}',
        f'{ALICE}/{recording(ALICE, "20261220231500")}', f'{BOB}/{archive(BOB, "20261221081000")}'])
    entry = str(flat) + params.archive_dir_by_project_suffix
    assert params.archive_write_dir(entry, datetime(2026, 12, 21, 8, 10), BOB) == str(flat / BOB)
    assert sorted(map(os.path.basename, archive_summary.scan_archive_dirs([entry]))) == before
    moved = flat / BOB / archive(BOB, '20261221081000')
    assert (moved.read_text(), moved.stat().st_mtime) == (moved.name, OLD + 40)
    assert capsys.readouterr().out == f'{flat}: 4 file(s) of 2 project(s) moved\n'


def test_the_new_directories(flat):
    """Private, and as old as their last file: the collector leaves them alone."""
    old = os.umask(0)
    try:
        script.main([str(flat)])
    finally:
        os.umask(old)
    assert (flat / ALICE).stat().st_mode & 0o7777 == 0o700
    assert (flat / ALICE).stat().st_mtime == OLD + 30
    entry = str(flat) + params.archive_dir_by_project_suffix
    assert archive_summary.scan_archive_dirs([entry], modified_since=OLD + 50) == []


def test_everything_else_stays(flat, tmp_path):
    day = flat / '2026-12-19'
    day.mkdir()
    put(day, archive(ALICE, '20261219100000'))
    put(flat, 'notes.txt')
    put(flat, 'tmpabcd1234')                                    # an archive being written
    put(flat, 'corrected' + archive(ALICE, '20261220230000'))   # sre re-eval -p corrected
    put(flat, '20261220230000_no-project.zst')
    outside = put(tmp_path, 'outside')
    (flat / archive(ALICE, '20261222000000')).symlink_to(outside)
    others = {'2026-12-19/' + archive(ALICE, '20261219100000'), 'notes.txt', 'tmpabcd1234',
              'corrected' + archive(ALICE, '20261220230000'), '20261220230000_no-project.zst',
              archive(ALICE, '20261222000000')}
    assert script.main([str(flat)]) == 0
    assert {p for p in tree(flat) if not p.startswith((ALICE, BOB))} == others


def test_several_directories_and_a_second_run(flat, tmp_path, capsys):
    other = tmp_path / 'other'
    other.mkdir()
    put(other, archive(BOB, '20261221081000'))
    assert script.main([str(flat), str(other)]) == 0
    assert tree(other) == [f'{BOB}/{archive(BOB, "20261221081000")}']
    after = tree(flat)
    capsys.readouterr()
    assert script.main([str(flat)]) == 0
    assert tree(flat) == after
    assert capsys.readouterr().out == f'{flat}: 0 file(s) of 0 project(s) moved\n'


def test_a_directory_the_project_already_has(flat):
    """The archives of an evaluation made since the suffix was set: joined, and the time of the
    directory never goes back."""
    (flat / ALICE).mkdir()
    put(flat / ALICE, archive(ALICE, '20261222090000'))
    os.utime(flat / ALICE, (OLD + 999, OLD + 999))
    assert script.main([str(flat)]) == 0
    assert len(list((flat / ALICE).iterdir())) == 4
    assert (flat / ALICE).stat().st_mtime == OLD + 999


def test_a_name_already_there_is_never_overwritten(flat, capsys):
    name = archive(ALICE, '20261220230000')
    (flat / ALICE).mkdir()
    put(flat / ALICE, name, text='the other one')
    assert script.main([str(flat)]) == 1
    assert (flat / ALICE / name).read_text() == 'the other one'
    assert (flat / name).read_text() == name
    assert name in capsys.readouterr().err
    assert (flat / BOB / archive(BOB, '20261221081000')).exists()       # the rest is done


@pytest.mark.parametrize('kind', ['link', 'file'])
def test_the_name_of_the_project_is_no_directory(flat, tmp_path, capsys, kind):
    outside = tmp_path / 'outside'
    outside.mkdir()
    if kind == 'link':
        (flat / ALICE).symlink_to(outside)
    else:
        (flat / ALICE).write_text('')
    assert script.main([str(flat)]) == 1
    assert list(outside.iterdir()) == []
    assert (flat / archive(ALICE, '20261220230000')).exists()
    assert 'not a directory; 3 file(s) left' in capsys.readouterr().err


def test_a_rename_that_fails(flat, monkeypatch, capsys):
    """Nothing lost, no empty directory left, the other project done; a file gone meanwhile (a
    recording replaced by the next one) is no failure."""
    rename = os.rename

    def fails(source, target):
        if BOB in str(source):
            raise PermissionError(13, 'Permission denied')
        if 'records' in str(source):
            os.unlink(source)
        rename(source, target)
    monkeypatch.setattr(os, 'rename', fails)
    assert script.main([str(flat)]) == 1
    assert (flat / archive(BOB, '20261221081000')).exists() and not (flat / BOB).exists()
    assert len(list((flat / ALICE).iterdir())) == 2
    assert len(capsys.readouterr().err.splitlines()) == 1


def test_an_evaluation_during_the_move(flat, monkeypatch):
    """An archive written in the new directory before its time is set back: the time is now."""
    utime, calls = os.utime, []

    def written_meanwhile(path, *args):
        if not calls:
            (Path(path) / archive(ALICE, '20261222100000')).write_text('')
        calls.append(path)
        utime(path, *args)
    monkeypatch.setattr(os, 'utime', written_meanwhile)
    script.main([str(flat)])
    assert (flat / ALICE).stat().st_mtime > OLD + 1000
    assert (flat / BOB).stat().st_mtime == OLD + 40


def test_dry_run_and_verbose(flat, capsys):
    before = tree(flat)
    assert script.main(['-n', '-v', str(flat)]) == 0
    assert tree(flat) == before and not (flat / ALICE).exists()
    assert capsys.readouterr().out.splitlines() == [
        f'{flat / ALICE}: 3', f'{flat / BOB}: 1', f'{flat}: 4 file(s) of 2 project(s) to move']


def test_a_wrong_argument_moves_nothing(flat, tmp_path):
    before = tree(flat)
    with pytest.raises(SystemExit) as e:
        script.main([str(flat), str(tmp_path / 'missing')])
    assert e.value.code == 2 and tree(flat) == before


def test_another_account_is_refused(flat, monkeypatch):
    before = tree(flat)
    monkeypatch.setattr(os, 'geteuid', lambda: flat.stat().st_uid + 1)
    with pytest.raises(SystemExit) as e:
        script.main([str(flat)])
    assert e.value.code == 2 and tree(flat) == before


@pytest.fixture
def nested(flat):
    """An archive in a day, in a course, in a day of that course, and one in place in a project."""
    for sub in ('2026-12-19', 'course', 'course/2026-12-18', ALICE):
        (flat / sub).mkdir()
        put(flat / sub, archive(ALICE, '20261219100000'))
    return flat


def below(directory):
    return [p for p in tree(directory) if '20261219100000' in p]


NAME = archive(ALICE, '20261219100000')


@pytest.mark.parametrize('options, expected', [
    ([], [f'2026-12-19/{NAME}', f'course/{NAME}', f'course/2026-12-18/{NAME}']),
    (['--days'], [f'2026-12-19/{ALICE}/{NAME}', f'course/{NAME}', f'course/2026-12-18/{NAME}']),
    (['-r'], [f'2026-12-19/{ALICE}/{NAME}', f'course/{ALICE}/{NAME}', f'course/2026-12-18/{ALICE}/{NAME}']),
], ids=['none', 'days', 'recursive'])
def test_the_subdirectories(nested, options, expected):
    """Each file stays under the directory it was in, the directory of a project is not entered
    (twice the same command: nothing goes one level deeper), the main directory is always done."""
    for _ in range(2):
        assert script.main(options + [str(nested)]) == 0
        assert below(nested) == sorted(expected + [f'{ALICE}/{NAME}'])
        assert (nested / BOB / archive(BOB, '20261221081000')).exists()


def test_the_days_are_the_layout_of_day_and_project(nested):
    script.main(['--days', str(nested)])
    written = params.archive_write_dir(f'{nested}@@@day@@@start', datetime(2026, 12, 19, 10), ALICE)
    assert (Path(written) / NAME).exists()


def test_recursive_dry_run_and_output(nested, capsys):
    (nested / 'empty').mkdir()
    before = tree(nested)
    assert script.main(['-r', '-n', str(nested)]) == 0
    assert tree(nested) == before
    assert capsys.readouterr().out.splitlines() == [
        f'{nested}: 4 file(s) of 2 project(s) to move',
        *(f'{nested}/{d}: 1 file(s) of 1 project(s) to move' for d in ('2026-12-19', 'course', 'course/2026-12-18'))]


def test_a_link_to_a_directory_is_not_followed(flat, tmp_path):
    outside = tmp_path / 'outside'
    outside.mkdir()
    put(outside, NAME)
    (flat / '2026-12-19').symlink_to(outside)
    for option in ('--days', '-r'):
        assert script.main([option, str(flat)]) == 0
    assert tree(outside) == [NAME]


def test_the_directory_of_a_project_is_refused(nested, tmp_path):
    (tmp_path / 'link').symlink_to(nested / ALICE)
    before = tree(nested)
    for path in (f'{nested / ALICE}', f'{nested / ALICE}/', str(tmp_path / 'link')):
        with pytest.raises(SystemExit) as e:
            script.main([str(nested), path])
        assert e.value.code == 2 and tree(nested) == before


def test_a_subdirectory_that_cannot_be_done(nested, monkeypatch, capsys):
    """One that cannot be read, one of another account: reported, the rest done."""
    scandir, stat = os.scandir, os.stat

    def no_scandir(path):
        if str(path).endswith('2026-12-18'):
            raise PermissionError(13, 'Permission denied')
        return scandir(path)

    def other_owner(path, **kwargs):
        st = stat(path, **kwargs)
        return os.stat_result([*st[:4], st.st_uid + 1, *st[5:]]) if str(path).endswith('2026-12-19') else st
    monkeypatch.setattr(os, 'scandir', no_scandir)
    monkeypatch.setattr(os, 'stat', other_owner)
    assert script.main(['-r', str(nested)]) == 1
    monkeypatch.undo()
    assert below(nested) == sorted([f'2026-12-19/{NAME}', f'course/{ALICE}/{NAME}', f'course/2026-12-18/{NAME}',
                                    f'{ALICE}/{NAME}'])
    err = capsys.readouterr().err
    assert '2026-12-19: belongs to another account' in err and '2026-12-18: Permission denied' in err


def test_days_and_recursive_exclude_each_other(flat):
    with pytest.raises(SystemExit) as e:
        script.main(['--days', '-r', str(flat)])
    assert e.value.code == 2


@pytest.mark.parametrize('broken', [False, True])
def test_the_identity_root_takes_and_gives_back(flat, monkeypatch, broken):
    """The calls, in the only order that works (the user last, and first on the way back), also
    after an error; the files are moved in between."""
    st, calls = flat.stat(), []
    monkeypatch.setattr(os, 'geteuid', lambda: 0 if st.st_uid else 1)
    monkeypatch.setattr(os, 'getegid', lambda: 7)
    monkeypatch.setattr(os, 'getgroups', lambda: [7, 8])
    for name in ('setgroups', 'setegid', 'seteuid'):
        monkeypatch.setattr(os, name, lambda value, name=name: calls.append((name, value)))
    if st.st_uid == 0:
        pytest.skip("run by root: test_root_works_as_the_owner does it for real")
    scandir = os.scandir

    def spy(path):
        calls.append('work')
        if broken:
            raise PermissionError(13, 'Permission denied')
        return scandir(path)
    monkeypatch.setattr(os, 'scandir', spy)
    assert script.main([str(flat)]) == (1 if broken else 0)
    assert calls == [('setgroups', []), ('setegid', st.st_gid), ('seteuid', st.st_uid), 'work',
                     ('seteuid', 0), ('setegid', 7), ('setgroups', [7, 8])]


@pytest.mark.skipif(os.geteuid() != 0, reason="root only")
def test_root_works_as_the_owner(tmp_path):
    tmp_path.chmod(0o755)
    for parent in tmp_path.parents:         # the directories of pytest are private to root
        if 'pytest' in parent.name:
            parent.chmod(0o755)
    d = tmp_path / 'archives'
    d.mkdir()
    put(d, archive(ALICE, '20261220230000'))
    os.chown(d, 12345, 12346)
    assert script.main([str(d)]) == 0
    st = (d / ALICE).stat()
    assert (st.st_uid, st.st_gid) == (12345, 12346)
    assert os.geteuid() == 0


def test_run_as_a_command(flat):
    result = subprocess.run([sys.executable, str(SCRIPT), str(flat)], capture_output=True, text=True, cwd='/')
    assert (result.returncode, result.stderr) == (0, '')
    assert (flat / BOB).is_dir()


def test_the_pack_of_a_project_goes_with_its_archives(tmp_path):
    """A flat directory whose closed projects were packed (scripts/archives-pack.py): the pack of
    a project moves into its directory with what was written since, and the readers find the
    archives it holds under the paths of that directory."""
    from archive_helpers import pack_archives, write_archive
    from SRE import archive_pack
    d = tmp_path / 'archives'
    d.mkdir()
    for date in ('20261220230000', '20261221003000'):
        write_archive(d / archive(ALICE, date), hostname='h1', login='alice', running_lab_name=ALICE, mtime=OLD + 10)
    (pack,) = pack_archives(d)
    write_archive(d / archive(ALICE, '20261221010000'), hostname='h1', login='alice', running_lab_name=ALICE,
                  mtime=OLD + 50)                                   # an evaluation after the pack was made
    put(d, f'pack_{BOB}.tzst.note')                                 # no pack: it stays
    put(d, 'pack_notes@@@x.tzst')
    names = sorted(map(os.path.basename, archive_summary.scan_archive_dirs([str(d)])))
    assert len(names) == 3
    assert script.main([str(d)]) == 0
    assert tree(d) == sorted([f'{ALICE}/{os.path.basename(pack)}', f'{ALICE}/{archive(ALICE, "20261221010000")}',
                              f'pack_{BOB}.tzst.note', 'pack_notes@@@x.tzst'])
    archive_pack.forget()
    found = archive_summary.scan_archive_dirs([str(d) + params.archive_dir_by_project_suffix])
    assert sorted(map(os.path.basename, found)) == names and {os.path.dirname(p) for p in found} == {str(d / ALICE)}
    for path in found:
        assert archive_summary.read_archive(path)[params.running_lab_name_keyword] == ALICE
    assert (d / ALICE).stat().st_mtime == OLD + 50                  # the time of its newest file, as without a pack
