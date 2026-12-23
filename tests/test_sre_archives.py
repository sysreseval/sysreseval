"""sbin/sre-archives: the archives of each closed project replaced by one file, its pack,
which every reader of archives opens; and the way back."""
import errno
import fcntl
import importlib.machinery
import importlib.util
import io
import os
import re
import signal
import stat
import subprocess
import sys
import tarfile
from datetime import datetime, timedelta
from pathlib import Path

import msgpack
import pytest
import zstandard as zstd

from SRE import archive_pack, archive_summary, params
from SRE.utils import archives_of_directory

from archive_helpers import archive_bytes, archive_name, rln, write_archive

SCRIPT = Path(__file__).resolve().parent.parent / 'sbin' / 'sre-archives'
loader = importlib.machinery.SourceFileLoader('sre_archives', str(SCRIPT))      # a program without .py
script = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(script)

# two projects of long ago: whenever the tests run, their archives are older than any delay
ALICE = rln('20240516100000', 'sre@dhcp.py', 'alice')
BOB = rln('20240516110000', 'sre@my_lab__2.py', 'bob')
A_DATES = ['20240516100500', '20240516100600', '20240516100700']
B_DATES = ['20240516110500', '20240516110600']
OLD = 1_700_000_000
DAY = '2024-05-16'


@pytest.fixture(autouse=True)
def nothing_kept():
    archive_pack.forget()
    yield
    archive_pack.forget()


def put(directory, project, date, *, grade=1.0, mtime=OLD):
    directory.mkdir(parents=True, exist_ok=True)
    return Path(write_archive(directory / archive_name(project, date), hostname='h1', login=project.split('@@@')[-1],
                              running_lab_name=project, eval_date=date, grade=grade, mtime=mtime))


def pack_of(project):
    return archive_pack.pack_name(project)


def files(directory):
    """Every name under *directory* that is no directory, relative to it."""
    return sorted(str(p.relative_to(directory)) for p in directory.rglob('*') if not p.is_dir() or p.is_symlink())


def contents(directory):
    """What the readers find under *directory*: ``{relative path of an archive: (its bytes once
    decompressed, the time of its file)}``, packed or not."""
    return {str(path.relative_to(directory)): (archive_pack.read_bytes(path), archive_pack.getmtime(path))
            for path in archives_of_directory(directory, recursive=True)}


def temporaries(directory):
    return [name for name in files(directory) if os.path.basename(name).startswith('.sre-archives.')]


def days_ago(days, seconds=0):
    return (datetime.now() - timedelta(days=days, seconds=seconds)).strftime('%Y%m%d%H%M%S')


@pytest.fixture
def flat(tmp_path):
    """Three archives of ALICE and two of BOB in one directory, with something else."""
    d = tmp_path / 'archives'
    for i, date in enumerate(A_DATES):
        put(d, ALICE, date, grade=float(i), mtime=OLD + 10 * i)
    for i, date in enumerate(B_DATES):
        put(d, BOB, date, grade=5.0 + i, mtime=OLD + 100 + 10 * i)
    (d / 'notes.txt').write_text('notes')
    return d


def run(*args):
    return script.main([str(arg) for arg in args])


# -- packing ------------------------------------------------------------------------------------------

def test_the_archives_of_each_project_become_one_file(flat, capsys):
    before = contents(flat)
    listed = sorted(map(os.path.basename, archive_summary.scan_archive_dirs([str(flat)])))
    assert len(before) == 5
    assert run(flat) == 0
    assert files(flat) == sorted(['notes.txt', pack_of(ALICE), pack_of(BOB)])
    assert contents(flat) == before
    assert sorted(map(os.path.basename, archive_summary.scan_archive_dirs([str(flat)]))) == listed
    out, err = capsys.readouterr()
    assert re.fullmatch(re.escape(f'{flat}: 5 archive(s) of 2 project(s) packed, ') + r'[0-9.]+ (B|KiB) -> [0-9.]+ (B|KiB)\n',
                        out) and err == ''


def test_a_pack(flat):
    """Private, as old as its newest archive, whole, and what the library reads."""
    old = os.umask(0)
    try:
        assert run(flat) == 0
    finally:
        os.umask(old)
    for project, newest, count in ((ALICE, OLD + 20, 3), (BOB, OLD + 110, 2)):
        pack = flat / pack_of(project)
        st = pack.stat()
        assert (st.st_mode & 0o7777, st.st_mtime, st.st_uid) == (0o600, newest, os.geteuid())
        with open(pack, 'rb') as f:
            found, entries = archive_pack.check(f)
        assert found == project and len(entries) == count
        assert zstd.get_frame_parameters(pack.read_bytes()).has_checksum
    with tarfile.open(fileobj=io.BytesIO(zstd.ZstdDecompressor().decompressobj().decompress(
            (flat / pack_of(ALICE)).read_bytes()))) as tar:
        assert tar.getnames() == [params.archive_pack_manifest_name, *(f'{date}_{ALICE}.msgpack' for date in A_DATES)]


def test_a_second_run_changes_nothing(flat, capsys):
    assert run(flat) == 0
    after = {name: (flat / name).stat().st_ino for name in files(flat)}
    capsys.readouterr()
    assert run(flat) == 0
    assert {name: (flat / name).stat().st_ino for name in files(flat)} == after
    assert capsys.readouterr() == (f'{flat}: nothing to pack\n', '')


def test_several_directories(flat, tmp_path, capsys):
    other = tmp_path / 'other'
    put(other, BOB, B_DATES[0])
    put(other, BOB, B_DATES[1])
    assert run(flat, other) == 0
    assert files(other) == [pack_of(BOB)] and len(files(flat)) == 3
    assert len(capsys.readouterr().out.splitlines()) == 2


LAYOUTS = ['', '@@@day', '@@@daystart', '@@@start', '@@@day@@@start', '@@@daystart@@@start']


def written(tmp_path, suffix):
    """The archives of two projects written where the entry ``<archives><suffix>`` of archive_dirs
    writes them, ALICE evaluated on two days; ``(directory, entry)``."""
    base = tmp_path / 'archives'
    entry = str(base) + suffix
    for project, dates in ((ALICE, [*A_DATES, '20240517090000', '20240517090100']), (BOB, B_DATES)):
        for i, date in enumerate(dates):
            where = Path(params.archive_write_dir(entry, params.string_to_datetime(date), project))
            put(where, project, date, grade=float(i), mtime=OLD + i)
    return base, entry


@pytest.mark.parametrize('suffix', LAYOUTS)
def test_every_layout_of_an_archive_directory(tmp_path, suffix):
    """A pack is where its archives were, so a reader of the entry finds them as before."""
    base, entry = written(tmp_path, suffix)
    before, where = contents(base), {os.path.dirname(name) for name in files(base)}
    listed = sorted(os.path.relpath(path, base) for path in archive_summary.scan_archive_dirs([entry]))
    assert len(before) == 7 == len(listed)
    assert run(base) == 0
    left = files(base)
    assert all(archive_pack.is_pack(name) for name in left) and {os.path.dirname(name) for name in left} == where
    assert len(left) == (3 if suffix in ('@@@day', '@@@day@@@start') else 2)    # ALICE over two days: a pack in each
    assert contents(base) == before
    assert sorted(os.path.relpath(path, base) for path in archive_summary.scan_archive_dirs([entry])) == listed
    assert run('--check', base) == 0


@pytest.mark.parametrize('suffix', ['@@@start', '@@@day@@@start'])
def test_the_directory_of_a_project_keeps_its_time(tmp_path, suffix):
    """The collector of the web site lists such a directory again when its time moved."""
    base, entry = written(tmp_path, suffix)
    directories = [p for p in base.rglob('*') if p.is_dir() and script.is_project(p.name)]
    assert len(directories) == (2 if suffix == '@@@start' else 3)
    for i, directory in enumerate(directories):
        os.utime(directory, (OLD + 500 + i, OLD + 500 + i))
    for directory in {p.parent for p in directories}:
        os.utime(directory, (OLD + 600, OLD + 600))
    assert run(base) == 0
    assert [d.stat().st_mtime for d in directories] == [OLD + 500 + i for i in range(len(directories))]
    assert {d.parent.stat().st_mtime for d in directories} == {OLD + 600}
    assert archive_summary.scan_archive_dirs([entry], modified_since=OLD + 1000) == []
    assert len(archive_summary.scan_archive_dirs([entry], modified_since=OLD)) == 7


@pytest.mark.parametrize('mode', ['pack', 'unpack'])
def test_a_name_this_run_removed_written_again_meanwhile(tmp_path, monkeypatch, mode):
    """Something wrote in the directory of the project: its time is not given back."""
    base = tmp_path / 'archives'
    directory = base / ALICE
    for date in A_DATES:
        put(directory, ALICE, date)
    again = directory / archive_name(ALICE, A_DATES[0])
    if mode == 'unpack':
        assert run(base) == 0
        again = directory / pack_of(ALICE)
    content = again.read_bytes()
    os.utime(directory, (OLD + 500, OLD + 500))
    unlink = os.unlink

    def then_written(path, **options):
        unlink(path, **options)
        if path == again.name:
            again.write_bytes(content)
    monkeypatch.setattr(os, 'unlink', then_written)
    assert run(*(['--unpack'] if mode == 'unpack' else []), base) == 0
    monkeypatch.undo()
    assert again.read_bytes() == content and directory.stat().st_mtime > OLD + 1000
    assert len(contents(base)) == 3


def test_a_directory_that_is_no_project_gets_the_time_of_now(tmp_path):
    """The portal reads a directory again when its time moved: only then does it find the packs."""
    base, _entry = written(tmp_path, '@@@day')
    day = base / DAY
    os.utime(day, (OLD, OLD))
    os.utime(base, (OLD, OLD))
    assert run(base) == 0
    assert day.stat().st_mtime > OLD + 1000 and base.stat().st_mtime == OLD


def test_an_archive_written_meanwhile_gives_the_directory_the_time_of_now(tmp_path, monkeypatch):
    base, _entry = written(tmp_path, '@@@start')
    directory = base / ALICE
    os.utime(directory, (OLD, OLD))
    write = archive_pack.write

    def evaluated_meanwhile(f, project, entries, data_of, **options):
        if project == ALICE:
            put(directory, ALICE, '20240518100000')
        return write(f, project, entries, data_of, **options)
    monkeypatch.setattr(archive_pack, 'write', evaluated_meanwhile)
    assert run(base) == 0
    assert sorted(os.listdir(directory)) == sorted([archive_name(ALICE, '20240518100000'), pack_of(ALICE)])
    assert directory.stat().st_mtime > OLD + 1000


# -- which projects ---------------------------------------------------------------------------------

def test_a_project_evaluated_in_the_last_seven_days_is_left(tmp_path, capsys):
    """By the date in the name of its archives and by the time of their files: every one of them."""
    d = tmp_path / 'archives'
    week = 8 * 86400
    then = datetime.now().timestamp() - week
    by_name = rln(days_ago(9), 'sre@dhcp.py', 'name')
    put(d, by_name, days_ago(8), mtime=then)
    put(d, by_name, days_ago(6), mtime=then)                    # named in the last seven days
    by_time = rln(days_ago(9), 'sre@dhcp.py', 'time')
    put(d, by_time, days_ago(8), mtime=then)
    put(d, by_time, days_ago(8, 60), mtime=then + 2 * 86400)    # written in the last seven days
    closed = rln(days_ago(9), 'sre@dhcp.py', 'closed')
    put(d, closed, days_ago(8), mtime=then)
    put(d, closed, days_ago(8, 60), mtime=then)
    put(d, ALICE, A_DATES[0])
    put(d, ALICE, A_DATES[1])
    assert run(d) == 0
    assert [name for name in files(d) if archive_pack.is_pack(name)] == sorted([pack_of(ALICE), pack_of(closed)])
    assert len(files(d)) == 6
    assert f'{d}: 4 archive(s) of 2 project(s) packed' in capsys.readouterr().out
    assert run('--older-than', '7.5', d) == 0 and len(files(d)) == 6
    assert run('--older-than', '5', d) == 0
    assert files(d) == sorted(map(pack_of, [ALICE, by_name, by_time, closed]))


def test_older_than_zero_packs_every_project(tmp_path):
    d = tmp_path / 'archives'
    now = rln(days_ago(0, 120), 'sre@dhcp.py', 'now')
    put(d, now, days_ago(0, 60), mtime=None)
    put(d, now, days_ago(-1), mtime=None)                       # a clock ahead of this one
    assert run(d) == 0 and len(files(d)) == 2
    assert run('--older-than', '0', d) == 0 and files(d) == [pack_of(now)]


def test_a_project_with_one_archive_is_left(flat, capsys):
    """One file already: nothing to gain.  Once its project has a pack, an archive joins it."""
    alone = rln('20240516120000', 'sre@dhcp.py', 'carol')
    one = put(flat, alone, '20240516120500')
    assert run('-n', flat) == 0
    assert capsys.readouterr().out == f'{flat}: 5 archive(s) of 2 project(s) to pack\n'
    assert run(flat) == 0 and one.exists() and not (flat / pack_of(alone)).exists()
    assert run('--older-than', '0', flat) == 0 and one.exists()
    capsys.readouterr()
    put(flat, ALICE, '20240516120000')
    assert run(flat) == 0 and len(archive_pack.manifest(flat / pack_of(ALICE))) == 4
    assert f'{flat}: 1 archive(s) of 1 project(s) packed' in capsys.readouterr().out
    put(flat, alone, '20240516120600')
    assert run(flat) == 0 and not one.exists() and len(archive_pack.manifest(flat / pack_of(alone))) == 2


def test_the_other_files_are_left(flat, tmp_path):
    others = ['notes.txt', '20240516100500_no-project.zst', f'corrected{A_DATES[0]}_{ALICE}.zst',
              f'{A_DATES[0]}__{ALICE}__records.tar.gz', 'tmpabcd1234', f'{A_DATES[0]}_{ALICE}.msgpack',
              'pack_no-project.tzst']
    for name in others:
        (flat / name).write_text(name)
        os.utime(flat / name, (OLD, OLD))
    outside = put(tmp_path / 'outside', ALICE, '20240516101000')
    (flat / outside.name).symlink_to(outside)
    assert run(flat) == 0
    assert files(flat) == sorted([*others, outside.name, pack_of(ALICE), pack_of(BOB)])
    assert len(archive_pack.manifest(flat / pack_of(ALICE))) == 3 and outside.exists()


# -- an existing pack ---------------------------------------------------------------------------------

def test_archives_are_added_to_the_pack_of_their_project(flat, capsys):
    assert run(flat) == 0
    first = (flat / pack_of(ALICE)).stat().st_ino
    untouched = (flat / pack_of(BOB)).stat().st_ino
    put(flat, ALICE, '20240516100550', grade=9.0, mtime=OLD + 5)        # between two of the pack
    put(flat, ALICE, '20240516120000', grade=8.0, mtime=OLD + 300)
    before = contents(flat)
    assert len(before) == 7
    capsys.readouterr()
    assert run('-v', flat) == 0
    assert files(flat) == sorted(['notes.txt', pack_of(ALICE), pack_of(BOB)])
    assert contents(flat) == before
    pack = flat / pack_of(ALICE)
    assert [e.name for e in archive_pack.manifest(pack)] == sorted(archive_name(ALICE, date) for date in [
        *A_DATES, '20240516100550', '20240516120000'])
    assert pack.stat().st_mtime == OLD + 300 and pack.stat().st_ino != first
    assert (flat / pack_of(BOB)).stat().st_ino == untouched             # never written again for nothing
    lines = capsys.readouterr().out.splitlines()
    assert re.fullmatch(re.escape(f'{pack}: 2 archive(s) packed with the 3 it had, ') + r'.* -> .*', lines[0])
    assert lines[1].startswith(f'{flat}: 2 archive(s) of 1 project(s) packed, ')


def test_the_time_of_a_pack_never_goes_back(flat):
    assert run(flat) == 0
    put(flat, ALICE, '20240516100550', mtime=OLD - 500)
    assert run(flat) == 0
    assert (flat / pack_of(ALICE)).stat().st_mtime == OLD + 20


def test_a_run_killed_before_the_archives_were_removed(flat, monkeypatch, capsys):
    """Pack and archives are both there, the same; the next run finishes."""
    before = contents(flat)
    unlink = os.unlink

    def killed(path, **options):
        if str(path).endswith('.zst'):
            raise KeyboardInterrupt
        return unlink(path, **options)
    monkeypatch.setattr(os, 'unlink', killed)
    with pytest.raises(KeyboardInterrupt):
        run(flat)
    monkeypatch.undo()
    assert files(flat) == sorted(['notes.txt', pack_of(ALICE), *(archive_name(ALICE, d) for d in A_DATES),
                                  *(archive_name(BOB, d) for d in B_DATES)])
    assert contents(flat) == before                 # each archive once, read from its file
    kept = (flat / pack_of(ALICE)).stat().st_ino
    capsys.readouterr()
    assert run('-v', flat) == 0
    assert files(flat) == sorted(['notes.txt', pack_of(ALICE), pack_of(BOB)]) and contents(flat) == before
    assert (flat / pack_of(ALICE)).stat().st_ino == kept
    out = capsys.readouterr().out
    assert f'{flat / pack_of(ALICE)}: 3 file(s) that were already in it removed\n' in out
    assert re.search(r': 2 archive\(s\) of 1 project\(s\) packed, .*, 3 file\(s\) that were already in a pack removed\n$', out)


def test_a_file_with_another_content_than_the_archive_of_the_pack(flat, capsys):
    """Nobody can tell which is right: the project is left as it is, and said."""
    assert run(flat) == 0
    pack = flat / pack_of(ALICE)
    packed = pack.read_bytes()
    other = put(flat, ALICE, A_DATES[1], grade=77.0)
    new = put(flat, ALICE, '20240516120000')
    capsys.readouterr()
    assert run(flat) == 1
    assert pack.read_bytes() == packed and other.exists() and new.exists()
    assert archive_pack.load(other)['total_grade_exo_eval'] == 77.0         # a file is read before a pack
    out, err = capsys.readouterr()
    assert err == (f'sre-archives: {other}: a file and an archive of {pack.name} with another content: '
                   f'the project is left as it is\n')
    assert out == f'{flat}: nothing to pack\n'


@pytest.mark.parametrize('what, said', [
    ('damaged', 'no pack, or damaged'), ('cut', 'its zstandard frame has no end'), ('another project', 'the pack of another project'),
    ('a link', 'a link, not a pack'), ('a directory', 'not a regular file'), ('a fifo', 'not a regular file')])
def test_a_pack_that_cannot_be_used(flat, tmp_path, capsys, what, said):
    """The archives of its project stay as they are; the other projects are packed."""
    assert run(flat) == 0
    pack = flat / pack_of(ALICE)
    if what == 'damaged':
        pack.write_bytes(b'damaged')
    elif what == 'cut':
        pack.write_bytes(pack.read_bytes()[:-2])
    elif what == 'another project':
        pack.write_bytes((flat / pack_of(BOB)).read_bytes())
    elif what == 'a link':
        pack.rename(tmp_path / 'elsewhere')
        pack.symlink_to(tmp_path / 'elsewhere')
    elif what == 'a fifo':
        pack.unlink()
        os.mkfifo(pack)
    else:
        pack.unlink()
        pack.mkdir()
    new = put(flat, ALICE, '20240516120000')
    other = put(flat, BOB, '20240516120000')
    state = pack.lstat()
    capsys.readouterr()
    assert run(flat) == 1
    assert new.exists() and not other.exists() and (pack.lstat().st_ino, pack.lstat().st_size) == (state.st_ino, state.st_size)
    err = capsys.readouterr().err
    assert err.startswith(f'sre-archives: {pack}: {said}') and len(err.splitlines()) == 1
    assert 'the archives of this project are left as they are' in err or 'the archives are left as they are' in err
    assert len(archive_pack.manifest(flat / pack_of(BOB))) == 3


# -- an archive that cannot be packed -----------------------------------------------------------------

def compressed(data):
    return zstd.ZstdCompressor().compress(data)


@pytest.mark.parametrize('content', [b'', b'not zstandard at all', compressed(b'\xc1 no msgpack'),
                                     compressed(msgpack.packb([1, 2])), compressed(msgpack.packb('text')),
                                     compressed(msgpack.packb({'a': 1}) * 2)[:-9]],
                         ids=['empty', 'no zstandard', 'no msgpack', 'a list', 'a string', 'cut'])
def test_an_archive_that_cannot_be_read_stays_a_file(flat, capsys, content):
    bad = flat / archive_name(ALICE, '20240516100800')
    bad.write_bytes(content)
    os.utime(bad, (OLD, OLD))
    for _again in range(2):
        capsys.readouterr()
        assert run(flat) == 1
        assert bad.read_bytes() == content
        assert files(flat) == sorted(['notes.txt', bad.name, pack_of(ALICE), pack_of(BOB)])
        err = capsys.readouterr().err
        assert err.startswith(f'sre-archives: {bad}: cannot be read (') and len(err.splitlines()) == 1
        assert err.endswith('): left as a file of its own\n')
    assert len(archive_pack.manifest(flat / pack_of(ALICE))) == 3


@pytest.mark.parametrize('kind', ['fifo', 'directory'])
def test_what_is_no_file_is_not_read_as_an_archive(tmp_path, kind):
    """A name that stopped being a file between the listing and its reading: nothing is read
    from it (a fifo is opened without waiting for who writes to it), and it is not left open."""
    name = archive_name(ALICE, A_DATES[0])
    if kind == 'fifo':
        os.mkfifo(tmp_path / name)
    else:
        (tmp_path / name).mkdir()
    dfd = os.open(tmp_path, os.O_RDONLY)
    try:
        opened = len(os.listdir('/dev/fd'))
        with pytest.raises(ValueError, match='not a regular file'):
            script.read_archive(dfd, name)
        assert len(os.listdir('/dev/fd')) == opened
    finally:
        os.close(dfd)


def test_an_archive_bigger_than_a_reader_takes(flat, monkeypatch, capsys):
    big = put(flat, ALICE, '20240516100800')
    monkeypatch.setattr(params, 'archive_max_size', len(archive_bytes(big)) - 1)
    assert run(flat) == 1
    assert sorted(name for name in files(flat) if name.endswith('.zst')) == sorted(
        archive_name(project, date) for project, dates in ((ALICE, [*A_DATES, '20240516100800']), (BOB, B_DATES))
        for date in dates)
    assert 'bigger than' in capsys.readouterr().err


def test_a_project_too_big_for_one_pack_stays_as_it_is(flat, monkeypatch, capsys):
    """No error: such a project is read file by file, as before."""
    total = sum(len(archive_bytes(flat / archive_name(ALICE, date))) for date in A_DATES)
    monkeypatch.setattr(params, 'archive_pack_max_size', total - 1)
    assert run(flat) == 0
    assert files(flat) == sorted(['notes.txt', pack_of(BOB), *(archive_name(ALICE, date) for date in A_DATES)])
    out, err = capsys.readouterr()
    assert err == '' and f'{flat / ALICE}: ' in out and 'left as separate files' in out
    capsys.readouterr()
    assert run('-q', flat) == 0 and capsys.readouterr() == ('', '')


# -- a step that fails --------------------------------------------------------------------------------

def failing(monkeypatch, step):
    """Make *step* of the making of a pack fail."""
    if step == 'write':
        monkeypatch.setattr(archive_pack, 'write', lambda *a, **k: (_ for _ in ()).throw(OSError(errno.ENOSPC, 'No space')))
    elif step == 'fsync':
        monkeypatch.setattr(os, 'fsync', lambda fd: (_ for _ in ()).throw(OSError(errno.EIO, 'I/O error')))
    elif step == 'utime':
        monkeypatch.setattr(os, 'utime', lambda *a, **k: (_ for _ in ()).throw(PermissionError(errno.EPERM, 'Not permitted')))
    elif step == 'rename':
        monkeypatch.setattr(os, 'rename', lambda *a, **k: (_ for _ in ()).throw(PermissionError(errno.EACCES, 'Denied')))
    elif step == 'verify':
        monkeypatch.setattr(archive_pack, 'verify', lambda *a, **k: (_ for _ in ()).throw(archive_pack.PackError('not what was written')))
    else:
        write = archive_pack.write

        def badly(f, project, entries, data_of, **options):
            write(f, project, entries, data_of, **options)
            f.flush()
            size = f.tell()
            if step == 'cut':                       # the last bytes never reached the disk
                f.truncate(size - 2)
            elif step == 'altered':                 # nor these as they were written
                f.seek(size // 2)
                f.write(b'\xff\xff\xff\xff')
            else:                                   # something else was appended
                f.write(b'\0' * 512)
        monkeypatch.setattr(archive_pack, 'write', badly)


@pytest.mark.parametrize('step', ['write', 'fsync', 'utime', 'rename', 'verify', 'cut', 'altered', 'longer'])
def test_a_pack_that_could_not_be_made(flat, monkeypatch, capsys, step):
    """The archives are all there, as they were; neither a pack nor a temporary file is left."""
    state = {name: ((flat / name).stat().st_ino, (flat / name).stat().st_mtime_ns) for name in files(flat)}
    failing(monkeypatch, step)
    assert run(flat) == 1
    monkeypatch.undo()
    assert {name: ((flat / name).stat().st_ino, (flat / name).stat().st_mtime_ns) for name in files(flat)} == state
    err = capsys.readouterr().err.splitlines()
    assert len(err) == 2 and all('cannot be made (' in line and 'are left as they are' in line for line in err)
    assert err[0].startswith(f'sre-archives: {flat / pack_of(ALICE)}: ')
    assert run(flat) == 0 and len(files(flat)) == 3


def test_a_temporary_file_replaced_before_it_is_read_back(flat, monkeypatch, capsys):
    """What is checked, then renamed, is the file that was written and synchronised: not one put
    under its name meanwhile, even with the same bytes."""
    before, real = files(flat), os.open

    def swapped(path, flags, *args, **options):
        if isinstance(path, str) and path.startswith(script.TEMPORARY_PREFIX) and flags == script._FILE:
            dfd = options['dir_fd']
            with open(real(path, os.O_RDONLY, dir_fd=dfd), 'rb') as f:
                content = f.read()
            os.unlink(path, dir_fd=dfd)
            with open(real(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=dfd), 'wb') as f:
                f.write(content)
        return real(path, flags, *args, **options)
    monkeypatch.setattr(os, 'open', swapped)
    assert run(flat) == 1
    monkeypatch.undo()
    assert files(flat) == before
    assert capsys.readouterr().err.count('cannot be made (the temporary file is no longer the one that was written)') == 2


def test_the_new_name_is_synchronised_before_what_it_replaces_goes(flat, monkeypatch):
    """The file twice (its bytes, its time), the rename, the directory, and only then the
    removals: the archives of a pack, the pack of the archives."""
    events = []
    rename, fsync, unlink = os.rename, os.fsync, os.unlink

    def renamed(source, target, **options):
        events.append(('rename', target))
        return rename(source, target, **options)

    def synchronised(fd):
        events.append(('fsync', 'directory' if stat.S_ISDIR(os.fstat(fd).st_mode) else 'file'))
        return fsync(fd)

    def unlinked(path, **options):
        events.append(('unlink', path))
        return unlink(path, **options)
    monkeypatch.setattr(os, 'rename', renamed)
    monkeypatch.setattr(os, 'fsync', synchronised)
    monkeypatch.setattr(os, 'unlink', unlinked)
    assert run(flat) == 0
    made = [('fsync', 'file'), ('fsync', 'file')]
    assert events == [
        *made, ('rename', pack_of(ALICE)), ('fsync', 'directory'), *(('unlink', archive_name(ALICE, d)) for d in A_DATES),
        *made, ('rename', pack_of(BOB)), ('fsync', 'directory'), *(('unlink', archive_name(BOB, d)) for d in B_DATES)]
    del events[:]
    assert run('--unpack', flat / pack_of(BOB)) == 0
    assert events == [
        *(event for d in B_DATES for event in (*made, ('rename', archive_name(BOB, d)), ('fsync', 'directory'))),
        ('fsync', 'directory'), ('unlink', pack_of(BOB))]


def test_a_pack_that_cannot_replace_the_one_of_before(flat, monkeypatch):
    assert run(flat) == 0
    packed = (flat / pack_of(ALICE)).read_bytes()
    new = put(flat, ALICE, '20240516120000')
    failing(monkeypatch, 'cut')
    assert run(flat) == 1
    monkeypatch.undo()
    assert (flat / pack_of(ALICE)).read_bytes() == packed and new.exists() and not temporaries(flat)


@pytest.mark.parametrize('error', [KeyboardInterrupt, SystemExit(143), MemoryError])
def test_an_interrupted_run_leaves_no_temporary_file(flat, monkeypatch, error):
    before = files(flat)

    def interrupted(*args, **options):
        assert temporaries(flat)                    # it is being written
        raise error
    monkeypatch.setattr(archive_pack, 'verify', interrupted)
    with pytest.raises(BaseException) as e:
        run(flat)
    assert e.type is (error if isinstance(error, type) else type(error))
    assert files(flat) == before


def test_sigterm_ends_the_command_as_an_exit(flat):
    with pytest.raises(SystemExit) as e:
        script._terminated(signal.SIGTERM, None)
    assert e.value.code == 128 + signal.SIGTERM


def test_an_archive_that_changed_while_it_was_packed(flat, monkeypatch, capsys):
    """Read first, read again when it is written: not the same file any more."""
    write = archive_pack.write

    def changed(f, project, entries, data_of, **options):
        if project == ALICE:
            put(flat, ALICE, A_DATES[1], grade=42.0)
        return write(f, project, entries, data_of, **options)
    monkeypatch.setattr(archive_pack, 'write', changed)
    assert run(flat) == 1
    assert not (flat / pack_of(ALICE)).exists() and (flat / pack_of(BOB)).exists() and not temporaries(flat)
    assert f'{archive_name(ALICE, A_DATES[1])} changed while it was packed' in capsys.readouterr().err
    monkeypatch.undo()
    assert run(flat) == 0
    assert archive_pack.load(flat / archive_name(ALICE, A_DATES[1]))['total_grade_exo_eval'] == 42.0


def test_an_archive_replaced_after_the_pack_was_made_is_not_removed(flat, monkeypatch, capsys):
    """Each original goes only if it is still the file that was read."""
    rename = os.rename

    def replaced_meanwhile(source, target, **options):
        rename(source, target, **options)
        if target == pack_of(ALICE):
            put(flat, ALICE, A_DATES[1], grade=42.0, mtime=OLD + 999)
    monkeypatch.setattr(os, 'rename', replaced_meanwhile)
    assert run(flat) == 1
    monkeypatch.undo()
    kept = flat / archive_name(ALICE, A_DATES[1])
    assert files(flat) == sorted(['notes.txt', kept.name, pack_of(ALICE), pack_of(BOB)])
    assert f'sre-archives: {kept}: changed since it was read: left there\n' == capsys.readouterr().err
    assert archive_pack.load(kept)['total_grade_exo_eval'] == 42.0
    assert len(archive_pack.manifest(flat / pack_of(ALICE))) == 3


def test_an_archive_that_cannot_be_removed(flat, monkeypatch, capsys):
    unlink = os.unlink

    def denied(path, **options):
        if path == archive_name(ALICE, A_DATES[0]):
            raise PermissionError(errno.EACCES, 'Permission denied')
        return unlink(path, **options)
    monkeypatch.setattr(os, 'unlink', denied)
    before = contents(flat)
    assert run(flat) == 1
    monkeypatch.undo()
    assert files(flat) == sorted(['notes.txt', archive_name(ALICE, A_DATES[0]), pack_of(ALICE), pack_of(BOB)])
    assert contents(flat) == before and 'cannot be removed (' in capsys.readouterr().err


def test_an_archive_gone_meanwhile(flat, monkeypatch):
    """Removed by somebody else between the listing and the reading: packed without it."""
    scandir = os.scandir

    def gone_after(fd):
        found = list(scandir(fd))
        (flat / archive_name(ALICE, A_DATES[2])).unlink(missing_ok=True)
        return iter_entries(found)

    class iter_entries(list):
        def __enter__(self):
            return iter(self)

        def __exit__(self, *exc):
            return False
    monkeypatch.setattr(os, 'scandir', gone_after)
    assert run(flat) == 0
    monkeypatch.undo()
    assert len(archive_pack.manifest(flat / pack_of(ALICE))) == 2


# -- temporary files ----------------------------------------------------------------------------------

def test_the_temporary_file_of_a_killed_run(flat):
    """Removed by a later run once it is a day old; no reader takes it for anything."""
    stale = flat / '.sre-archives.4242.0a1b2c3d.tmp'
    fresh = flat / '.sre-archives.4243.0a1b2c3d.tmp'
    link = flat / '.sre-archives.4244.0a1b2c3d.tmp'        # as old, and no file
    other = flat / '.sre-archives.notes'                   # as old, other names
    foreign = flat / 'other.tmp'
    for path in (stale, fresh, other, foreign):
        path.write_bytes(b'x' * 100)
    link.symlink_to(flat / 'notes.txt')
    for path in (stale, other, foreign, link):
        os.utime(path, (OLD, OLD), follow_symlinks=False)
    assert len(archive_summary.scan_archive_dirs([str(flat)])) == 5
    assert len(archives_of_directory(flat)) == 5
    assert run(flat) == 0
    assert temporaries(flat) == [fresh.name, link.name, other.name]
    assert foreign.exists() and link.is_symlink() and (flat / 'notes.txt').read_text() == 'notes'


def test_the_name_of_a_temporary_file_fits_beside_the_longest_pack(tmp_path):
    """The name of a pack may be as long as a name can be."""
    assert len(script.temporary_name()) < 40 and script.temporary_name() != script.temporary_name()
    user = 'u' * (255 - len(archive_name(rln('20240516100000', 'sre@dhcp.py', ''), A_DATES[0])))
    long = rln('20240516100000', 'sre@dhcp.py', user)
    assert len(archive_name(long, A_DATES[0])) == 255
    d = tmp_path / 'archives'
    try:
        put(d, long, A_DATES[0])
        put(d, long, A_DATES[1])
    except OSError:
        pytest.skip("no name of 255 bytes on this file system")
    before = contents(d)
    assert run(d) == 0
    assert files(d) == [pack_of(long)] and contents(d) == before


# -- the options ----------------------------------------------------------------------------------------

def test_keep_originals(flat, capsys):
    before = contents(flat)
    names = files(flat)
    assert run('--keep-originals', flat) == 0
    assert files(flat) == sorted([*names, pack_of(ALICE), pack_of(BOB)]) and contents(flat) == before
    assert capsys.readouterr().out.endswith(' (the originals are kept)\n')
    assert run('--keep-originals', flat) == 0
    assert capsys.readouterr().out == f'{flat}: nothing to pack\n'
    assert run(flat) == 0
    assert files(flat) == sorted(['notes.txt', pack_of(ALICE), pack_of(BOB)]) and contents(flat) == before
    assert capsys.readouterr().out == (f'{flat}: 0 archive(s) of 0 project(s) packed, 5 file(s) that were already '
                                       f'in a pack removed\n')


def test_dry_run(flat, capsys):
    before = {name: (flat / name).stat().st_mtime_ns for name in files(flat)}
    stamp = flat.stat().st_mtime_ns
    assert run('--dry-run', '-v', flat) == 0
    assert {name: (flat / name).stat().st_mtime_ns for name in files(flat)} == before
    assert flat.stat().st_mtime_ns == stamp
    assert capsys.readouterr().out.splitlines() == [
        f'{flat / pack_of(ALICE)}: 3 archive(s) to pack', f'{flat / pack_of(BOB)}: 2 archive(s) to pack',
        f'{flat}: 5 archive(s) of 2 project(s) to pack']
    assert run('-n', '--older-than', '0', flat) == 0


def test_quiet_and_verbose(flat, capsys):
    assert run('-q', flat) == 0
    assert capsys.readouterr() == ('', '')
    put(flat, ALICE, '20240516120000')
    bad = flat / archive_name(BOB, '20240516120000')
    bad.write_bytes(b'')
    os.utime(bad, (OLD, OLD))
    assert run('-q', flat) == 1
    out, err = capsys.readouterr()
    assert out == '' and err.startswith(f'sre-archives: {bad}: cannot be read')


def test_the_level_of_a_pack(flat, tmp_path, monkeypatch):
    levels, original = [], archive_pack.compression_params

    def spy(level=None):
        levels.append(level)
        return original(level)
    monkeypatch.setattr(archive_pack, 'compression_params', spy)
    assert run(flat) == 0 and levels == [None, None]
    assert params.archive_pack_level == 19
    other = tmp_path / 'other'
    put(other, ALICE, A_DATES[0])
    put(other, ALICE, A_DATES[1])
    assert run('--level', '3', other) == 0 and levels[2:] == [3]


@pytest.mark.parametrize('arguments', [
    [], ['{missing}'], ['{file}'], ['--older-than', '-1', '{flat}'], ['--older-than', 'week', '{flat}'],
    ['--older-than', 'inf', '{flat}'], ['--older-than', 'nan', '{flat}'], ['--level', '0', '{flat}'],
    ['--level', '23', '{flat}'], ['-v', '-q', '{flat}'], ['--unpack', '--check', '{flat}'],
    ['--unpack', '--older-than', '3', '{flat}'], ['--unpack', '--keep-originals', '{flat}'],
    ['--check', '--level', '3', '{flat}'], ['--check', '--dry-run', '{flat}'], ['--unpack', '{file}'],
    ['--check', '{missing}'], ['{flat}', '{missing}']])
def test_a_wrong_command_changes_nothing(flat, tmp_path, arguments, capsys):
    before = files(flat)
    places = {'flat': flat, 'missing': tmp_path / 'missing', 'file': flat / 'notes.txt'}
    with pytest.raises(SystemExit) as e:
        run(*(argument.format(**places) for argument in arguments))
    assert e.value.code == 2 and files(flat) == before
    assert capsys.readouterr().out == ''


def test_a_link_named_as_a_pack_is_no_argument(flat, tmp_path):
    assert run(flat) == 0
    link = tmp_path / pack_of(ALICE)
    link.symlink_to(flat / pack_of(ALICE))
    for mode in ('--unpack', '--check'):
        with pytest.raises(SystemExit) as e:
            run(mode, link)
        assert e.value.code == 2


# -- the directories looked at ------------------------------------------------------------------------

@pytest.fixture
def nested(tmp_path):
    """Two archives of ALICE in each of these directories."""
    base = tmp_path / 'archives'
    for where in ('', DAY, f'{DAY}/{BOB}', BOB, f'{BOB}/sub', 'course', 'course/deeper', f'{DAY}/2024-05-17',
                  '.hidden', 'lost+found', f'course/{DAY}/{BOB}'):
        put(base / where, ALICE, A_DATES[0])
        put(base / where, ALICE, A_DATES[1])
    put(tmp_path / 'elsewhere', ALICE, A_DATES[0])
    put(tmp_path / 'elsewhere', ALICE, A_DATES[1])
    (base / 'link').symlink_to(tmp_path / 'elsewhere')
    (base / '2024-05-18').symlink_to(tmp_path / 'elsewhere')
    return base


def packed_in(base):
    return sorted(os.path.dirname(name) for name in files(base) if archive_pack.is_pack(name))


LEVELS = ['', DAY, f'{DAY}/{BOB}', BOB]


@pytest.mark.parametrize('options, expected', [
    ([], LEVELS),
    (['-r'], [*LEVELS, f'{BOB}/sub', 'course', 'course/deeper', f'{DAY}/2024-05-17', f'course/{DAY}',
              f'course/{DAY}/{BOB}'])])
def test_the_levels_a_reader_of_an_archive_directory_reads(nested, tmp_path, options, expected, capsys):
    """And with -r every subdirectory; never through a link, a hidden directory, lost+found."""
    put(nested / 'course' / DAY, ALICE, A_DATES[0])
    put(nested / 'course' / DAY, ALICE, A_DATES[1])
    assert run(*options, nested) == 0
    assert packed_in(nested) == sorted(expected)
    assert files(tmp_path / 'elsewhere') == [archive_name(ALICE, date) for date in A_DATES[:2]]
    assert f'{2 * len(expected)} archive(s) of {len(expected)} project(s) packed' in capsys.readouterr().out


@pytest.mark.parametrize('given, expected', [(DAY, [DAY, f'{DAY}/{BOB}']), (BOB, [BOB]),
                                             ('course', ['course', f'course/{DAY}/{BOB}'])])
def test_a_directory_of_a_lower_level_given_itself(nested, given, expected):
    os.utime(nested / given, (OLD, OLD))
    assert run(nested / given) == 0
    assert packed_in(nested) == expected
    assert ((nested / given).stat().st_mtime == OLD) == (given == BOB)      # a project keeps its time


def test_the_directory_of_a_project_in_the_one_of_another(tmp_path):
    """No layout of an archive directory puts one there: entered with -r only."""
    base = tmp_path / 'archives'
    for where in (BOB, f'{BOB}/{ALICE}', f'{DAY}/{BOB}', f'{DAY}/{BOB}/{ALICE}'):
        put(base / where, ALICE, A_DATES[0])
        put(base / where, ALICE, A_DATES[1])
    assert run(base) == 0
    assert packed_in(base) == sorted([BOB, f'{DAY}/{BOB}'])
    assert run('-r', base) == 0
    assert packed_in(base) == sorted([BOB, f'{BOB}/{ALICE}', f'{DAY}/{BOB}', f'{DAY}/{BOB}/{ALICE}'])


def test_a_subdirectory_that_became_a_link_is_not_entered(nested, tmp_path, monkeypatch, capsys):
    """Between its listing and its opening: nothing is done behind the link, and nothing is
    reported (the directory is gone)."""
    listing = script.listing

    def with_the_link(dfd):
        files_, subdirectories, names = listing(dfd)
        if '2024-05-18' in names:
            subdirectories = sorted([*subdirectories, '2024-05-18'])
        return files_, subdirectories, names
    monkeypatch.setattr(script, 'listing', with_the_link)
    assert run(nested) == 0
    assert packed_in(nested) == sorted(LEVELS)
    assert files(tmp_path / 'elsewhere') == [archive_name(ALICE, date) for date in A_DATES[:2]]
    assert capsys.readouterr().err == ''


def test_the_depth_of_a_recursive_run_is_bounded(tmp_path, monkeypatch):
    monkeypatch.setattr(script, 'MAX_DEPTH', 2)
    base = tmp_path / 'archives'
    for where in ('', 'a', 'a/b', 'a/b/c'):
        put(base / where, ALICE, A_DATES[0])
        put(base / where, ALICE, A_DATES[1])
    assert run('-r', base) == 0
    assert packed_in(base) == ['', 'a', 'a/b']


def test_a_subdirectory_that_cannot_be_read(nested, monkeypatch, capsys):
    """Reported; the others are done."""
    if os.geteuid() == 0:
        pytest.skip("root reads every directory")
    (nested / DAY).chmod(0)
    try:
        assert run(nested) == 1
    finally:
        (nested / DAY).chmod(0o700)
    assert packed_in(nested) == ['', BOB]
    assert capsys.readouterr().err == f'sre-archives: {nested / DAY}: {os.strerror(errno.EACCES)}\n'


def test_a_subdirectory_of_another_account(nested, monkeypatch, capsys):
    """What would be made there would not belong to the account that writes there."""
    target, fstat = os.stat(nested / DAY), os.fstat

    def other_owner(fd):
        st = fstat(fd)
        if (st.st_dev, st.st_ino) == (target.st_dev, target.st_ino):
            return os.stat_result([*st[:4], st.st_uid + 1, *st[5:]])
        return st
    monkeypatch.setattr(os, 'fstat', other_owner)
    assert run(nested) == 1
    monkeypatch.undo()
    assert packed_in(nested) == ['', f'{DAY}/{BOB}', BOB]
    assert capsys.readouterr().err == (f'sre-archives: {nested / DAY}: belongs to another account than the directory '
                                       f'given; name it itself\n')


def test_the_packs_of_a_subdirectory_of_another_account_are_not_unpacked(nested, monkeypatch, capsys):
    """The files would not belong to the account that writes there; reading them is for whoever can."""
    assert run(nested) == 0
    target, fstat = os.stat(nested / DAY), os.fstat

    def other_owner(fd):
        st = fstat(fd)
        if (st.st_dev, st.st_ino) == (target.st_dev, target.st_ino):
            return os.stat_result([*st[:4], st.st_uid + 1, *st[5:]])
        return st
    monkeypatch.setattr(os, 'fstat', other_owner)
    capsys.readouterr()
    assert run('--check', nested) == 0 and run('--unpack', '--dry-run', nested) == 0
    assert capsys.readouterr().err == '' and packed_in(nested) == sorted(LEVELS)
    assert run('--unpack', nested) == 1
    monkeypatch.undo()
    assert packed_in(nested) == [DAY]
    assert capsys.readouterr().err == (f'sre-archives: {nested / DAY}: belongs to another account than the directory '
                                       f'given; name it itself\n')


# -- who runs it --------------------------------------------------------------------------------------

@pytest.mark.parametrize('mode', [[], ['--unpack']])
def test_another_account_than_the_owner_is_refused(flat, monkeypatch, mode):
    assert run(flat) == 0 or True
    before = files(flat)
    monkeypatch.setattr(os, 'geteuid', lambda: flat.stat().st_uid + 1)
    with pytest.raises(SystemExit) as e:
        run(*mode, flat)
    assert e.value.code == 2 and files(flat) == before
    assert run('--check', flat) == 0                    # reading is for whoever can read
    assert run('--dry-run', '--unpack', flat) == 0


@pytest.mark.parametrize('mode', [[], ['--unpack'], ['--check']])
def test_the_identity_root_takes_and_gives_back(flat, monkeypatch, mode):
    """The calls, in the only order that works (the user last, and first on the way back); the
    work is done in between."""
    if mode:
        assert run(flat) == 0
    st, calls = flat.stat(), []
    if st.st_uid == 0:
        pytest.skip("run by root: test_root_works_as_the_owner does it for real")
    monkeypatch.setattr(os, 'geteuid', lambda: 0)
    monkeypatch.setattr(os, 'getegid', lambda: 7)
    monkeypatch.setattr(os, 'getgroups', lambda: [7, 8])
    for name in ('setgroups', 'setegid', 'seteuid'):
        monkeypatch.setattr(os, name, lambda value, name=name: calls.append((name, value)))
    scandir = os.scandir

    def spy(path):
        calls.append('work')
        return scandir(path)
    monkeypatch.setattr(os, 'scandir', spy)
    assert run(*mode, flat) == 0
    assert [call for call in calls if call != 'work'] == [
        ('setgroups', []), ('setegid', st.st_gid), ('seteuid', st.st_uid),
        ('seteuid', 0), ('setegid', 7), ('setgroups', [7, 8])]
    assert calls[3] == 'work' and calls[-4] == 'work'


@pytest.mark.skipif(os.geteuid() != 0, reason="root only")
def test_root_works_as_the_owner(tmp_path):
    tmp_path.chmod(0o755)
    for parent in tmp_path.parents:         # the directories of pytest are private to root
        if 'pytest' in parent.name:
            parent.chmod(0o755)
    d = tmp_path / 'archives'
    for date in A_DATES:
        path = put(d, ALICE, date)
        os.chown(path, 12345, 12346)
    os.chown(d, 12345, 12346)
    assert run(d) == 0
    st = (d / pack_of(ALICE)).stat()
    assert (st.st_uid, st.st_gid, st.st_mode & 0o7777) == (12345, 12346, 0o600) and files(d) == [pack_of(ALICE)]
    assert run('--unpack', d) == 0
    st = (d / archive_name(ALICE, A_DATES[0])).stat()
    assert (st.st_uid, st.st_gid, st.st_mode & 0o7777) == (12345, 12346, 0o600)
    assert os.geteuid() == 0 and os.getegid() == 0


def test_two_runs_on_one_directory(flat, capsys):
    """The second says so and leaves; reading goes on."""
    before = files(flat)
    fd = os.open(flat, os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert run(flat) == 1
        assert files(flat) == before
        assert capsys.readouterr().err == f'sre-archives: {flat}: another sre-archives is at work on it; nothing done there\n'
        assert run('--dry-run', flat) == 0 and run('--check', flat) == 0
    finally:
        os.close(fd)
    assert run(flat) == 0 and len(files(flat)) == 3
    fd = os.open(flat, os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert run('--unpack', flat) == 1 and len(files(flat)) == 3
    finally:
        os.close(fd)


def test_a_file_system_without_locks(flat, monkeypatch):
    """Two runs at once make the same packs: the run goes on without one."""
    monkeypatch.setattr(fcntl, 'flock', lambda fd, how: (_ for _ in ()).throw(OSError(errno.ENOLCK, 'No locks')))
    assert run(flat) == 0 and len(files(flat)) == 3


def test_run_as_a_command(flat):
    result = subprocess.run([sys.executable, str(SCRIPT), '-v', str(flat)], capture_output=True, text=True, cwd='/')
    assert (result.returncode, result.stderr) == (0, '')
    assert len(result.stdout.splitlines()) == 3 and len(files(flat)) == 3
    result = subprocess.run([sys.executable, str(SCRIPT), '--check', str(flat / pack_of(ALICE))], capture_output=True,
                            text=True, cwd='/')
    assert (result.returncode, result.stdout) == (0, f'{flat / pack_of(ALICE)}: 1 pack(s) checked, 3 archive(s)\n')
    result = subprocess.run([sys.executable, str(SCRIPT), '--help'], capture_output=True, text=True, cwd='/')
    assert result.returncode == 0 and '--older-than DAYS' in result.stdout


# -- unpacking ----------------------------------------------------------------------------------------

def test_unpack_gives_the_archives_back(flat, capsys):
    before = contents(flat)
    names = files(flat)
    assert run(flat) == 0
    capsys.readouterr()
    old = os.umask(0)
    try:
        assert run('--unpack', flat) == 0
    finally:
        os.umask(old)
    assert files(flat) == names and contents(flat) == before
    assert capsys.readouterr() == (f'{flat}: 5 archive(s) of 2 pack(s) unpacked\n', '')
    for name in names[:-1]:
        path = flat / name
        assert path.stat().st_mode & 0o7777 == 0o600
        assert path.read_bytes() == archive_pack.compress_archive(before[name][0])      # as an evaluation writes it
        assert archive_summary.read_archive(str(path))[params.running_lab_name_keyword] in (ALICE, BOB)
    assert run(flat) == 0 and contents(flat) == before                                  # and back again


def test_unpack_one_pack(flat, capsys):
    assert run(flat) == 0
    pack = flat / pack_of(ALICE)
    capsys.readouterr()
    assert run('--unpack', '-v', pack) == 0
    assert files(flat) == sorted(['notes.txt', pack_of(BOB), *(archive_name(ALICE, date) for date in A_DATES)])
    assert capsys.readouterr().out.splitlines() == [f'{pack}: 3 archive(s) unpacked',
                                                    f'{pack}: 3 archive(s) of 1 pack(s) unpacked']
    with pytest.raises(SystemExit):
        run('--unpack', pack)                           # it is gone


def test_unpack_dry_run(flat, capsys):
    assert run(flat) == 0
    before = {name: (flat / name).stat().st_ino for name in files(flat)}
    capsys.readouterr()
    assert run('--unpack', '--dry-run', '-v', flat) == 0
    assert {name: (flat / name).stat().st_ino for name in files(flat)} == before
    assert capsys.readouterr().out.splitlines() == [
        f'{flat / pack_of(ALICE)}: 3 archive(s) to unpack', f'{flat / pack_of(BOB)}: 2 archive(s) to unpack',
        f'{flat}: 5 archive(s) of 2 pack(s) to unpack']


def test_unpack_every_level(tmp_path):
    base, entry = written(tmp_path, '@@@day@@@start')
    before, names = contents(base), files(base)
    times = {p: p.stat().st_mtime for p in base.rglob('*') if p.is_dir() and script.is_project(p.name)}
    for directory in times:
        os.utime(directory, (OLD + 500, OLD + 500))
    assert run(base) == 0 and files(base) != names
    assert run('--unpack', base) == 0
    assert files(base) == names and contents(base) == before
    assert {p.stat().st_mtime for p in times} == {OLD + 500}


def test_unpack_gives_its_time_back_to_the_directory_of_a_project_only(nested):
    """The portal reads a directory again when its time moved: only then does it find the files."""
    assert run(nested) == 0
    for where in LEVELS:
        os.utime(nested / where, (OLD + 500, OLD + 500))
    assert run('--unpack', nested) == 0 and packed_in(nested) == []
    assert {where: (nested / where).stat().st_mtime == OLD + 500 for where in LEVELS} == {
        '': False, DAY: False, f'{DAY}/{BOB}': True, BOB: True}


def test_unpack_beside_files_that_are_already_there(flat, capsys):
    """Those of an interrupted run, the same as in the pack: left as they are."""
    before = contents(flat)
    assert run('--keep-originals', flat) == 0
    (flat / archive_name(ALICE, A_DATES[1])).unlink()
    kept = (flat / archive_name(ALICE, A_DATES[0])).stat().st_ino
    assert run('--unpack', flat) == 0
    assert contents(flat) == before and not [name for name in files(flat) if archive_pack.is_pack(name)]
    assert (flat / archive_name(ALICE, A_DATES[0])).stat().st_ino == kept


def test_unpack_never_writes_over_another_content(flat, capsys):
    assert run(flat) == 0
    other = put(flat, ALICE, A_DATES[1], grade=77.0)
    capsys.readouterr()
    assert run('--unpack', flat) == 1
    assert sorted(name for name in files(flat) if name.endswith('.zst')) == sorted(
        [other.name, *(archive_name(BOB, date) for date in B_DATES)])
    assert (flat / pack_of(ALICE)).exists() and not (flat / pack_of(BOB)).exists()
    assert archive_pack.load(other)['total_grade_exo_eval'] == 77.0
    out, err = capsys.readouterr()
    assert err == (f'sre-archives: {other}: a file with another content than the archive of {pack_of(ALICE)}: '
                   f'the pack is left as it is\n')
    assert out == f'{flat}: 2 archive(s) of 1 pack(s) unpacked\n'


@pytest.mark.parametrize('step', ['fsync', 'rename', 'read back', 'damaged'])
def test_an_unpacking_that_fails_keeps_the_pack(flat, monkeypatch, capsys, step):
    assert run(flat) == 0
    packs = {name: (flat / name).read_bytes() for name in files(flat) if archive_pack.is_pack(name)}
    if step == 'damaged':
        (flat / pack_of(ALICE)).write_bytes(packs[pack_of(ALICE)][:-3])
        packs[pack_of(ALICE)] = packs[pack_of(ALICE)][:-3]
    elif step == 'read back':
        monkeypatch.setattr(archive_pack, 'compress_archive', lambda data: zstd.ZstdCompressor().compress(data + b'\0'))
    else:
        failing(monkeypatch, step)
    capsys.readouterr()
    assert run('--unpack', flat) == 1
    monkeypatch.undo()
    assert {name: (flat / name).read_bytes() for name in files(flat) if archive_pack.is_pack(name)} == (
        packs if step != 'damaged' else {pack_of(ALICE): packs[pack_of(ALICE)]})
    assert not temporaries(flat)
    err = capsys.readouterr().err
    assert f'sre-archives: {flat / pack_of(ALICE)}: ' in err
    if step == 'read back':
        assert err.count('is not read back as it was written') == 2
        assert not [name for name in files(flat) if name.endswith(params.archive_suffix)]
    if step == 'damaged':
        assert not (flat / archive_name(ALICE, A_DATES[0])).exists()        # read whole before anything is written


def test_unpack_reads_every_archive_once_more_before_its_pack_goes(flat, monkeypatch, capsys):
    assert run(flat) == 0
    write_file, target = script.write_file, archive_name(ALICE, A_DATES[1])

    def then_changed(dfd, name, mtime, fill):
        st = write_file(dfd, name, mtime, fill)
        if name == target:
            put(flat, ALICE, A_DATES[1], grade=77.0)
        return st
    monkeypatch.setattr(script, 'write_file', then_changed)
    capsys.readouterr()
    assert run('--unpack', flat) == 1
    monkeypatch.undo()
    assert (flat / pack_of(ALICE)).exists() and not (flat / pack_of(BOB)).exists()
    assert capsys.readouterr().err == (f'sre-archives: {flat / pack_of(ALICE)}: {target} is not what the pack holds: '
                                       f'the pack is kept\n')


def test_a_pack_replaced_while_it_was_unpacked_is_kept(flat, monkeypatch, capsys):
    """The pack that goes is the one that was read."""
    assert run(flat) == 0
    pack, write_file = flat / pack_of(ALICE), script.write_file

    def then_replaced(dfd, name, mtime, fill):
        st = write_file(dfd, name, mtime, fill)
        if name == archive_name(ALICE, A_DATES[-1]):
            content = pack.read_bytes()
            pack.unlink()
            pack.write_bytes(content)
        return st
    monkeypatch.setattr(script, 'write_file', then_replaced)
    capsys.readouterr()
    assert run('--unpack', flat) == 1
    monkeypatch.undo()
    assert pack.exists() and all((flat / archive_name(ALICE, date)).exists() for date in A_DATES)
    assert capsys.readouterr().err == f'sre-archives: {pack}: changed while it was unpacked: kept\n'
    assert run('--unpack', flat) == 0 and not pack.exists()


def test_unpack_refuses_a_pack_under_the_name_of_another_project(flat, capsys):
    assert run(flat) == 0
    wrong = flat / pack_of(ALICE)
    wrong.write_bytes((flat / pack_of(BOB)).read_bytes())
    state = wrong.read_bytes()
    capsys.readouterr()
    assert run('--unpack', flat) == 1
    assert wrong.read_bytes() == state and not (flat / pack_of(BOB)).exists()
    assert sorted(name for name in files(flat) if name.endswith(params.archive_suffix)) == [
        archive_name(BOB, date) for date in B_DATES]
    assert capsys.readouterr().err == f'sre-archives: {wrong}: the pack of another project ({BOB})\n'


@pytest.mark.parametrize('unpack', [False, True])
def test_a_pack_gone_before_it_is_looked_at(flat, capsys, unpack):
    """The command checked it was there; it is told when it no longer is."""
    assert run(flat) == 0
    pack = flat / pack_of(ALICE)
    pack.unlink()
    capsys.readouterr()
    assert script.unpack_or_check(script.Run(), str(pack), unpack=unpack) is False
    assert capsys.readouterr().err == f'sre-archives: {pack}: not a pack of archives\n'
    assert (flat / pack_of(BOB)).exists()


# -- checking -----------------------------------------------------------------------------------------

def test_check_reads_every_pack(tmp_path, capsys):
    base, _entry = written(tmp_path, '@@@day@@@start')
    assert run(base) == 0
    before = {name: (base / name).stat().st_mtime_ns for name in files(base)}
    capsys.readouterr()
    assert run('--check', '-v', base) == 0
    out = capsys.readouterr().out.splitlines()
    assert len(out) == 4 and out[-1] == f'{base}: 3 pack(s) checked, 7 archive(s)'
    assert re.fullmatch(re.escape(f'{base / DAY / ALICE / pack_of(ALICE)}: 3 archive(s), ') + r'[0-9.]+ (B|KiB) once decompressed',
                        out[0])
    assert {name: (base / name).stat().st_mtime_ns for name in files(base)} == before


@pytest.mark.parametrize('damage', ['cut', 'bit', 'garbage', 'another project', 'longer'])
def test_check_tells_a_damaged_pack(flat, capsys, damage):
    assert run(flat) == 0
    pack = flat / pack_of(ALICE)
    whole = pack.read_bytes()
    if damage == 'cut':
        pack.write_bytes(whole[:-1])
    elif damage == 'bit':
        pack.write_bytes(whole[:len(whole) // 2] + bytes([whole[len(whole) // 2] ^ 0xff]) + whole[len(whole) // 2 + 1:])
    elif damage == 'garbage':
        pack.write_bytes(b'garbage')
    elif damage == 'another project':
        pack.write_bytes((flat / pack_of(BOB)).read_bytes())
    else:
        pack.write_bytes(whole + b'\0')
    state = pack.read_bytes()
    capsys.readouterr()
    assert run('--check', flat) == 1
    out, err = capsys.readouterr()
    assert out == f'{flat}: 1 pack(s) checked, 2 archive(s)\n'
    assert err.startswith(f'sre-archives: {pack}: ') and len(err.splitlines()) == 1
    assert pack.read_bytes() == state and len(files(flat)) == 3
    assert run('--check', flat / pack_of(BOB)) == 0 and run('--check', pack) == 1
