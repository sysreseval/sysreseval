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

from archive_helpers import archive_bytes, archive_name, pack_archives, rln, write_archive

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
    ['--check', '{missing}'], ['{flat}', '{missing}'], ['--unpack', '--replace-directories', '{flat}'],
    ['--check', '--replace-directories', '{flat}'], ['--replace-directories', '--keep-originals', '{flat}']])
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
    assert re.fullmatch(re.escape(f'{base / DAY / ALICE / pack_of(ALICE)}: 3 archive(s), ')
                        + r'[0-9.]+ (B|KiB) once decompressed, from the directory of its project', out[0])
    assert {name: (base / name).stat().st_mtime_ns for name in files(base)} == before


def test_check_tells_a_pack_made_in_the_directory_of_its_project_only(flat, capsys):
    assert run(flat) == 0
    capsys.readouterr()
    assert run('--check', '-v', flat) == 0
    assert re.fullmatch(re.escape(f'{flat / pack_of(ALICE)}: 3 archive(s), ') + r'[0-9.]+ (B|KiB) once decompressed',
                        capsys.readouterr().out.splitlines()[0])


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


# -- the directory of a project replaced by its pack ---------------------------------------------------

REPLACED = ['@@@start', '@@@day@@@start', '@@@daystart@@@start']
A_ALL = [*A_DATES, '20240517090000', '20240517090100']         # the evaluations of ALICE that `written` writes


def project_directories(base):
    return sorted(p for p in base.rglob('*') if p.is_dir() and not p.is_symlink() and script.is_project(p.name))


def marked(pack) -> bool:
    """Whether the pack says it was made in a directory named as its project."""
    with open(pack, 'rb') as f:
        return archive_pack.in_project_directory(f)


def above(found):
    """*found* (what `contents` gives) with each archive one directory above."""
    return {os.path.join(os.path.dirname(os.path.dirname(name)), os.path.basename(name)): value
            for name, value in found.items()}


def tree(base):
    """Every name under *base* with its file and its time: what a run that changes nothing leaves."""
    return {str(p.relative_to(base)): (p.lstat().st_ino, p.lstat().st_mtime_ns) for p in [base, *base.rglob('*')]}


def of_another_account(monkeypatch, path):
    """Make `os.fstat` tell that *path* belongs to another account."""
    target, fstat = os.stat(path), os.fstat

    def other_owner(fd):
        st = fstat(fd)
        if (st.st_dev, st.st_ino) == (target.st_dev, target.st_ino):
            return os.stat_result([*st[:4], st.st_uid + 1, *st[5:]])
        return st
    monkeypatch.setattr(os, 'fstat', other_owner)


@pytest.mark.parametrize('suffix', LAYOUTS)
def test_a_pack_made_in_the_directory_of_its_project_says_so(tmp_path, suffix):
    """With or without the option; without it nothing moves."""
    base, _entry = written(tmp_path, suffix)
    where = {os.path.dirname(name) for name in files(base)}
    assert run(base) == 0
    packs = [base / name for name in files(base)]
    assert packs and {str(pack.parent.relative_to(base)).replace('.', '', 1) if pack.parent == base
                      else str(pack.parent.relative_to(base)) for pack in packs} == where
    for pack in packs:
        assert marked(pack) is (pack.parent.name == archive_pack.project_of_pack(pack.name))
        assert marked(pack) is suffix.endswith('@@@start')


def test_a_pack_in_the_directory_of_another_project_does_not_say_so(nested):
    """Nor is such a directory ever replaced: its own pack is not what it holds."""
    assert run('--replace-directories', nested) == 0
    assert packed_in(nested) == sorted(LEVELS)
    assert not any(marked(nested / where / pack_of(ALICE)) for where in LEVELS)


def test_a_pack_keeps_what_it_says_when_archives_join_it(tmp_path):
    """Also in a directory that is not the one of its project, where it was moved by hand."""
    base, _entry = written(tmp_path, '@@@start')
    assert run(base) == 0
    elsewhere = tmp_path / 'elsewhere'
    elsewhere.mkdir()
    pack = elsewhere / pack_of(ALICE)
    (base / ALICE / pack_of(ALICE)).rename(pack)
    put(elsewhere, ALICE, '20240518100000')
    assert run(elsewhere) == 0
    assert files(elsewhere) == [pack.name] and marked(pack) and len(archive_pack.manifest(pack)) == 6


@pytest.mark.parametrize('suffix', REPLACED)
def test_the_directory_of_a_project_is_replaced_by_its_pack(tmp_path, suffix, capsys):
    base, entry = written(tmp_path, suffix)
    before = contents(base)
    listed = sorted(map(os.path.basename, archive_summary.scan_archive_dirs([entry])))
    directories = project_directories(base)
    parents = {directory.parent for directory in directories}
    assert len(directories) == (3 if suffix == '@@@day@@@start' else 2) and len(listed) == 7
    for directory in (base, *parents):
        os.utime(directory, (OLD, OLD))
    assert run('--replace-directories', base) == 0
    out, err = capsys.readouterr()
    assert err == '' and re.fullmatch(
        re.escape(f'{base}: 7 archive(s) of {len(directories)} project(s) packed, ') + r'[0-9.]+ (B|KiB) -> [0-9.]+ (B|KiB)'
        + re.escape(f', {len(directories)} directories replaced by their packs\n'), out)
    assert project_directories(base) == []
    packs = [directory.parent / pack_of(directory.name) for directory in directories]
    assert files(base) == sorted(str(pack.relative_to(base)) for pack in packs)
    # each evaluation once, where its pack is, and under the path it had
    assert contents(base) == above(before)
    for name, (data, mtime) in before.items():
        assert not (base / name).exists() and archive_pack.exists(base / name)
        assert archive_pack.read_bytes(base / name) == data and archive_pack.getmtime(base / name) == mtime
    assert sorted(map(os.path.basename, archive_summary.scan_archive_dirs([entry]))) == listed
    # the pack: the file that was in the directory, as old as its newest archive
    for pack in packs:
        st = pack.stat()
        assert marked(pack) and (st.st_mode & 0o7777, st.st_nlink, st.st_uid) == (0o600, 1, os.geteuid())
        assert st.st_mtime == max(entry.mtime for entry in archive_pack.manifest(pack))
    # the directory it is in now has the time of now: the portal reads it again and finds the pack
    assert all(parent.stat().st_mtime > OLD + 1000 for parent in parents)
    assert (base.stat().st_mtime == OLD) is (base not in parents)
    assert run('--check', base) == 0 and not temporaries(base)


def test_a_second_run_changes_nothing(tmp_path, capsys):
    base, _entry = written(tmp_path, '@@@day@@@start')
    assert run('--replace-directories', base) == 0
    state = tree(base)
    capsys.readouterr()
    assert run('--replace-directories', base) == 0
    assert tree(base) == state
    assert capsys.readouterr() == (f'{base}: nothing to pack\n', '')
    assert run('--replace-directories', '-n', base) == 0 and tree(base) == state
    assert capsys.readouterr() == (f'{base}: 0 archive(s) of 0 project(s) to pack\n', '')


def test_the_pack_of_an_earlier_run_is_put_above_as_it_is(tmp_path, capsys):
    """The same file under another name: nothing is written again."""
    base, _entry = written(tmp_path, '@@@start')
    assert run(base) == 0
    before = contents(base)
    made = {project: (base / project / pack_of(project)).stat().st_ino for project in (ALICE, BOB)}
    capsys.readouterr()
    assert run('--replace-directories', '-v', base) == 0
    assert files(base) == sorted([pack_of(ALICE), pack_of(BOB)]) and project_directories(base) == []
    assert {project: (base / pack_of(project)).stat().st_ino for project in (ALICE, BOB)} == made
    assert contents(base) == above(before)
    assert capsys.readouterr() == (
        f'{base / ALICE}: replaced by {base / pack_of(ALICE)}\n{base / BOB}: replaced by {base / pack_of(BOB)}\n'
        f'{base}: nothing to pack, 2 directories replaced by their packs\n', '')


def test_one_directory_replaced(tmp_path, capsys):
    base = tmp_path / 'archives'
    put(base / ALICE, ALICE, A_DATES[0])
    put(base / ALICE, ALICE, A_DATES[1])
    assert run(base) == 0
    capsys.readouterr()
    assert run('--replace-directories', base) == 0
    assert capsys.readouterr() == (f'{base}: nothing to pack, 1 directory replaced by its pack\n', '')
    assert os.listdir(base) == [pack_of(ALICE)]
    assert run('--replace-directories', '-q', base) == 0 and capsys.readouterr() == ('', '')


def test_a_pack_made_before_packs_told_their_directory(tmp_path, capsys):
    """Written again once, to say it: `--unpack` could not give the directory back otherwise."""
    base, _entry = written(tmp_path, '@@@start')
    before = contents(base)
    for directory in project_directories(base):
        pack_archives(directory)                # made with the library alone, as before the key existed
    assert files(base) == sorted([f'{ALICE}/{pack_of(ALICE)}', f'{BOB}/{pack_of(BOB)}'])
    assert not marked(base / ALICE / pack_of(ALICE)) and not marked(base / BOB / pack_of(BOB))
    times = {project: (base / project / pack_of(project)).stat().st_mtime for project in (ALICE, BOB)}
    assert run('--replace-directories', base) == 0
    assert files(base) == sorted([pack_of(ALICE), pack_of(BOB)]) and project_directories(base) == []
    assert marked(base / pack_of(ALICE)) and marked(base / pack_of(BOB))
    assert {project: (base / pack_of(project)).stat().st_mtime for project in (ALICE, BOB)} == times
    assert contents(base) == above(before)
    assert run('--check', base) == 0 and not temporaries(base)
    assert capsys.readouterr().err == ''


def test_without_the_option_such_a_pack_is_left_as_it_is(tmp_path):
    base, _entry = written(tmp_path, '@@@start')
    for directory in project_directories(base):
        pack_archives(directory)
    state = tree(base)
    assert run(base) == 0 and tree(base) == state
    assert run('--replace-directories', '--dry-run', base) == 0 and tree(base) == state


@pytest.mark.parametrize('other', ['a note', 'a recording', 'a subdirectory', 'a hidden file', 'a link',
                                   'the archive of another project', 'a temporary file', 'the pack of another project'])
def test_a_directory_that_holds_anything_else_keeps_its_pack(tmp_path, other, capsys):
    base, _entry = written(tmp_path, '@@@start')
    directory, carol = base / ALICE, rln('20240516120000', 'sre@dhcp.py', 'carol')
    name = {'a note': 'notes.txt', 'a recording': f'{A_DATES[0]}__{ALICE}__records.tar.gz', 'a subdirectory': 'sub',
            'a hidden file': '.hidden', 'a link': 'link', 'the archive of another project': archive_name(BOB, B_DATES[0]),
            'a temporary file': f'{script.TEMPORARY_PREFIX}1.abcd1234{script.TEMPORARY_SUFFIX}',
            'the pack of another project': pack_of(carol)}[other]
    if other == 'a subdirectory':
        (directory / name).mkdir()
    elif other == 'a link':
        (directory / name).symlink_to(tmp_path)
    elif other == 'the archive of another project':
        put(directory, BOB, B_DATES[0])
    elif other == 'the pack of another project':
        put(tmp_path / 'made', carol, '20240516120500')
        put(tmp_path / 'made', carol, '20240516120600')
        pack_archives(tmp_path / 'made')
        (tmp_path / 'made' / name).rename(directory / name)
    else:
        (directory / name).write_bytes(b'x')
    assert run('--replace-directories', '-n', base) == 0
    assert capsys.readouterr().out == f'{base}: 7 archive(s) of 2 project(s) to pack, 1 directory to replace by its pack\n'
    assert run('--replace-directories', base) == 0
    assert sorted(os.listdir(directory)) == sorted([name, pack_of(ALICE)]) and marked(directory / pack_of(ALICE))
    assert sorted(os.listdir(base)) == sorted([ALICE, pack_of(BOB)])
    out, err = capsys.readouterr()
    assert err == '' and out.endswith(', 1 directory replaced by its pack\n')
    assert len(contents(base)) == {'the archive of another project': 8, 'the pack of another project': 9}.get(other, 7)
    assert run('--replace-directories', base) == 0
    assert capsys.readouterr() == (f'{base}: nothing to pack\n', '')


def test_an_archive_that_could_not_be_packed_keeps_the_directory(tmp_path, capsys):
    base, _entry = written(tmp_path, '@@@start')
    bad = base / ALICE / archive_name(ALICE, '20240516120000')
    bad.write_bytes(b'')
    os.utime(bad, (OLD, OLD))
    assert run('--replace-directories', base) == 1
    assert sorted(os.listdir(base / ALICE)) == sorted([bad.name, pack_of(ALICE)])
    assert sorted(os.listdir(base)) == sorted([ALICE, pack_of(BOB)])
    out, err = capsys.readouterr()
    assert err.startswith(f'sre-archives: {bad}: cannot be read') and len(err.splitlines()) == 1
    assert out.endswith(', 1 directory replaced by its pack\n')


def test_a_pack_that_is_not_old_enough_keeps_its_directory(tmp_path, capsys):
    """Its time is the one of its newest archive: the delay of the run counts from there."""
    base = tmp_path / 'archives'
    recent = rln(days_ago(3), 'sre@dhcp.py', 'recent')
    then = datetime.now().timestamp() - 2 * 86400
    put(base / recent, recent, days_ago(2, 60), mtime=then - 60)
    put(base / recent, recent, days_ago(2), mtime=then)
    put(base / ALICE, ALICE, A_DATES[0])
    put(base / ALICE, ALICE, A_DATES[1])
    assert run('--replace-directories', '-n', base) == 0
    assert capsys.readouterr().out == f'{base}: 2 archive(s) of 1 project(s) to pack, 1 directory to replace by its pack\n'
    assert run('--older-than', '1', base) == 0                  # packed by a run with a shorter delay
    assert sorted(os.listdir(base / recent)) == [pack_of(recent)]
    state = tree(base / recent)
    for dry in (['-n'], []):
        capsys.readouterr()
        assert run('--replace-directories', *dry, base) == 0
        assert tree(base / recent) == state and sorted(os.listdir(base)) == sorted([recent, pack_of(ALICE)] if not dry
                                                                                    else [recent, ALICE])
        if dry:                                                 # the directory of ALICE alone
            assert capsys.readouterr().out == (f'{base}: 0 archive(s) of 0 project(s) to pack, '
                                               f'1 directory to replace by its pack\n')
    assert capsys.readouterr().out == f'{base}: nothing to pack, 1 directory replaced by its pack\n'
    assert run('--replace-directories', '--older-than', '2.5', base) == 0 and tree(base / recent) == state
    assert run('--replace-directories', '--older-than', '1.5', base) == 0
    assert sorted(os.listdir(base)) == sorted([pack_of(recent), pack_of(ALICE)])


def test_one_archive_alone_in_the_directory_of_its_project(tmp_path, capsys):
    """Left as a file by a plain run (nothing to gain); packed with the option, for its
    directory to go.  Anywhere else it stays a file."""
    base = tmp_path / 'archives'
    one = put(base / ALICE, ALICE, A_DATES[0], grade=3.0, mtime=OLD + 7)
    elsewhere = put(base, BOB, B_DATES[0])
    stranger = put(base / ALICE, BOB, B_DATES[1])               # not the project of this directory
    assert run(base) == 0 and one.exists()
    assert run('--replace-directories', base) == 0              # packed, and its directory kept for the other file
    assert sorted(os.listdir(base / ALICE)) == sorted([pack_of(ALICE), stranger.name])
    assert run('--unpack', base) == 0 and one.exists()
    stranger.unlink()
    capsys.readouterr()
    assert run('--replace-directories', '-n', base) == 0
    assert capsys.readouterr().out == f'{base}: 1 archive(s) of 1 project(s) to pack, 1 directory to replace by its pack\n'
    assert run('--replace-directories', base) == 0
    assert files(base) == sorted([pack_of(ALICE), elsewhere.name])
    pack = base / pack_of(ALICE)
    assert marked(pack) and [entry.name for entry in archive_pack.manifest(pack)] == [one.name]
    assert pack.stat().st_mtime == OLD + 7 and archive_pack.load(one)['total_grade_exo_eval'] == 3.0
    assert capsys.readouterr().out.endswith(', 1 directory replaced by its pack\n')


def test_the_directory_given_is_never_replaced_itself(tmp_path, capsys):
    """What is above it is not this run's to change."""
    base, _entry = written(tmp_path, '@@@day@@@start')
    directory = base / DAY / ALICE
    assert run('--replace-directories', directory) == 0
    assert os.listdir(directory) == [pack_of(ALICE)] and marked(directory / pack_of(ALICE))
    assert 'replace' not in capsys.readouterr().out
    assert run('--replace-directories', '-n', directory) == 0
    assert capsys.readouterr().out == f'{directory}: 0 archive(s) of 0 project(s) to pack\n'
    assert run('--replace-directories', base / DAY) == 0
    assert sorted(os.listdir(base / DAY)) == sorted([pack_of(ALICE), pack_of(BOB)])
    assert len(os.listdir(base / '2024-05-17' / ALICE)) == 2
    assert capsys.readouterr().out.endswith(', 2 directories replaced by their packs\n')


def test_at_any_depth_with_r_but_never_into_the_directory_of_another_project(tmp_path):
    base = tmp_path / 'archives'
    for where in (BOB, f'{BOB}/{ALICE}', f'course/{ALICE}', f'course/deeper/{DAY}/{ALICE}', f'.hidden/{ALICE}'):
        project = BOB if where == BOB else ALICE
        dates = B_DATES if where == BOB else A_DATES
        put(base / where, project, dates[0])
        put(base / where, project, dates[1])
    assert run('--replace-directories', base) == 0
    assert packed_in(base) == [BOB]                             # it holds another directory: kept
    assert run('-r', '--replace-directories', base) == 0
    assert packed_in(base) == sorted([BOB, f'{BOB}/{ALICE}', 'course', f'course/deeper/{DAY}'])
    assert sorted(os.listdir(base / 'course')) == sorted(['deeper', pack_of(ALICE)])
    assert len(os.listdir(base / '.hidden' / ALICE)) == 2
    assert marked(base / BOB / ALICE / pack_of(ALICE)) and marked(base / 'course' / pack_of(ALICE))


def test_dry_run_tells_the_directories_it_would_replace(tmp_path, capsys):
    base, _entry = written(tmp_path, '@@@day@@@start')
    (base / DAY / BOB / 'notes.txt').write_text('notes')
    state = tree(base)
    assert run('--dry-run', '--replace-directories', '-v', base) == 0
    assert tree(base) == state
    other = base / '2024-05-17' / ALICE
    assert capsys.readouterr() == ('\n'.join([
        f'{base / DAY / ALICE / pack_of(ALICE)}: 3 archive(s) to pack', f'{base / DAY / ALICE}: to replace by its pack',
        f'{base / DAY / BOB / pack_of(BOB)}: 2 archive(s) to pack',
        f'{other / pack_of(ALICE)}: 2 archive(s) to pack', f'{other}: to replace by its pack',
        f'{base}: 7 archive(s) of 3 project(s) to pack, 2 directories to replace by their packs']) + '\n', '')
    assert run(base) == 0
    state = tree(base)
    capsys.readouterr()
    assert run('-n', '--replace-directories', base) == 0 and tree(base) == state
    assert capsys.readouterr().out == f'{base}: 0 archive(s) of 0 project(s) to pack, 2 directories to replace by their packs\n'
    assert run('--replace-directories', base) == 0
    assert capsys.readouterr().out == f'{base}: nothing to pack, 2 directories replaced by their packs\n'


@pytest.mark.parametrize('whose', ['of the project', 'above'])
def test_a_directory_of_another_account_is_not_replaced(tmp_path, monkeypatch, capsys, whose):
    """The pack would get a name in a directory of somebody else, or lose the one it has there."""
    base, _entry = written(tmp_path, '@@@day@@@start')
    assert run(base) == 0
    of_another_account(monkeypatch, base / DAY / ALICE if whose == 'of the project' else base / DAY)
    capsys.readouterr()
    assert run('--replace-directories', '-n', base) == 1 and run('--replace-directories', base) == 1
    monkeypatch.undo()
    kept = [ALICE] if whose == 'of the project' else [ALICE, BOB]
    assert files(base) == sorted([*(f'{DAY}/{project}/{pack_of(project)}' for project in kept),
                                  *(f'{DAY}/{pack_of(project)}' for project in (ALICE, BOB) if project not in kept),
                                  f'2024-05-17/{pack_of(ALICE)}'])
    lines = [f'sre-archives: {base / DAY / project}: this directory or the one above belongs to another account '
             f'than the directory given: kept' for project in kept]
    assert capsys.readouterr().err.splitlines() == lines * 2


def test_a_file_system_without_hard_links(tmp_path, monkeypatch, capsys):
    """The pack gets its name above without ever replacing a file there: where that cannot be
    done, the directory stays, with the time it had."""
    base, _entry = written(tmp_path, '@@@start')
    for directory in project_directories(base):
        pack_archives(directory) if directory.name == ALICE else None
    assert run(base) == 0
    before, names = contents(base), files(base)
    for directory in project_directories(base):
        os.utime(directory, (OLD + 500, OLD + 500))

    def refused(*args, **options):
        raise PermissionError(errno.EPERM, os.strerror(errno.EPERM))
    monkeypatch.setattr(os, 'link', refused)
    capsys.readouterr()
    assert run('--replace-directories', base) == 1
    monkeypatch.undo()
    assert files(base) == names and contents(base) == before and not temporaries(base)
    assert [directory.stat().st_mtime for directory in project_directories(base)] == [OLD + 500, OLD + 500]
    assert marked(base / ALICE / pack_of(ALICE))                # written again to say it, all the same
    assert capsys.readouterr() == (f'{base}: nothing to pack\n', ''.join(
        f'sre-archives: {base / project / pack_of(project)}: cannot be put in {base} ({os.strerror(errno.EPERM)}): '
        f'its directory is kept\n' for project in (ALICE, BOB)))
    assert run('--replace-directories', base) == 0 and files(base) == sorted([pack_of(ALICE), pack_of(BOB)])


def test_a_run_killed_between_the_two_names_of_a_pack(tmp_path, monkeypatch, capsys):
    """The pack is under both, the same file; the next run finishes."""
    base, _entry = written(tmp_path, '@@@start')
    assert run(base) == 0
    before = contents(base)
    link = os.link

    def killed(*args, **options):
        link(*args, **options)
        raise KeyboardInterrupt
    monkeypatch.setattr(os, 'link', killed)
    with pytest.raises(KeyboardInterrupt):
        run('--replace-directories', base)
    monkeypatch.undo()
    pack = pack_of(ALICE)
    assert files(base) == sorted([pack, f'{ALICE}/{pack}', f'{BOB}/{pack_of(BOB)}'])
    assert (base / pack).stat().st_ino == (base / ALICE / pack).stat().st_ino
    # until then a reader of the whole tree finds the evaluations of that project in both places
    assert contents(base) == {**before, **above({name: value for name, value in before.items()
                                                 if name.startswith(ALICE)})}
    assert run(base) == 0 and (base / ALICE / pack).exists()            # not without the option
    capsys.readouterr()
    assert run('--replace-directories', '-v', base) == 0
    assert files(base) == sorted([pack, pack_of(BOB)]) and contents(base) == above(before)
    assert (base / pack).stat().st_nlink == 1
    assert capsys.readouterr().out.splitlines()[-1] == f'{base}: nothing to pack, 2 directories replaced by their packs'


def test_a_pack_replaced_while_its_directory_goes(tmp_path, monkeypatch, capsys):
    """The name that goes is the one of the file that was read."""
    base, _entry = written(tmp_path, '@@@start')
    assert run(base) == 0
    pack, link = base / ALICE / pack_of(ALICE), os.link

    def then_replaced(*args, **options):
        link(*args, **options)
        if args[0] == pack.name:
            content = pack.read_bytes()
            pack.unlink()
            pack.write_bytes(content)
    monkeypatch.setattr(os, 'link', then_replaced)
    capsys.readouterr()
    assert run('--replace-directories', base) == 1
    monkeypatch.undo()
    assert pack.exists() and (base / pack.name).exists() and not (base / BOB).exists()
    assert capsys.readouterr().err == f'sre-archives: {pack}: changed while its directory was replaced: its directory is kept\n'


def test_an_evaluation_while_the_directory_goes(tmp_path, monkeypatch, capsys):
    """It found the directory, or made it again, and wrote there: the directory stays, with what
    was written; the next run takes it."""
    base, _entry = written(tmp_path, '@@@start')
    before = contents(base)
    rmdir, new = os.rmdir, archive_name(ALICE, '20240518100000')

    def evaluated_first(path, **options):
        if path == ALICE:
            put(base / ALICE, ALICE, '20240518100000', grade=9.0)
        return rmdir(path, **options)
    monkeypatch.setattr(os, 'rmdir', evaluated_first)
    assert run('--replace-directories', '-v', base) == 0
    monkeypatch.undo()
    assert files(base) == sorted([pack_of(ALICE), pack_of(BOB), f'{ALICE}/{new}'])
    out, err = capsys.readouterr()
    assert err == '' and f'{base / ALICE}: written in meanwhile: kept\n' in out
    assert out.endswith(', 1 directory replaced by its pack\n')
    found = contents(base)
    assert len(found) == 8 and found[f'{ALICE}/{new}'][0] == archive_bytes(base / ALICE / new)
    assert run('--replace-directories', base) == 0
    assert files(base) == sorted([pack_of(ALICE), pack_of(BOB)])
    assert contents(base) == above({**before, f'{ALICE}/{new}': found[f'{ALICE}/{new}']})
    assert archive_pack.load(base / ALICE / new)['total_grade_exo_eval'] == 9.0


def test_a_pack_above_of_the_same_size_is_another_file_all_the_same(tmp_path):
    """Only the very file of the directory, under its second name, is "already above" (a run that
    was killed); a pack of that size and time with other archives takes those of the directory."""
    base = tmp_path / 'archives'
    first = [put(base / ALICE, ALICE, date, grade=1.0, mtime=OLD) for date in A_DATES[:2]]
    assert run('--replace-directories', base) == 0 and files(base) == [pack_of(ALICE)]
    size = (base / pack_of(ALICE)).stat().st_size
    for attempt in range(1, 200):               # the same archives but for a few bytes: the same size, soon
        directory = tmp_path / f'attempt{attempt}' / ALICE
        later = [put(directory, ALICE, date, grade=1.0 + attempt, mtime=OLD) for date in ('20240516100800', '20240516100900')]
        assert run(directory) == 0
        if (directory / pack_of(ALICE)).stat().st_size == size:
            break
    else:
        pytest.fail('no pack of the size of the first one')
    directory.rename(base / ALICE)
    below, over = (base / ALICE / pack_of(ALICE)).stat(), (base / pack_of(ALICE)).stat()
    assert (below.st_size, below.st_mtime) == (over.st_size, over.st_mtime) and below.st_ino != over.st_ino
    assert run('--replace-directories', base) == 0
    assert files(base) == [pack_of(ALICE)]
    assert sorted(contents(base)) == sorted(path.name for path in [*first, *later])
    assert archive_pack.load(base / later[1].name)['total_grade_exo_eval'] == 1.0 + attempt


@pytest.mark.parametrize('suffix', ['@@@start', '@@@daystart@@@start'])
@pytest.mark.parametrize('runs', [1, 2])
def test_a_project_evaluated_again_after_its_directory_was_replaced(tmp_path, suffix, runs, capsys):
    """The evaluation made the directory again; its archives join the pack above."""
    base, entry = written(tmp_path, suffix)
    assert run('--replace-directories', base) == 0
    where = base if suffix == '@@@start' else base / DAY
    pack = where / pack_of(ALICE)
    first, untouched = pack.stat().st_ino, (where / pack_of(BOB)).stat().st_ino
    put(where / ALICE, ALICE, '20240516100550', grade=9.0, mtime=OLD + 50)       # between two of the pack
    put(where / ALICE, ALICE, '20240518100000', grade=8.0, mtime=OLD + 300)
    before = contents(base)
    listed = sorted(map(os.path.basename, archive_summary.scan_archive_dirs([entry])))
    assert len(before) == 9 == len(listed)
    if runs == 2:
        # without the option: packed where they are, the two packs each with its own evaluations
        assert run(base) == 0
        assert os.listdir(where / ALICE) == [pack.name] and marked(where / ALICE / pack.name)
        assert pack.stat().st_ino == first and contents(base) == before
        assert sorted(map(os.path.basename, archive_summary.scan_archive_dirs([entry]))) == listed
    capsys.readouterr()
    assert run('--replace-directories', '-v', base) == 0
    assert files(base) == sorted(str((where / pack_of(project)).relative_to(base)) for project in (ALICE, BOB))
    assert project_directories(base) == []
    found = contents(base)
    assert {os.path.basename(name): value for name, value in found.items()} == {
        os.path.basename(name): value for name, value in before.items()} and len(found) == 9
    assert [entry.name for entry in archive_pack.manifest(pack)] == sorted(
        archive_name(ALICE, date) for date in [*A_ALL, '20240516100550', '20240518100000'])
    st = pack.stat()
    assert st.st_ino != first and (where / pack_of(BOB)).stat().st_ino == untouched
    assert marked(pack) and (st.st_mtime, st.st_mode & 0o7777) == (OLD + 300, 0o600)
    assert archive_pack.load(where / ALICE / archive_name(ALICE, '20240518100000'))['total_grade_exo_eval'] == 8.0
    assert sorted(map(os.path.basename, archive_summary.scan_archive_dirs([entry]))) == listed
    out, err = capsys.readouterr()
    assert err == '' and f'{where / ALICE}: replaced by {pack}\n' in out
    assert out.splitlines()[-1].endswith('1 directory replaced by its pack')
    assert run('--check', base) == 0 and not temporaries(base)


def test_the_time_of_the_pack_above_never_goes_back(tmp_path):
    base, _entry = written(tmp_path, '@@@start')
    assert run('--replace-directories', base) == 0
    newest = (base / pack_of(ALICE)).stat().st_mtime
    put(base / ALICE, ALICE, '20240516100550', mtime=OLD - 500)
    assert run('--replace-directories', base) == 0
    assert os.listdir(base) != [] and not (base / ALICE).exists()
    assert (base / pack_of(ALICE)).stat().st_mtime == newest and len(archive_pack.manifest(base / pack_of(ALICE))) == 6


def test_an_archive_in_both_packs_with_another_content(tmp_path, capsys):
    """Nobody can tell which is right: both packs are left, and it is said."""
    base, _entry = written(tmp_path, '@@@start')
    assert run('--replace-directories', base) == 0
    again = archive_name(ALICE, A_DATES[1])
    put(base / ALICE, ALICE, A_DATES[1], grade=77.0)
    put(base / ALICE, ALICE, '20240518100000')
    whole = (base / pack_of(ALICE)).read_bytes()
    capsys.readouterr()
    for _run in range(2):
        assert run('--replace-directories', base) == 1
        assert files(base) == sorted([pack_of(ALICE), pack_of(BOB), f'{ALICE}/{pack_of(ALICE)}'])
        assert (base / pack_of(ALICE)).read_bytes() == whole and not temporaries(base)
        out, err = capsys.readouterr()
        assert err == (f'sre-archives: {base / ALICE / pack_of(ALICE)}: {again} is in {base / pack_of(ALICE)} with '
                       f'another content: the two packs are left as they are\n')
    # each path gives the evaluation of the pack that is nearest to it
    assert archive_pack.load(base / ALICE / again)['total_grade_exo_eval'] == 77.0
    assert archive_pack.load(base / again)['total_grade_exo_eval'] == 1.0


def test_two_packs_too_big_for_one(tmp_path, monkeypatch, capsys):
    """No error: both stay, and every evaluation is read from one of them."""
    base, _entry = written(tmp_path, '@@@start')
    assert run('--replace-directories', base) == 0
    put(base / ALICE, ALICE, '20240518100000')
    put(base / ALICE, ALICE, '20240518100100')
    total = sum(entry.size for entry in archive_pack.manifest(base / pack_of(ALICE)))
    monkeypatch.setattr(params, 'archive_pack_max_size', total + 10)
    state = (base / pack_of(ALICE)).stat().st_ino
    capsys.readouterr()
    assert run('--replace-directories', base) == 0
    out, err = capsys.readouterr()
    assert err == '' and f'{base / ALICE}: ' in out and 'left as two packs' in out
    assert files(base) == sorted([pack_of(ALICE), pack_of(BOB), f'{ALICE}/{pack_of(ALICE)}'])
    assert (base / pack_of(ALICE)).stat().st_ino == state and len(contents(base)) == 9
    assert run('--replace-directories', '-q', base) == 0 and capsys.readouterr() == ('', '')


def test_a_run_killed_once_the_pack_above_had_the_archives_of_both(tmp_path, monkeypatch, capsys):
    """The pack of the directory is then a part of the one above: it goes, nothing is written."""
    base, _entry = written(tmp_path, '@@@start')
    assert run('--replace-directories', base) == 0
    put(base / ALICE, ALICE, '20240518100000')
    put(base / ALICE, ALICE, '20240518100100')
    unlink = os.unlink

    def killed(path, **options):
        if path == pack_of(ALICE):
            raise KeyboardInterrupt
        return unlink(path, **options)
    monkeypatch.setattr(os, 'unlink', killed)
    with pytest.raises(KeyboardInterrupt):
        run('--replace-directories', base)
    monkeypatch.undo()
    assert files(base) == sorted([pack_of(ALICE), pack_of(BOB), f'{ALICE}/{pack_of(ALICE)}'])
    merged = (base / pack_of(ALICE)).stat().st_ino
    assert len(archive_pack.manifest(base / pack_of(ALICE))) == 7
    assert len(archive_pack.manifest(base / ALICE / pack_of(ALICE))) == 2
    capsys.readouterr()
    assert run('--replace-directories', base) == 0
    assert files(base) == sorted([pack_of(ALICE), pack_of(BOB)]) and len(contents(base)) == 9
    assert (base / pack_of(ALICE)).stat().st_ino == merged
    assert capsys.readouterr() == (f'{base}: nothing to pack, 1 directory replaced by its pack\n', '')


@pytest.mark.parametrize('step', ['write', 'fsync', 'rename', 'verify', 'cut'])
def test_a_pack_above_that_could_not_be_written_again(tmp_path, monkeypatch, capsys, step):
    """Both packs are as they were, and no temporary file is left."""
    base, _entry = written(tmp_path, '@@@start')
    assert run('--replace-directories', base) == 0
    put(base / ALICE, ALICE, '20240518100000')
    put(base / ALICE, ALICE, '20240518100100')
    assert run(base) == 0
    state = {name: (base / name).read_bytes() for name in files(base)}
    failing(monkeypatch, step)
    capsys.readouterr()
    assert run('--replace-directories', base) == 1
    monkeypatch.undo()
    assert {name: (base / name).read_bytes() for name in files(base)} == state and len(state) == 3
    err = capsys.readouterr().err
    assert len(err.splitlines()) == 1 and err.startswith(f'sre-archives: {base / pack_of(ALICE)}: cannot be made (')
    assert err.endswith(f'): {base / ALICE} is kept\n')
    assert run('--replace-directories', base) == 0 and len(files(base)) == 2 and len(contents(base)) == 9


@pytest.mark.parametrize('there', ['damaged', 'the pack of another project', 'a link', 'a directory'])
def test_something_else_under_the_name_the_pack_would_take(tmp_path, capsys, there):
    """Never replaced, never followed: the directory keeps its pack."""
    base, _entry = written(tmp_path, '@@@start')
    assert run(base) == 0
    target, kept = base / pack_of(ALICE), base / ALICE / pack_of(ALICE)
    elsewhere = tmp_path / 'elsewhere.tzst'
    elsewhere.write_bytes((base / BOB / pack_of(BOB)).read_bytes())
    if there == 'damaged':
        target.write_bytes(b'damaged')
    elif there == 'the pack of another project':
        target.write_bytes(elsewhere.read_bytes())
    elif there == 'a link':
        target.symlink_to(elsewhere)
    else:
        target.mkdir()
    state = kept.stat().st_ino
    capsys.readouterr()
    assert run('--replace-directories', base) == 1
    assert kept.stat().st_ino == state and sorted(os.listdir(base)) == sorted([ALICE, target.name, pack_of(BOB)])
    assert target.is_symlink() is (there == 'a link') and target.is_dir() is (there == 'a directory')
    assert elsewhere.read_bytes() == (base / pack_of(BOB)).read_bytes()
    err = capsys.readouterr().err
    assert len(err.splitlines()) == 1 and err.startswith(f'sre-archives: {target}: ')
    assert err.endswith(f': {base / ALICE} is kept\n')
    if there == 'the pack of another project':
        assert f'the pack of another project ({BOB})' in err
    for name in map(lambda date: archive_name(ALICE, date), A_ALL):
        assert archive_pack.load(base / ALICE / name)


def test_a_pack_under_the_name_of_another_project_keeps_its_directory(tmp_path, capsys):
    base, _entry = written(tmp_path, '@@@start')
    assert run(base) == 0
    wrong = base / ALICE / pack_of(ALICE)
    wrong.write_bytes((base / BOB / pack_of(BOB)).read_bytes())
    os.utime(wrong, (OLD, OLD))
    capsys.readouterr()
    assert run('--replace-directories', base) == 1
    assert sorted(os.listdir(base)) == sorted([ALICE, pack_of(BOB)]) and os.listdir(base / ALICE) == [wrong.name]
    assert capsys.readouterr().err == (f'sre-archives: {wrong}: the pack of another project ({BOB}): its directory '
                                       f'is kept\n')


# -- and back: the directory of a project given back by --unpack ---------------------------------------

@pytest.mark.parametrize('suffix', REPLACED)
def test_unpack_gives_the_directories_back(tmp_path, suffix, capsys):
    """The names, the bytes and the times of before; a directory as an evaluation makes it, with
    the time of its newest archive."""
    base, _entry = written(tmp_path, suffix)
    before, names, directories = contents(base), files(base), project_directories(base)
    assert run('--replace-directories', base) == 0 and project_directories(base) == []
    capsys.readouterr()
    old = os.umask(0)
    try:
        assert run('--unpack', base) == 0
    finally:
        os.umask(old)
    assert files(base) == names and contents(base) == before and project_directories(base) == directories
    for directory in directories:
        st = directory.stat()
        assert (st.st_mode & 0o7777, st.st_uid) == (0o700, os.geteuid())
        assert st.st_mtime == max(path.stat().st_mtime for path in directory.iterdir())
    for name in names:
        assert (base / name).stat().st_mode & 0o7777 == 0o600
        assert (base / name).read_bytes() == archive_pack.compress_archive(before[name][0])
    assert capsys.readouterr() == (f'{base}: 7 archive(s) of {len(directories)} pack(s) unpacked\n', '')
    assert not temporaries(base)
    # there and back again
    assert run('--replace-directories', base) == 0 and project_directories(base) == []
    assert contents(base) == above(before)
    assert run('--unpack', base) == 0 and files(base) == names and contents(base) == before


def test_unpack_a_pack_still_in_the_directory_of_its_project(tmp_path):
    """There, not in a directory below."""
    base, _entry = written(tmp_path, '@@@start')
    before, names = contents(base), files(base)
    assert run(base) == 0 and marked(base / ALICE / pack_of(ALICE))
    assert run('--unpack', base / ALICE / pack_of(ALICE)) == 0 and run('--unpack', base / BOB) == 0
    assert files(base) == names and contents(base) == before


def test_unpack_a_pack_moved_elsewhere(tmp_path, capsys):
    """It says it comes from the directory of its project, not where that was: the directory is
    made beside it."""
    base, _entry = written(tmp_path, '@@@start')
    before = contents(base)
    assert run('--replace-directories', base) == 0
    elsewhere = tmp_path / 'elsewhere'
    elsewhere.mkdir()
    pack = elsewhere / pack_of(ALICE)
    (base / pack.name).rename(pack)
    capsys.readouterr()
    assert run('--unpack', '-v', pack) == 0
    assert files(elsewhere) == sorted(f'{ALICE}/{archive_name(ALICE, date)}' for date in A_ALL)
    assert contents(elsewhere) == {name: value for name, value in before.items() if name.startswith(ALICE)}
    assert capsys.readouterr() == (f'{pack}: 5 archive(s) unpacked in {elsewhere / ALICE}\n'
                                   f'{pack}: 5 archive(s) of 1 pack(s) unpacked\n', '')
    assert os.listdir(base) == [pack_of(BOB)]


def test_unpack_into_the_directory_an_evaluation_made_again(tmp_path):
    """What is there stays, and the directory keeps its time."""
    base, _entry = written(tmp_path, '@@@start')
    before = contents(base)
    assert run('--replace-directories', base) == 0
    later = put(base / ALICE, ALICE, '20240518100000', grade=9.0, mtime=OLD + 300)
    (base / ALICE / 'notes.txt').write_text('notes')
    os.utime(base / ALICE, (OLD + 500, OLD + 500))
    kept = later.stat().st_ino
    assert run('--unpack', base) == 0
    assert sorted(os.listdir(base / ALICE)) == sorted([*(archive_name(ALICE, date) for date in A_ALL), later.name,
                                                       'notes.txt'])
    assert later.stat().st_ino == kept and (base / ALICE).stat().st_mtime == OLD + 500
    found = contents(base)
    assert len(found) == 8 and {name: value for name, value in found.items() if name in before} == before


def test_unpack_never_writes_over_another_content_in_the_directory(tmp_path, capsys):
    base, _entry = written(tmp_path, '@@@start')
    assert run('--replace-directories', base) == 0
    other = put(base / ALICE, ALICE, A_DATES[1], grade=77.0)
    capsys.readouterr()
    assert run('--unpack', base) == 1
    assert os.listdir(base / ALICE) == [other.name] and (base / pack_of(ALICE)).exists()
    assert not (base / pack_of(BOB)).exists() and len(os.listdir(base / BOB)) == 2
    assert archive_pack.load(other)['total_grade_exo_eval'] == 77.0
    assert capsys.readouterr() == (
        f'{base}: 2 archive(s) of 1 pack(s) unpacked\n',
        f'sre-archives: {other}: a file with another content than the archive of {pack_of(ALICE)}: the pack is left '
        f'as it is\n')


@pytest.mark.parametrize('there', ['a link', 'a file', 'of another account'])
def test_unpack_where_the_directory_of_the_project_cannot_be_used(tmp_path, monkeypatch, capsys, there):
    """Nothing is written through a link nor in the directory of somebody else: the pack stays."""
    base, _entry = written(tmp_path, '@@@start')
    assert run('--replace-directories', base) == 0
    place, elsewhere = base / ALICE, tmp_path / 'elsewhere'
    elsewhere.mkdir()
    if there == 'a link':
        place.symlink_to(elsewhere, target_is_directory=True)
    elif there == 'a file':
        place.write_text('x')
    else:
        place.mkdir()
        of_another_account(monkeypatch, place)
    capsys.readouterr()
    assert run('--unpack', '-n', base) == 1 and run('--unpack', base) == 1      # told by a run that changes nothing too
    monkeypatch.undo()
    assert (base / pack_of(ALICE)).is_file() and os.listdir(elsewhere) == []
    assert not (base / pack_of(BOB)).exists() and len(os.listdir(base / BOB)) == 2
    assert place.is_symlink() is (there == 'a link') and (there != 'of another account' or os.listdir(place) == [])
    lines = capsys.readouterr().err.splitlines()
    assert len(lines) == 2 and lines[0] == lines[1]
    assert lines[0].startswith(f'sre-archives: {place}: ') and lines[0].endswith(f': {pack_of(ALICE)} is left as it is')


def test_unpack_dry_run_makes_no_directory(tmp_path, capsys):
    base, _entry = written(tmp_path, '@@@start')
    assert run('--replace-directories', base) == 0
    (base / BOB).mkdir()                                        # one of the two is there
    state = tree(base)
    capsys.readouterr()
    assert run('--unpack', '--dry-run', '-v', base) == 0
    assert tree(base) == state
    assert capsys.readouterr() == (
        f'{base / pack_of(ALICE)}: 5 archive(s) to unpack in {base / ALICE}\n'
        f'{base / pack_of(BOB)}: 2 archive(s) to unpack in {base / BOB}\n'
        f'{base}: 7 archive(s) of 2 pack(s) to unpack\n', '')


def test_an_evaluation_in_a_directory_that_unpack_is_making(tmp_path, monkeypatch):
    """The directory then keeps the time of that evaluation, not the one of the newest archive
    of the pack: who looks for new archives must list it."""
    base, _entry = written(tmp_path, '@@@start')
    before = contents(base)
    assert run('--replace-directories', base) == 0
    new, write_file, written_meanwhile = archive_name(ALICE, '20240518100000'), script.write_file, []

    def evaluated_meanwhile(dfd, name, mtime, fill):
        st = write_file(dfd, name, mtime, fill)
        if name == archive_name(ALICE, A_ALL[-1]):              # the last archive of the pack is back
            written_meanwhile.append(put(base / ALICE, ALICE, '20240518100000', grade=9.0, mtime=OLD + 5000))
        return st
    monkeypatch.setattr(script, 'write_file', evaluated_meanwhile)
    started = datetime.now().timestamp() - 2
    assert run('--unpack', base) == 0
    monkeypatch.undo()
    assert len(written_meanwhile) == 1
    assert contents(base) == {**before, f'{ALICE}/{new}': contents(base)[f'{ALICE}/{new}']}
    assert (base / ALICE).stat().st_mtime >= started            # the time of that write
    assert (base / BOB).stat().st_mtime == max(path.stat().st_mtime for path in (base / BOB).iterdir()) < started


@pytest.mark.parametrize('step', ['fsync', 'rename', 'read back'])
def test_an_unpacking_that_fails_leaves_no_directory_it_made(tmp_path, monkeypatch, capsys, step):
    base, _entry = written(tmp_path, '@@@start')
    assert run('--replace-directories', base) == 0
    (base / BOB).mkdir()                                        # this one was there: it stays
    if step == 'read back':
        monkeypatch.setattr(archive_pack, 'compress_archive', lambda data: zstd.ZstdCompressor().compress(data + b'\0'))
    else:
        failing(monkeypatch, step)
    capsys.readouterr()
    assert run('--unpack', base) == 1
    monkeypatch.undo()
    assert files(base) == sorted([pack_of(ALICE), pack_of(BOB)]) and project_directories(base) == [base / BOB]
    assert not temporaries(base) and len(capsys.readouterr().err.splitlines()) == 2
    assert run('--unpack', base) == 0 and len(project_directories(base)) == 2 and len(contents(base)) == 7
