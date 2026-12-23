"""SRE/archive_pack.py: the pack of a project (its evaluation archives in one file), and the one
reader of archives, which finds an archive under the path it had."""
import fnmatch
import io
import json
import os
import random
import re
import tarfile

import msgpack
import pytest
import zstandard as zstd

from SRE import archive_pack, archive_summary, params
from SRE.archive_pack import PackError

from archive_helpers import archive_bytes, archive_name, pack_archives, rln, write_archive

ALICE = rln('20261220221500', 'sre@dhcp.py', 'alice')
BOB = rln('20261221080000', 'sre@my_lab__2.py', 'bob')
DATES = ['20261220222000', '20261220222100', '20261220222200', '20261220222300']
OLD = 1_700_000_000


@pytest.fixture(autouse=True)
def nothing_kept():
    archive_pack.forget()
    yield
    archive_pack.forget()


def names_of(project=ALICE, dates=DATES):
    return [archive_name(project, date) for date in dates]


def content(name, filler=20):
    """Decompressed bytes of an archive: a msgpack dict, different for each name."""
    return msgpack.packb({params.running_lab_name_keyword: archive_pack.project_of_archive(name),
                          'name': name, 'filler': 'x' * filler, 'tests': {('m1', 1): {('true', 10): ('', 0)}}},
                         use_bin_type=True)


def pack_bytes(project=ALICE, names=None, *, data=None, level=3, **options):
    """``(bytes of a pack, entries, {name: bytes})`` of the archives *names* of *project*."""
    names = names_of(project) if names is None else names
    data = {name: content(name) for name in names} if data is None else data
    entries = [archive_pack.entry_of(name, data[name], OLD + i) for i, name in enumerate(names)]
    f = io.BytesIO()
    archive_pack.write(f, project, entries, lambda entry: data[entry.name], level=level, **options)
    return f.getvalue(), entries, data


def tar_of(pack: bytes) -> bytes:
    return zstd.ZstdDecompressor().decompressobj().decompress(pack)


def frame_of(tar: bytes) -> bytes:
    return zstd.ZstdCompressor(compression_params=archive_pack.compression_params(3)).compress(tar)


def tar_with(members) -> bytes:
    """A tar stream of *members*: ``(name, bytes)`` pairs, or `tarfile.TarInfo` objects."""
    f = io.BytesIO()
    with tarfile.open(fileobj=f, mode='w', format=tarfile.PAX_FORMAT) as tar:
        for member in members:
            if isinstance(member, tarfile.TarInfo):
                tar.addfile(member)
            else:
                info = tarfile.TarInfo(member[0])
                info.size = len(member[1])
                tar.addfile(info, io.BytesIO(member[1]))
    return f.getvalue()


def pack_of(members) -> bytes:
    return frame_of(tar_with(members))


def manifest_of(entries, project=ALICE, **over) -> bytes:
    doc = json.loads(archive_pack.manifest_bytes(project, entries))
    doc.update(over)
    return json.dumps(doc).encode()


@pytest.fixture
def packed(tmp_path):
    """A directory with the four archives of ALICE packed and one archive of BOB as a file;
    ``(directory, {archive name: its decompressed bytes})``."""
    directory = tmp_path / 'archives'
    directory.mkdir()
    data = {}
    for i, name in enumerate(names_of()):
        write_archive(directory / name, hostname='h1', login='alice', running_lab_name=ALICE, grade=float(i),
                      mtime=OLD + 10 * i)
        data[name] = archive_bytes(directory / name)
    loose = archive_name(BOB, '20261221081000')
    write_archive(directory / loose, hostname='h1', login='bob', running_lab_name=BOB, mtime=OLD + 100)
    data[loose] = archive_bytes(directory / loose)
    pack_archives(directory)
    write_archive(directory / loose, hostname='h1', login='bob', running_lab_name=BOB, mtime=OLD + 100)
    os.unlink(directory / archive_pack.pack_name(BOB))
    return directory, data


class TestNames:
    def test_the_name_of_a_pack(self):
        name = archive_pack.pack_name(ALICE)
        assert name == f'pack_{ALICE}.tzst' == params.archive_pack_name(ALICE)
        assert archive_pack.project_of_pack(name) == ALICE and archive_pack.is_pack(f'/a/b/{name}')
        assert archive_pack.pack_path_of(f'/a/b/{names_of()[0]}') == f'/a/b/{name}'
        assert archive_pack.member_name(names_of()[0]) == f'{DATES[0]}_{ALICE}.msgpack'

    def test_a_reader_older_than_the_packs_ignores_one(self):
        """Neither an archive (its glob, its pattern) nor the directory of a project."""
        name = archive_pack.pack_name(ALICE)
        assert not fnmatch.fnmatch(name, '*' + params.archive_suffix)
        assert re.fullmatch(params.archive_name_match_pattern, name) is None
        assert re.fullmatch(params.archive_project_dir_match_pattern, name) is None
        assert not name[0].isdigit()

    @pytest.mark.parametrize('name', ['pack_.tzst', 'pack_no-project.tzst', f'pack_{ALICE}.zst', f'{ALICE}.tzst',
                                      f'pack_{ALICE}.tzst.tmp', f'xpack_{ALICE}.tzst', 'pack_1@@@a/b@@@c.tzst'])
    def test_other_names_are_no_pack(self, name):
        assert archive_pack.project_of_pack(name) is None

    @pytest.mark.parametrize('name', ['notes.txt', '20261220222000_no-project.zst', f'x{DATES[0]}_{ALICE}.zst',
                                      f'{DATES[0]}_{ALICE}.msgpack', f'{DATES[0]}__{ALICE}__records.tar.gz'])
    def test_other_names_are_no_archive(self, name):
        assert archive_pack.project_of_archive(name) is None and archive_pack.pack_path_of(f'/x/{name}') is None

    def test_where_the_pack_of_an_archive_is_looked_for(self):
        """Beside it, then above a directory named as its project: nowhere else."""
        name, pack = names_of()[0], archive_pack.pack_name(ALICE)
        assert archive_pack.pack_paths_of(f'/x/{name}') == [f'/x/{pack}'] == [archive_pack.pack_path_of(f'/x/{name}')]
        assert archive_pack.pack_paths_of(f'/x/{ALICE}/{name}') == [f'/x/{ALICE}/{pack}', f'/x/{pack}']
        assert archive_pack.pack_paths_of(f'/x/{BOB}/{name}') == [f'/x/{BOB}/{pack}']
        assert archive_pack.pack_paths_of(f'/x/{ALICE}/sub/{name}') == [f'/x/{ALICE}/sub/{pack}']
        assert archive_pack.pack_paths_of(f'{ALICE}/{name}') == [f'{ALICE}/{pack}', pack]
        assert archive_pack.pack_paths_of(name) == [pack]
        assert archive_pack.pack_paths_of(f'/x/{ALICE}/notes.zst') == []
        assert archive_pack.pack_paths_of(f'/x/{ALICE}/{pack}') == []

    def test_a_name_without_project_cannot_be_packed(self):
        with pytest.raises(ValueError):
            archive_pack.pack_name('no project')


class TestFormat:
    def test_what_is_written_is_read_back(self):
        pack, entries, data = pack_bytes()
        assert archive_pack.read_manifest(io.BytesIO(pack)) == (ALICE, tuple(entries))
        assert [(e, d) for e, d in archive_pack.iter_archives(io.BytesIO(pack))] == [(e, data[e.name]) for e in entries]
        archive_pack.verify(io.BytesIO(pack), ALICE, entries)
        assert archive_pack.check(io.BytesIO(pack)) == (ALICE, tuple(entries))

    def test_it_is_a_tar_in_one_zstandard_frame(self):
        """What `tar --zstd -tvf` lists: the manifest first, then one member per archive, in the
        order of the names, each the decompressed bytes of its archive."""
        pack, entries, data = pack_bytes()
        parameters = zstd.get_frame_parameters(pack)
        assert parameters.has_checksum and parameters.window_size == 1 << params.archive_pack_window_log
        with tarfile.open(fileobj=io.BytesIO(tar_of(pack))) as tar:
            members = tar.getmembers()
            assert [m.name for m in members] == [params.archive_pack_manifest_name,
                                                 *(f'{date}_{ALICE}.msgpack' for date in DATES)]
            assert all(m.isreg() and m.mode == 0o600 for m in members)
            assert [m.mtime for m in members] == [OLD + 3, OLD, OLD + 1, OLD + 2, OLD + 3]
            assert [tar.extractfile(m).read() for m in members[1:]] == [data[e.name] for e in entries]
            manifest = json.loads(tar.extractfile(members[0]).read())
        assert manifest == {
            params.archive_pack_format_key: 'sre-archives-pack', params.archive_pack_version_key: 1,
            params.archive_pack_project_key: ALICE,
            params.archive_pack_archives_key: [
                {params.archive_pack_name_key: e.name, params.archive_pack_size_key: len(data[e.name]),
                 params.archive_pack_sha256_key: archive_pack.sha256_of(data[e.name]),
                 params.archive_pack_mtime_key: e.mtime} for e in entries]}
        assert [params.archive_pack_name_key, params.archive_pack_size_key, params.archive_pack_sha256_key,
                params.archive_pack_mtime_key] == ['name', 'size', 'sha256', 'mtime']

    def test_a_member_compressed_again_is_an_archive(self, tmp_path):
        pack, entries, data = pack_bytes()
        path = tmp_path / entries[2].name
        path.write_bytes(archive_pack.compress_archive(data[entries[2].name]))
        assert archive_summary.read_archive(str(path))['name'] == entries[2].name
        assert archive_bytes(path) == data[entries[2].name]

    def test_the_time_of_an_archive_keeps_its_fraction(self):
        names = names_of()[:1]
        entry = archive_pack.entry_of(names[0], content(names[0]), 1766275200.123456)
        f = io.BytesIO()
        archive_pack.write(f, ALICE, [entry], lambda e: content(e.name))
        assert archive_pack.read_manifest(io.BytesIO(f.getvalue()))[1][0].mtime == 1766275200.123456

    def test_a_pack_of_no_archive(self):
        pack, entries, _data = pack_bytes(names=[])
        assert archive_pack.check(io.BytesIO(pack)) == (ALICE, ())

    def test_similar_archives_take_the_room_of_one(self):
        """The point of a pack: the compressor still sees the earlier archives."""
        names = [archive_name(ALICE, f'202612202{minute:03d}00') for minute in range(100, 160)]
        base = os.urandom(30_000)
        data = {name: msgpack.packb({'name': name, 'tests': base}, use_bin_type=True) for name in names}
        pack, _entries, _data = pack_bytes(names=names, data=data, level=None)
        separate = sum(len(archive_pack.compress_archive(d)) for d in data.values())
        assert separate > 60 * 30_000 and len(pack) < 2 * 30_000

    @pytest.mark.parametrize('names, why', [
        (list(reversed(names_of())), 'order'), ([names_of()[0]] * 2, 'twice'),
        ([*names_of()[:2], archive_name(BOB, '20261221081000')], 'another project'),
        (['20261220222000_no-project.zst'], 'no archive')])
    def test_only_the_archives_of_the_project_in_order(self, names, why):
        entries = [archive_pack.entry_of(name, content(name), OLD) for name in names]
        with pytest.raises(PackError, match='each once, in the order of their names'):
            archive_pack.write(io.BytesIO(), ALICE, entries, lambda e: content(e.name))

    @pytest.mark.parametrize('change', [lambda d: d + b'\0', lambda d: d[:-1], lambda d: bytes([d[0] ^ 1]) + d[1:]])
    def test_an_archive_that_changed_since_it_was_read_is_not_written(self, change):
        names = names_of()
        entries = [archive_pack.entry_of(name, content(name), OLD) for name in names]
        f = io.BytesIO()
        with pytest.raises(PackError, match=re.escape(f'{names[1]} is no longer what was read first')):
            archive_pack.write(f, ALICE, entries,
                               lambda e: change(content(e.name)) if e.name == names[1] else content(e.name))
        with pytest.raises(PackError):         # and what was written so far is no pack
            archive_pack.check(io.BytesIO(f.getvalue()))


class TestADamagedPack:
    """`verify` and `check` read a pack whole: what the tool trusts before it removes anything."""

    def test_cut_anywhere(self):
        pack, entries, _data = pack_bytes()
        for cut in [*range(1, 12), len(pack) // 2, len(pack) - 1]:
            with pytest.raises(PackError):
                archive_pack.verify(io.BytesIO(pack[:-cut]), ALICE, entries)
            with pytest.raises(PackError):
                archive_pack.check(io.BytesIO(pack[:-cut]))

    @pytest.mark.parametrize('cut', [1, 2, 3])
    def test_cut_in_its_checksum(self, cut):
        """Every archive is still read from it, and the frame is not whole."""
        pack, entries, data = pack_bytes()
        assert [d for _e, d in archive_pack.iter_archives(io.BytesIO(pack[:-cut]))] == [data[e.name] for e in entries]
        with pytest.raises(PackError, match='truncated'):
            archive_pack.check(io.BytesIO(pack[:-cut]))

    def test_one_bit_changed_anywhere(self):
        """Refused, unless the bit is one the format does not read (some of its headers have
        such bits): what the pack holds is then what was written, byte for byte."""
        pack, entries, _data = pack_bytes()
        written = tar_of(pack)
        refused = 0
        for at in range(len(pack)):
            for bit in (0x01, 0x10, 0x80):
                bad = bytearray(pack)
                bad[at] ^= bit
                try:
                    archive_pack.verify(io.BytesIO(bytes(bad)), ALICE, entries)
                except PackError:
                    refused += 1
                else:
                    assert tar_of(bytes(bad)) == written, (at, bit)
        assert refused > 2.5 * len(pack)

    @pytest.mark.parametrize('more', [b'\0', b'\0' * 4096, b'something', None])
    def test_something_after_it(self, more):
        pack, entries, _data = pack_bytes()
        with pytest.raises(PackError):
            archive_pack.verify(io.BytesIO(pack + (pack if more is None else more)), ALICE, entries)

    @pytest.mark.parametrize('chunk', ['more than the pack', 'the pack exactly'])
    def test_one_byte_after_its_frame(self, monkeypatch, chunk):
        """Told whether the byte comes to the decoder with the last bytes of the frame or is
        still in the file once the frame has ended."""
        pack, _entries, _data = pack_bytes()
        if chunk == 'the pack exactly':
            monkeypatch.setattr(archive_pack, '_FRAME_CHUNK', len(pack))
        assert len(pack) <= archive_pack._FRAME_CHUNK
        archive_pack._whole_frame(io.BytesIO(pack))
        with pytest.raises(PackError, match='data after the end of its zstandard frame'):
            archive_pack._whole_frame(io.BytesIO(pack + b'\0'))
        with pytest.raises(PackError, match='has no end'):
            archive_pack._whole_frame(io.BytesIO(pack[:-1]))

    def test_something_after_its_tar_stream(self):
        pack, entries, _data = pack_bytes()
        with pytest.raises(PackError, match='after the end of its tar stream'):
            archive_pack.verify(io.BytesIO(frame_of(tar_of(pack) + b'x' * 600)), ALICE, entries)
        archive_pack.verify(io.BytesIO(frame_of(tar_of(pack) + b'\0' * 600)), ALICE, entries)

    def test_not_the_pack_that_was_written(self):
        pack, entries, data = pack_bytes()
        other, _entries, _data = pack_bytes(BOB, names_of(BOB))
        with pytest.raises(PackError, match='not what was written'):
            archive_pack.verify(io.BytesIO(other), ALICE, entries)
        with pytest.raises(PackError, match='not what was written'):
            archive_pack.verify(io.BytesIO(pack), ALICE, entries[:-1])
        with pytest.raises(PackError, match='not what was written'):
            archive_pack.verify(io.BytesIO(pack), ALICE, [entries[0]._replace(mtime=1.0), *entries[1:]])
        with pytest.raises(PackError, match='not what was written'):
            archive_pack.verify(io.BytesIO(pack), BOB, entries)

    def members(self, entries, data):
        return [(archive_pack.member_name(e.name), data[e.name]) for e in entries]

    def test_an_archive_that_is_not_in_it(self):
        _pack, entries, data = pack_bytes()
        members = self.members(entries, data)
        pack = pack_of([(params.archive_pack_manifest_name, manifest_of(entries)), *members[:-1]])
        with pytest.raises(PackError, match=re.escape(f'{entries[-1].name} is in its manifest and not in it')):
            archive_pack.check(io.BytesIO(pack))
        # a reader that does not ask for it reads the others
        assert [e.name for e, _d in archive_pack.iter_archives(io.BytesIO(pack))] == [e.name for e in entries[:-1]]

    def test_archives_in_another_order_than_its_manifest(self):
        _pack, entries, data = pack_bytes()
        members = self.members(entries, data)
        pack = pack_of([(params.archive_pack_manifest_name, manifest_of(entries)), members[1], members[0], *members[2:]])
        with pytest.raises(PackError, match='is not where its manifest lists it'):
            archive_pack.check(io.BytesIO(pack))
        assert sorted(e.name for e, _d in archive_pack.iter_archives(io.BytesIO(pack))) == [e.name for e in entries]

    @pytest.mark.parametrize('extra', ['notes.txt', f'{DATES[0]}_{ALICE}.msgpack', params.archive_pack_manifest_name,
                                       f'20261220230000_{ALICE}.msgpack'])
    def test_a_member_its_manifest_does_not_list(self, extra):
        """Or lists once: refused by a check, passed by a reader."""
        _pack, entries, data = pack_bytes()
        pack = pack_of([(params.archive_pack_manifest_name, manifest_of(entries)), *self.members(entries, data),
                        (extra, b'more')])
        with pytest.raises(PackError, match='which its manifest does not list'):
            archive_pack.check(io.BytesIO(pack))
        assert [d for _e, d in archive_pack.iter_archives(io.BytesIO(pack))] == [data[e.name] for e in entries]

    def test_a_member_that_is_no_regular_file(self):
        """A link named as an archive is never read as one."""
        _pack, entries, data = pack_bytes()
        link = tarfile.TarInfo(archive_pack.member_name(entries[0].name))
        link.type, link.linkname = tarfile.SYMTYPE, '/etc/passwd'
        pack = pack_of([(params.archive_pack_manifest_name, manifest_of(entries)), link,
                        *self.members(entries, data)[1:]])
        assert [e.name for e, _d in archive_pack.iter_archives(io.BytesIO(pack))] == [e.name for e in entries[1:]]
        with pytest.raises(PackError):
            archive_pack.check(io.BytesIO(pack))

    @pytest.mark.parametrize('change', ['size', 'content'])
    def test_an_archive_that_is_not_what_its_manifest_tells(self, change):
        _pack, entries, data = pack_bytes()
        members = self.members(entries, data)
        bad = data[entries[1].name]
        members[1] = (members[1][0], bad + b'\0' if change == 'size' else bytes([bad[0] ^ 1]) + bad[1:])
        pack = pack_of([(params.archive_pack_manifest_name, manifest_of(entries)), *members])
        stream = archive_pack.iter_archives(io.BytesIO(pack))
        assert next(stream)[0] == entries[0]            # what precedes it is read
        said = 'has not the size its manifest tells' if change == 'size' else 'is not what its manifest tells'
        with pytest.raises(PackError, match=re.escape(f'{entries[1].name} {said}')):
            next(stream)

    def test_it_does_not_begin_with_a_manifest(self):
        _pack, entries, data = pack_bytes()
        members = self.members(entries, data)
        for first in ([*members, (params.archive_pack_manifest_name, manifest_of(entries))], members, [],
                      [('MANIFEST', manifest_of(entries)), *members]):
            with pytest.raises(PackError, match='does not begin with a manifest'):
                archive_pack.read_manifest(io.BytesIO(pack_of(first)))
        directory = tarfile.TarInfo(params.archive_pack_manifest_name)
        directory.type = tarfile.DIRTYPE
        with pytest.raises(PackError, match='does not begin with a manifest'):
            archive_pack.read_manifest(io.BytesIO(pack_of([directory])))

    @pytest.mark.parametrize('pack', [b'', b'no zstandard', zstd.ZstdCompressor().compress(b'no tar at all' * 100),
                                      zstd.ZstdCompressor().compress(b'')])
    def test_another_file(self, pack):
        for read in (archive_pack.read_manifest, archive_pack.check):
            with pytest.raises(PackError):
                read(io.BytesIO(pack))

    def test_an_archive_file_is_no_pack(self, tmp_path):
        path = write_archive(tmp_path / names_of()[0], hostname='h', login='alice', running_lab_name=ALICE)
        with open(path, 'rb') as f, pytest.raises(PackError):
            archive_pack.read_manifest(f)


class TestTheManifest:
    def refused(self, text, match):
        with pytest.raises(PackError, match=match):
            archive_pack.read_manifest(io.BytesIO(pack_of([(params.archive_pack_manifest_name, text)])))

    def test_another_text(self):
        self.refused(b'not json', 'cannot be read')
        self.refused(b'\xff\xfe', 'cannot be read')
        self.refused(b'[1, 2]', 'not the one of a pack')
        self.refused(b'{"format": "another"}', 'not the one of a pack')
        self.refused(b'[' * 100_000, 'cannot be read')

    def test_its_version(self):
        _pack, entries, _data = pack_bytes()
        self.refused(manifest_of(entries, version=2), r'later format \(version 2\)')
        for version in (None, 0, -1, '1', True, 1.0):
            self.refused(manifest_of(entries, version=version), 'no format version')

    def test_its_project_and_list(self):
        _pack, entries, _data = pack_bytes()
        for over in ({'running_lab_name': 'no project'}, {'running_lab_name': 5}, {'archives': {}}, {'archives': None}):
            self.refused(manifest_of(entries, **over), 'names no project or no archives')
        self.refused(manifest_of(entries, running_lab_name=BOB), 'which is no archive of')
        self.refused(manifest_of(entries, archives=['x']), 'something that is no archive')

    @pytest.mark.parametrize('over, match', [
        ({'name': 5}, 'which is no archive of'), ({'name': '../' + names_of()[0]}, 'which is no archive of'),
        ({'name': names_of()[1]}, 'or is there twice'), ({'name': archive_name(BOB, DATES[0])}, 'which is no archive of'),
        ({'size': -1}, 'does not describe'), ({'size': '5'}, 'does not describe'), ({'size': True}, 'does not describe'),
        ({'size': 1.5}, 'does not describe'), ({'sha256': 'abc'}, 'does not describe'),
        ({'sha256': 'G' * 64}, 'does not describe'), ({'sha256': None}, 'does not describe'),
        ({'mtime': 'now'}, 'does not describe'), ({'mtime': True}, 'does not describe'),
        ({'mtime': float('inf')}, 'does not describe'), ({'mtime': float('nan')}, 'does not describe')])
    def test_an_entry(self, over, match):
        _pack, entries, _data = pack_bytes()
        doc = json.loads(archive_pack.manifest_bytes(ALICE, entries))
        doc['archives'][0].update(over)
        self.refused(json.dumps(doc).encode(), match)

    def test_keys_it_does_not_know_are_passed(self):
        """A later sre may tell more of a pack in the same format version."""
        _pack, entries, _data = pack_bytes()
        doc = json.loads(archive_pack.manifest_bytes(ALICE, entries))
        doc['made_by'] = 'another sre'
        doc['archives'][0]['note'] = 'x'
        pack = pack_of([(params.archive_pack_manifest_name, json.dumps(doc).encode())])
        assert archive_pack.read_manifest(io.BytesIO(pack)) == (ALICE, tuple(entries))


class TestTheDirectoryOfItsProject:
    """A pack made in a directory named as its project says so, in one key of its manifest."""

    KEY = 'project_directory'

    def test_the_key_is_written_only_for_such_a_pack(self):
        """Any other pack is, byte for byte, what was written before the key existed."""
        _pack, entries, _data = pack_bytes()
        assert params.archive_pack_project_directory_key == self.KEY
        plain = archive_pack.manifest_bytes(ALICE, entries)
        assert plain == archive_pack.manifest_bytes(ALICE, entries, False)
        assert list(json.loads(plain)) == ['format', 'version', 'running_lab_name', 'archives']
        marked = json.loads(archive_pack.manifest_bytes(ALICE, entries, True))
        assert list(marked) == ['format', 'version', 'running_lab_name', self.KEY, 'archives']
        assert marked[self.KEY] is True and marked['version'] == 1
        del marked[self.KEY]
        assert marked == json.loads(plain)

    @pytest.mark.parametrize('marked', [False, True])
    def test_what_is_written_is_read_back(self, marked):
        pack, entries, data = pack_bytes(project_directory=marked)
        assert (self.KEY in json.loads(self.manifest_in(pack))) is marked
        assert archive_pack.in_project_directory(io.BytesIO(pack)) is marked
        assert archive_pack.read_manifest(io.BytesIO(pack)) == (ALICE, tuple(entries)) == archive_pack.check(io.BytesIO(pack))
        assert [(e.name, d) for e, d in archive_pack.iter_archives(io.BytesIO(pack))] == list(data.items())
        archive_pack.verify(io.BytesIO(pack), ALICE, entries, marked)
        with pytest.raises(PackError, match='its manifest is not what was written'):
            archive_pack.verify(io.BytesIO(pack), ALICE, entries, not marked)
        if not marked:
            archive_pack.verify(io.BytesIO(pack), ALICE, entries)
            assert pack == pack_bytes()[0]

    def manifest_in(self, pack: bytes) -> bytes:
        with tarfile.open(fileobj=io.BytesIO(tar_of(pack))) as tar:
            return tar.extractfile(tar.getmembers()[0]).read()

    @pytest.mark.parametrize('value', [False, None, 1, 0, 'true', 'yes', [True], {'value': True}])
    def test_only_true_says_it(self, value):
        _pack, entries, _data = pack_bytes()
        pack = pack_of([(params.archive_pack_manifest_name, manifest_of(entries, **{self.KEY: value}))])
        assert archive_pack.in_project_directory(io.BytesIO(pack)) is False
        assert archive_pack.read_manifest(io.BytesIO(pack)) == (ALICE, tuple(entries))

    def test_it_is_read_in_the_beginning_of_the_pack_alone(self):
        class Counted(io.BytesIO):
            taken = 0

            def read(self, size=-1):
                data = super().read(size)
                self.taken += len(data)
                return data

            def readinto(self, buffer):
                count = super().readinto(buffer)
                self.taken += count
                return count
        # each archive its own noise: nothing of it compresses
        data = {name: msgpack.packb({'noise': random.Random(i).randbytes(400_000)})
                for i, name in enumerate(names_of())}
        pack, _entries, _data = pack_bytes(data=data, project_directory=True)
        assert len(pack) > 1_500_000
        f = Counted(pack)
        assert archive_pack.in_project_directory(f) is True and 0 < f.taken < len(pack) // 2

    def test_something_that_is_no_pack(self):
        for data in (b'', b'not a pack', pack_of([('other', b'x')])):
            with pytest.raises(PackError):
                archive_pack.in_project_directory(io.BytesIO(data))


class TestBounds:
    """A reader may be root in a directory another account writes."""

    def test_a_manifest_too_big(self, monkeypatch):
        _pack, entries, _data = pack_bytes()
        text = manifest_of(entries)
        monkeypatch.setattr(params, 'archive_pack_manifest_max_size', len(text) - 1)
        with pytest.raises(PackError, match='manifest is too big'):
            archive_pack.read_manifest(io.BytesIO(pack_of([(params.archive_pack_manifest_name, text)])))
        monkeypatch.setattr(params, 'archive_pack_manifest_max_size', len(text))
        assert archive_pack.read_manifest(io.BytesIO(pack_of([(params.archive_pack_manifest_name, text)])))[1]

    def test_a_first_member_that_never_ends(self, monkeypatch):
        """Something else than a manifest, however big, is not read through."""
        monkeypatch.setattr(params, 'archive_pack_manifest_max_size', 1000)
        read = []
        monkeypatch.setattr(archive_pack._Limited, 'read', self.counting(read))
        pack = pack_of([('other', b'\0' * 50_000_000)])
        with pytest.raises(PackError):
            archive_pack.read_manifest(io.BytesIO(pack))
        assert sum(read) < 200_000

    def counting(self, read):
        original = archive_pack._Limited.read

        def counted(limited, size=-1):
            data = original(limited, size)
            read.append(len(data))
            return data
        return counted

    def test_more_than_its_manifest_tells_is_not_read(self, monkeypatch):
        """A member the manifest does not list, as big as one likes, between two archives."""
        _pack, entries, data = pack_bytes()
        members = [(archive_pack.member_name(e.name), data[e.name]) for e in entries]
        pack = pack_of([(params.archive_pack_manifest_name, manifest_of(entries)), members[0],
                        ('bomb', b'\0' * 50_000_000), *members[1:]])
        assert len(pack) < 100_000
        read = []
        monkeypatch.setattr(archive_pack._Limited, 'read', self.counting(read))
        stream = archive_pack.iter_archives(io.BytesIO(pack))
        assert next(stream)[0] == entries[0]
        with pytest.raises(PackError, match='more than its manifest tells'):
            next(stream)
        assert sum(read) < 1_000_000

    def test_a_member_of_another_size_than_its_manifest_tells_is_not_read(self, monkeypatch):
        """Its header tells its size: refused before a byte of it is in memory, the archive asked
        or one that is passed on the way to it."""
        _pack, entries, data = pack_bytes()
        members = [(archive_pack.member_name(e.name), data[e.name]) for e in entries]
        members[1] = (members[1][0], b'\0' * 10_000_000)
        room = [*entries[:3], entries[3]._replace(size=20_000_000)]       # the manifest accounts for that many bytes
        pack = pack_of([(params.archive_pack_manifest_name, manifest_of(room)), *members])
        read = []
        monkeypatch.setattr(archive_pack._Limited, 'read', self.counting(read))
        for wanted in (None, {entries[2].name}):
            del read[:]
            stream = archive_pack.iter_archives(io.BytesIO(pack), wanted=wanted)
            if wanted is None:
                assert next(stream)[0] == entries[0]
            with pytest.raises(PackError, match=re.escape(f'{entries[1].name} has not the size its manifest tells')):
                next(stream)
            assert sum(read) < 1_000_000

    def test_the_window_of_a_pack(self):
        """A frame that asks for more memory than a pack is written with is refused."""
        parameters = zstd.ZstdCompressionParameters.from_level(3, window_log=params.archive_pack_window_log + 1)
        _pack, entries, data = pack_bytes()
        tar = tar_with([(params.archive_pack_manifest_name, manifest_of(entries)),
                        *((archive_pack.member_name(e.name), data[e.name]) for e in entries)])
        f = io.BytesIO()
        with zstd.ZstdCompressor(compression_params=parameters).stream_writer(f, closefd=False) as writer:
            writer.write(tar)
        with pytest.raises(PackError):
            archive_pack.read_manifest(io.BytesIO(f.getvalue()))


class TestAnArchiveByItsPath:
    def test_a_packed_archive_keeps_its_path(self, packed):
        directory, data = packed
        assert sorted(os.listdir(directory)) == sorted([archive_pack.pack_name(ALICE),
                                                        archive_name(BOB, '20261221081000')])
        for i, name in enumerate(names_of()):
            path = directory / name
            assert not path.exists() and archive_pack.packed(path) and archive_pack.exists(path)
            assert archive_pack.read_bytes(path) == data[name]
            loaded = archive_pack.load(str(path))
            assert loaded == msgpack.unpackb(data[name], raw=False, use_list=False, strict_map_key=False)
            assert loaded['total_grade_exo_eval'] == float(i)
            assert archive_summary.read_archive(path) == loaded
            assert archive_pack.getmtime(path) == OLD + 10 * i

    def test_an_archive_that_is_a_file(self, packed):
        directory, data = packed
        path = directory / archive_name(BOB, '20261221081000')
        assert not archive_pack.packed(path) and archive_pack.exists(path)
        assert archive_pack.read_bytes(path) == data[path.name]
        assert archive_pack.getmtime(path) == OLD + 100
        assert archive_pack.stamp(path) == (path.stat().st_mtime_ns, path.stat().st_size)

    def test_the_stamp_of_a_packed_archive_is_the_one_of_its_pack(self, packed):
        directory, _data = packed
        pack = directory / archive_pack.pack_name(ALICE)
        for name in names_of():
            assert archive_pack.stamp(directory / name) == (pack.stat().st_mtime_ns, pack.stat().st_size)
            assert archive_pack.stat_of(directory / name).st_ino == pack.stat().st_ino

    def test_a_file_wins_over_the_member_of_its_name(self, packed):
        """An interrupted run leaves both, identical; a file that differs is the one read."""
        directory, _data = packed
        path = directory / names_of()[1]
        write_archive(path, hostname='h1', login='alice', running_lab_name=ALICE, grade=77.0, mtime=OLD + 500)
        assert archive_pack.load(path)['total_grade_exo_eval'] == 77.0
        assert not archive_pack.packed(path) and archive_pack.getmtime(path) == OLD + 500
        assert archive_pack.stamp(path) == (path.stat().st_mtime_ns, path.stat().st_size)
        path.unlink()
        assert archive_pack.load(path)['total_grade_exo_eval'] == 1.0

    def test_neither_a_file_nor_in_a_pack(self, packed, tmp_path):
        directory, _data = packed
        for path in (directory / archive_name(ALICE, '20261220230000'),       # its pack does not list it
                     directory / archive_name(BOB, '20261221090000'),         # no pack of its project
                     directory / 'notes.zst',                                 # not the name of an archive
                     tmp_path / 'nowhere' / names_of()[0]):
            assert not archive_pack.packed(path) and not archive_pack.exists(path)
            for read in (archive_pack.read_bytes, archive_pack.load, archive_pack.stamp, archive_pack.getmtime,
                         archive_pack.stat_of, archive_summary.read_archive):
                with pytest.raises(FileNotFoundError):
                    read(path)

    def test_a_pack_is_no_archive(self, packed):
        directory, _data = packed
        pack = directory / archive_pack.pack_name(ALICE)
        with pytest.raises(PackError, match='name one of the archives it holds'):
            archive_pack.load(pack)
        with pytest.raises(FileNotFoundError):
            archive_pack.load(directory / archive_pack.pack_name(BOB))

    def test_the_archives_of_a_pack(self, packed):
        directory, _data = packed
        pack = directory / archive_pack.pack_name(ALICE)
        paths = [str(directory / name) for name in names_of()]
        assert archive_pack.archive_paths(pack) == paths == archive_pack.expand(pack)
        assert [e.name for e in archive_pack.manifest(pack)] == names_of()
        assert archive_pack.expand(directory / names_of()[0]) is None
        assert archive_pack.expand(directory / archive_name(BOB, '20261221081000')) is None      # a file that is there
        assert archive_pack.expand(directory / archive_pack.pack_name(BOB)) is None
        assert archive_pack.expand(directory) is None

    def test_a_link_named_as_a_pack_is_none(self, packed, tmp_path):
        """A reader never follows one: the archives it would hold are not there."""
        directory, _data = packed
        pack = directory / archive_pack.pack_name(ALICE)
        elsewhere = tmp_path / 'elsewhere.tzst'
        pack.rename(elsewhere)
        pack.symlink_to(elsewhere)
        path = directory / names_of()[0]
        assert not archive_pack.packed(path) and not archive_pack.exists(path)
        with pytest.raises(FileNotFoundError):
            archive_pack.load(path)
        assert archive_pack.expand(pack) is None
        with pytest.raises(OSError):
            archive_pack.manifest(pack)

    def test_a_directory_named_as_a_pack(self, packed):
        directory, _data = packed
        (directory / archive_pack.pack_name(BOB)).mkdir()
        with pytest.raises(ValueError):
            archive_pack.load(directory / archive_name(BOB, '20261221090000'))
        assert archive_pack.load(directory / archive_name(BOB, '20261221081000'))       # the file is read

    def test_a_pack_that_cannot_be_read(self, packed):
        """The error says so: not the one of an archive that is not there."""
        directory, _data = packed
        pack = directory / archive_pack.pack_name(ALICE)
        pack.write_bytes(b'damaged')
        path = directory / names_of()[0]
        for read in (archive_pack.load, archive_pack.stamp, archive_pack.getmtime, archive_pack.packed):
            with pytest.raises(PackError, match=re.escape(str(pack))):
                read(path)
        with pytest.raises(ValueError):
            archive_summary.read_archive(path)

    def test_a_pack_cut_after_the_archive_asked(self, packed):
        directory, data = packed
        pack = directory / archive_pack.pack_name(ALICE)
        whole = tar_of(pack.read_bytes())
        with tarfile.open(fileobj=io.BytesIO(whole)) as tar:
            third = tar.getmembers()[3].offset
        pack.write_bytes(frame_of(whole[:third + 600]))
        for _again in range(3):
            assert archive_pack.read_bytes(directory / names_of()[0]) == data[names_of()[0]]
            assert archive_pack.read_bytes(directory / names_of()[1]) == data[names_of()[1]]
        with pytest.raises(PackError, match=re.escape(str(pack))):
            archive_pack.read_bytes(directory / names_of()[2])


class TestThePathAnArchiveHadInTheDirectoryOfItsProject:
    """The tool may put the pack of a project in the directory above the one of the project and
    remove that directory: the path an archive had there is still read."""

    READERS = (archive_pack.read_bytes, archive_pack.load, archive_pack.stamp, archive_pack.getmtime,
               archive_pack.stat_of, archive_summary.read_archive)

    @pytest.fixture
    def replaced(self, tmp_path):
        """The four archives of ALICE, written in ``<base>/<ALICE>/``, in a pack of ``<base>``;
        ``(base, the directory they were in, {archive name: its decompressed bytes})``."""
        base = tmp_path / 'archives'
        directory = base / ALICE
        directory.mkdir(parents=True)
        data = {}
        for i, name in enumerate(names_of()):
            write_archive(directory / name, hostname='h1', login='alice', running_lab_name=ALICE, grade=float(i),
                          mtime=OLD + 10 * i)
            data[name] = archive_bytes(directory / name)
        pack_archives(directory)
        (directory / archive_pack.pack_name(ALICE)).rename(base / archive_pack.pack_name(ALICE))
        directory.rmdir()
        return base, directory, data

    def is_read(self, directory, pack, data):
        for i, name in enumerate(names_of()):
            path = directory / name
            assert not path.exists() and archive_pack.packed(path) and archive_pack.exists(path)
            assert archive_pack.read_bytes(path) == data[name] == archive_pack.read_bytes(path, len(data[name]))
            assert archive_pack.load(str(path))['total_grade_exo_eval'] == float(i)
            assert archive_summary.read_archive(path) == archive_pack.load(path)
            assert archive_pack.getmtime(path) == OLD + 10 * i
            assert archive_pack.stamp(path) == (pack.stat().st_mtime_ns, pack.stat().st_size)
            assert archive_pack.stat_of(path).st_ino == pack.stat().st_ino
            with pytest.raises(ValueError, match='bigger than'):
                archive_pack.read_bytes(path, len(data[name]) - 1)

    def test_it_is_read_from_the_pack_above(self, replaced):
        base, directory, data = replaced
        assert os.listdir(base) == [archive_pack.pack_name(ALICE)]
        self.is_read(directory, base / archive_pack.pack_name(ALICE), data)

    def test_and_where_the_pack_is(self, replaced):
        """The path a reader of the directory lists."""
        base, _directory, data = replaced
        assert archive_pack.archive_paths(base / archive_pack.pack_name(ALICE)) == [str(base / name) for name in names_of()]
        self.is_read(base, base / archive_pack.pack_name(ALICE), data)

    def test_with_the_directory_still_there(self, replaced):
        """Made again by an evaluation, or kept for what else it holds."""
        base, directory, data = replaced
        directory.mkdir()
        self.is_read(directory, base / archive_pack.pack_name(ALICE), data)
        (directory / 'notes.txt').write_text('notes')
        later = directory / archive_name(ALICE, '20261220230000')
        write_archive(later, hostname='h1', login='alice', running_lab_name=ALICE, grade=9.0, mtime=OLD + 900)
        archive_pack.forget()
        self.is_read(directory, base / archive_pack.pack_name(ALICE), data)
        assert archive_pack.load(later)['total_grade_exo_eval'] == 9.0 and not archive_pack.packed(later)

    def test_a_file_then_the_pack_beside_it_win(self, replaced):
        base, directory, data = replaced
        directory.mkdir()
        first, second, third = (directory / name for name in names_of()[:3])
        # a pack beside, with the second and third archives, of another content
        for path, grade in ((second, 55.0), (third, 66.0)):
            write_archive(path, hostname='h1', login='alice', running_lab_name=ALICE, grade=grade, mtime=OLD + 700)
        pack_archives(directory)
        beside = directory / archive_pack.pack_name(ALICE)
        assert sorted(os.listdir(directory)) == [beside.name]
        assert archive_pack.load(second)['total_grade_exo_eval'] == 55.0 and archive_pack.getmtime(second) == OLD + 700
        assert archive_pack.stat_of(second).st_ino == beside.stat().st_ino
        # what the pack beside does not list is in the one above
        assert archive_pack.load(first)['total_grade_exo_eval'] == 0.0 and archive_pack.getmtime(first) == OLD
        assert archive_pack.stat_of(first).st_ino == (base / beside.name).stat().st_ino
        assert archive_pack.read_bytes(first) == data[first.name]
        # a file wins over both
        write_archive(third, hostname='h1', login='alice', running_lab_name=ALICE, grade=77.0, mtime=OLD + 800)
        assert archive_pack.load(third)['total_grade_exo_eval'] == 77.0 and not archive_pack.packed(third)
        third.unlink()
        assert archive_pack.load(third)['total_grade_exo_eval'] == 66.0
        beside.unlink()
        archive_pack.forget()
        assert archive_pack.load(third)['total_grade_exo_eval'] == 2.0

    def test_only_in_a_directory_named_as_the_project_and_one_level_up(self, replaced, tmp_path):
        base, directory, _data = replaced
        name = names_of()[0]
        for path in (base / BOB / name,                         # the directory of another project
                     base / 'course' / name,
                     base / ALICE / 'sub' / name,
                     base / ALICE / ALICE / name,               # two levels above
                     base / '2026-12-20' / ALICE / name,        # the pack is not in the directory of that day
                     directory / archive_name(ALICE, '20261220230000'),     # the pack above does not list it
                     directory / archive_name(BOB, '20261221081000')):
            assert not archive_pack.packed(path) and not archive_pack.exists(path)
            for read in self.READERS:
                with pytest.raises(FileNotFoundError):
                    read(path)
        for made in (base / BOB, base / ALICE / ALICE, base / '2026-12-20' / ALICE):
            made.mkdir(parents=True)
            assert not archive_pack.exists(made / name)

    def test_a_link_named_as_the_pack_above_is_none(self, replaced, tmp_path):
        base, directory, _data = replaced
        pack = base / archive_pack.pack_name(ALICE)
        elsewhere = tmp_path / 'elsewhere.tzst'
        pack.rename(elsewhere)
        pack.symlink_to(elsewhere)
        path = directory / names_of()[0]
        assert not archive_pack.packed(path) and not archive_pack.exists(path)
        for read in self.READERS:
            with pytest.raises(FileNotFoundError):
                read(path)

    def test_a_link_named_as_the_pack_beside_is_passed(self, replaced, tmp_path):
        """No pack: the one above is still asked."""
        base, directory, data = replaced
        directory.mkdir()
        (tmp_path / 'elsewhere.tzst').write_bytes(b'anything')
        (directory / archive_pack.pack_name(ALICE)).symlink_to(tmp_path / 'elsewhere.tzst')
        self.is_read(directory, base / archive_pack.pack_name(ALICE), data)

    def test_a_pack_above_that_cannot_be_read(self, replaced):
        """The error names it: not the one of an archive that is not there."""
        base, directory, _data = replaced
        pack = base / archive_pack.pack_name(ALICE)
        pack.write_bytes(b'damaged')
        path = directory / names_of()[0]
        for read in (archive_pack.load, archive_pack.stamp, archive_pack.getmtime, archive_pack.packed):
            with pytest.raises(PackError, match=re.escape(str(pack))):
                read(path)
        with pytest.raises(ValueError):
            archive_summary.read_archive(path)

    def test_a_pack_beside_that_cannot_be_read_hides_the_one_above(self, replaced):
        """Nobody can tell then which of the two holds the archive."""
        base, directory, _data = replaced
        directory.mkdir()
        beside = directory / archive_pack.pack_name(ALICE)
        beside.write_bytes(b'damaged')
        with pytest.raises(PackError, match=re.escape(str(beside))):
            archive_pack.load(directory / names_of()[0])

    def test_a_relative_path(self, replaced, monkeypatch):
        base, _directory, data = replaced
        monkeypatch.chdir(base)
        name = names_of()[0]
        assert archive_pack.read_bytes(os.path.join(ALICE, name)) == data[name] == archive_pack.read_bytes(name)


class TestWhatIsKeptInMemory:
    @pytest.fixture
    def reads(self, monkeypatch):
        """What each reading of a pack asked for: None (every archive) or the names wanted."""
        asked, original = [], archive_pack.iter_archives

        def iter_archives(f, *, wanted=None):
            asked.append(wanted)
            return original(f, wanted=wanted)
        monkeypatch.setattr(archive_pack, 'iter_archives', iter_archives)
        return asked

    @pytest.fixture
    def manifests(self, monkeypatch):
        read, original = [], archive_pack.read_manifest

        def read_manifest(f):
            read.append(1)
            return original(f)
        monkeypatch.setattr(archive_pack, 'read_manifest', read_manifest)
        return read

    @pytest.fixture
    def several(self, tmp_path):
        """Five projects of three archives each, all packed; ``(directory, names in the order a
        directory is read: by date, the projects mixed, {name: bytes}, bytes of one pack)``."""
        data = {}
        for second, user in enumerate('abcde'):
            project = rln('20261220100000', 'sre@dhcp.py', user)
            for minute in (10, 20, 30):
                name = archive_name(project, f'2026122010{minute}{second:02d}')
                write_archive(tmp_path / name, hostname='h', login=user, running_lab_name=project)
                data[name] = archive_bytes(tmp_path / name)
        assert len(pack_archives(tmp_path)) == 5 and len({len(d) for d in data.values()}) == 1
        return tmp_path, sorted(data), data, 3 * len(next(iter(data.values())))

    def test_going_through_a_pack_reads_it_once(self, packed, reads):
        directory, data = packed
        for name in [*names_of(), *reversed(names_of())]:
            assert archive_pack.read_bytes(directory / name) == data[name]
        assert reads == [None]

    def test_going_through_a_directory_reads_each_pack_once(self, several, reads):
        """The archives of a directory come in the order of their dates, the projects mixed."""
        directory, names, data, _size = several
        for name in names:
            assert archive_pack.read_bytes(directory / name) == data[name]
        assert reads == [None] * 5

    def test_the_packs_kept_are_bounded(self, several, reads, monkeypatch):
        """The packs read last, as long as they fit together."""
        directory, names, data, size = several
        monkeypatch.setattr(archive_pack, 'CACHE_MAX_BYTES', 2 * size)
        first = names[:5]                                           # one archive of each project
        for name in first:
            archive_pack.read_bytes(directory / name)
        assert len(reads) == 5 and len(archive_pack._kept) == 2
        archive_pack.read_bytes(directory / first[4])
        archive_pack.read_bytes(directory / first[3])
        assert len(reads) == 5                                      # the two read last are kept
        archive_pack.read_bytes(directory / first[0])
        assert len(reads) == 6
        archive_pack.read_bytes(directory / first[3])               # read after first[4]: still there
        assert len(reads) == 6
        archive_pack.read_bytes(directory / first[4])               # the oldest went for first[0]
        assert len(reads) == 7

    def test_a_command_keeps_one_pack_bigger_than_the_bound(self, several, reads, monkeypatch):
        directory, names, data, size = several
        monkeypatch.setattr(archive_pack, 'CACHE_MAX_BYTES', size - 1)
        for name in (names[0], names[5], names[10], names[1], names[6], names[1]):
            assert archive_pack.read_bytes(directory / name) == data[name]
        assert reads == [None, None] and len(archive_pack._kept) == 1

    def test_a_pack_that_changed_is_read_again(self, packed, reads, manifests):
        directory, data = packed
        pack = directory / archive_pack.pack_name(ALICE)
        for name in names_of():
            archive_pack.read_bytes(directory / name)
        assert len(reads) == 1 and len(manifests) == 1
        # the tool writes another file under the name: an archive more
        more = archive_name(ALICE, '20261220230000')
        write_archive(directory / more, hostname='h1', login='alice', running_lab_name=ALICE, mtime=OLD + 200)
        added = archive_bytes(directory / more)
        for name in names_of():
            (directory / name).write_bytes(archive_pack.compress_archive(data[name]))
        pack.unlink()
        pack_archives(directory)
        assert archive_pack.read_bytes(directory / more) == added
        assert archive_pack.read_bytes(directory / names_of()[0]) == data[names_of()[0]]
        assert len(manifests) == 2 and len(reads) == 2
        assert len(archive_pack._kept) == 1                         # the archives of the file of before are dropped

    def test_the_manifest_of_a_pack_is_read_once(self, packed, manifests):
        directory, _data = packed
        pack = directory / archive_pack.pack_name(ALICE)
        for _again in range(5):
            assert len(archive_pack.manifest(pack)) == 4
            assert archive_pack.packed(directory / names_of()[0])
            archive_pack.getmtime(directory / names_of()[3])
        assert len(manifests) == 1
        archive_pack.forget()
        archive_pack.manifest(pack)
        assert len(manifests) == 2

    def test_listing_a_pack_reads_its_beginning_alone(self, packed, reads):
        directory, _data = packed
        assert len(archive_pack.archive_paths(directory / archive_pack.pack_name(ALICE))) == 4
        assert archive_pack.stamp(directory / names_of()[0]) and reads == []

    def test_the_manifests_kept_are_bounded(self, tmp_path, monkeypatch):
        monkeypatch.setattr(archive_pack, 'MANIFESTS_KEPT', 3)
        for hour in range(10, 16):
            project = rln(f'202612201{hour}000', 'sre@dhcp.py', 'alice')
            write_archive(tmp_path / archive_name(project, f'202612201{hour}500'), hostname='h', login='alice',
                          running_lab_name=project)
        for pack in pack_archives(tmp_path):
            archive_pack.manifest(pack)
        assert len(archive_pack._manifests) == 3

    def test_an_archive_its_pack_does_not_list(self, packed):
        directory, _data = packed
        pack = directory / archive_pack.pack_name(ALICE)
        for _again in range(2):
            with pytest.raises(KeyError):
                archive_pack.member(pack, archive_name(ALICE, '20261220230000'))
            assert archive_pack.member(pack, names_of()[0])

    def test_a_pack_without_its_last_archives_is_not_kept(self, packed):
        """Its tar stream ends before them as a whole one ends, without any error: the archives
        that are there are given, the others are a damaged pack at every call."""
        directory, data = packed
        pack = directory / archive_pack.pack_name(ALICE)
        names = names_of()
        entries = archive_pack.manifest(pack)
        pack.write_bytes(pack_of([(params.archive_pack_manifest_name, manifest_of(entries)),
                                  *((archive_pack.member_name(name), data[name]) for name in names[:2])]))
        archive_pack.forget()
        for _again in range(2):
            assert archive_pack.member(pack, names[0]) == data[names[0]]
            with pytest.raises(PackError, match='is in its manifest and not in it'):
                archive_pack.member(pack, names[3])
        assert not archive_pack._kept

    def test_a_damaged_pack_is_not_kept(self, packed, reads):
        directory, data = packed
        pack = directory / archive_pack.pack_name(ALICE)
        whole = tar_of(pack.read_bytes())
        with tarfile.open(fileobj=io.BytesIO(whole)) as tar:
            third = tar.getmembers()[3].offset
        pack.write_bytes(frame_of(whole[:third + 600]))
        for _again in range(2):
            assert archive_pack.read_bytes(directory / names_of()[0]) == data[names_of()[0]]
        assert len(reads) == 2 and not archive_pack._kept


class TestAReaderWithALimit:
    """The web agent and the collector: `read_archive(path, max_size)`."""

    def test_an_archive_bigger_than_the_limit(self, packed):
        directory, data = packed
        name = names_of()[0]
        size = len(data[name])
        assert archive_pack.read_bytes(directory / name, size) == data[name]
        with pytest.raises(ValueError, match=f'archive bigger than {size - 1} bytes') as e:
            archive_pack.read_bytes(directory / name, size - 1)
        assert not isinstance(e.value, PackError) and str(directory / name) in str(e.value)
        loose = directory / archive_name(BOB, '20261221081000')
        assert archive_pack.read_bytes(loose, len(data[loose.name])) == data[loose.name]
        with pytest.raises(ValueError, match='archive bigger than'):
            archive_pack.read_bytes(loose, len(data[loose.name]) - 1)

    def test_a_pack_bigger_than_the_tool_makes_them(self, packed, monkeypatch):
        directory, data = packed
        total = sum(len(data[name]) for name in names_of())
        monkeypatch.setattr(params, 'archive_pack_max_size', total - 1)
        with pytest.raises(ValueError, match=f'a pack of more than {total - 1} bytes'):
            archive_pack.read_bytes(directory / names_of()[0], 1 << 20)
        assert archive_pack.read_bytes(directory / names_of()[0]) == data[names_of()[0]]    # a command of sre
        monkeypatch.setattr(params, 'archive_pack_max_size', total)
        assert archive_pack.read_bytes(directory / names_of()[0], 1 << 20) == data[names_of()[0]]

    def test_a_file_bigger_than_a_pack_can_be(self, packed, monkeypatch):
        directory, _data = packed
        pack = directory / archive_pack.pack_name(ALICE)
        monkeypatch.setattr(archive_pack, '_max_file_size', lambda: pack.stat().st_size - 1)
        with pytest.raises(ValueError, match='a pack of more than'):
            archive_pack.read_bytes(directory / names_of()[0], 1 << 20)

    def test_a_big_pack_is_not_kept(self, packed, monkeypatch):
        """A daemon keeps little: from a pack bigger than that, the one archive is read."""
        directory, data = packed
        total = sum(len(data[name]) for name in names_of())
        asked, original = [], archive_pack.iter_archives
        monkeypatch.setattr(archive_pack, 'iter_archives',
                            lambda f, *, wanted=None: (asked.append(wanted), original(f, wanted=wanted))[1])
        monkeypatch.setattr(archive_pack, 'LIMITED_CACHE_MAX_BYTES', total - 1)
        for name in names_of():
            assert archive_pack.read_bytes(directory / name, 1 << 20) == data[name]
        assert asked == [{name} for name in names_of()] and not archive_pack._kept
        del asked[:]
        monkeypatch.setattr(archive_pack, 'LIMITED_CACHE_MAX_BYTES', total)
        for name in names_of():
            assert archive_pack.read_bytes(directory / name, 1 << 20) == data[name]
        assert asked == [None]

    def test_the_limit_holds_for_an_archive_that_is_kept(self, packed):
        directory, data = packed
        name = names_of()[0]
        assert archive_pack.read_bytes(directory / name) == data[name]
        with pytest.raises(ValueError, match='archive bigger than'):
            archive_pack.read_bytes(directory / name, len(data[name]) - 1)
