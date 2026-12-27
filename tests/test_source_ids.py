"""The sources of a lab (SRE/source_ids.py): its file and the files of ``lib/`` it uses, each
named by the id git gives its content; the block an archive and a project record; what
``utils`` tells of a lab module (its version, what a ``titles.json`` overwrites)."""
import ast
import json
import os
import shutil
import stat
import subprocess
import types
from pathlib import Path

import msgpack
import pytest

from SRE import params, source_ids, utils

REPO = Path(__file__).resolve().parent.parent
LIB = params.sources_lib_keyword
LAB = params.sources_lab_keyword
ID = params.sources_id_keyword
DIGEST = params.sources_digest_keyword
ATTRIBUTES = params.sources_attributes_keyword

EMPTY_ID = 'e69de29bb2d1d6434b8b29ae775ad8c2e48c5391'     # git hash-object of an empty file
HELLO_ID = 'ce013625030ba8dba906f756967f9e9ca394464a'     # ... of "hello\n"


def put(directory: Path, name: str, text: str = '') -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    path.write_text(text)
    return path


@pytest.fixture
def tree(tmp_path):
    """A lab directory and a library directory, both empty."""
    lab_dir = tmp_path / 'lab'
    lib_dir = tmp_path / 'lib'
    lab_dir.mkdir()
    lib_dir.mkdir()
    return types.SimpleNamespace(lab=lab_dir, lib=lib_dir)


class TestTheIdOfAContent:
    def test_the_ids_git_gives(self):
        assert source_ids.blob_id(b'') == EMPTY_ID
        assert source_ids.blob_id(b'hello\n') == HELLO_ID

    def test_the_size_is_part_of_it(self):
        """``blob 1\\0`` + ``0`` and ``blob 10\\0`` are not the same bytes hashed."""
        assert source_ids.blob_id(b'0') != source_ids.blob_id(b'')

    @pytest.mark.skipif(shutil.which('git') is None, reason="git is not installed")
    @pytest.mark.parametrize('data', [b'', b'x', b'# a lab\nimport dhcp\n', bytes(range(256)) * 300])
    def test_the_same_as_git_hash_object(self, data):
        told = subprocess.run(['git', 'hash-object', '--stdin'], input=data, capture_output=True, check=True)
        assert source_ids.blob_id(data) == told.stdout.decode().strip()


class TestTheNamesInASource:
    @pytest.mark.parametrize('source, names', [
        ('import dhcp\n', {'dhcp'}),
        ('import dhcp, ping\n', {'dhcp', 'ping'}),
        ('import dhcp as d, ping.sub as p\n', {'dhcp', 'ping'}),
        ('    import dhcp\n', {'dhcp'}),
        ('\timport dhcp  # the library\n', {'dhcp'}),
        ('from dhcp import leases\n', {'dhcp'}),
        ('from dhcp.sub import leases\n', {'dhcp'}),
        ('from dhcp import (\n    leases,\n    pools)\n', {'dhcp'}),
        ('x = 1; import dhcp; from ping import ping\n', {'dhcp', 'ping'}),
        ('m = importlib.import_module("dhcp")\n', {'dhcp'}),
        ("m = __import__( 'dhcp')\n", {'dhcp'}),
        ('import dhcp', {'dhcp'}),                      # no newline at the end
    ])
    def test_the_modules_imported(self, source, names):
        assert source_ids.names_in(source) == names

    @pytest.mark.parametrize('source, names', [
        ("script = Path(__file__).with_name('dhcp_probe.py').read_text()\n", {'dhcp_probe'}),
        ('PROBE = LIB / "obs_probe.py"\n', {'obs_probe'}),
        ('# see lib/tc.py\n', {'tc'}),
        ('"""Run with python3 /usr/local/sbin/exetests.py."""\n', {'exetests'}),
        ('names = ("a.py", "b.py")', {'a', 'b'}),
        ('x.py', {'x'}),                                # the whole text
        ('my-probe.py\n', {'probe'}),                   # a name stops at what cannot be in one
    ])
    def test_the_files_named(self, source, names):
        assert source_ids.names_in(source) == names

    @pytest.mark.parametrize('source', [
        'x = 1\n',
        'important = True\n',
        'print("imported")\n',
        '# from . import sibling\n'.replace('# ', ''),  # a relative import names no file here
        'cache = "dhcp.pyc"\n',
        'run("dhcp.python")\n',
        '.py\n',                                        # no name before it
        'x = "é.py"\n',                                 # no name the library could have
    ])
    def test_nothing(self, source):
        assert source_ids.names_in(source) == set()

    def test_bytes_and_text_tell_the_same(self):
        source = 'import dhcp\n# é: probe.py\n'
        assert source_ids.names_in(source.encode()) == source_ids.names_in(source) == {'dhcp', 'probe'}

    def test_a_source_that_is_no_text(self):
        """Bytes that are no UTF-8: read as they are, nothing raised."""
        assert source_ids.names_in(b'\xff\xfe import dhcp\n\xff x.py') == {'x'}
        assert source_ids.names_in(b'\xff\nimport dhcp\n') == {'dhcp'}


class TestTheFilesALabUses:
    def test_a_lab_that_uses_nothing(self, tree):
        lab = put(tree.lab, 'alone.py', 'x = 1\n')
        assert source_ids.file_ids(lab, tree.lib) == (source_ids.blob_id(b'x = 1\n'), {})

    def test_an_import_and_a_file_named(self, tree):
        lab = put(tree.lab, 'dhcp.py', "import net_config\nfrom leases import read\nP = 'probe.py'\n")
        put(tree.lib, 'net_config.py', 'a = 1\n')
        put(tree.lib, 'leases.py', 'b = 2\n')
        put(tree.lib, 'probe.py', 'c = 3\n')
        put(tree.lib, 'unused.py', 'd = 4\n')
        lab_id, used = source_ids.file_ids(lab, tree.lib)
        assert lab_id == source_ids.blob_id(lab.read_bytes())
        assert used == {'net_config.py': source_ids.blob_id(b'a = 1\n'),
                        'leases.py': source_ids.blob_id(b'b = 2\n'),
                        'probe.py': source_ids.blob_id(b'c = 3\n')}

    def test_the_files_used_by_the_files_used(self, tree):
        lab = put(tree.lab, 'lab.py', 'import a\n')
        put(tree.lib, 'a.py', 'import b\n')
        put(tree.lib, 'b.py', "open('c.py')\n")
        put(tree.lib, 'c.py', '')
        put(tree.lib, 'd.py', '')
        assert set(source_ids.file_ids(lab, tree.lib)[1]) == {'a.py', 'b.py', 'c.py'}

    def test_two_files_that_use_each_other(self, tree):
        lab = put(tree.lab, 'lab.py', 'import a\n')
        put(tree.lib, 'a.py', 'import b\n')
        put(tree.lib, 'b.py', 'import a\nimport b\n')
        assert set(source_ids.file_ids(lab, tree.lib)[1]) == {'a.py', 'b.py'}

    def test_a_module_that_is_not_in_the_library(self, tree):
        lab = put(tree.lab, 'lab.py', 'import os, json\nimport missing\n')
        assert source_ids.file_ids(lab, tree.lib)[1] == {}

    def test_a_name_the_library_does_not_hold_costs_no_look_at_a_file(self, tree, monkeypatch):
        """The directory is listed once: on a network file system each name looked at is a
        round trip, and a lab imports many modules that are not of the library."""
        lab = put(tree.lab, 'lab.py', 'import os, json, re, a\nfrom dataclasses import dataclass\n"notes.py"\n')
        put(tree.lib, 'a.py', 'import sys, missing\n')
        looked_at = []
        isfile = os.path.isfile
        monkeypatch.setattr(os.path, 'isfile', lambda path: looked_at.append(os.path.basename(path)) or isfile(path))
        assert set(source_ids.file_ids(lab, tree.lib)[1]) == {'a.py'}
        assert looked_at == ['a.py']

    def test_the_library_of_another_directory_is_not_read(self, tree, tmp_path):
        lab = put(tree.lab, 'lab.py', 'import helper\n')
        put(tree.lab, 'helper.py', 'x = 1\n')       # beside the lab: not a file of the library
        assert source_ids.file_ids(lab, tree.lib)[1] == {}

    def test_a_directory_under_the_name_of_a_file(self, tree):
        lab = put(tree.lab, 'lab.py', 'import a\n')
        (tree.lib / 'a.py').mkdir()
        assert source_ids.file_ids(lab, tree.lib)[1] == {}

    def test_a_link_is_followed_as_an_import_follows_it(self, tree, tmp_path):
        lab = put(tree.lab, 'lab.py', 'import a\n')
        real = put(tmp_path / 'elsewhere', 'real.py', 'x = 1\n')
        (tree.lib / 'a.py').symlink_to(real)
        assert source_ids.file_ids(lab, tree.lib)[1] == {'a.py': source_ids.blob_id(b'x = 1\n')}

    def test_a_link_to_nothing(self, tree):
        lab = put(tree.lab, 'lab.py', 'import a\n')
        (tree.lib / 'a.py').symlink_to(tree.lib / 'gone.py')
        assert source_ids.file_ids(lab, tree.lib)[1] == {}

    @pytest.mark.skipif(not hasattr(os, 'mkfifo'), reason="no fifo here")
    def test_a_fifo_under_the_name_of_a_library_file_is_never_waited_for(self, tree):
        lab = put(tree.lab, 'lab.py', 'import a\n')
        os.mkfifo(tree.lib / 'a.py')
        assert source_ids.file_ids(lab, tree.lib)[1] == {}

    @pytest.mark.skipif(not hasattr(os, 'mkfifo'), reason="no fifo here")
    def test_a_fifo_under_the_name_of_the_lab_file(self, tree):
        os.mkfifo(tree.lab / 'lab.py')
        with pytest.raises(OSError):
            source_ids.file_ids(tree.lab / 'lab.py', tree.lib)

    def test_a_lab_file_that_is_not_there(self, tree):
        with pytest.raises(OSError):
            source_ids.file_ids(tree.lab / 'gone.py', tree.lib)

    def test_a_library_directory_that_is_not_there(self, tree):
        lab = put(tree.lab, 'lab.py', 'import a\n')
        with pytest.raises(OSError):
            source_ids.file_ids(lab, tree.lib / 'gone')

    @pytest.mark.skipif(os.geteuid() == 0, reason="root reads every file")
    def test_a_file_used_that_cannot_be_read(self, tree):
        lab = put(tree.lab, 'lab.py', 'import a\n')
        put(tree.lib, 'a.py', 'x = 1\n').chmod(0)
        with pytest.raises(OSError):
            source_ids.file_ids(lab, tree.lib)

    def test_the_answer_depends_on_the_contents_alone(self, tree, tmp_path):
        """The same files in another place, read in another order of the directory."""
        lab = put(tree.lab, 'lab.py', 'import b, a\n')
        for name in ('a.py', 'b.py', 'z.py'):
            put(tree.lib, name, f'# {name}\n')
        other_lab = put(tmp_path / 'other' / 'lab', 'lab.py', 'import b, a\n')
        for name in ('z.py', 'b.py', 'a.py'):
            put(tmp_path / 'other' / 'lib', name, f'# {name}\n')
        assert source_ids.file_ids(lab, tree.lib) == source_ids.file_ids(other_lab, tmp_path / 'other' / 'lib')


def a_block(**given) -> dict:
    lab_id = given.pop('lab_id', 'a' * 40)
    lib = given.pop('lib', {'dhcp.py': 'b' * 40, 'ping.py': 'c' * 40})
    return source_ids.block_of(lab_id, lib, **given)


class TestTheBlock:
    def test_what_it_holds(self, tree):
        lab = put(tree.lab / 'sre', 'dhcp.py', 'import net_config\n')
        put(tree.lib, 'net_config.py', 'a = 1\n')
        block = source_ids.sources_of(lab, tree.lib, lab_dir=tree.lab)
        assert block == {LAB: {params.sources_file_keyword: 'sre/dhcp.py', ID: source_ids.blob_id(lab.read_bytes())},
                         LIB: {'net_config.py': source_ids.blob_id(b'a = 1\n')},
                         DIGEST: block[DIGEST]}
        assert source_ids.is_digest(block[DIGEST]) and len(block[DIGEST]) == params.sources_digest_length

    def test_the_version_and_the_overwritten_attributes(self, tree):
        lab = put(tree.lab, 'lab.py')
        block = source_ids.sources_of(lab, tree.lib, lab_dir=tree.lab, version='3', attributes={'no_hints': True})
        assert block[LAB][params.sources_version_keyword] == '3'
        assert block[ATTRIBUTES] == {'no_hints': True}

    def test_no_key_for_what_is_not_told(self, tree):
        block = source_ids.sources_of(put(tree.lab, 'lab.py'), tree.lib, lab_dir=tree.lab, version=None, attributes={})
        assert params.sources_version_keyword not in block[LAB] and ATTRIBUTES not in block

    def test_a_lab_file_outside_the_lab_directory_is_named_by_its_base_name(self, tree, tmp_path):
        lab = put(tmp_path / 'home' / 'teacher', 'draft.py')
        assert source_ids.sources_of(lab, tree.lib, lab_dir=tree.lab)[LAB][params.sources_file_keyword] == 'draft.py'
        assert source_ids.sources_of(lab, tree.lib)[LAB][params.sources_file_keyword] == 'draft.py'

    def test_a_directory_whose_name_begins_as_the_lab_directory(self, tree, tmp_path):
        lab = put(tmp_path / 'lab-old', 'x.py')
        assert source_ids.sources_of(lab, tree.lib, lab_dir=tree.lab)[LAB][params.sources_file_keyword] == 'x.py'

    def test_a_lab_reached_by_a_link_is_named_by_the_file_that_was_read(self, tree, tmp_path):
        """A project is started with `course/dhcp.py` and evaluated with the file the link of
        its directory leads to: one name for both."""
        real = put(tree.lab / 'shipped', 'dhcp.py')
        (tree.lab / 'course').mkdir()
        (tree.lab / 'course' / 'dhcp.py').symlink_to(real)
        for path in (tree.lab / 'course' / 'dhcp.py', real):
            assert source_ids.sources_of(path, tree.lib, lab_dir=tree.lab)[LAB][params.sources_file_keyword] \
                == 'shipped/dhcp.py'
        outside = put(tmp_path / 'elsewhere', 'real.py')
        (tree.lab / 'course' / 'other.py').symlink_to(outside)
        assert source_ids.sources_of(tree.lab / 'course' / 'other.py', tree.lib,
                                     lab_dir=tree.lab)[LAB][params.sources_file_keyword] == 'real.py'

    def test_a_lab_directory_that_is_a_link(self, tree, tmp_path):
        lab = put(tree.lab / 'sre', 'dhcp.py')
        (tmp_path / 'labs').symlink_to(tree.lab)
        for lab_dir, lab_file in ((tmp_path / 'labs', lab), (tree.lab, tmp_path / 'labs' / 'sre' / 'dhcp.py')):
            assert source_ids.sources_of(lab_file, tree.lib, lab_dir=lab_dir)[LAB][params.sources_file_keyword] \
                == 'sre/dhcp.py'

    def test_the_library_files_are_in_the_order_of_their_names(self):
        block = source_ids.block_of('a' * 40, {'z.py': 'b' * 40, 'a.py': 'c' * 40})
        assert list(block[LIB]) == ['a.py', 'z.py']


class TestTheDigest:
    def test_the_same_for_the_same_sources(self):
        assert a_block()[DIGEST] == a_block()[DIGEST]

    def test_neither_the_name_of_the_file_nor_the_version(self):
        assert a_block(file='sre/dhcp.py', version='3')[DIGEST] == a_block(file='other.py')[DIGEST]

    @pytest.mark.parametrize('other', [
        {'lab_id': 'd' * 40},
        {'lib': {'dhcp.py': 'b' * 40, 'ping.py': 'd' * 40}},
        {'lib': {'dhcp.py': 'b' * 40}},
        {'lib': {'dhcp.py': 'b' * 40, 'ping.py': 'c' * 40, 'tc.py': 'c' * 40}},
        {'lib': {'dhcp.py': 'c' * 40, 'ping.py': 'b' * 40}},        # the ids of two files exchanged
        {'lib': {'dhcp.py': 'b' * 40, 'tc.py': 'c' * 40}},          # a file under another name
        {'attributes': {'no_hints': True}},
    ])
    def test_another_one_for_other_sources(self, other):
        assert a_block(**other)[DIGEST] != a_block()[DIGEST]

    def test_the_attributes_whatever_the_order_of_their_keys(self):
        one = a_block(attributes={'no_hints': True, 'max_hint_level': 2})
        two = a_block(attributes={'max_hint_level': 2, 'no_hints': True})
        assert one[DIGEST] == two[DIGEST] != a_block(attributes={'no_hints': True, 'max_hint_level': 1})[DIGEST]

    def test_a_list_read_back_from_an_archive_is_a_tuple(self):
        block = a_block(attributes={'hint_penalties': [10, 20]})
        back = msgpack.unpackb(msgpack.packb(block), use_list=False)
        assert source_ids.digest_of(back) == block[DIGEST]


class TestABlockReadBack:
    def test_through_json(self):
        block = a_block(file='sre/dhcp.py', version='3', attributes={'hint_penalties': [10, 20]})
        assert source_ids.clean(json.loads(json.dumps(block))) == block

    def test_through_an_archive(self):
        block = a_block(file='sre/dhcp.py', version='3', attributes={'hint_penalties': [10, 20]})
        assert source_ids.clean(msgpack.unpackb(msgpack.packb(block), use_list=False)) == block

    def test_a_key_it_does_not_know_is_left_out(self):
        block = a_block()
        assert source_ids.clean({**block, 'more': 1, LAB: {**block[LAB], 'more': 2}}) == block

    @pytest.mark.parametrize('raw', [
        None, 'text', [], {},
        {LAB: {ID: 'a' * 40}, LIB: {}},                                     # no digest
        {LAB: {ID: 'a' * 40}, LIB: {}, DIGEST: 'short'},
        {LAB: {ID: 'a' * 40}, LIB: {}, DIGEST: 'G' * 12},
        {LAB: {ID: 'a' * 39}, LIB: {}, DIGEST: 'a' * 12},
        {LAB: {ID: 'A' * 40}, LIB: {}, DIGEST: 'a' * 12},
        {LAB: {}, LIB: {}, DIGEST: 'a' * 12},
        {LAB: 'a' * 40, LIB: {}, DIGEST: 'a' * 12},
        {LAB: {ID: 'a' * 40}, LIB: [], DIGEST: 'a' * 12},
        {LAB: {ID: 'a' * 40}, LIB: {'x.py': 'short'}, DIGEST: 'a' * 12},
        {LAB: {ID: 'a' * 40}, LIB: {1: 'a' * 40}, DIGEST: 'a' * 12},
        {LAB: {ID: 'a' * 40}, DIGEST: 'a' * 12},                            # no library table
    ])
    def test_what_is_no_block(self, raw):
        assert source_ids.clean(raw) is None

    def test_a_version_or_attributes_of_another_kind_are_left_out(self):
        block = a_block()
        raw = {**block, ATTRIBUTES: ['no_hints'], LAB: {**block[LAB], params.sources_version_keyword: 3,
                                                         params.sources_file_keyword: 7}}
        assert source_ids.clean(raw) == block

    def test_the_list_of_the_re_evaluations(self):
        one, two = a_block(), a_block(lab_id='d' * 40)
        assert source_ids.clean_list((one, 'junk', two, None)) == [one, two]
        assert source_ids.clean_list(None) == [] == source_ids.clean_list({'a': 1})


class TestTheSourcesThatGaveTheGrade:
    def test_those_of_the_evaluation(self):
        block = a_block()
        assert source_ids.graded_with({params.archive_sources_keyword: block}) == block

    def test_those_of_the_last_re_evaluation(self):
        first, again, last = a_block(), a_block(lab_id='d' * 40), a_block(lab_id='e' * 40)
        archive = {params.archive_sources_keyword: first, params.archive_re_eval_sources_keyword: (again, last)}
        assert source_ids.graded_with(archive) == last

    def test_an_archive_graded_again_that_recorded_none_at_first(self):
        again = a_block()
        assert source_ids.graded_with({params.archive_re_eval_sources_keyword: [again]}) == again

    def test_an_archive_that_records_none(self):
        assert source_ids.graded_with({}) is None
        assert source_ids.graded_with({params.archive_sources_keyword: 'junk',
                                       params.archive_re_eval_sources_keyword: ['junk']}) is None


class TestOneCell:
    def test_the_digest(self):
        block = a_block()
        assert source_ids.as_text(block) == block[DIGEST]

    def test_after_the_version_of_the_lab(self):
        block = a_block(version='2026-12 b')
        assert source_ids.as_text(block) == f"2026-12 b ({block[DIGEST]})"
        assert source_ids.version_of(block) == '2026-12 b'

    def test_nothing_without_a_block(self):
        assert source_ids.as_text(None) == '' and source_ids.version_of(None) is None


class TestWhatChanged:
    def test_nothing(self):
        assert source_ids.changes(a_block(file='a.py'), a_block(file='b.py')) == []

    def test_the_lab_file(self):
        assert source_ids.changes(a_block(), a_block(lab_id='d' * 40)) == [source_ids.LAB_FILE]

    def test_a_library_file(self):
        now = a_block(lib={'dhcp.py': 'd' * 40, 'ping.py': 'c' * 40})
        assert source_ids.changes(a_block(), now) == ['lib/dhcp.py']

    def test_a_library_file_used_since_and_one_no_longer_used(self):
        now = a_block(lib={'dhcp.py': 'b' * 40, 'tc.py': 'c' * 40})
        assert source_ids.changes(a_block(), now) == ['lib/ping.py (no longer used)', 'lib/tc.py (not used then)']

    def test_the_attributes_a_titles_file_overwrites(self):
        assert source_ids.changes(a_block(), a_block(attributes={'no_hints': True})) == [source_ids.TITLES_ATTRIBUTES]
        assert source_ids.changes(a_block(attributes={'no_hints': True}),
                                  a_block(attributes={'no_hints': False})) == [source_ids.TITLES_ATTRIBUTES]

    def test_the_same_attributes_read_back_from_an_archive(self):
        block = a_block(attributes={'hint_penalties': [10, 20]})
        back = source_ids.clean(msgpack.unpackb(msgpack.packb(block), use_list=False))
        assert source_ids.changes(back, block) == []

    def test_everything_in_one_order(self):
        then = a_block(version='2')
        now = a_block(lab_id='d' * 40, lib={'dhcp.py': 'e' * 40, 'ping.py': 'c' * 40},
                      attributes={'no_hints': True}, version='3')
        assert source_ids.changes(then, now) == [source_ids.LAB_FILE, 'lib/dhcp.py', source_ids.TITLES_ATTRIBUTES,
                                                 f'{params.lab_version_attribute} 2 → 3']

    def test_a_version_that_appears(self):
        assert source_ids.changes(a_block(), a_block(lab_id='d' * 40, version='1'))[-1] \
            == f'{params.lab_version_attribute} none → 1'


class TestTheFileOfAProject:
    def test_written_and_read_back(self, tmp_path):
        block = a_block(file='sre/dhcp.py', version='3', attributes={'no_hints': True})
        path = tmp_path / params.sources_json_name
        source_ids.write(path, block)
        assert source_ids.read(path) == block
        assert stat.S_IMODE(path.stat().st_mode) == 0o600

    def test_it_must_not_be_there_yet(self, tmp_path):
        path = tmp_path / params.sources_json_name
        source_ids.write(path, a_block())
        with pytest.raises(FileExistsError):
            source_ids.write(path, a_block())

    def test_a_link_under_its_name_is_not_written_through(self, tmp_path):
        target = tmp_path / 'target'
        (tmp_path / params.sources_json_name).symlink_to(target)
        with pytest.raises(OSError):
            source_ids.write(tmp_path / params.sources_json_name, a_block())
        assert not target.exists()

    def test_a_project_without_the_file(self, tmp_path):
        assert source_ids.read(tmp_path / params.sources_json_name) is None

    @pytest.mark.parametrize('content', ['', 'not json', '[]', '{"lab": 1}', '\xff'])
    def test_a_file_that_holds_no_block(self, tmp_path, content):
        path = tmp_path / params.sources_json_name
        path.write_bytes(content.encode('latin-1'))
        assert source_ids.read(path) is None

    def test_a_link_is_not_followed(self, tmp_path):
        real = tmp_path / 'real.json'
        source_ids.write(real, a_block())
        (tmp_path / params.sources_json_name).symlink_to(real)
        assert source_ids.read(tmp_path / params.sources_json_name) is None

    @pytest.mark.skipif(not hasattr(os, 'mkfifo'), reason="no fifo here")
    def test_a_fifo_is_never_waited_for(self, tmp_path):
        os.mkfifo(tmp_path / params.sources_json_name)
        assert source_ids.read(tmp_path / params.sources_json_name) is None

    @pytest.mark.skipif(not hasattr(os, 'mkfifo'), reason="no fifo here")
    def test_what_is_no_regular_file_is_not_read_at_all(self, tmp_path, monkeypatch):
        os.mkfifo(tmp_path / params.sources_json_name)
        (tmp_path / 'directory').mkdir()
        read = os.read
        reads = []
        monkeypatch.setattr(os, 'read', lambda fd, size: reads.append(fd) or read(fd, size))
        assert source_ids.read(tmp_path / params.sources_json_name) is None
        assert source_ids.read(tmp_path / 'directory') is None
        assert reads == []
        source_ids.write(tmp_path / 'regular.json', a_block())
        assert source_ids.read(tmp_path / 'regular.json') == a_block() and reads

    def test_a_file_too_big(self, tmp_path, monkeypatch):
        path = tmp_path / params.sources_json_name
        source_ids.write(path, a_block())
        monkeypatch.setattr(params, 'sources_max_size', path.stat().st_size - 1)
        assert source_ids.read(path) is None
        monkeypatch.setattr(params, 'sources_max_size', path.stat().st_size)
        assert source_ids.read(path) == a_block()


def a_module(path, **attributes):
    module = types.ModuleType('srelab')
    module.__file__ = str(path)
    for name, value in attributes.items():
        setattr(module, name, value)
    return module


class TestTheVersionALabSays:
    @pytest.mark.parametrize('value, told', [('3', '3'), ('2026-12 b', '2026-12 b'), (3, '3'), (0, '0'),
                                             ('x' * params.lab_version_max_length, 'x' * params.lab_version_max_length)])
    def test_a_version(self, value, told):
        module = a_module('lab.py', **{params.lab_version_attribute: value})
        assert utils.lab_version(module) == (told, None)

    def test_a_lab_that_says_none(self):
        assert utils.lab_version(a_module('lab.py')) == (None, None)

    @pytest.mark.parametrize('value', ['', ' 3', '3 ', 'a\nb', 'tab\there', 'x' * (params.lab_version_max_length + 1),
                                       1.5, True, ['3'], {'v': 3}])
    def test_what_is_no_version(self, value):
        version, fault = utils.lab_version(a_module('lab.py', **{params.lab_version_attribute: value}))
        assert version is None
        assert fault.startswith(f"{params.lab_version_attribute} = {value!r} of the lab")

    def test_a_titles_file_may_not_set_it(self):
        assert params.lab_version_attribute not in params.titles_attribute_kinds


@pytest.fixture
def host(tree, monkeypatch):
    """The lab and library directories of the host are those of *tree*."""
    monkeypatch.setattr(params, 'lab_dir', str(tree.lab))
    monkeypatch.setattr(params, 'lib_dir', str(tree.lib))
    return tree


class TestTheSourcesOfALabModule:
    def test_of_the_file_it_was_imported_from(self, host):
        lab = put(host.lab / 'sre', 'dhcp.py', 'import net_config\nlab_version = "3"\n')
        put(host.lib, 'net_config.py', 'a = 1\n')
        block = utils.sources_of_lab(a_module(lab, lab_version='3'))
        assert block == source_ids.sources_of(lab, host.lib, lab_dir=host.lab, version='3')
        assert block[LAB] == {params.sources_file_keyword: 'sre/dhcp.py', ID: source_ids.blob_id(lab.read_bytes()),
                              params.sources_version_keyword: '3'}

    def test_a_version_that_is_none_is_not_told(self, host):
        lab = put(host.lab, 'lab.py')
        assert params.sources_version_keyword not in utils.sources_of_lab(a_module(lab, lab_version=1.5))[LAB]

    def test_what_a_titles_file_overwrites(self, host):
        lab = put(host.lab / 'sre', 'dhcp.py')
        (host.lab / 'sre' / params.titles_file_name).write_text(json.dumps(
            {params.titles_attributes_key: {params.titles_all_labs_key: {'no_hints': True},
                                            'dhcp.py': {'max_hint_level': 2}}}))
        module = a_module(lab)
        utils.apply_lab_attributes(module, 'sre@dhcp.py')
        assert module.no_hints is True and module.max_hint_level == 2
        assert utils.overwritten_by_titles(module) == {'no_hints': True, 'max_hint_level': 2}
        block = utils.sources_of_lab(module)
        assert block[ATTRIBUTES] == {'no_hints': True, 'max_hint_level': 2}
        assert block[DIGEST] != utils.sources_of_lab(a_module(lab))[DIGEST]

    def test_a_script_named_by_a_titles_file_is_told_as_the_file_names_it(self, host):
        """The module is given its absolute path; the sources tell the same wherever the labs are."""
        lab = put(host.lab / 'sre', 'dhcp.py')
        (host.lab / 'sre' / params.titles_file_name).write_text(json.dumps(
            {params.titles_attributes_key: {'dhcp.py': {params.adjust_parameters_attribute: 'adjust_HIDDEN_.py'}}}))
        module = a_module(lab)
        utils.apply_lab_attributes(module, 'sre@dhcp.py')
        assert os.path.isabs(getattr(module, params.adjust_parameters_attribute))
        assert utils.sources_of_lab(module)[ATTRIBUTES] == {params.adjust_parameters_attribute: 'adjust_HIDDEN_.py'}

    def test_a_directory_without_a_titles_file(self, host):
        lab = put(host.lab, 'lab.py')
        module = a_module(lab)
        assert utils.apply_lab_attributes(module, 'lab.py') == {}
        assert utils.overwritten_by_titles(module) == {}
        assert ATTRIBUTES not in utils.sources_of_lab(module)

    def test_what_was_remembered_is_not_the_table_handed_back(self, host):
        module = a_module(put(host.lab, 'lab.py'))
        utils.remember_overwritten_by_titles(module, {'no_hints': True})
        utils.overwritten_by_titles(module)['no_hints'] = False
        assert utils.overwritten_by_titles(module) == {'no_hints': True}

    def test_what_was_remembered_is_not_the_table_that_was_given(self, host):
        module = a_module(put(host.lab, 'lab.py'))
        given = {'no_hints': True}
        utils.remember_overwritten_by_titles(module, given)
        given['maximum_mark'] = 10          # the caller goes on with its table (a script made absolute)
        assert utils.overwritten_by_titles(module) == {'no_hints': True}

    @pytest.mark.parametrize('module', [None, object(), types.SimpleNamespace(), types.SimpleNamespace(__file__=7)])
    def test_no_sources_for_what_is_no_lab_module(self, host, module):
        assert utils.sources_of_lab(module) is None
        assert utils.overwritten_by_titles(module) == {}
        utils.remember_overwritten_by_titles(module, {'no_hints': True})      # nothing raised

    def test_no_sources_for_a_lab_file_that_is_gone(self, host):
        assert utils.sources_of_lab(a_module(host.lab / 'gone.py')) is None

    def test_no_sources_without_the_library_directory(self, host, monkeypatch):
        monkeypatch.setattr(params, 'lib_dir', str(host.lib / 'gone'))
        assert utils.sources_of_lab(a_module(put(host.lab, 'lab.py'))) is None


def _imports_of(tree: ast.AST) -> set:
    """The top names of the modules a parsed source imports by a statement (not relatively)."""
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name.split('.')[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names.add(node.module.split('.')[0])
    return names


def _shipped_sources() -> list:
    return sorted(path for directory in (REPO / 'lab' / 'sre', REPO / 'lib')
                  for path in directory.rglob('*.py')
                  if not path.is_symlink() and '__pycache__' not in path.parts)


class TestTheRuleOnTheShippedLabsAndLibraries:
    """The rule reads texts; here each shipped source is parsed for what it really imports."""

    def test_every_import_of_a_library_file_is_found(self):
        library = {path.stem for path in (REPO / 'lib').glob('*.py')}
        missed = []
        for path in _shipped_sources():
            data = path.read_bytes()
            imported = _imports_of(ast.parse(data)) & library
            not_found = imported - source_ids.names_in(data)
            if not_found:
                missed.append(f"{path.relative_to(REPO)}: {', '.join(sorted(not_found))}")
        assert missed == []

    def test_the_library_is_a_flat_directory_of_python_files(self):
        """What the rule can name: ``<a Python name>.py`` right in ``lib/``.  A file of another
        kind, or a sub-directory, that a lab reads would not be told by the sources.  A hidden
        entry is not looked at: a working tree may hold the directory of a tool there."""
        others = sorted(entry.name for entry in (REPO / 'lib').iterdir()
                        if entry.name != '__pycache__' and not entry.name.startswith('.')
                        and not (entry.is_file() and entry.suffix == '.py' and entry.stem.isidentifier()
                                 and entry.stem.isascii()))
        assert others == []

    def test_no_shipped_source_imports_a_library_file_relatively(self):
        relative = [str(path.relative_to(REPO)) for path in _shipped_sources()
                    if any(isinstance(node, ast.ImportFrom) and node.level for node in ast.walk(ast.parse(path.read_bytes())))]
        assert relative == []

    def test_a_shipped_lab(self):
        """The DHCP lab: its library, the libraries that one uses, and the programs copied
        into its machines, which nothing imports."""
        lab = REPO / 'lab' / 'sre' / 'dhcp.py'
        block = source_ids.sources_of(lab, REPO / 'lib', lab_dir=REPO / 'lab')
        assert block[LAB][params.sources_file_keyword] == 'sre/dhcp.py'
        assert {'dhcp.py', 'dhcp_probe.py', 'net_config.py', 'exetests.py'} <= set(block[LIB])
        assert block[LIB]['dhcp.py'] == source_ids.blob_id((REPO / 'lib' / 'dhcp.py').read_bytes())
