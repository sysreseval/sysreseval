"""The files saved in an evaluation archive (its `files`): those a lab names among the files of its project
(files_to_save_in_archives), those the grading hands over (Grade0.save_in_archive()), and the limit on both together
(params.archive_files_max_size)."""
from pathlib import Path
from unittest.mock import MagicMock

import msgpack
import pytest
import zstandard

from SRE import lib_sre, params
from SRE.lib_sre import Grade0

RUNNING_LAB_NAME = '20260101000000@@@lab.py@@@user'


class Graded(Grade0):
    """Hands over the files of the dict *given* at each grade()."""

    def __init__(self, given=None, patterns=()):
        net_scheme = MagicMock()
        net_scheme.running_lab_name = RUNNING_LAB_NAME
        super().__init__(net_scheme)
        self.given = dict(given or {})
        self.files_to_save_in_archives = list(patterns)

    def get_data(self):
        return MagicMock(to_json=lambda: '{}')

    def grade(self):
        super().grade()
        for name, content in self.given.items():
            self.save_in_archive(name, content)

    def saved(self, path):
        """The files of the archive written after one more grade()."""
        self.reset_before_grade()
        self.grade()
        self.save_tests_on_file(str(path))
        raw = zstandard.ZstdDecompressor().decompress(path.read_bytes(), max_output_size=1 << 20)
        return msgpack.unpackb(raw, raw=False, strict_map_key=False, use_list=False)['files']


@pytest.fixture
def project_files(tmp_pub_dir):
    directory = Path(params.files_dir(RUNNING_LAB_NAME))
    directory.mkdir(parents=True)
    return directory


@pytest.fixture
def told(monkeypatch):
    """What the system log of the host is told."""
    messages = []
    monkeypatch.setattr(lib_sre, 'log_to_host', messages.append)
    return messages


def test_the_very_bytes_under_the_base_name(tmp_path):
    grade = Graded({'/home/sre/project/shared/one.pcap': b'\x00\xff', 'two.pcap': bytearray(b'2')})
    assert grade.saved(tmp_path / 'a.zst') == {'one.pcap': b'\x00\xff', 'two.pcap': b'2'}


def test_a_file_that_is_no_longer_there(tmp_path):
    """Each grade() starts again: what the last one did not grade is not saved."""
    grade = Graded({'one.pcap': b'1', 'two.pcap': b'2'})
    grade.reset_before_grade()
    grade.grade()
    del grade.given['one.pcap']
    assert grade.saved(tmp_path / 'a.zst') == {'two.pcap': b'2'}


def test_an_archive_graded_again_keeps_its_files(tmp_path):
    grade = Graded({'one.pcap': b'changed since', 'three.pcap': b'3'})
    grade._archived_files = {'one.pcap': b'1', 'two.pcap': b'2'}
    assert grade.saved(tmp_path / 'a.zst') == {'one.pcap': b'1', 'two.pcap': b'2'}


def test_a_lab_that_saves_nothing(tmp_path):
    assert Graded().saved(tmp_path / 'a.zst') == {}


def test_with_the_files_of_the_project(tmp_path, project_files):
    """The bytes that were graded win over a copy of the same name."""
    for name, content in (('one.pcap', b'copy'), ('made.pcap', b'made'), ('notes.txt', b'not asked for')):
        (project_files / name).write_bytes(content)
    grade = Graded({'one.pcap': b'graded'}, patterns=['*.pcap'])
    assert grade.saved(tmp_path / 'a.zst') == {'one.pcap': b'graded', 'made.pcap': b'made'}


class TestTheLimit:
    @pytest.fixture(autouse=True)
    def limit(self, monkeypatch):
        monkeypatch.setattr(params, 'archive_files_max_size', 10)

    def test_exactly_the_limit(self, tmp_path, told):
        files = {'a': b'x' * 4, 'b': b'y' * 6}
        assert Graded(files).saved(tmp_path / 'a.zst') == files and told == []

    def test_the_biggest_are_left_out(self, tmp_path, told):
        grade = Graded({'big': b'x' * 7, 'a': b'1' * 3, 'bigger': b'x' * 9, 'b': b'2' * 2})
        assert grade.saved(tmp_path / 'a.zst') == {'a': b'111', 'b': b'22'}
        (message,) = told
        assert 'big, bigger' in message and RUNNING_LAB_NAME in message

    def test_a_file_of_the_project(self, tmp_path, project_files, told):
        (project_files / 'big.pcap').write_bytes(b'x' * 11)
        (project_files / 'exact.pcap').write_bytes(b'y' * 10)
        assert Graded(patterns=['*']).saved(tmp_path / 'a.zst') == {'exact.pcap': b'y' * 10}
        assert len(told) == 1 and 'big.pcap' in told[0]

    def test_never_on_an_archive_graded_again(self, tmp_path, told):
        """Its files were accepted by the evaluation: a lower limit takes nothing away."""
        grade = Graded()
        grade._archived_files = {'big': b'x' * 50}
        assert grade.saved(tmp_path / 'a.zst') == {'big': b'x' * 50} and told == []


def test_the_web_site_reads_an_archive_with_all_its_files():
    assert params.archive_files_max_size + (16 << 20) <= params.archive_max_size
