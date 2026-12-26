"""Tests of `sre cat` (SRE/command/cat.py): the fields printed of an archive, the saved files
extracted."""
import json
from types import SimpleNamespace

import msgpack
import pytest
import zstandard as zstd

from SRE import params
from SRE.command import cat

RLN = '20261025100000@@@sre@wireshark.py@@@alice'


def write_archive(path, **over) -> str:
    raw = {
        params.running_lab_name_keyword: RLN, params.eval_date_keyword: '2026-10-25T10:01:02', 'data_json': '{"data": {"x": 1}}',
        'tests': {('m1', 1): {('cat /etc/hostname', 10): ('m1\n', 0)}},
        'errors': [('WARNING', 'slow'), 'an old entry'],
        'answers': {params.login_keyword: 'alice', params.hostname_keyword: 'pool1'},
        'grade_list': [{'title': 't', 'max_grade': 2, 'grade': 1}], 'total_grade': 1, 'total_max': 2,
        'files': {'capture.pcap': b'\xd4\xc3\x00\xff', 'notes.txt': b'hello\n'},
        **over,
    }
    path.write_bytes(zstd.ZstdCompressor(level=3).compress(msgpack.packb(raw, use_bin_type=True)))
    return str(path)


def args_for(files, **flags) -> SimpleNamespace:
    """The argparse namespace of `sre cat` (a privileged call), every flag off unless given."""
    return SimpleNamespace(user=False, debug=False, files=files,
                           **{'data': False, 'tests': False, 'errors': False, 'answers': False, 'grades': False,
                              'show_files': False, 'extract_files': False, 'json': False, **flags})


class TestCat:
    def test_json_of_every_field(self, tmp_path, monkeypatch, capsys):
        path = write_archive(tmp_path / 'a.zst')
        monkeypatch.setattr(params.SRE, 'args', args_for([path], json=True))
        cat.action_cat()
        fields = json.loads(capsys.readouterr().out)
        assert list(fields) == ['data', 'tests', 'errors', 'answers', 'grades', 'files']
        assert fields['data'] == {'x': 1} and fields['files'] == ['capture.pcap', 'notes.txt']
        assert fields['tests'] == [{'machine': 'm1', 'step': 1, 'commands': [
            {'command': 'cat /etc/hostname', 'timeout': 10, 'code': 0, 'output': 'm1\n'}]}]
        assert fields['errors'] == [{'category': 'WARNING', 'text': 'slow'}, {'category': 'ERROR', 'text': 'an old entry'}]
        assert fields['grades'][params.running_lab_name_keyword] == RLN and fields['grades']['total_grade_exo_eval'] == 1

    def test_the_engine_of_the_evaluated_project(self, tmp_path, monkeypatch, capsys):
        """Among the grades, with the date of the evaluation; null for an archive written before
        the engine was recorded."""
        with_engine = write_archive(tmp_path / 'a.zst', **{params.archive_engine_keyword: 'podman'})
        older = write_archive(tmp_path / 'b.zst')
        for path, engine in ((with_engine, 'podman'), (older, None)):
            monkeypatch.setattr(params.SRE, 'args', args_for([path], json=True, grades=True))
            cat.action_cat()
            grades = json.loads(capsys.readouterr().out)['grades']
            assert grades[params.archive_engine_keyword] == engine
            assert list(grades)[:3] == [params.running_lab_name_keyword, params.eval_date_keyword,
                                        params.archive_engine_keyword]

    def test_the_version_of_the_evaluation(self, tmp_path, monkeypatch, capsys):
        """Among the grades, after the engine; null for an archive written before the version
        was recorded."""
        with_version = write_archive(tmp_path / 'a.zst', **{params.archive_sre_version_keyword: '0.26.2'})
        older = write_archive(tmp_path / 'b.zst')
        for path, version in ((with_version, '0.26.2'), (older, None)):
            monkeypatch.setattr(params.SRE, 'args', args_for([path], json=True, grades=True))
            cat.action_cat()
            grades = json.loads(capsys.readouterr().out)['grades']
            assert grades[params.archive_sre_version_keyword] == version
            assert list(grades)[3] == params.archive_sre_version_keyword

    #: the names of the grades of an archive of before, in the order `sre cat` prints them
    GRADES = [params.running_lab_name_keyword, params.eval_date_keyword, params.archive_engine_keyword,
              params.archive_sre_version_keyword, params.login_keyword, params.hostname_keyword, 'grade_list',
              'grade_parts', 'total_grade_self_eval', 'total_max_self_eval', 'mark_self_eval',
              'total_grade_exo_eval', 'total_max_exo_eval', 'mark_exo_eval', 'maximum_mark',
              params.exam_json_keyword]

    def grades_of(self, path, monkeypatch, capsys, **flags) -> dict:
        monkeypatch.setattr(params.SRE, 'args', args_for([path], json=True, grades=True, **flags))
        cat.action_cat()
        return json.loads(capsys.readouterr().out)['grades']

    def test_the_grades_of_an_archive_of_before(self, tmp_path, monkeypatch, capsys):
        """An archive that tells nothing of an evaluation without hints: the grades of before,
        no key more."""
        assert list(self.grades_of(write_archive(tmp_path / 'a.zst'), monkeypatch, capsys)) == self.GRADES

    def test_what_the_evaluation_would_have_given_without_hints(self, tmp_path, monkeypatch, capsys):
        """The archive of a lab whose hints cost points: the total and the mark without any
        hint, each pair right after the mark of its scope."""
        told = {'total_grade_without_hints_self_eval': 11.5, 'mark_without_hints_self_eval': 16.5,
                'total_grade_without_hints_exo_eval': 13.5, 'mark_without_hints_exo_eval': 16.9}
        grades = self.grades_of(write_archive(tmp_path / 'a.zst', **told), monkeypatch, capsys)
        assert {key: grades[key] for key in told} == told
        expected = list(self.GRADES)
        expected[expected.index('mark_self_eval') + 1:0] = list(told)[:2]
        expected[expected.index('mark_exo_eval') + 1:0] = list(told)[2:]
        assert list(grades) == expected
        assert (params.archive_total_without_hints_self_keyword, params.archive_mark_without_hints_self_keyword,
                params.archive_total_without_hints_exo_keyword,
                params.archive_mark_without_hints_exo_keyword) == tuple(told)

    @pytest.mark.parametrize('scope', ['self', 'exo'])
    def test_the_scope_whose_hints_cost_alone(self, tmp_path, monkeypatch, capsys, scope):
        told = {f'total_grade_without_hints_{scope}_eval': 13.5, f'mark_without_hints_{scope}_eval': 16.9}
        grades = self.grades_of(write_archive(tmp_path / 'a.zst', **told), monkeypatch, capsys)
        assert {key: value for key, value in grades.items() if 'without_hints' in key} == told
        assert len(grades) == len(self.GRADES) + 2
        assert list(grades)[list(grades).index(f'mark_{scope}_eval') + 1:][:2] == list(told)

    @pytest.mark.parametrize('mark', ['B', None])
    def test_a_mark_without_hints_that_is_a_letter_or_none(self, tmp_path, monkeypatch, capsys, mark):
        """The two names go together: the mark is printed as the archive has it, null when the
        archive has the total alone."""
        told = {'total_grade_without_hints_exo_eval': 3}
        if mark is not None:
            told['mark_without_hints_exo_eval'] = mark
        grades = self.grades_of(write_archive(tmp_path / 'a.zst', **told), monkeypatch, capsys)
        assert (grades['total_grade_without_hints_exo_eval'], grades['mark_without_hints_exo_eval']) == (3, mark)

    def test_a_mark_without_its_total_is_not_printed(self, tmp_path, monkeypatch, capsys):
        path = write_archive(tmp_path / 'a.zst', mark_without_hints_exo_eval=16.9)
        assert list(self.grades_of(path, monkeypatch, capsys)) == self.GRADES

    def test_the_text_output_has_them_too(self, tmp_path, monkeypatch, capsys):
        told = {'total_grade_without_hints_exo_eval': 13.5, 'mark_without_hints_exo_eval': 16.9}
        for path, there in ((write_archive(tmp_path / 'a.zst', **told), True),
                            (write_archive(tmp_path / 'b.zst'), False)):
            for flags in ({'grades': True}, {}):                    # the grades alone, and every field
                monkeypatch.setattr(params.SRE, 'args', args_for([path], **flags))
                cat.action_cat()
                out = capsys.readouterr().out
                assert ('"total_grade_without_hints_exo_eval": 13.5,\n  "mark_without_hints_exo_eval": 16.9,' in out) \
                    is there
                assert ('without_hints' in out) is there

    #: what the script of a lab adjusted when the project started, as its archive tells it
    ADJUSTED = {'attributes': {'hint_penalties': ['20%', '30%'], 'no_mark_on_self_grade': False},
                'flavor': {'size': 'large'}, 'script': '/opt/sre/lab/course/adjust.py'}

    def test_the_parameters_adjusted_at_the_start_of_the_project(self, tmp_path, monkeypatch, capsys):
        """Among the grades, last, as the archive has them; an archive without the key (a lab
        without script, a project it adjusted nothing for) has the grades of before."""
        key = params.archive_adjusted_parameters_keyword
        assert key == 'adjusted_parameters' and key not in self.GRADES
        grades = self.grades_of(write_archive(tmp_path / 'a.zst', **{key: self.ADJUSTED}), monkeypatch, capsys)
        assert list(grades) == self.GRADES + [key] and grades[key] == self.ADJUSTED

    @pytest.mark.parametrize('stored', [None, 'broken', {}, {'attributes': {}}])
    def test_adjusted_parameters_printed_as_they_are(self, tmp_path, monkeypatch, capsys, stored):
        """`sre cat` shows what the archive holds: nothing is checked nor left out."""
        key = params.archive_adjusted_parameters_keyword
        grades = self.grades_of(write_archive(tmp_path / 'a.zst', **{key: stored}), monkeypatch, capsys)
        assert list(grades)[-1] == key and grades[key] == stored

    def test_the_text_output_has_the_adjusted_parameters_too(self, tmp_path, monkeypatch, capsys):
        key = params.archive_adjusted_parameters_keyword
        for path, there in ((write_archive(tmp_path / 'a.zst', **{key: self.ADJUSTED}), True),
                            (write_archive(tmp_path / 'b.zst'), False)):
            for flags in ({'grades': True}, {}):                    # the grades alone, and every field
                monkeypatch.setattr(params.SRE, 'args', args_for([path], **flags))
                cat.action_cat()
                out = capsys.readouterr().out
                assert (f'"{key}": {{\n    "attributes": {{\n      "hint_penalties": [' in out) is there
                assert ('"script": "/opt/sre/lab/course/adjust.py"' in out) is there
                assert (f'"{key}":' in out) is there
            for flags in ({'data': True}, {'answers': True}, {'tests': True}, {'errors': True}, {'show_files': True}):
                monkeypatch.setattr(params.SRE, 'args', args_for([path], **flags))
                cat.action_cat()
                assert f'"{key}":' not in capsys.readouterr().out

    def test_extract_files(self, tmp_path, monkeypatch, capsys):
        """--extract-files writes the saved files of the archive into the current directory
        (it raised a NameError: `os` was not imported)."""
        path = write_archive(tmp_path / 'a.zst')
        out = tmp_path / 'out'
        out.mkdir()
        monkeypatch.chdir(out)
        monkeypatch.setattr(params.SRE, 'args', args_for([path], extract_files=True))
        cat.action_cat()
        assert (out / 'capture.pcap').read_bytes() == b'\xd4\xc3\x00\xff' and (out / 'notes.txt').read_text() == 'hello\n'
        assert 'extracted:' in capsys.readouterr().err

    def test_extract_files_of_several_archives(self, tmp_path, monkeypatch):
        """One sub-directory per archive, named after it."""
        first = write_archive(tmp_path / 'a.zst')
        second = write_archive(tmp_path / 'b.zst', files={'other.txt': b'x'})
        out = tmp_path / 'out'
        out.mkdir()
        monkeypatch.chdir(out)
        monkeypatch.setattr(params.SRE, 'args', args_for([first, second], extract_files=True, json=True))
        cat.action_cat()
        assert sorted(p.relative_to(out).as_posix() for p in out.rglob('*') if p.is_file()) == \
            ['a/capture.pcap', 'a/notes.txt', 'b/other.txt']

    def test_a_saved_file_never_leaves_the_directory(self, tmp_path, monkeypatch):
        path = write_archive(tmp_path / 'a.zst', files={'../escaped.txt': b'x'})
        out = tmp_path / 'out'
        out.mkdir()
        monkeypatch.chdir(out)
        archive = cat._read_archive(path)
        with pytest.raises(ValueError, match='unsafe path'):
            cat._extract_files(archive, path, False)
        assert not (tmp_path / 'escaped.txt').exists()
