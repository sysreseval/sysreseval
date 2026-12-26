"""Tests of SRE.archive_summary: the pure reader of the evaluation archives (Watch page, sre watch)."""
import errno
import json
import os
from datetime import datetime, timedelta
from pathlib import Path

import msgpack
import pytest
import zstandard as zstd

from SRE import archive_pack, params
from SRE import archive_summary as A

from archive_helpers import pack_archives, run_packing_tool

RLN = '20261025100000@@@sre@dhcp.py@@@alice'
#: the ``tests`` of a real archive: ``{(machine, step): {(command, timeout): (stdout, exit code)}}``
TESTS = {('m1', 1): {('cat /etc/hostname', 10): ('m1\n', 0), ('ip -4 -j addr', 10): ('[]', 0)},
         ('m2', 2): {('true', 5): ('', 0)}}


def write_archive(directory, name: str, raw: dict) -> str:
    path = directory / name
    packed = msgpack.packb(raw, use_bin_type=True)
    path.write_bytes(zstd.ZstdCompressor(level=3).compress(packed))
    return str(path)


def archive_dict(**over) -> dict:
    raw = {
        params.running_lab_name_keyword: RLN,
        params.eval_date_keyword: '2026-10-25T10:01:02.345678',
        params.re_eval_date_keyword: None,
        'data_json': '{}',
        'tests': TESTS,
        'errors': [('ERROR', 'm1 unreachable'), ('WARNING', 'slow')],
        'answers': {params.login_keyword: 'alice', params.hostname_keyword: 'pool1',
                    params.fullname_keyword: 'Alice A', params.auto_eval_count_keyword: 3,
                    params.sysreseval_answers_updated_at: '20261025100030'},
        'grade_list': [{'title': 'both', 'max_grade': 2, 'grade': 1, 'grade_letter': None, 'description': '',
                        'scope': 3, 'grade_part': None, 'bonus': False},
                       {'title': 'self only', 'max_grade': 1, 'grade': 1, 'grade_letter': None, 'description': '',
                        'scope': params.SELF_EVAL_SCOPE, 'grade_part': None, 'bonus': False},
                       {'title': 'exo only', 'max_grade': 1, 'grade': 0, 'grade_letter': None, 'description': '',
                        'scope': params.EXO_EVAL_SCOPE, 'grade_part': None, 'bonus': False}],
        'grade_parts': [],
        'total_grade_self_eval': 2.0, 'total_max_self_eval': 3.0, 'mark_self_eval': 13.3,
        'total_grade_exo_eval': 1.0, 'total_max_exo_eval': 3.0, 'mark_exo_eval': 6.7,
        'maximum_mark': 20,
        'files': {},
    }
    raw.update(over)
    return raw


class TestSummary:
    def test_fields(self, tmp_path):
        path = write_archive(tmp_path, f'20261025100102_{RLN}.zst', archive_dict())
        raw = A.read_archive(path)
        assert raw['grade_list'][0]['title'] == 'both'
        s = A.summarize(raw, path)
        assert (s.running_lab_name, s.login, s.hostname, s.fullname) == (RLN, 'alice', 'pool1', 'Alice A')
        assert s.eval_date == datetime(2026, 10, 25, 10, 1, 2, 345678)
        assert (s.grade, s.max_grade, s.mark, s.maximum_mark) == (1.0, 3.0, 6.7, 20.0)
        assert (s.errors, s.warnings, s.auto_eval_count, s.answers_updated_at) == (1, 1, 3, '20261025100030')
        js = s.to_json(now=datetime(2026, 10, 25, 10, 11, 2, 345678))
        assert js['eval_date'] == '2026-10-25T10:01:02' and js['age_s'] == 600
        assert js['archive'] == f'20261025100102_{RLN}.zst' and js['errors'] == 1 and js['mark'] == 6.7

    def test_real_archive_shape(self, tmp_path):
        """The tuple keys of ``tests`` (msgpack arrays) made ``read_archive`` fail with
        ``unhashable type: 'list'`` until it unpacked the arrays as tuples: every real archive was
        unreadable and the Watch page showed no evaluation."""
        path = write_archive(tmp_path, f'20261025100102_{RLN}.zst', archive_dict())
        raw = A.read_archive(path)
        assert raw['tests'] == TESTS and raw['errors'][0] == ('ERROR', 'm1 unreachable')
        assert A.summarize(raw, path).grade == 1.0
        assert A.error_entries(raw['errors'])[1] == {'category': 'WARNING', 'text': 'slow'}
        assert [e['title'] for e in A.exo_grade_list(raw)] == ['both', 'exo only']

    def test_legacy_keys_and_missing_answers(self, tmp_path):
        raw = archive_dict(answers={}, errors=['old style text'])
        del raw['total_grade_exo_eval'], raw['total_max_exo_eval'], raw['mark_exo_eval']
        raw['total_grade'], raw['total_max'] = 4, 5
        s = A.summarize(raw, str(tmp_path / 'x.zst'))
        assert (s.grade, s.max_grade, s.mark, s.login, s.auto_eval_count) == (4.0, 5.0, None, '', None)
        assert (s.errors, s.warnings) == (1, 0)
        assert A.error_entries(raw['errors']) == [{'category': 'ERROR', 'text': 'old style text'}]

    def test_eval_date_fallbacks(self, tmp_path):
        path = write_archive(tmp_path, f'20261025100102_{RLN}.zst', archive_dict())
        assert A.archive_eval_date({params.eval_date_keyword: '20261025100500'}, path) == datetime(2026, 10, 25, 10, 5)
        assert A.archive_eval_date({params.eval_date_keyword: 'garbage'}, path) == datetime(2026, 10, 25, 10, 1, 2)
        assert A.archive_eval_date({}, path) == datetime(2026, 10, 25, 10, 1, 2)
        other = tmp_path / 'noname.zst'
        other.write_bytes(b'')
        mtime = datetime.fromtimestamp(other.stat().st_mtime)
        assert abs(A.archive_eval_date({}, str(other)) - mtime) < timedelta(seconds=1)


#: what an archive of a lab whose hints cost points tells of its evaluation without any hint
WITHOUT_HINTS = {'total_grade_without_hints_self_eval': 2.5, 'mark_without_hints_self_eval': 16.7,
                 'total_grade_without_hints_exo_eval': 2, 'mark_without_hints_exo_eval': 13.4}
#: ... and the names these four take in a record
RECORD_WITHOUT_HINTS = {'self_grade_without_hints': 2.5, 'self_mark_without_hints': 16.7,
                        'grade_without_hints': 2.0, 'mark_without_hints': 13.4}


def without(mapping) -> dict:
    """The entries of *mapping* that tell something of an evaluation without hints."""
    return {key: value for key, value in mapping.items() if 'without_hints' in key}


#: What the script of a lab adjusted when the project started, as its archive tells it (the
#: arrays of an archive read back are tuples) and as a summary and a record give it.
ADJUSTED_IN_ARCHIVE = {'attributes': {'hint_penalties': ('20%', '30%'), 'max_hint_level': 2},
                       'flavor': {'size': 'large'}, 'script': '/opt/sre/lab/course/adjust.py', 'more': 1}
ADJUSTED = {'attributes': {'hint_penalties': ['20%', '30%'], 'max_hint_level': 2},
            'flavor': {'size': 'large'}, 'script': '/opt/sre/lab/course/adjust.py'}
ADJUSTED_KEY = 'adjusted_parameters'


class TestAdjustedParameters:
    """The parameters the script of a lab adjusted when the project started
    (``adjusted_parameters`` of its archive): in the summary an instructor is sent and in the
    record the portal keeps, only for an archive that has them."""

    def test_the_name(self):
        assert params.archive_adjusted_parameters_keyword == ADJUSTED_KEY

    def test_an_archive_without_them(self, tmp_path):
        raw = archive_dict()
        assert A.adjusted_parameters(raw) is None and A.adjusted_parameters({}) is None
        summary = A.summarize(raw, str(tmp_path / 'x.zst'))
        assert summary.adjusted_parameters is None and ADJUSTED_KEY not in summary.to_json()
        record = A.archive_record(raw, str(tmp_path / 'x.zst'))
        assert ADJUSTED_KEY not in record and ADJUSTED_KEY not in A.raw_from_record(record)

    def test_the_summary_of_an_archive_that_has_them(self, tmp_path):
        """Checked and plain (lists, the known keys alone): what a page can show."""
        raw = archive_dict(**{ADJUSTED_KEY: ADJUSTED_IN_ARCHIVE})
        assert A.adjusted_parameters(raw) == ADJUSTED
        summary = A.summarize(raw, str(tmp_path / 'x.zst'))
        assert summary.adjusted_parameters == ADJUSTED
        js = summary.to_json()
        assert js[ADJUSTED_KEY] == ADJUSTED
        assert json.loads(json.dumps(js))[ADJUSTED_KEY] == ADJUSTED
        # nothing else of the summary moved
        plain = A.summarize(archive_dict(), str(tmp_path / 'x.zst')).to_json()
        assert {key: value for key, value in js.items() if key != ADJUSTED_KEY} == plain

    def test_read_from_a_real_archive(self, tmp_path):
        path = write_archive(tmp_path, f'20261025100102_{RLN}.zst', archive_dict(**{ADJUSTED_KEY: ADJUSTED}))
        assert A.summarize(A.read_archive(path), path).adjusted_parameters == ADJUSTED

    @pytest.mark.parametrize('stored', [
        'broken', 3, ['no_hints'], {'attributes': 'x'}, {'attributes': {'no_hints': 'yes'}},
        {'attributes': {'allow_save_restore': False}}, {'attributes': {}, 'flavor': 3},
        {'attributes': {}, 'script': 3}])
    def test_a_key_that_holds_no_such_record_is_not_told(self, tmp_path, stored):
        """Nothing of a faulty record reaches a page or a spreadsheet (`sre cat` prints it)."""
        raw = archive_dict(**{ADJUSTED_KEY: stored})
        assert A.adjusted_parameters(raw) is None
        summary = A.summarize(raw, str(tmp_path / 'x.zst'))
        assert summary.adjusted_parameters is None and ADJUSTED_KEY not in summary.to_json()
        assert ADJUSTED_KEY not in A.archive_record(raw, str(tmp_path / 'x.zst'))
        assert ADJUSTED_KEY not in A.raw_from_record({'running_lab_name': RLN, ADJUSTED_KEY: stored})

    def test_nothing_adjusted_but_recorded(self, tmp_path):
        """A record without attribute nor flavor is still one (no project writes it)."""
        raw = archive_dict(**{ADJUSTED_KEY: {}})
        assert A.adjusted_parameters(raw) == {'attributes': {}}
        assert A.summarize(raw, str(tmp_path / 'x.zst')).to_json()[ADJUSTED_KEY] == {'attributes': {}}

    def test_the_record_and_back(self, tmp_path):
        """archive_record() keeps the record under the same key, raw_from_record() gives it
        back to `sre report`, which builds the spreadsheets of the web site from it."""
        raw = archive_dict(**{ADJUSTED_KEY: ADJUSTED_IN_ARCHIVE})
        path = write_archive(tmp_path, f'20261025100102_{RLN}.zst', raw)
        record = A.archive_record(A.read_archive(path), path)
        assert record[ADJUSTED_KEY] == ADJUSTED
        rebuilt = A.raw_from_record(json.loads(json.dumps(record)))
        assert rebuilt[ADJUSTED_KEY] == ADJUSTED
        assert A.archive_record(rebuilt, path)[ADJUSTED_KEY] == ADJUSTED
        # the rest of the record is the one of an archive without the key
        plain = A.archive_record(archive_dict(), path)
        assert {key: value for key, value in record.items() if key != ADJUSTED_KEY} == plain


class TestWithoutHints:
    """What an evaluation would have given without any hint: read from the four keys of an
    archive, and absent from everything built from an archive that does not have them."""

    def test_the_names(self):
        assert (params.archive_total_without_hints_self_keyword, params.archive_mark_without_hints_self_keyword,
                params.archive_total_without_hints_exo_keyword,
                params.archive_mark_without_hints_exo_keyword) == tuple(WITHOUT_HINTS)
        assert (params.summary_self_grade_without_hints_keyword, params.summary_self_mark_without_hints_keyword,
                params.summary_grade_without_hints_keyword,
                params.summary_mark_without_hints_keyword) == tuple(RECORD_WITHOUT_HINTS)

    def test_an_archive_of_before_tells_nothing(self, tmp_path):
        raw = archive_dict()
        assert A.without_hints(raw) == {} and A.without_hints({}) == {}
        summary = A.summarize(raw, str(tmp_path / 'x.zst'))
        assert (summary.grade_without_hints, summary.mark_without_hints) == (None, None)
        # the dict the Watch page gets is the one of before: no key, not a key that is null
        assert without(summary.to_json()) == {}
        assert list(summary.to_json()) == ['eval_date', 'age_s', 'grade', 'max_grade', 'mark', 'maximum_mark',
                                           'errors', 'warnings', 'auto_eval_count', 'answers_updated_at', 'archive']
        record = A.archive_record(raw, str(tmp_path / f'20261025100102_{RLN}.zst'))
        assert without(record) == {} and without(A.raw_from_record(record)) == {}

    def test_the_summary_of_an_archive_that_tells_it(self, tmp_path):
        """The scope of the summary is the one of its grade: the evaluations that are no
        self-evaluation."""
        summary = A.summarize(archive_dict(**WITHOUT_HINTS), str(tmp_path / 'x.zst'))
        assert (summary.grade, summary.mark) == (1.0, 6.7)
        assert (summary.grade_without_hints, summary.mark_without_hints) == (2.0, 13.4)
        assert type(summary.grade_without_hints) is float
        js = summary.to_json(now=datetime(2026, 10, 25, 10, 11, 2, 345678))
        assert without(js) == {'grade_without_hints': 2.0, 'mark_without_hints': 13.4}
        assert (js['grade'], js['mark'], js['max_grade'], js['maximum_mark']) == (1.0, 6.7, 3.0, 20.0)
        json.dumps(js)

    def test_each_scope_by_itself(self, tmp_path):
        exo = {key: value for key, value in WITHOUT_HINTS.items() if 'exo' in key}
        own = {key: value for key, value in WITHOUT_HINTS.items() if 'self' in key}
        assert A.without_hints(archive_dict(**exo)) == {'grade_without_hints': 2.0, 'mark_without_hints': 13.4}
        assert A.without_hints(archive_dict(**own)) == {'self_grade_without_hints': 2.5,
                                                        'self_mark_without_hints': 16.7}
        # hints that cost in the self-evaluations only: nothing for the Watch page
        summary = A.summarize(archive_dict(**own), str(tmp_path / 'x.zst'))
        assert (summary.grade_without_hints, summary.mark_without_hints) == (None, None)
        assert without(summary.to_json()) == {}
        record = A.archive_record(archive_dict(**own), str(tmp_path / f'20261025100102_{RLN}.zst'))
        assert without(record) == {'self_grade_without_hints': 2.5, 'self_mark_without_hints': 16.7}

    @pytest.mark.parametrize('mark, told', [('B', None), (None, None), (True, None), ('13.4', None),
                                            (float('nan'), None), (float('inf'), None), (13, 13.0), (0, 0.0)])
    def test_a_mark_that_is_no_number(self, tmp_path, mark, told):
        """A lab graded in letters, a lab with nothing to grade: the total is told, the mark is
        none; the two keys are there together."""
        raw = archive_dict(total_grade_without_hints_exo_eval=2, mark_without_hints_exo_eval=mark)
        assert A.without_hints(raw) == {'grade_without_hints': 2.0, 'mark_without_hints': told}
        summary = A.summarize(raw, str(tmp_path / 'x.zst'))
        assert (summary.grade_without_hints, summary.mark_without_hints) == (2.0, told)
        assert without(summary.to_json()) == {'grade_without_hints': 2.0, 'mark_without_hints': told}

    def test_a_total_without_its_mark(self):
        assert A.without_hints({'total_grade_without_hints_exo_eval': 2}) == {
            'grade_without_hints': 2.0, 'mark_without_hints': None}

    @pytest.mark.parametrize('total', [None, True, False, '2', [2], {'a': 2}, float('nan'), float('inf'),
                                       float('-inf')])
    def test_a_total_that_is_no_number_is_no_total(self, tmp_path, total):
        """... and its mark is not told alone."""
        raw = archive_dict(total_grade_without_hints_exo_eval=total, mark_without_hints_exo_eval=13.4,
                           total_grade_without_hints_self_eval=total, mark_without_hints_self_eval=16.7)
        assert A.without_hints(raw) == {}
        summary = A.summarize(raw, str(tmp_path / 'x.zst'))
        assert without(summary.to_json()) == {} and summary.grade == 1.0
        assert without(A.archive_record(raw, str(tmp_path / f'20261025100102_{RLN}.zst'))) == {}

    def test_zero_is_a_total(self, tmp_path):
        raw = archive_dict(total_grade_without_hints_exo_eval=0, mark_without_hints_exo_eval=0)
        summary = A.summarize(raw, str(tmp_path / 'x.zst'))
        assert (summary.grade_without_hints, summary.mark_without_hints) == (0.0, 0.0)
        assert without(summary.to_json()) == {'grade_without_hints': 0.0, 'mark_without_hints': 0.0}
        assert without(A.raw_from_record(A.archive_record(raw, str(tmp_path / 'x.zst')))) == {
            'total_grade_without_hints_exo_eval': 0, 'mark_without_hints_exo_eval': 0}

    def test_a_summary_made_without_them(self):
        """The two fields are optional: a summary built as before has none."""
        fields = A.ArchiveSummary.__dataclass_fields__
        assert (fields['grade_without_hints'].default, fields['mark_without_hints'].default) == (None, None)
        assert list(fields)[-3:-1] == ['grade_without_hints', 'mark_without_hints']

    def test_a_summary_built_by_position_is_the_one_of_before(self):
        """The fields added since come last, each with a default."""
        fields = A.ArchiveSummary.__dataclass_fields__
        assert list(fields)[-1] == 'adjusted_parameters' and fields['adjusted_parameters'].default is None

    def test_a_mark_alone_in_a_summary_is_not_told(self, tmp_path):
        summary = A.summarize(archive_dict(), str(tmp_path / 'x.zst'))
        summary.mark_without_hints = 13.4
        assert without(summary.to_json()) == {}

    def test_the_record_and_back(self, tmp_path):
        """archive_record() keeps the four under the names of a record, raw_from_record()
        gives the keys of the archive back, a whole number whole again: what `sre report`
        builds the spreadsheets of the web site from."""
        raw = archive_dict(**WITHOUT_HINTS)
        path = write_archive(tmp_path, f'20261025100102_{RLN}.zst', raw)
        record = A.archive_record(A.read_archive(path), path)
        assert without(record) == RECORD_WITHOUT_HINTS
        assert all(type(value) is float for value in without(record).values())
        # the totals and marks of the record are still those after the hints
        assert (record['grade'], record['mark'], record['self_grade'], record['self_mark']) == (1.0, 6.7, 2.0, 13.3)
        rebuilt = A.raw_from_record(json.loads(json.dumps(record)))
        assert without(rebuilt) == WITHOUT_HINTS
        assert type(rebuilt['total_grade_without_hints_exo_eval']) is int
        assert (rebuilt['total_grade_exo_eval'], rebuilt['mark_exo_eval']) == (1, 6.7)
        # ... and a record made of that pseudo archive is the record again
        assert without(A.archive_record(rebuilt, path)) == RECORD_WITHOUT_HINTS

    @pytest.mark.parametrize('scope', ['exo', 'self'])
    def test_the_record_of_one_scope(self, tmp_path, scope):
        told = {key: value for key, value in WITHOUT_HINTS.items() if scope in key}
        record = A.archive_record(archive_dict(**told), str(tmp_path / f'20261025100102_{RLN}.zst'))
        assert len(without(record)) == 2
        assert without(A.raw_from_record(record)) == told

    def test_a_record_with_a_letter_as_its_mark(self):
        record = {'running_lab_name': RLN, 'grade_without_hints': 3.0, 'mark_without_hints': None,
                  'self_grade_without_hints': 'x', 'self_mark_without_hints': 12.0}
        assert without(A.raw_from_record(record)) == {
            'total_grade_without_hints_exo_eval': 3, 'mark_without_hints_exo_eval': None}

    @pytest.mark.parametrize('mark, told', [(15.0, 15), (15, 15), (13.4, 13.4), ('A', None), ('15', None), (True, None),
                                            ([15.0], None), (float('nan'), None), (float('inf'), None)])
    def test_the_mark_of_a_record(self, mark, told):
        """The mark of a record goes back as its total does: a whole number whole again, and
        what is no number (a record comes from the database of the portal) as no mark."""
        record = {'running_lab_name': RLN, 'grade_without_hints': 3.0, 'mark_without_hints': mark}
        rebuilt = A.raw_from_record(record)
        assert without(rebuilt) == {'total_grade_without_hints_exo_eval': 3, 'mark_without_hints_exo_eval': told}
        assert type(rebuilt['mark_without_hints_exo_eval']) is type(told)

    @pytest.mark.parametrize('value', [None, True, 'x', '2.0', [2.0], float('nan'), float('inf')])
    def test_a_record_whose_value_is_no_number(self, value):
        """A record comes from the database of the portal: what is no number there gives no
        key of the pseudo archive."""
        record = {'running_lab_name': RLN, 'grade_without_hints': value, 'mark_without_hints': 13.4,
                  'self_grade_without_hints': value, 'self_mark_without_hints': 16.7}
        assert without(A.raw_from_record(record)) == {}


class TestSizeCap:
    def test_oversized_archive_refused(self, tmp_path, monkeypatch):
        """A zstd bomb in an archive directory cannot exhaust the agent's memory (security
        review, eleventh Low finding): the decompressed archive is read up to
        params.archive_max_size and refused beyond, which the agent logs once."""
        raw = archive_dict(data_json=json.dumps({'blob': 'x' * 10000}))
        path = write_archive(tmp_path, 'big.zst', raw)
        assert A.read_archive(path)['running_lab_name'] == RLN
        monkeypatch.setattr(params, 'archive_max_size', 4096)
        with pytest.raises(ValueError, match='bigger than 4096'):
            A.read_archive(path)
        assert A.read_archive(path, max_size=1 << 20)['running_lab_name'] == RLN
        bomb = tmp_path / 'bomb.zst'
        bomb.write_bytes(zstd.ZstdCompressor().compress(b'\0' * (8 << 20)))   # 8 MiB of zeros in a few bytes
        assert bomb.stat().st_size < 4096
        with pytest.raises(ValueError, match='bigger than 1048576'):
            A.read_archive(str(bomb), max_size=1 << 20)


class TestScan:
    def test_newest_per_project_and_junk_names(self, tmp_path):
        other = '20261025090000@@@sre@dhcp.py@@@bob'
        names = [f'20261025100102_{RLN}.zst', f'20261025100500_{RLN}.zst', f'20261025090100_{other}.zst',
                 'notes.txt', 'junk.zst']
        for name in names:
            (tmp_path / name).write_bytes(b'')
        (tmp_path / 'sub').mkdir()
        paths = A.scan_archive_dirs([str(tmp_path), str(tmp_path / 'missing')])
        assert sorted(map(lambda p: p.rsplit('/', 1)[1], paths)) == sorted(names[:3])
        newest = A.newest_by_running_lab_name(paths)
        assert newest == {RLN: str(tmp_path / names[1]), other: str(tmp_path / names[2])}
        assert A.newest_by_running_lab_name(paths, only={other}) == {other: str(tmp_path / names[2])}
        assert A.newest_by_running_lab_name([]) == {}

    def by_day_tree(self, tmp_path):
        """A directory that is by day: two archives left flat from before, three days of archives,
        and what is no day of it.  ``(entry of archive_dirs, {name: its place under the directory})``."""
        base = tmp_path / 'archives'
        other = '20261025090000@@@sre@dhcp.py@@@bob'
        places = {f'20261020100000_{RLN}.zst': '', f'20261021100000_{other}.zst': '',
                  f'20261025100102_{RLN}.zst': '2026-10-25', f'20261025090100_{other}.zst': '2026-10-25',
                  f'20261026080000_{RLN}.zst': '2026-10-26', f'20261027235959_{other}.zst': '2026-10-27'}
        for name, place in places.items():
            (base / place).mkdir(parents=True, exist_ok=True)
            (base / place / name).write_bytes(b'')
        for junk in ('2026-10-25/notes.txt', '2026-10-26/junk.zst', 'keep.zst'):
            (base / junk).write_bytes(b'')
        # none of these is the directory of a day: not listed, whatever they hold
        for place in ('before', '2026-10', '2026-10-25/2026-10-25', '2026-10-28x', 'x2026-10-28'):
            (base / place).mkdir(parents=True)
            (base / place / f'20261028100000_{RLN}.zst').write_bytes(b'')
        (base / '2026-10-29').write_bytes(b'')                    # a file named like a day
        elsewhere = tmp_path / 'elsewhere'
        elsewhere.mkdir()
        (elsewhere / f'20261030100000_{RLN}.zst').write_bytes(b'')
        os.symlink(elsewhere, base / '2026-10-30')                # a link named like a day is not followed
        return str(base) + params.archive_dir_by_day_suffix, places

    @staticmethod
    def found(paths, base) -> dict:
        """``{name: place}`` of the paths of a scan, as ``by_day_tree`` gives them."""
        places = {}
        for path in paths:
            place = os.path.relpath(os.path.dirname(path), base)
            places[os.path.basename(path)] = '' if place == '.' else place
        return places

    def test_a_directory_by_day(self, tmp_path):
        """One subdirectory per day, the archives of before still flat in the directory: all of
        them, and nothing of what is no day."""
        entry, places = self.by_day_tree(tmp_path)
        base = params.split_archive_dir(entry)[0]
        paths = A.scan_archive_dirs([entry])
        assert len(paths) == len(places) and self.found(paths, base) == places
        newest = A.newest_by_running_lab_name(paths)
        assert os.path.relpath(newest[RLN], base) == f'2026-10-26/20261026080000_{RLN}.zst'
        # the same directory without the suffix is a plain one: what is directly in it, no more
        assert self.found(A.scan_archive_dirs([base]), base) == {n: p for n, p in places.items() if p == ''}
        assert A.day_directories(base) == [f'{base}/2026-10-25', f'{base}/2026-10-26', f'{base}/2026-10-27']
        assert A.day_directories(base, '2026-10-26') == [f'{base}/2026-10-26', f'{base}/2026-10-27']
        assert A.day_directories(base, '2026-10-28') == [] and A.day_directories(str(tmp_path / 'missing')) == []

    @pytest.mark.parametrize('since, days', [
        (None, ['2026-10-25', '2026-10-26', '2026-10-27']), ('2026-10-01', ['2026-10-25', '2026-10-26', '2026-10-27']),
        ('2026-10-25', ['2026-10-25', '2026-10-26', '2026-10-27']), ('2026-10-26', ['2026-10-26', '2026-10-27']),
        ('2026-10-27', ['2026-10-27']), ('2026-10-28', []), ('2027-01-01', []),
    ])
    def test_the_days_before_are_not_listed(self, tmp_path, monkeypatch, since, days):
        """*since*: the earlier days are not even opened; the archives left flat in the directory
        are listed all the same, they are in no day."""
        entry, places = self.by_day_tree(tmp_path)
        base = params.split_archive_dir(entry)[0]
        listed, scandir = [], os.scandir
        monkeypatch.setattr(A.os, 'scandir', lambda d: (listed.append(os.path.relpath(d, base)), scandir(d))[1])
        paths = A.scan_archive_dirs([entry], since=since)
        assert listed == ['.'] + days
        assert self.found(paths, base) == {n: p for n, p in places.items() if p == '' or p in days}

    def test_since_leaves_a_plain_directory_whole(self, tmp_path):
        """A plain entry beside one that is by day: *since* is about the day directories only."""
        entry, places = self.by_day_tree(tmp_path)
        plain = tmp_path / 'plain'
        plain.mkdir()
        old = f'20200101000000_{RLN}.zst'
        (plain / old).write_bytes(b'')
        (plain / '2026-10-27').mkdir()                      # a plain directory has no day
        (plain / '2026-10-27' / f'20261027000000_{RLN}.zst').write_bytes(b'')
        paths = A.scan_archive_dirs([str(plain), entry, str(tmp_path / 'missing') + params.archive_dir_by_day_suffix],
                                    since='2026-10-27')
        assert sorted(os.path.basename(p) for p in paths) == sorted(
            [old] + [n for n, p in places.items() if p in ('', '2026-10-27')])

    def test_the_collector_walks_a_directory_by_day(self, tmp_path):
        """``archives_after`` with the day of its cursor as *since* gives what the whole scan
        gives: an archive named after the cursor is in the directory of that day or a later one."""
        entry, places = self.by_day_tree(tmp_path)
        names = sorted(places)
        for after in [''] + names + ['20261026', '20261025235959', '20261231000000']:
            whole = A.archives_after(A.scan_archive_dirs([entry]), after)
            spared = A.archives_after(A.scan_archive_dirs([entry], since=params.archive_day_of_name(after)), after)
            assert spared == whole, after
            assert [os.path.basename(p) for p in whole[0]] == [n for n in names if n > after]

    @pytest.mark.parametrize('errors, expected', [
        ([], (0, 0)), ([('WARNING', 'a'), ('WARNING', 'b')], (0, 2)), (['x', ('ERROR', 'y')], (2, 0)), (None, (0, 0)),
    ])
    def test_error_counts(self, errors, expected):
        assert A.error_counts(errors) == expected


SUFFIXES = ('@@@day', '@@@daystart', '@@@start', '@@@day@@@start', '@@@daystart@@@start', '@@@start@@@daystart')
ALICE, BOB, CAROL = RLN, '20261025090000@@@sre@dhcp.py@@@bob', '20261020080000@@@sre@dhcp.py@@@carol'


class TestScanWithProjectDirectories:
    """An entry of archive_dirs with suffixes (`@@@day`, `@@@daystart`, `@@@start`): the archives
    are in the directory, in its day subdirectories, and in the project subdirectories of both.
    Every suffix reads all of it, so what another suffix wrote there before is found too."""

    def tree(self, tmp_path):
        """``(base, {archive name: its place under the base})``: every place a suffix writes in,
        and what is none."""
        base = tmp_path / 'archives'
        places = {
            f'20261020100000_{ALICE}.zst': '',                                      # flat: no suffix then
            f'20261025100102_{ALICE}.zst': ALICE, f'20261025090100_{BOB}.zst': BOB,     # @@@start
            f'20261025110000_{ALICE}.zst': '2026-10-25',                            # @@@day, @@@daystart
            f'20261025120000_{ALICE}.zst': f'2026-10-25/{ALICE}',                   # with @@@start
            f'20261025121500_{BOB}.zst': f'2026-10-25/{BOB}',
            f'20261026080000_{ALICE}.zst': f'2026-10-26/{ALICE}',
            f'20261027235959_{CAROL}.zst': f'2026-10-20/{CAROL}',                   # @@@daystart: started the 20th
        }
        for name, place in places.items():
            (base / place).mkdir(parents=True, exist_ok=True)
            (base / place / name).write_bytes(b'')
        archive = f'20261028100000_{ALICE}.zst'
        # nothing deeper, and nothing that is neither a day nor a project
        for place in (f'{ALICE}/{BOB}', f'{ALICE}/2026-10-25', f'2026-10-25/{ALICE}/{ALICE}', '2026-10-25/2026-10-26',
                      f'2026-10-25/{BOB}/2026-10-25', 'notes@@@sre@@@alice', '2026@@sre@@alice', 'x20261025@@@sre@@@a',
                      '@@@sre@dhcp.py@@@alice', '2026-10-25/sub'):
            (base / place).mkdir(parents=True)
            (base / place / archive).write_bytes(b'')
        for junk in ('keep.zst', f'{ALICE}/notes.txt', f'2026-10-25/{ALICE}/junk.zst'):
            (base / junk).write_bytes(b'')
        dave = '20261025100000@@@sre@dhcp.py@@@dave'
        (base / dave).write_bytes(b'')                                  # a file named like a project
        elsewhere = tmp_path / 'elsewhere'
        elsewhere.mkdir()
        (elsewhere / archive).write_bytes(b'')
        os.symlink(elsewhere, base / '20261025100000@@@sre@dhcp.py@@@erin')        # a link is not followed
        os.symlink(elsewhere, base / '2026-10-25' / '20261025100000@@@sre@dhcp.py@@@erin')
        return base, places

    found = staticmethod(TestScan.found)

    @pytest.fixture
    def listed(self, monkeypatch):
        """The directories a scan lists, by their path under the base (``.``: the base)."""
        class Listed(list):
            def under(self, base) -> list:
                return sorted(os.path.relpath(d, base) for d in self)
        listed, scandir = Listed(), os.scandir

        def spy(directory):
            listed.append(directory)
            return scandir(directory)
        monkeypatch.setattr(A.os, 'scandir', spy)
        return listed

    @pytest.mark.parametrize('suffix', SUFFIXES)
    def test_every_level_whatever_the_suffix(self, tmp_path, suffix):
        base, places = self.tree(tmp_path)
        for entry in (str(base) + suffix, str(base) + suffix + '/'):
            paths = A.scan_archive_dirs([entry])
            assert len(paths) == len(places) and self.found(paths, base) == places
        newest = A.newest_by_running_lab_name(paths)
        assert os.path.relpath(newest[ALICE], base) == f'2026-10-26/{ALICE}/20261026080000_{ALICE}.zst'
        assert os.path.relpath(newest[CAROL], base) == f'2026-10-20/{CAROL}/20261027235959_{CAROL}.zst'

    def test_a_plain_entry_reads_no_subdirectory(self, tmp_path, listed):
        base, places = self.tree(tmp_path)
        assert self.found(A.scan_archive_dirs([str(base)]), base) == {n: p for n, p in places.items() if p == ''}
        assert A.scan_archive_dirs([str(base)], modified_since=0.0, projects={ALICE}, since='2026-10-01') == \
            A.scan_archive_dirs([str(base)])
        assert listed.under(base) == ['.', '.', '.']

    @pytest.mark.parametrize('projects, wanted', [
        (None, {ALICE, BOB, CAROL}), ({ALICE}, {ALICE}), (frozenset({BOB, CAROL}), {BOB, CAROL}), ([CAROL], {CAROL}),
        (set(), set()), ({'20261025100000@@@sre@dhcp.py@@@nobody'}, set()),
    ])
    def test_the_projects_asked_for(self, tmp_path, listed, projects, wanted):
        """*projects*: the directories of the other projects are not opened; an archive directly
        in the directory or in a day is listed whatever its project."""
        base, places = self.tree(tmp_path)
        paths = A.scan_archive_dirs([str(base) + '@@@day@@@start'], projects=projects)
        kept = {n: p for n, p in places.items() if '@@@' not in p or os.path.basename(p) in wanted}
        assert self.found(paths, base) == kept
        days = ['2026-10-20', '2026-10-25', '2026-10-26']
        assert listed.under(base) == sorted(['.', *days, *{p for p in places.values() if os.path.basename(p) in wanted}])

    @pytest.mark.parametrize('since, days', [
        (None, ['2026-10-20', '2026-10-25', '2026-10-26']), ('2026-10-20', ['2026-10-20', '2026-10-25', '2026-10-26']),
        ('2026-10-21', ['2026-10-25', '2026-10-26']), ('2026-10-26', ['2026-10-26']), ('2026-10-27', []),
    ])
    def test_the_days_before_are_not_listed_nor_their_projects(self, tmp_path, listed, since, days):
        """*since* is about the days: the directories of the projects that are directly in the
        directory are listed whatever it says."""
        base, places = self.tree(tmp_path)
        paths = A.scan_archive_dirs([str(base) + '@@@daystart@@@start'], since=since)
        kept = {n: p for n, p in places.items() if p.split('/')[0] in ('', ALICE, BOB, *days)}
        assert self.found(paths, base) == kept
        assert listed.under(base) == sorted({'.', *days, *(p for p in kept.values() if p)})
        # with the projects asked for
        del listed[:]
        paths = A.scan_archive_dirs([str(base) + '@@@daystart@@@start'], since=since, projects={ALICE})
        assert self.found(paths, base) == {n: p for n, p in kept.items() if '@@@' not in p or p.endswith(ALICE)}
        assert not any(BOB in d or CAROL in d for d in listed)

    def test_what_was_written_since(self, tmp_path, listed):
        """*modified_since*: the directory of a project is opened when its time says something
        was written in it since; a day named before *since* is opened all the same when its time
        says so (the archives of a project all go to the day it started with `@@@daystart`)."""
        base, places = self.tree(tmp_path)
        entry = str(base) + '@@@daystart@@@start'
        then = datetime(2026, 10, 27, 12, 0, 0).timestamp()

        def written(place, when):
            os.utime(base / place, (when, when))
        for place in {p for p in places.values() if p} | {'2026-10-20', '2026-10-25', '2026-10-26'}:
            written(place, then - 3600)                                         # everything before
        # nothing since: the days from *since* on are listed (their names say so), no project
        paths = A.scan_archive_dirs([entry], since='2026-10-26', modified_since=then)
        assert self.found(paths, base) == {n: p for n, p in places.items() if p == ''}
        assert listed.under(base) == ['.', '2026-10-26']
        # an archive written in a project of a day long past (it started then), the day given
        # the time of the archive: the day is opened, that project in it, and no other
        del listed[:]
        written(f'2026-10-20/{CAROL}', then + 60)
        written('2026-10-20', then + 60)
        paths = A.scan_archive_dirs([entry], since='2026-10-26', modified_since=then)
        assert self.found(paths, base) == {n: p for n, p in places.items() if p in ('', f'2026-10-20/{CAROL}')}
        assert listed.under(base) == ['.', '2026-10-20', f'2026-10-20/{CAROL}', '2026-10-26']
        # the time of the project alone is not looked at under a day that is not opened
        del listed[:]
        written('2026-10-20', then - 3600)
        assert A.scan_archive_dirs([entry], since='2026-10-26', modified_since=then) == \
            [str(base / f'20261020100000_{ALICE}.zst')]
        assert listed.under(base) == ['.', '2026-10-26']
        # a project directly in the directory, and one in a day that is listed by its name
        del listed[:]
        written(BOB, then)                                                      # at that very time: since then
        written(f'2026-10-26/{ALICE}', then + 1)
        paths = A.scan_archive_dirs([entry], since='2026-10-26', modified_since=then)
        assert self.found(paths, base) == {n: p for n, p in places.items() if p in ('', BOB, f'2026-10-26/{ALICE}')}
        assert listed.under(base) == ['.', '2026-10-26', f'2026-10-26/{ALICE}', BOB]
        # with the projects asked for too: both conditions
        paths = A.scan_archive_dirs([entry], since='2026-10-26', modified_since=then, projects={ALICE})
        assert self.found(paths, base) == {n: p for n, p in places.items() if p in ('', f'2026-10-26/{ALICE}')}
        # without *since* every day is listed, the projects by their time (the one of the 20th
        # was written in since)
        del listed[:]
        paths = A.scan_archive_dirs([entry], modified_since=then)
        since_then = ('', '2026-10-25', BOB, f'2026-10-26/{ALICE}', f'2026-10-20/{CAROL}')
        assert self.found(paths, base) == {n: p for n, p in places.items() if p in since_then}
        assert listed.under(base) == ['.', '2026-10-20', f'2026-10-20/{CAROL}', '2026-10-25', '2026-10-26',
                                      f'2026-10-26/{ALICE}', BOB]

    def test_a_directory_whose_time_cannot_be_read_is_listed(self, tmp_path, monkeypatch):
        """Never skipped for that: an archive may be in it."""
        base, places = self.tree(tmp_path)
        scandir = os.scandir

        class NoTime:
            def __init__(self, entry):
                self._entry = entry

            def __getattr__(self, name):
                return getattr(self._entry, name)

            def stat(self, **kwargs):
                raise PermissionError(13, 'Permission denied')

        class Listing:
            def __init__(self, directory):
                self._it = scandir(directory)

            def __enter__(self):
                self._it.__enter__()
                return (NoTime(entry) for entry in self._it)

            def __exit__(self, *exc):
                return self._it.__exit__(*exc)
        monkeypatch.setattr(A.os, 'scandir', Listing)
        future = datetime(2099, 1, 1).timestamp()
        paths = A.scan_archive_dirs([str(base) + '@@@start'], since='2099-01-01', modified_since=future)
        assert self.found(paths, base) == places

    @pytest.mark.parametrize('after, expected', [
        ('20261025100102_x.zst', datetime(2026, 10, 25, 10, 1, 2)), ('20261025100102', datetime(2026, 10, 25, 10, 1, 2)),
        ('20261025', datetime(2026, 10, 25)), ('2026102510', datetime(2026, 10, 25, 10)),
        ('20261025100102999_x.zst', datetime(2026, 10, 25, 10, 1, 2)),
        ('', None), (None, None), ('2026102', None), ('junk', None), ('20269999000000_x.zst', None),
        ('2026102599', None), ('00000000000000', None), ('２０２６１０２５１００１０２', None),
    ])
    def test_the_time_since_which_the_archives_after_a_name_were_written(self, after, expected):
        """The date of the name on the clock of this host, less a day (another clock, another
        time zone); nothing for a name that tells no date."""
        since = A.archives_written_since(after)
        assert since == (None if expected is None else expected.timestamp() - 86400.0)
        assert A.WRITTEN_SINCE_MARGIN == 86400.0


class TestTheCollectorOverEveryLayout:
    """The walk of the collector (``archives_after`` from a cursor) on directories written as
    ``Grade0.save_tests`` writes them: the scan it asks for, with the day of its cursor and the
    time since which the archives after it were written, gives what the whole scan gives."""

    # (project, the dates of its evaluations): one that lasts a week, two of one evening across
    # midnight, one of a single day, one evaluated long after it started
    EVALUATIONS = [
        ('20261019080000@@@sre@dhcp.py@@@carol', ['20261019090000', '20261022100000', '20261026110000', '20261026235959']),
        ('20261025230000@@@sre@dhcp.py@@@alice', ['20261025233000', '20261026000500', '20261026001000']),
        ('20261025231500@@@sre@nfs.py@@@bob', ['20261025235959', '20261026000000']),
        ('20261024100000@@@sre@dhcp.py@@@dave', ['20261024100100', '20261024110000']),
        ('20260901100000@@@sre@dhcp.py@@@erin', ['20260901110000', '20261026120000']),
    ]

    @staticmethod
    def write(base, suffix, rln, stamp, *, touch=True):
        """One archive written where the entry *suffix* puts it, with the times a real writer
        leaves on the directories: those of the creations, and the one ``Grade0.save_tests``
        gives the day above the directory of a project (*touch*)."""
        when = params.string_to_datetime(stamp)
        at = when.timestamp()
        where = params.split_archive_dir(str(base) + suffix)
        directory, changed = base, []
        for name in params.archive_write_levels(str(base) + suffix, when, rln)[1]:
            if not (directory / name).is_dir():
                (directory / name).mkdir(parents=True)
                changed += [directory, directory / name]             # a creation changes the time of both
            directory = directory / name
        name = params.get_archive_name(rln, when)
        (directory / name).write_bytes(b'')
        changed.append(directory)
        if touch and where.by_day and where.by_project:
            changed.append(directory.parent)
        times = {d: d.stat().st_mtime for d in base.rglob('*') if d.is_dir()} | {base: base.stat().st_mtime}
        for d in changed:
            times[d] = at
        return name, times

    def build(self, base, suffix, *, touch=True) -> list:
        """Every evaluation in the order of the dates; the names of the archives."""
        base.mkdir(parents=True, exist_ok=True)
        names, kept = [], {}
        for stamp, rln in sorted((stamp, rln) for rln, stamps in self.EVALUATIONS for stamp in stamps):
            name, times = self.write(base, suffix, rln, stamp, touch=touch)
            kept.update({d: t for d, t in times.items() if d not in kept or t == params.string_to_datetime(stamp).timestamp()})
            names.append(name)
            for d, t in kept.items():           # writing in a directory changed its time: put the dates back
                os.utime(d, (t, t))
        return names

    @staticmethod
    def walk(entry, after, limit=None):
        since = params.archive_day_of_name(after)
        written = A.archives_written_since(after) if since is not None else None
        return A.archives_after(A.scan_archive_dirs([entry], since=since if written is not None else None,
                                                    modified_since=written), after, limit)

    @pytest.mark.parametrize('suffix', ('',) + SUFFIXES)
    def test_nothing_named_after_the_cursor_is_left_out(self, tmp_path, suffix):
        base = tmp_path / 'archives'
        names = sorted(self.build(base, suffix))
        assert len(names) == 13 == len(set(names))
        entry = str(base) + suffix
        for after in [''] + names + ['20261026', '20261025235959', '20261231000000', '2026', 'zzz']:
            whole = A.archives_after(A.scan_archive_dirs([entry]), after)
            assert self.walk(entry, after) == whole, after
            assert [os.path.basename(p) for p in whole[0]] == [n for n in names if n > after]
        # a page at a time, from nothing, as the collector does
        seen, after = [], ''
        while True:
            paths, more = self.walk(entry, after, 3)
            seen += [os.path.basename(p) for p in paths]
            if not more:
                break
            after = seen[-1]
        assert seen == names

    @pytest.mark.parametrize('suffix, opened', [
        ('@@@day', ['.', '2026-10-26']),
        # the days of the projects evaluated since the cursor, whenever they started
        ('@@@daystart', ['.', '2026-09-01', '2026-10-19']),
        ('@@@day@@@start', ['.', '2026-10-26', '2026-10-26/carol', '2026-10-26/erin']),
        ('@@@daystart@@@start', ['.', '2026-09-01', '2026-09-01/erin', '2026-10-19', '2026-10-19/carol']),
        ('@@@start', ['.', 'carol', 'erin']),
    ])
    def test_what_a_late_cursor_spares(self, tmp_path, monkeypatch, suffix, opened):
        """From a cursor of the 27th in the morning (less its day of margin: the 26th at 09:00):
        the days and the projects nothing was written in since are not opened."""
        base = tmp_path / 'archives'
        names = self.build(base, suffix)
        listed, scandir = [], os.scandir
        monkeypatch.setattr(A.os, 'scandir', lambda d: (listed.append(d), scandir(d))[1])
        after = '20261027090000'
        paths, more = self.walk(str(base) + suffix, after)
        assert paths == [] and more is False                                    # nothing after it
        short = {rln: rln.rsplit('@@@', 1)[1] for rln, _ in self.EVALUATIONS}
        shown = []
        for d in listed:
            rel = os.path.relpath(d, base)
            for rln, user in short.items():
                rel = rel.replace(rln, user)
            shown.append(rel)
        assert sorted(shown) == opened
        assert len(names) == 13

    def test_the_time_of_the_day_is_what_the_walk_goes_by(self, tmp_path):
        """Without the time `Grade0.save_tests` gives the day above the directory of a project,
        an archive written in a project that started on an earlier day would not be seen."""
        suffix = '@@@daystart@@@start'
        after = '20261026115959'                    # then erin, started in September, was evaluated at 12:00
        erin, = (name for name in self.build(tmp_path / 'with', suffix) if 'erin' in name and name > after)
        found, _ = self.walk(str(tmp_path / 'with') + suffix, after)
        assert erin in map(os.path.basename, found)
        # the same archives, the day left with the time of the last project made in it (in September)
        self.build(tmp_path / 'without', suffix, touch=False)
        found, _ = self.walk(str(tmp_path / 'without') + suffix, after)
        assert erin not in map(os.path.basename, found)
        whole, _ = A.archives_after(A.scan_archive_dirs([str(tmp_path / 'without') + suffix]), after)
        assert erin in map(os.path.basename, whole)


class TestScopes:
    def test_exo_grade_list(self):
        raw = archive_dict()
        assert [e['title'] for e in A.exo_grade_list(raw)] == ['both', 'exo only']
        assert [e['title'] for e in A.exo_grade_list(raw, debug=True)] == ['both', 'self only', 'exo only']
        assert A.exo_grade_list({}) == []


class TestArchiveRecord:
    """archive_record(): what the portal keeps of an archive, and archives_after(): the walk of
    the collector through the archives of a host."""
    GRADE_LIST = [
        {'title': {'en': 'Default route', 'fr': 'Route par défaut'}, 'description': '', 'max_grade': 2, 'grade': 2,
         'grade_letter': None, 'scope': 3, 'grade_part': 'Routing', 'bonus': False},
        {'title': 'ssh', 'description': {'en': 'The ssh server', 'fr': 'Le serveur ssh'}, 'max_grade': None,
         'grade': None, 'grade_letter': 'OK', 'scope': 3, 'grade_part': None, 'bonus': False},
        {'title': 'self only', 'description': '', 'max_grade': 1, 'grade': 1, 'grade_letter': None,
         'scope': params.SELF_EVAL_SCOPE, 'grade_part': None, 'bonus': True},
    ]
    PARTS = [{'title': 'Routing', 'description': {'en': 'Routing between lan and dmz', 'fr': 'Routage'}}]

    def test_lab_name_of_rln(self):
        assert A.lab_name_of_rln(RLN) == 'sre/dhcp.py'
        assert A.lab_name_of_rln('20261025100000@@@em@_DRAFT_@x.py@@@bob') == 'em/_DRAFT_/x.py'
        assert A.lab_name_of_rln('garbage') == '' and A.lab_name_of_rln('') == ''

    def test_record(self, tmp_path):
        raw = archive_dict(grade_list=self.GRADE_LIST, grade_parts=self.PARTS)
        raw['answers'].update({params.group_keyword: 'INFO1', params.email_keyword: 'a@x.org',
                               params.language_keyword: 'fr', params.sysreseval_exam_mode: True,
                               params.sysreseval_exam_duration: 90, params.sysreseval_exam_time_remaining: 12.5})
        path = write_archive(tmp_path, f'20261025100102_{RLN}.zst', raw)
        r = A.archive_record(A.read_archive(path), path)
        assert (r['archive'], r['running_lab_name'], r['lab']) == (f'20261025100102_{RLN}.zst', RLN, 'sre/dhcp.py')
        # the evaluation date is aware (the zone of the host that wrote the archive)
        assert datetime.fromisoformat(r['eval_date']).tzinfo is not None
        assert datetime.fromisoformat(r['eval_date']).replace(tzinfo=None) == datetime(2026, 10, 25, 10, 1, 2)
        assert (r['login'], r['fullname'], r['group'], r['email'], r['hostname'], r['language']) == \
            ('alice', 'Alice A', 'INFO1', 'a@x.org', 'pool1', 'fr')
        assert r['exam'] is True and (r['exam_duration'], r['exam_time_remaining'], r['exam_started_at']) == (90, 12.5, None)
        assert (r['grade'], r['max_grade'], r['mark'], r['maximum_mark']) == (1.0, 3.0, 6.7, 20.0)
        assert (r['self_grade'], r['self_max_grade'], r['self_mark']) == (2.0, 3.0, 13.3)
        assert (r['auto_eval_count'], r['answers_updated_at'], r['re_eval_date']) == (3, '20261025100030', None)
        assert r['errors'] == [{'category': 'ERROR', 'text': 'm1 unreachable'}, {'category': 'WARNING', 'text': 'slow'}]
        assert (r['error_count'], r['warning_count']) == (1, 1)
        # every element, the titles raw (the browser resolves the language), the key of lab_elements
        assert [e['title'] for e in r['elements']] == [{'en': 'Default route', 'fr': 'Route par défaut'}, 'ssh', 'self only']
        assert r['elements'][1]['description'] == {'en': 'The ssh server', 'fr': 'Le serveur ssh'}
        assert [e['key'] for e in r['elements']] == [e['key'] for e in A.lab_elements(raw, lang_priority=['en'], debug=True)[0]]
        assert [(e['grade'], e['max_grade'], e['grade_letter'], e['part'], e['bonus'], e['scope']) for e in r['elements']] == [
            (2.0, 2.0, None, 'Routing', False, 3), (None, None, 'OK', None, False, 3), (1.0, 1.0, None, None, True, 1)]
        assert r['parts'] == [{'title': 'Routing', 'description': {'en': 'Routing between lan and dmz', 'fr': 'Routage'}}]
        assert 'answers' not in r and 'tests' not in r and 'data_json' not in r
        json.dumps(r)                                     # JSON-able as it is

    def test_record_of_a_legacy_archive(self, tmp_path):
        raw = archive_dict(answers={}, errors=['old style text'], grade_list=[], grade_parts=[])
        del raw['total_grade_exo_eval'], raw['total_max_exo_eval'], raw['mark_exo_eval']
        raw['total_grade'], raw['total_max'] = 4, 5
        r = A.archive_record(raw, str(tmp_path / f'20261025100102_{RLN}.zst'))
        assert (r['login'], r['group'], r['exam'], r['grade'], r['max_grade'], r['mark']) == ('', '', False, 4.0, 5.0, None)
        assert r['errors'] == [{'category': 'ERROR', 'text': 'old style text'}] and r['elements'] == []
        raw[params.exam_json_keyword] = {'labs': []}
        assert A.archive_record(raw, str(tmp_path / 'x.zst'))['exam'] is True

    def test_archives_after(self, tmp_path):
        other = '20261025090000@@@sre@dhcp.py@@@bob'
        names = [f'20261025100102_{RLN}.zst', f'20261025100500_{RLN}.zst', f'20261025090100_{other}.zst']
        (tmp_path / 'a').mkdir()
        (tmp_path / 'b').mkdir()
        for name in names:
            (tmp_path / 'a' / name).write_bytes(b'')
        (tmp_path / 'b' / names[0]).write_bytes(b'')          # the same archive in a second directory
        (tmp_path / 'a' / 'junk.zst').write_bytes(b'')
        paths = A.scan_archive_dirs([str(tmp_path / 'a'), str(tmp_path / 'b')])
        found, more = A.archives_after(paths)
        assert [p.rsplit('/', 1)[1] for p in found] == [names[2], names[0], names[1]] and more is False
        assert all(p.startswith(str(tmp_path / 'a')) for p in found)      # the first path of a duplicate name
        found, more = A.archives_after(paths, after=names[2], limit=1)
        assert [p.rsplit('/', 1)[1] for p in found] == [names[0]] and more is True
        found, more = A.archives_after(paths, after=names[0], limit=5)
        assert [p.rsplit('/', 1)[1] for p in found] == [names[1]] and more is False
        assert A.archives_after(paths, after=names[1]) == ([], False)
        # a 14-digit prefix compares as expected against full names
        assert len(A.archives_after(paths, after='20261025095959')[0]) == 2
        assert A.archives_after([], limit=10) == ([], False)


class TestLabElements:
    """lab_elements(): the elements of an archive for the lab summary of the Watch page."""
    GRADE_LIST = [
        {'title': {'en': 'Default route', 'fr': 'Route par défaut'}, 'description': '', 'max_grade': 2, 'grade': 2,
         'grade_letter': None, 'scope': 3, 'grade_part': 'Routing', 'bonus': False},
        {'title': 'Address of m2', 'description': {'en': 'The address', 'fr': "L'adresse"}, 'max_grade': 3,
         'grade': 1.5, 'grade_letter': None, 'scope': 3, 'grade_part': 'Routing', 'bonus': False},
        {'title': 'ssh', 'description': '', 'max_grade': None, 'grade': None, 'grade_letter': 'OK', 'scope': 3,
         'grade_part': None, 'bonus': False},
        {'title': 'IPv6', 'description': '', 'max_grade': 1, 'grade': 0, 'grade_letter': None, 'scope': 3,
         'grade_part': None, 'bonus': True},
        {'title': 'self only', 'description': '', 'max_grade': 1, 'grade': 1, 'grade_letter': None,
         'scope': params.SELF_EVAL_SCOPE, 'grade_part': None, 'bonus': False},
    ]
    PARTS = [{'title': 'Routing', 'description': {'en': 'Routing between lan and dmz', 'fr': 'Routage'}}]

    def test_elements_and_parts(self, tmp_path):
        path = write_archive(tmp_path, f'20261025100102_{RLN}.zst',
                             archive_dict(grade_list=self.GRADE_LIST, grade_parts=self.PARTS))
        raw = A.read_archive(path)          # the msgpack round trip: the translated titles stay dicts
        en, parts = A.lab_elements(raw, lang_priority=['en'])
        fr, parts_fr = A.lab_elements(raw, lang_priority=['fr', 'en'])
        assert [e['label'] for e in en] == ['Default route', 'The address', 'ssh', 'IPv6']
        assert [e['label'] for e in fr] == ['Route par défaut', "L'adresse", 'ssh', 'IPv6']
        # the key of an element does not depend on the language: the columns of the students match
        assert [e['key'] for e in en] == [e['key'] for e in fr] and len({e['key'] for e in en}) == 4
        assert (en[1]['grade'], en[1]['max_grade'], en[1]['grade_letter'], en[1]['part'], en[1]['bonus']) == \
            (1.5, 3.0, None, 'Routing', False)
        assert (en[2]['grade'], en[2]['max_grade'], en[2]['grade_letter'], en[2]['part']) == (None, None, 'OK', None)
        assert en[3]['bonus'] is True and en[3]['grade'] == 0.0
        assert parts == [{'title': 'Routing', 'label': 'Routing between lan and dmz'}]
        assert parts_fr == [{'title': 'Routing', 'label': 'Routage'}]
        # a debug project: the self-only elements too
        assert [e['label'] for e in A.lab_elements(raw, lang_priority=['en'], debug=True)[0]][-1] == 'self only'
        assert A.lab_elements({}, lang_priority=['en']) == ([], [])


class TestScanWithPacks:
    """The archives of a closed project replaced by one file, its pack (``SRE.archive_pack``,
    sbin/sre-archives): a scan gives the paths they had, a reader reads them there."""

    tree = TestScanWithProjectDirectories.tree
    listed = TestScanWithProjectDirectories.listed
    found = staticmethod(TestScan.found)

    @pytest.fixture(autouse=True)
    def nothing_kept(self):
        archive_pack.forget()
        yield
        archive_pack.forget()

    @pytest.fixture
    def opened(self, monkeypatch):
        """The packs a scan opened, by their path."""
        opened, original = [], archive_pack.manifest

        def manifest(path):
            opened.append(str(path))
            return original(path)
        monkeypatch.setattr(archive_pack, 'manifest', manifest)
        return opened

    @pytest.mark.parametrize('suffix', ('',) + SUFFIXES)
    @pytest.mark.parametrize('keep', [False, True])
    def test_every_level_as_before_they_were_packed(self, tmp_path, suffix, keep):
        """Each archive once, under the path it had; also when its file is still beside the pack."""
        base, places = self.tree(tmp_path)
        entry = str(base) + suffix
        before = A.scan_archive_dirs([entry])
        assert len(before) == (len(places) if suffix else 1)
        packs = pack_archives(base, recursive=True, keep=keep)
        assert len(packs) > len(places) and (not keep) == (not list(base.rglob(f'*_{ALICE}.zst')))
        after = A.scan_archive_dirs([entry])
        assert sorted(after) == sorted(before) and len(set(after)) == len(after)
        newest = A.newest_by_running_lab_name(after)
        assert newest == A.newest_by_running_lab_name(before)

    def packed(self, tmp_path):
        """A plain directory: the two archives of ALICE and of BOB packed, one of CAROL a file."""
        base = tmp_path / 'archives'
        base.mkdir()
        names = [f'20261025100102_{ALICE}.zst', f'20261025110000_{ALICE}.zst', f'20261025090100_{BOB}.zst',
                 f'20261025121500_{BOB}.zst']
        for name in names:
            write_archive(base, name, archive_dict())
        pack_archives(base)
        loose = f'20261027235959_{CAROL}.zst'
        write_archive(base, loose, archive_dict())
        return base, names, loose

    def test_the_archives_of_a_pack_are_read_under_their_paths(self, tmp_path):
        base, names, loose = self.packed(tmp_path)
        paths = A.scan_archive_dirs([str(base)])
        assert sorted(map(os.path.basename, paths)) == sorted([*names, loose])
        for path in paths:
            assert A.summarize(A.read_archive(path), path).running_lab_name == RLN
            assert A.read_archive(path, max_size=1 << 20)['tests'] == TESTS

    def test_the_packs_of_the_projects_asked_for(self, tmp_path, opened):
        """In a plain directory too: the pack of another project is not even opened.  An archive
        that is a file of a listed directory is always given."""
        base, names, loose = self.packed(tmp_path)
        entry = str(base)
        for projects, wanted in (({ALICE}, [ALICE]), ({BOB, CAROL}, [BOB]), (set(), []), ({'another'}, []),
                                 (None, [ALICE, BOB])):
            del opened[:]
            paths = A.scan_archive_dirs([entry], projects=projects)
            assert sorted(map(os.path.basename, paths)) == sorted(
                [loose, *(name for name in names if any(name.endswith(f'_{rln}.zst') for rln in wanted))])
            assert sorted(opened) == sorted(str(base / archive_pack.pack_name(rln)) for rln in wanted)

    def test_the_packs_written_since(self, tmp_path, opened):
        """A pack has the time of its newest archive: an older one is not opened by the collector."""
        base, names, loose = self.packed(tmp_path)
        alice, bob = (base / archive_pack.pack_name(rln) for rln in (ALICE, BOB))
        os.utime(alice, (1000, 1000))
        os.utime(bob, (3000, 3000))
        for since, wanted in ((500, [ALICE, BOB]), (1000, [ALICE, BOB]), (1001, [BOB]), (3000, [BOB]), (3001, [])):
            del opened[:]
            paths = A.scan_archive_dirs([str(base)], modified_since=since)
            assert sorted(map(os.path.basename, paths)) == sorted(
                [loose, *(name for name in names if any(name.endswith(f'_{rln}.zst') for rln in wanted))])
            assert len(opened) == len(wanted)

    def test_a_pack_gone_meanwhile(self, tmp_path, monkeypatch):
        """Unpacked, or replaced, between the listing and its reading: the scan goes on."""
        base, names, loose = self.packed(tmp_path)
        lstat = os.lstat

        def gone(path, *args, **kwargs):
            if archive_pack.is_pack(path) and BOB in str(path):
                try:
                    os.unlink(path)
                except FileNotFoundError:
                    pass
            return lstat(path, *args, **kwargs)
        monkeypatch.setattr(A.os, 'lstat', gone)
        paths = A.scan_archive_dirs([str(base)], modified_since=0)
        assert sorted(map(os.path.basename, paths)) == sorted([loose, *(n for n in names if ALICE in n)])

    @pytest.mark.parametrize('error', [errno.ENOENT, errno.EACCES, errno.ESTALE])
    def test_a_pack_that_cannot_be_opened(self, tmp_path, monkeypatch, error):
        """Gone once its time was read, of another account, on a file server that forgot it:
        the scan goes on with the others."""
        base, names, loose = self.packed(tmp_path)
        original = archive_pack.archive_paths

        def refused(pack):
            if BOB in str(pack):
                raise OSError(error, os.strerror(error), str(pack))
            return original(pack)
        monkeypatch.setattr(archive_pack, 'archive_paths', refused)
        for options in ({}, {'modified_since': 0}, {'projects': {ALICE, BOB}}):
            paths = A.scan_archive_dirs([str(base)], **options)
            assert sorted(map(os.path.basename, paths)) == sorted([loose, *(n for n in names if ALICE in n)])

    def test_a_pack_that_cannot_be_read_gives_nothing(self, tmp_path):
        """Nor does a link or a directory named as one; the others are listed."""
        base, names, loose = self.packed(tmp_path)
        (base / archive_pack.pack_name(ALICE)).write_bytes(b'damaged')
        (base / archive_pack.pack_name(CAROL)).mkdir()
        elsewhere = tmp_path / 'elsewhere.tzst'
        (base / archive_pack.pack_name(BOB)).rename(elsewhere)
        (base / archive_pack.pack_name(BOB)).symlink_to(elsewhere)
        assert list(map(os.path.basename, A.scan_archive_dirs([str(base)]))) == [loose]
        (base / archive_pack.pack_name(BOB)).unlink()
        elsewhere.rename(base / archive_pack.pack_name(BOB))
        assert sorted(map(os.path.basename, A.scan_archive_dirs([str(base)]))) == sorted(
            [loose, *(n for n in names if BOB in n)])

    def test_listing_reads_the_beginning_of_a_pack_once(self, tmp_path, monkeypatch):
        base, names, loose = self.packed(tmp_path)
        read, original = [], archive_pack.read_manifest
        monkeypatch.setattr(archive_pack, 'read_manifest', lambda f: (read.append(1), original(f))[1])
        whole = []
        monkeypatch.setattr(archive_pack, 'iter_archives', lambda f, **kwargs: whole.append(1))
        for _again in range(4):
            assert len(A.scan_archive_dirs([str(base)])) == 5
        assert len(read) == 2 and whole == []

    # -- the directory of a project replaced by its pack (sre-archives --replace-directories) --

    PER_PROJECT = ('@@@start', '@@@day@@@start', '@@@daystart@@@start')

    def replaced(self, tmp_path, suffix):
        """Two evaluations of ALICE and of BOB written under an entry with a directory per
        project, then each directory replaced by its pack; one of CAROL written after that.
        ``(base, entry, the archive names, the paths a scan gave before)``."""
        base = tmp_path / 'archives'
        entry = str(base) + suffix
        names = [f'20261025100102_{ALICE}.zst', f'20261025110000_{ALICE}.zst', f'20261025090100_{BOB}.zst',
                 f'20261025121500_{BOB}.zst']
        for name in names:
            where = params.archive_write_dir(entry, params.string_to_datetime(name[:14]), name[15:-4])
            os.makedirs(where, exist_ok=True)
            write_archive(Path(where), name, archive_dict())
        before = A.scan_archive_dirs([entry])
        assert run_packing_tool('--replace-directories', base) == 0
        assert not [p for p in base.rglob('*') if p.is_dir() and A.PROJECT_DIR_RE.fullmatch(p.name)]
        loose = f'20261027235959_{CAROL}.zst'
        where = params.archive_write_dir(entry, params.string_to_datetime(loose[:14]), CAROL)
        os.makedirs(where)
        write_archive(Path(where), loose, archive_dict())
        return base, entry, [*names, loose], before

    @pytest.mark.parametrize('suffix', PER_PROJECT)
    def test_a_directory_replaced_by_its_pack(self, tmp_path, suffix):
        """Each evaluation once, in the directory above the one it was written in; read there
        and under the path it had."""
        base, entry, names, before = self.replaced(tmp_path, suffix)
        paths = A.scan_archive_dirs([entry])
        assert sorted(map(os.path.basename, paths)) == sorted(names) and len(set(paths)) == len(paths) == 5
        packed = [path for path in paths if CAROL not in path]
        assert sorted(packed) == sorted(os.path.join(os.path.dirname(os.path.dirname(path)), os.path.basename(path))
                                        for path in before)
        for path in [*paths, *before]:
            assert A.summarize(A.read_archive(path), path).running_lab_name == RLN
            assert A.read_archive(path, max_size=1 << 20)['tests'] == TESTS
        newest = A.newest_by_running_lab_name(paths)
        assert {rln: os.path.basename(path) for rln, path in newest.items()} == {
            ALICE: names[1], BOB: names[3], CAROL: names[4]}

    @pytest.mark.parametrize('suffix', PER_PROJECT)
    def test_such_a_pack_under_the_filters_of_a_project_directory(self, tmp_path, suffix, opened):
        """What the agent asks for the Watch page (the running projects) and the collector (what
        was written since its cursor): the other packs are not opened."""
        base, entry, names, _before = self.replaced(tmp_path, suffix)
        of = {rln: [name for name in names if name.endswith(f'_{rln}.zst')] for rln in (ALICE, BOB, CAROL)}
        for projects, wanted in (({ALICE}, [ALICE]), ({BOB, CAROL}, [BOB, CAROL]), (set(), []), (None, [ALICE, BOB, CAROL])):
            del opened[:]
            paths = A.scan_archive_dirs([entry], projects=projects)
            assert sorted(map(os.path.basename, paths)) == sorted(name for rln in wanted for name in of[rln])
            assert sorted(map(os.path.basename, opened)) == sorted(
                archive_pack.pack_name(rln) for rln in wanted if rln != CAROL)
        alice, bob = (next(base.rglob(archive_pack.pack_name(rln))) for rln in (ALICE, BOB))
        os.utime(alice, (1000, 1000))
        os.utime(bob, (3000, 3000))
        for since, wanted in ((1000, [ALICE, BOB]), (1001, [BOB]), (3001, [])):
            del opened[:]
            paths = A.scan_archive_dirs([entry], modified_since=since)
            assert sorted(map(os.path.basename, paths)) == sorted([*of[CAROL], *(name for rln in wanted for name in of[rln])])
            assert len(opened) == len(wanted)

    def test_the_same_pack_under_both_names(self, tmp_path):
        """A run killed between the two: the evaluations of that project are listed in both
        places until the next run finishes; every path is read."""
        base, entry, names, _before = self.replaced(tmp_path, '@@@start')
        (base / ALICE).mkdir()
        os.link(base / archive_pack.pack_name(ALICE), base / ALICE / archive_pack.pack_name(ALICE))
        paths = A.scan_archive_dirs([entry])
        assert len(paths) == 7 and sorted(set(map(os.path.basename, paths))) == sorted(names)
        assert all(A.read_archive(path)['tests'] == TESTS for path in paths)
        assert len(A.newest_by_running_lab_name(paths)) == 3
        assert run_packing_tool('--replace-directories', base) == 0
        assert len(A.scan_archive_dirs([entry])) == 5


class TestTheCollectorOverPackedProjects(TestTheCollectorOverEveryLayout):
    """The same walk once ``sbin/sre-archives`` packed the projects: it leaves the
    directory of a project the time it had and gives a pack the time of its newest archive, so
    the walk from a cursor still gives what the whole scan gives."""

    OPTIONS = ()

    @pytest.fixture(autouse=True)
    def nothing_kept(self):
        archive_pack.forget()
        yield
        archive_pack.forget()

    def build(self, base, suffix, *, touch=True) -> list:
        names = super().build(base, suffix, touch=touch)
        times = {d: d.stat().st_mtime for d in [base, *(p for p in base.rglob('*') if p.is_dir())]}
        for path in base.rglob('*.zst'):                        # real archives, written when their name tells
            at = params.string_to_datetime(path.name[:14]).timestamp()
            path.write_bytes(zstd.ZstdCompressor().compress(msgpack.packb(archive_dict(), use_bin_type=True)))
            os.utime(path, (at, at))
        for d, at in times.items():
            os.utime(d, (at, at))
        self.projects = {d: at for d, at in times.items() if A.PROJECT_DIR_RE.fullmatch(d.name)}
        assert run_packing_tool(*self.OPTIONS, base) == 0
        return names

    @pytest.mark.parametrize('suffix', ('',) + SUFFIXES)
    def test_nothing_named_after_the_cursor_is_left_out(self, tmp_path, suffix):
        super().test_nothing_named_after_the_cursor_is_left_out(tmp_path, suffix)
        base = tmp_path / 'archives'
        packs = list(base.rglob('pack_*.tzst'))
        loose = list(base.rglob('*.zst'))
        # a project with one archive in a directory is left a file: both kinds are walked
        assert packs and len(loose) < 13 and sum(len(archive_pack.manifest(p)) for p in packs) + len(loose) == 13
        assert {d: d.stat().st_mtime for d in self.projects} == self.projects

    @pytest.mark.parametrize('suffix', ['@@@day@@@start', '@@@daystart@@@start', '@@@start'])
    def test_a_late_cursor_opens_no_pack(self, tmp_path, monkeypatch, suffix):
        """From a cursor of the 27th in the morning: the projects written in since the 26th at
        09:00 are listed, and the pack of each is as old as its newest archive."""
        base = tmp_path / 'archives'
        self.build(base, suffix)
        opened, original = [], archive_pack.manifest
        monkeypatch.setattr(archive_pack, 'manifest', lambda path: (opened.append(str(path)), original(path))[1])
        paths, more = self.walk(str(base) + suffix, '20261027090000')
        assert paths == [] and more is False
        assert sorted(p.rsplit('@@@', 1)[1] for p in opened) in (['carol.tzst'], ['carol.tzst', 'erin.tzst'], [])
        del opened[:]
        paths, more = self.walk(str(base) + suffix, '20261101000000')
        assert paths == [] and opened == []

    test_what_a_late_cursor_spares = None
    test_the_time_of_the_day_is_what_the_walk_goes_by = None


class TestTheCollectorOverReplacedDirectories(TestTheCollectorOverPackedProjects):
    """The same walk once the directory of each project was replaced by its pack
    (``sre-archives --replace-directories``): a pack found directly in the base or in a day
    counts as the directory of its project, and the directory it is in now got the time of the
    run, so a day named before the cursor is listed all the same."""

    OPTIONS = ('--replace-directories',)

    @pytest.mark.parametrize('suffix', ('',) + SUFFIXES)
    def test_nothing_named_after_the_cursor_is_left_out(self, tmp_path, suffix):
        TestTheCollectorOverEveryLayout.test_nothing_named_after_the_cursor_is_left_out(self, tmp_path, suffix)
        base = tmp_path / 'archives'
        packs = list(base.rglob('pack_*.tzst'))
        loose = list(base.rglob('*.zst'))
        assert packs and sum(len(archive_pack.manifest(p)) for p in packs) + len(loose) == 13
        if params.split_archive_dir(str(base) + suffix).by_project:
            # in its own directory the one archive of a project is packed too: no directory is left
            assert self.projects and not loose and not any(d.exists() for d in self.projects)
        else:
            assert not self.projects
