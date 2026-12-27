"""Tests for the `sre watch` interactive dashboard.

Covers:
- `_aggregate_grade_lists`: per-grade-element aggregation across users
  (numeric vs letter mode, label resolution, distribution formatting/ordering,
  uneven element counts, missing grades).
- `_render`: tagged-union `selectable_rows` output now includes lab title
  entries alongside project entries, in the correct interleaved order.
- `_group_archives_by_instance` / `_scan`: the first time an instance is
  seen only its newest archive is decompressed (the previous one is a
  fallback when the newest is unreadable), afterwards each new archive is
  decompressed once; records persist in `_INDEX`, `_CACHE` is pruned to the
  archives displayed, and two machines sharing a running_lab_name both show.
- One row per running project instance (Record.key = hostname, lab_name,
  instance_start): a lab opened twice by one student keeps two rows with
  their own grades and alerts; `_last_instances` / -L/--only-last-instances
  collapse to the most recently started instance per hostname and lab.
"""
import dataclasses
import os
import re
import types
from datetime import datetime
from pathlib import Path

import pytest

from archive_helpers import LAB, archive_name as _archive_name, rln as _rln, write_archive as _write_archive
from SRE import params
from SRE.command import watch
from SRE.command.watch import (
    Record,
    _aggregate_grade_lists,
    _aggregate_part_subtotals,
    _group_archives_by_instance,
    _render,
    _scan,
)


# ---------------------------------------------------------------------------
# Test fixtures / helpers
# ---------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def clean_watch_globals():
    """Each test starts with empty dismissal sets and no hostname filter."""
    watch._DISMISSED_PROJECTS.clear()
    watch._DISMISSED_HOSTS.clear()
    watch._DISMISSED_ALERTS.clear()
    watch._host_filter_pattern = ''
    watch._host_filter_re = None
    watch._CACHE.clear()
    watch._INDEX.clear()
    watch._starting_time = None
    watch._only_last_instances = False
    yield
    watch._DISMISSED_PROJECTS.clear()
    watch._DISMISSED_HOSTS.clear()
    watch._DISMISSED_ALERTS.clear()
    watch._host_filter_pattern = ''
    watch._host_filter_re = None
    watch._CACHE.clear()
    watch._INDEX.clear()
    watch._starting_time = None
    watch._only_last_instances = False


def _ge(*, title='', description='', grade=None, max_grade=None, grade_letter=None,
        grade_part=None, bonus=False) -> dict:
    """Build a grade-element dict matching the archive serialization."""
    return {
        'title': title,
        'description': description,
        'grade': grade,
        'max_grade': max_grade,
        'grade_letter': grade_letter,
        'grade_part': grade_part,
        'bonus': bonus,
    }


def _gp(title: str, description: str = '') -> dict:
    """Build a grade-part dict matching the archive serialization."""
    return {'title': title, 'description': description}


_START = '20260516100000'   # instance start timestamp of _rec() and _key()


def _rec(hostname='host1', login='alice', lab_name='lab/x', grade=10.0,
         max_grade=10.0, path='/tmp/archive.zst', instance_start=_START) -> Record:
    return Record(
        hostname=hostname, login=login, lab_name=lab_name,
        grade=grade, max_grade=max_grade,
        errors=0, warnings=0,
        eval_time=datetime(2026, 5, 16, 12, 0, 0),
        file_mtime=1747400000.0,
        time_remaining=None, auto_eval_count=None,
        path=path,
        running_lab_name=f"{instance_start}@@@{lab_name}@@@{login}",
        instance_start=instance_start,
    )


# ---------------------------------------------------------------------------
# _aggregate_grade_lists
# ---------------------------------------------------------------------------

class TestAggregateBasic:
    def test_empty_input_returns_empty(self):
        assert _aggregate_grade_lists([]) == []

    def test_empty_users_returns_empty(self):
        assert _aggregate_grade_lists([[], [], []]) == []

    def test_single_numeric_element_single_user(self):
        out = _aggregate_grade_lists([[_ge(title='A', grade=5.0, max_grade=10.0)]])
        assert len(out) == 1
        a = out[0]
        assert a['mode'] == 'numeric'
        assert a['label'] == 'A'
        assert a['tot'] == 10.0
        assert a['max'] == 5.0
        assert a['min'] == 5.0
        assert a['avg'] == 5.0
        assert a['dist'] == '5(1)'


class TestAggregateNumeric:
    def test_multi_user_stats(self):
        out = _aggregate_grade_lists([
            [_ge(title='A', grade=0.0,  max_grade=10.0)],
            [_ge(title='A', grade=10.0, max_grade=10.0)],
            [_ge(title='A', grade=5.0,  max_grade=10.0)],
        ])
        a = out[0]
        assert a['tot'] == 10.0
        assert a['max'] == 10.0
        assert a['min'] == 0.0
        assert a['avg'] == pytest.approx(5.0)

    def test_distribution_counts_and_sorts_ascending(self):
        out = _aggregate_grade_lists([
            [_ge(title='A', grade=2.0, max_grade=10.0)],
            [_ge(title='A', grade=1.5, max_grade=10.0)],
            [_ge(title='A', grade=2.0, max_grade=10.0)],
            [_ge(title='A', grade=1.0, max_grade=10.0)],
        ])
        assert out[0]['dist'] == '1(1) 1.5(1) 2(2)'

    def test_distribution_integers_render_without_trailing_zero(self):
        """`f"{1.0:g}"` -> '1', `f"{1.5:g}"` -> '1.5'."""
        out = _aggregate_grade_lists([
            [_ge(title='A', grade=1.0, max_grade=5.0)],
            [_ge(title='A', grade=1.5, max_grade=5.0)],
        ])
        assert out[0]['dist'] == '1(1) 1.5(1)'

    def test_skips_users_missing_this_index(self):
        """User2's list is shorter — element[1] aggregates only user1."""
        out = _aggregate_grade_lists([
            [_ge(title='A', grade=5.0, max_grade=10.0),
             _ge(title='B', grade=3.0, max_grade=5.0)],
            [_ge(title='A', grade=7.0, max_grade=10.0)],
        ])
        assert out[0]['avg'] == pytest.approx(6.0)
        # Element 1 only seen by user1
        assert out[1]['avg'] == 3.0
        assert out[1]['dist'] == '3(1)'

    def test_none_grade_excluded_from_stats_and_dist(self):
        out = _aggregate_grade_lists([
            [_ge(title='A', grade=5.0,  max_grade=10.0)],
            [_ge(title='A', grade=None, max_grade=10.0)],
            [_ge(title='A', grade=7.0,  max_grade=10.0)],
        ])
        assert out[0]['tot'] == 10.0
        assert out[0]['avg'] == pytest.approx(6.0)
        assert out[0]['max'] == 7.0
        assert out[0]['min'] == 5.0
        assert out[0]['dist'] == '5(1) 7(1)'

    def test_all_none_grades(self):
        out = _aggregate_grade_lists([
            [_ge(title='A', grade=None, max_grade=10.0)],
            [_ge(title='A', grade=None, max_grade=10.0)],
        ])
        a = out[0]
        assert a['tot'] == 10.0
        assert a['max'] is None
        assert a['min'] is None
        assert a['avg'] is None
        assert a['dist'] == ''

    def test_missing_max_grade(self):
        out = _aggregate_grade_lists([
            [_ge(title='A', grade=3.0, max_grade=None)],
            [_ge(title='A', grade=4.0, max_grade=None)],
        ])
        assert out[0]['tot'] is None
        assert out[0]['avg'] == pytest.approx(3.5)


class TestAggregateLetter:
    def test_bonus_flag_from_any_user(self):
        out = _aggregate_grade_lists([
            [_ge(title='A', grade=1.0, max_grade=2.0)],
            [_ge(title='A', grade=2.0, max_grade=2.0, bonus=True)],
        ])
        assert out[0]['bonus'] is True
        assert out[0]['tot'] == 2.0      # the maximum itself stays numeric
        assert _aggregate_grade_lists([[_ge(title='A', grade=1.0, max_grade=2.0)]])[0]['bonus'] is False

    def test_legacy_element_without_bonus_key(self):
        e = _ge(title='A', grade=1.0, max_grade=2.0)
        del e['bonus']
        assert _aggregate_grade_lists([[e]])[0]['bonus'] is False

    def test_basic_letter_aggregation(self):
        out = _aggregate_grade_lists([
            [_ge(title='B', grade_letter='OK')],
            [_ge(title='B', grade_letter='OK')],
            [_ge(title='B', grade_letter='FAIL')],
        ])
        a = out[0]
        assert a['mode'] == 'letter'
        assert a['tot'] is None
        assert a['max'] is None
        assert a['min'] is None
        assert a['avg'] is None
        assert a['dist'] == 'OK(2) FAIL(1)'

    def test_letter_distribution_in_canonical_order(self):
        """Order is OK, MEH, FAIL regardless of insertion order."""
        out = _aggregate_grade_lists([
            [_ge(title='B', grade_letter='FAIL')],
            [_ge(title='B', grade_letter='MEH')],
            [_ge(title='B', grade_letter='OK')],
            [_ge(title='B', grade_letter='MEH')],
            [_ge(title='B', grade_letter='OK')],
        ])
        assert out[0]['dist'] == 'OK(2) MEH(2) FAIL(1)'

    def test_unknown_letter_appended_after_known(self):
        out = _aggregate_grade_lists([
            [_ge(title='B', grade_letter='OK')],
            [_ge(title='B', grade_letter='WAT')],
        ])
        assert out[0]['dist'].startswith('OK(1)')
        assert 'WAT(1)' in out[0]['dist']


class TestAggregateLabel:
    def test_description_takes_priority_over_title(self):
        out = _aggregate_grade_lists([
            [_ge(title='short', description='the long description', grade=1.0, max_grade=2.0)],
        ])
        assert out[0]['label'] == 'the long description'

    def test_falls_back_to_title_when_description_empty(self):
        out = _aggregate_grade_lists([
            [_ge(title='only-title', description='', grade=1.0, max_grade=2.0)],
        ])
        assert out[0]['label'] == 'only-title'

    def test_resolves_translated_text_dict(self):
        out = _aggregate_grade_lists([
            [_ge(title='', description={'en': 'English label', 'fr': 'Étiquette'},
                 grade=1.0, max_grade=2.0)],
        ])
        assert out[0]['label'] == 'English label'

    def test_first_user_with_non_empty_label_wins(self):
        """Aggregation searches users in order until it finds a non-empty label."""
        out = _aggregate_grade_lists([
            [_ge(title='', description='', grade=1.0, max_grade=2.0)],
            [_ge(title='from-user-2', description='', grade=2.0, max_grade=2.0)],
        ])
        assert out[0]['label'] == 'from-user-2'


class TestAggregateMixedElements:
    def test_numeric_then_letter(self):
        out = _aggregate_grade_lists([
            [_ge(title='A', grade=3.0, max_grade=5.0),
             _ge(title='B', grade_letter='OK')],
            [_ge(title='A', grade=5.0, max_grade=5.0),
             _ge(title='B', grade_letter='FAIL')],
        ])
        assert out[0]['mode'] == 'numeric'
        assert out[0]['avg'] == pytest.approx(4.0)
        assert out[1]['mode'] == 'letter'
        assert out[1]['dist'] == 'OK(1) FAIL(1)'


# ---------------------------------------------------------------------------
# _aggregate_part_subtotals
# ---------------------------------------------------------------------------

class TestAggregatePartSubtotals:
    def test_no_grade_parts_returns_all_none_titles_no_subtotals(self):
        gls = [[_ge(title='A', grade=2.0, max_grade=5.0),
                _ge(title='B', grade=3.0, max_grade=5.0)]]
        titles, subs = _aggregate_part_subtotals(gls, [])
        assert titles == [None, None]
        assert subs == {}

    def test_basic_grouping_subtotal_across_users(self):
        gls = [
            [_ge(title='A', grade=2.0, max_grade=5.0, grade_part='Part1'),
             _ge(title='B', grade=4.0, max_grade=5.0, grade_part='Part1'),
             _ge(title='C', grade=1.0, max_grade=10.0, grade_part='Part2')],
            [_ge(title='A', grade=5.0, max_grade=5.0, grade_part='Part1'),
             _ge(title='B', grade=5.0, max_grade=5.0, grade_part='Part1'),
             _ge(title='C', grade=10.0, max_grade=10.0, grade_part='Part2')],
        ]
        parts = [_gp('Part1', 'First half'), _gp('Part2', 'Second half')]
        titles, subs = _aggregate_part_subtotals(gls, parts)
        assert titles == ['Part1', 'Part1', 'Part2']

        # Part1: per-user totals are 6 and 10 → tot=10, max=10, min=6, avg=8
        p1 = subs['Part1']
        assert p1['tot'] == 10.0
        assert p1['max'] == 10.0
        assert p1['min'] == 6.0
        assert p1['avg'] == pytest.approx(8.0)
        assert p1['label'] == 'Subtotal for First half'
        assert p1['dist'] == '6(1) 10(1)'

        # Part2: per-user totals are 1 and 10
        p2 = subs['Part2']
        assert p2['tot'] == 10.0
        assert p2['max'] == 10.0
        assert p2['min'] == 1.0
        assert p2['avg'] == pytest.approx(5.5)

    def test_bonus_max_left_out_of_the_part_total(self):
        gls = [
            [_ge(title='A', grade=2.0, max_grade=5.0, grade_part='Part1'),
             _ge(title='X', grade=1.0, max_grade=2.0, grade_part='Part1', bonus=True)],
            [_ge(title='A', grade=5.0, max_grade=5.0, grade_part='Part1'),
             _ge(title='X', grade=2.0, max_grade=2.0, grade_part='Part1', bonus=True)],
        ]
        _titles, subs = _aggregate_part_subtotals(gls, [_gp('Part1')])
        p1 = subs['Part1']
        assert p1['tot'] == 5.0          # the bonus maximum is not counted
        assert p1['max'] == 7.0          # the bonus grades are
        assert p1['min'] == 3.0

    def test_element_with_unknown_part_is_ungrouped(self):
        """An element whose ``grade_part`` is not in ``grade_parts`` falls
        through as ungrouped (title=None) and does not get a subtotal."""
        gls = [[_ge(title='A', grade=2.0, max_grade=5.0, grade_part='Other'),
                _ge(title='B', grade=3.0, max_grade=5.0, grade_part='Part1')]]
        parts = [_gp('Part1')]
        titles, subs = _aggregate_part_subtotals(gls, parts)
        assert titles == [None, 'Part1']
        assert set(subs.keys()) == {'Part1'}

    def test_part_with_only_none_grades_is_skipped(self):
        """A part with elements but no non-None grades produces no subtotal."""
        gls = [[_ge(title='A', grade=None, max_grade=5.0, grade_part='P')]]
        parts = [_gp('P')]
        titles, subs = _aggregate_part_subtotals(gls, parts)
        assert titles == ['P']
        assert 'P' not in subs

    def test_label_falls_back_to_title_when_description_empty(self):
        gls = [[_ge(title='A', grade=1.0, max_grade=2.0, grade_part='Only')]]
        parts = [_gp('Only', description='')]
        _titles, subs = _aggregate_part_subtotals(gls, parts)
        assert subs['Only']['label'] == 'Subtotal for Only'

    def test_grade_part_taken_from_first_user_that_has_one(self):
        """If user1's element lacks grade_part but user2's has one, the helper
        picks it up from user2 (so ordering of users doesn't drop grouping)."""
        gls = [
            [_ge(title='A', grade=2.0, max_grade=5.0, grade_part=None)],
            [_ge(title='A', grade=4.0, max_grade=5.0, grade_part='P')],
        ]
        parts = [_gp('P')]
        titles, subs = _aggregate_part_subtotals(gls, parts)
        assert titles == ['P']
        # Per-user totals: user1=2, user2=4 → both users contribute
        assert subs['P']['avg'] == pytest.approx(3.0)


# ---------------------------------------------------------------------------
# _render: selectable_rows tagged-union output
# ---------------------------------------------------------------------------

class TestRenderSelectableRows:
    def test_no_archives_empty_rows(self):
        rows, _alerts, _buf, _cursor = _render(
            best={}, dirs=['/tmp'], timeout=60, read_errors=[],
            focus='projects', proj_cursor=0, alert_cursor=0, show_help=False,
        )
        assert rows == []

    def test_one_lab_one_user_emits_lab_then_project(self):
        rec = _rec(hostname='h1', lab_name='lab/x', path='/p1.zst')
        rows, *_ = _render(
            best={rec.key: rec},
            dirs=['/tmp'], timeout=60, read_errors=[],
            focus='projects', proj_cursor=0, alert_cursor=0, show_help=False,
        )
        assert len(rows) == 2
        assert rows[0] == ('lab', 'lab/x', [rec])
        assert rows[1] == ('project', rec)

    def test_one_lab_multiple_users_one_lab_entry_followed_by_projects(self):
        r1 = _rec(hostname='h1', lab_name='lab/x', path='/p1.zst')
        r2 = _rec(hostname='h2', lab_name='lab/x', path='/p2.zst')
        rows, *_ = _render(
            best={r1.key: r1, r2.key: r2},
            dirs=['/tmp'], timeout=60, read_errors=[],
            focus='projects', proj_cursor=0, alert_cursor=0, show_help=False,
        )
        assert [r[0] for r in rows] == ['lab', 'project', 'project']
        assert rows[0][0] == 'lab'
        # Projects are sorted by hostname inside the lab group
        assert rows[1][1].hostname == 'h1'
        assert rows[2][1].hostname == 'h2'

    def test_two_labs_emit_interleaved_lab_and_project_entries(self):
        ra = _rec(hostname='h1', lab_name='lab/a', path='/a.zst')
        rb = _rec(hostname='h1', lab_name='lab/b', path='/b.zst')
        rows, *_ = _render(
            best={ra.key: ra, rb.key: rb},
            dirs=['/tmp'], timeout=60, read_errors=[],
            focus='projects', proj_cursor=0, alert_cursor=0, show_help=False,
        )
        # Labs are sorted alphabetically: a then b
        assert [r[0] for r in rows] == ['lab', 'project', 'lab', 'project']
        assert rows[0][1] == 'lab/a'
        assert rows[2][1] == 'lab/b'

    def test_lab_entry_carries_its_full_record_list(self):
        r1 = _rec(hostname='h1', lab_name='lab/x', path='/p1.zst')
        r2 = _rec(hostname='h2', lab_name='lab/x', path='/p2.zst')
        rows, *_ = _render(
            best={r1.key: r1, r2.key: r2},
            dirs=['/tmp'], timeout=60, read_errors=[],
            focus='projects', proj_cursor=0, alert_cursor=0, show_help=False,
        )
        _, lab_name, recs = rows[0]
        assert lab_name == 'lab/x'
        assert sorted(recs, key=lambda r: r.hostname) == [r1, r2]

    def test_cursor_on_lab_entry_renders_marker_arrow(self):
        rec = _rec(hostname='h1', lab_name='lab/x', path='/p1.zst')
        _rows, _alerts, buf, _cursor = _render(
            best={rec.key: rec},
            dirs=['/tmp'], timeout=60, read_errors=[],
            focus='projects', proj_cursor=0, alert_cursor=0, show_help=False,
        )
        # The "Lab: ..." line should appear with the selected-cursor marker
        # ("►") because proj_cursor=0 points at the lab entry.
        lab_lines = [l for l in buf if 'Lab: lab/x' in l]
        assert len(lab_lines) == 1
        assert '►' in lab_lines[0]


# ---------------------------------------------------------------------------
# Archive scanning: _group_archives_by_instance / _scan
# ---------------------------------------------------------------------------

_LAB = LAB                       # 'lab@x.py' in running_lab_name ...
_LAB_SHOWN = LAB.replace('@', '/')   # ... shown as the lab path, 'lab/x.py'
_BASE_MTIME = 1_747_400_000.0


def _key(host: str, start_ts: str = _START, lab: str = _LAB_SHOWN) -> tuple:
    """Record.key of the instance started at *start_ts* on *host*."""
    return (host, lab, start_ts)


def _populate(root: Path, n_instances=3, n_files=5) -> dict[str, list[str]]:
    """Create n_instances instances (one host each, in its own sub-directory)
    with n_files archives each, one per minute, mtimes increasing with time.
    Returns {running_lab_name: [paths oldest .. newest]}."""
    files: dict[str, list[str]] = {}
    for i in range(n_instances):
        rln = _rln(start_ts=f'2026051610000{i}')
        paths = []
        for j in range(n_files):
            eval_date = f'2026051610{j:02d}00'
            paths.append(_write_archive(
                root / f'host{i}' / _archive_name(rln, eval_date),
                hostname=f'host{i}', login='alice', running_lab_name=rln,
                eval_date=eval_date, grade=float(j),
                mtime=_BASE_MTIME + j * 60 + i))
        files[rln] = paths
    return files


class TestGroupArchivesByInstance:
    def test_empty(self):
        assert _group_archives_by_instance([]) == {}

    def test_two_instances_two_groups(self):
        rln_a, rln_b = _rln(start_ts='20260516100000'), _rln(start_ts='20260516100005')
        a = f'/d/{_archive_name(rln_a, "20260516100100")}'
        b = f'/d/{_archive_name(rln_b, "20260516100100")}'
        assert _group_archives_by_instance([a, b]) == {rln_a: [a], rln_b: [b]}

    def test_one_instance_sorted_newest_first_by_prefix_not_by_path(self):
        rln = _rln()
        # Newer archives deliberately live in directories that sort *before*
        # the older ones, so path order and date order disagree.
        older = f'/z/{_archive_name(rln, "20260516100100")}'
        middle = f'/m/{_archive_name(rln, "20260516100300")}'
        newer = f'/a/{_archive_name(rln, "20260516100500")}'
        groups = _group_archives_by_instance([middle, older, newer])
        assert groups == {rln: [newer, middle, older]}

    def test_lab_name_with_special_characters(self):
        rln = _rln(lab='em@em_EXAM_@CC-2026-03-24.py')
        old = f'/d/{_archive_name(rln, "20260516100100")}'
        new = f'/d/{_archive_name(rln, "20260516100200")}'
        assert _group_archives_by_instance([old, new]) == {rln: [new, old]}

    def test_non_matching_name_is_its_own_singleton_group(self):
        groups = _group_archives_by_instance(['/d/foo.zst', '/d/bar.zst'])
        assert groups == {'/d/foo.zst': ['/d/foo.zst'], '/d/bar.zst': ['/d/bar.zst']}

    def test_same_filename_in_two_dirs_one_group_deterministic(self):
        rln = _rln()
        name = _archive_name(rln, '20260516100100')
        g1 = _group_archives_by_instance([f'/a/{name}', f'/b/{name}'])
        g2 = _group_archives_by_instance([f'/b/{name}', f'/a/{name}'])
        assert g1 == g2
        assert list(g1) == [rln]
        assert sorted(g1[rln]) == [f'/a/{name}', f'/b/{name}']


class TestScan:
    @pytest.fixture
    def reads(self, monkeypatch):
        """Record every path handed to `_read_archive` (i.e. every decompression)."""
        calls: list[str] = []
        real = watch._read_archive

        def recording(path):
            calls.append(path)
            return real(path)

        monkeypatch.setattr(watch, '_read_archive', recording)
        return calls

    def test_only_newest_per_instance_is_decompressed(self, tmp_path, reads):
        files = _populate(tmp_path, n_instances=3, n_files=5)
        newest = {paths[-1] for paths in files.values()}

        best, errors = _scan([str(tmp_path)])

        assert errors == []
        assert set(reads) == newest and len(reads) == 3
        assert set(best) == {_key(f'host{i}', f'2026051610000{i}') for i in range(3)}
        for i, (rln, paths) in enumerate(files.items()):
            rec = best[_key(f'host{i}', f'2026051610000{i}')]
            assert rec.path == paths[-1]
            assert rec.login == 'alice'
            assert rec.grade == 4.0
            assert rec.eval_time == datetime(2026, 5, 16, 10, 4, 0)

    def test_second_scan_hits_cache(self, tmp_path, reads):
        _populate(tmp_path, n_instances=2, n_files=3)
        best1, _ = _scan([str(tmp_path)])
        reads.clear()
        best2, _ = _scan([str(tmp_path)])
        assert reads == []
        assert {k: r.path for k, r in best2.items()} == {k: r.path for k, r in best1.items()}

    def test_new_archive_replaces_previous_and_evicts_it(self, tmp_path, reads):
        files = _populate(tmp_path, n_instances=1, n_files=2)
        rln, paths = next(iter(files.items()))
        _scan([str(tmp_path)])
        reads.clear()

        newer = _write_archive(tmp_path / 'host0' / _archive_name(rln, '20260516100900'),
                               hostname='host0', login='alice', running_lab_name=rln,
                               eval_date='20260516100900', grade=9.0,
                               mtime=_BASE_MTIME + 9 * 60)
        best, errors = _scan([str(tmp_path)])

        assert errors == []
        assert reads == [newer]
        assert best[_key('host0')].path == newer
        assert best[_key('host0')].grade == 9.0
        assert set(watch._CACHE) == {newer}
        assert paths[-1] not in watch._CACHE

    def test_restart_on_same_host_shows_both_instances(self, tmp_path):
        """A lab stopped and started again is two instances: two rows."""
        rln_old, rln_new = _rln(start_ts='20260516100000'), _rln(start_ts='20260516103000')
        p_old = _write_archive(tmp_path / _archive_name(rln_old, '20260516102900'),
                               hostname='h1', login='alice', running_lab_name=rln_old,
                               grade=3.0, mtime=_BASE_MTIME)
        p_new = _write_archive(tmp_path / _archive_name(rln_new, '20260516103100'),
                               hostname='h1', login='alice', running_lab_name=rln_new,
                               grade=7.0, mtime=_BASE_MTIME + 120)

        best, errors = _scan([str(tmp_path)])

        assert errors == []
        assert set(best) == {_key('h1', '20260516100000'), _key('h1', '20260516103000')}
        assert best[_key('h1', '20260516100000')].path == p_old
        assert best[_key('h1', '20260516100000')].grade == 3.0
        assert best[_key('h1', '20260516103000')].path == p_new
        assert best[_key('h1', '20260516103000')].grade == 7.0
        assert set(watch._CACHE) == {p_old, p_new}

    def test_two_concurrent_instances_keep_their_own_grade(self, tmp_path):
        """Archives of two instances of one lab on one host arrive
        alternately; each row shows the grade of its own newest archive."""
        rln_a, rln_b = _rln(start_ts='20260516100000'), _rln(start_ts='20260516100500')
        expected = {}
        for j, (rln, grade) in enumerate([(rln_a, 3.0), (rln_b, 7.0), (rln_a, 4.0), (rln_b, 8.0)]):
            _write_archive(tmp_path / _archive_name(rln, f'2026051610{10 + j:02d}00'),
                           hostname='h1', login='alice', running_lab_name=rln,
                           grade=grade, mtime=_BASE_MTIME + j * 60)
            expected[('h1', _LAB_SHOWN, rln.split('@@@')[0])] = grade
            best, errors = _scan([str(tmp_path)])
            assert errors == []
            assert {k: r.grade for k, r in best.items()} == expected

    def test_malformed_running_lab_name_gets_one_row(self, tmp_path):
        _write_archive(tmp_path / 'weird.zst', hostname='h1', login='alice',
                       running_lab_name='weird', grade=1.0)
        best, errors = _scan([str(tmp_path)])
        assert errors == []
        assert set(best) == {('h1', 'weird', '')}
        rec = best[('h1', 'weird', '')]
        assert rec.running_lab_name == 'weird'
        assert rec.instance_start == ''

    def test_corrupt_newest_falls_back_to_previous(self, tmp_path, reads):
        rln = _rln()
        good = _write_archive(tmp_path / _archive_name(rln, '20260516100100'),
                              hostname='h1', login='alice', running_lab_name=rln, grade=5.0)
        bad = tmp_path / _archive_name(rln, '20260516100200')
        bad.write_bytes(b'not a zstd archive')

        best, errors = _scan([str(tmp_path)])

        assert errors == [f"cannot read: {bad}"]
        assert reads == [str(bad), good]
        assert best[_key('h1')].path == good
        assert set(watch._CACHE) == {good}

    def test_fallback_is_bounded(self, tmp_path, reads):
        """With the two newest archives unreadable, older ones are not tried."""
        rln = _rln()
        _write_archive(tmp_path / _archive_name(rln, '20260516100100'),
                       hostname='h1', login='alice', running_lab_name=rln)
        bad1 = tmp_path / _archive_name(rln, '20260516100200')
        bad2 = tmp_path / _archive_name(rln, '20260516100300')
        bad1.write_bytes(b'garbage')
        bad2.write_bytes(b'garbage')

        best, errors = _scan([str(tmp_path)])

        assert best == {}
        assert errors == [f"cannot read: {bad2}", f"cannot read: {bad1}"]
        assert reads == [str(bad2), str(bad1)]
        assert watch._CACHE == {}

    def test_cache_pruned_to_parsed_paths(self, tmp_path):
        _populate(tmp_path, n_instances=2, n_files=3)
        watch._CACHE['/stale/path.zst'] = (0.0, {})

        best, _ = _scan([str(tmp_path)])

        assert set(watch._CACHE) == {r.path for r in best.values()}
        assert len(watch._CACHE) == 2

    def test_same_instance_in_two_dirs_parsed_once(self, tmp_path, reads):
        rln = _rln()
        name = _archive_name(rln, '20260516100100')
        for d in ('a', 'b'):
            _write_archive(tmp_path / d / name, hostname='h1', login='alice',
                           running_lab_name=rln, mtime=_BASE_MTIME)

        best, errors = _scan([str(tmp_path / 'a'), str(tmp_path / 'b')])

        assert errors == []
        assert len(reads) == 1
        assert list(best) == [_key('h1')]

    def test_non_matching_filename_still_parsed(self, tmp_path):
        rln = _rln()
        odd = _write_archive(tmp_path / 'renamed.zst', hostname='h1', login='alice',
                             running_lab_name=rln, grade=2.0)
        best, errors = _scan([str(tmp_path)])
        assert errors == []
        assert best[_key('h1')].path == odd
        # Identity comes from the archive content, not from the filename.
        assert best[_key('h1')].running_lab_name == rln
        assert best[_key('h1')].instance_start == _START
        assert best[_key('h1')].lab_name == 'lab/x.py'   # '@' decoded back to '/'

    def test_missing_directory_reported(self, tmp_path):
        missing = tmp_path / 'nope'
        best, errors = _scan([str(missing)])
        assert best == {}
        assert errors == [f"directory not found: {missing}"]


    def test_two_hosts_sharing_an_instance_both_show_after_next_save(self, tmp_path, reads):
        """Same lab started the same second under the same account on two
        machines: the archives of both land in one instance group."""
        rln = _rln()
        # Interleaved history: hostA at :05, hostB at :20, every minute.
        for j, (host, sec) in enumerate([('hostA', '05'), ('hostB', '20')] * 2):
            minute = j // 2
            _write_archive(tmp_path / _archive_name(rln, f'2026051610{minute:02d}{sec}'),
                           hostname=host, login='x', running_lab_name=rln,
                           mtime=_BASE_MTIME + minute * 60 + int(sec))
        newest_b = str(tmp_path / _archive_name(rln, '20260516100120'))

        best, errors = _scan([str(tmp_path)])
        # First sight: only the newest archive of the group is decompressed.
        assert errors == [] and reads == [newest_b]
        assert set(best) == {_key('hostB')}

        # hostA saves again: only that new file is decompressed, hostA appears.
        reads.clear()
        new_a = _write_archive(tmp_path / _archive_name(rln, '20260516100205'),
                               hostname='hostA', login='x', running_lab_name=rln,
                               mtime=_BASE_MTIME + 125)
        best, errors = _scan([str(tmp_path)])
        assert errors == [] and reads == [new_a]
        assert set(best) == {_key('hostA'), _key('hostB')}
        assert best[_key('hostA')].path == new_a
        assert best[_key('hostB')].path == newest_b
        assert set(watch._CACHE) == {new_a, newest_b}

        # A quiet refresh decompresses nothing and keeps both rows.
        reads.clear()
        best, _ = _scan([str(tmp_path)])
        assert reads == [] and set(best) == {_key('hostA'), _key('hostB')}

    def test_skipped_older_archives_are_never_decompressed_later(self, tmp_path, reads):
        files = _populate(tmp_path, n_instances=1, n_files=4)
        rln, paths = next(iter(files.items()))
        _scan([str(tmp_path)])
        reads.clear()
        # A new archive arrives; the three skipped older ones stay skipped.
        newer = _write_archive(tmp_path / 'host0' / _archive_name(rln, '20260516101000'),
                               hostname='host0', login='alice', running_lab_name=rln,
                               mtime=_BASE_MTIME + 600)
        _scan([str(tmp_path)])
        _scan([str(tmp_path)])
        assert reads == [newer]
        assert all(watch._INDEX[p] is None for p in paths[:-1])

    def test_vanished_archives_drop_their_row(self, tmp_path):
        files = _populate(tmp_path, n_instances=2, n_files=2)
        best, _ = _scan([str(tmp_path)])
        assert set(best) == {_key('host0'), _key('host1', '20260516100001')}
        for path in next(iter(files.values())):
            os.unlink(path)

        best, errors = _scan([str(tmp_path)])

        assert errors == []
        assert set(best) == {_key('host1', '20260516100001')}
        assert set(watch._INDEX) == set(files[_rln(start_ts='20260516100001')])
        assert set(watch._CACHE) == {best[_key('host1', '20260516100001')].path}

    def test_unreadable_new_archive_is_retried(self, tmp_path, reads):
        files = _populate(tmp_path, n_instances=1, n_files=1)
        rln, (first,) = next(iter(files.items()))
        _scan([str(tmp_path)])
        reads.clear()
        bad = tmp_path / 'host0' / _archive_name(rln, '20260516100500')
        bad.write_bytes(b'still being written')

        best, errors = _scan([str(tmp_path)])
        assert errors == [f"cannot read: {bad}"]
        assert best[_key('host0')].path == first
        assert str(bad) not in watch._INDEX

        # Once complete, it is picked up.
        _write_archive(bad, hostname='host0', login='alice', running_lab_name=rln,
                       grade=5.0, mtime=_BASE_MTIME + 300)
        best, errors = _scan([str(tmp_path)])
        assert errors == []
        assert best[_key('host0')].path == str(bad)
        assert reads == [str(bad), str(bad)]


# ---------------------------------------------------------------------------
# Hostname filter: _compile_host_filter and the -H/--hostname-filter option
# ---------------------------------------------------------------------------

class TestCompileHostFilter:
    def test_empty_means_show_all(self):
        assert watch._compile_host_filter('') == ('', None)

    def test_valid_pattern(self):
        pattern, regex = watch._compile_host_filter('^pc-1[0-9]$')
        assert pattern == '^pc-1[0-9]$'
        assert regex.search('pc-12') and not regex.search('pc-2')

    def test_invalid_pattern_raises(self):
        with pytest.raises(re.error):
            watch._compile_host_filter('pc-(')


def _row_hostnames(out: str) -> list[str]:
    """Hostnames of the project rows printed by the dashboard."""
    return [m.group(1) for m in
            (re.match(r'^(?: ► |   )(host\d+)\s', line) for line in out.splitlines())
            if m]


class TestActionWatchHostnameFilter:
    @pytest.fixture
    def run_watch(self, tmp_path, monkeypatch, capsys):
        """Run action_watch non-interactively for a single refresh (the sleep
        between refreshes raises KeyboardInterrupt) and return its stdout."""
        from SRE import params
        _populate(tmp_path, n_instances=2, n_files=1)

        def interrupt(_seconds):
            raise KeyboardInterrupt
        monkeypatch.setattr(watch.time, 'sleep', interrupt)
        monkeypatch.setattr(watch.sys, 'stdin', types.SimpleNamespace(isatty=lambda: False))

        def run(hostname_filter: str) -> str:
            args = params.SRE.args
            args.dirs = [str(tmp_path)]
            args.timeout = 90
            args.interval = 1
            args.hostname_filter = hostname_filter
            args.starting_time = ''
            args.only_last_instances = False
            watch.action_watch()
            return capsys.readouterr().out
        return run

    def test_option_sets_filter_and_hides_other_hosts(self, run_watch):
        out = run_watch('^host1$')
        assert watch._host_filter_pattern == '^host1$'
        assert watch._host_filter_re.pattern == '^host1$'
        assert 'filter:/^host1$/' in out
        assert _row_hostnames(out) == ['host1']
        assert '1 project(s) hidden' in out

    def test_no_option_shows_all(self, run_watch):
        out = run_watch('')
        assert watch._host_filter_re is None
        assert 'filter:' not in out
        assert _row_hostnames(out) == ['host0', 'host1']

    def test_invalid_regexp_exits_with_message(self, run_watch, capsys):
        with pytest.raises(SystemExit) as exc:
            run_watch('host(')
        assert exc.value.code == 1
        assert "invalid hostname filter 'host('" in capsys.readouterr().err
        assert watch._host_filter_re is None


# ---------------------------------------------------------------------------
# Starting time: label, filtering, -S option, prompts
# ---------------------------------------------------------------------------

_NOW = datetime(2026, 9, 10, 16, 30, 0)


class TestStartingTimeLabel:
    def test_same_day_shows_time_only(self):
        assert watch._starting_time_label(datetime(2026, 9, 10, 15, 1), _NOW) == '15:01'

    def test_seconds_kept_when_non_zero(self):
        assert watch._starting_time_label(datetime(2026, 9, 10, 15, 1, 30), _NOW) == '15:01:30'

    def test_other_day_shows_date(self):
        assert watch._starting_time_label(datetime(2026, 9, 9, 15, 1), _NOW) == '2026-09-09 15:01'


class TestFilterBestStartingTime:
    @staticmethod
    def _best() -> dict:
        old = _rec(hostname='h-old', lab_name='lab/x', path='/old.zst')
        new = _rec(hostname='h-new', lab_name='lab/x', path='/new.zst')
        old.file_mtime = datetime(2026, 9, 10, 14, 0).timestamp()
        new.file_mtime = datetime(2026, 9, 10, 15, 30).timestamp()
        return {old.key: old, new.key: new}

    def test_no_limit_keeps_all(self):
        assert set(watch._filter_best(self._best())) == {('h-old', 'lab/x', _START), ('h-new', 'lab/x', _START)}

    def test_limit_hides_projects_updated_before_it(self):
        watch._starting_time = datetime(2026, 9, 10, 15, 1)
        assert set(watch._filter_best(self._best())) == {('h-new', 'lab/x', _START)}

    def test_limit_is_inclusive(self):
        watch._starting_time = datetime(2026, 9, 10, 15, 30)
        assert set(watch._filter_best(self._best())) == {('h-new', 'lab/x', _START)}

    def test_render_shows_since_hidden_count_and_no_alert_for_hidden(self):
        watch._starting_time = datetime(2026, 9, 10, 15, 1)
        rows, alerts, buf, _ = _render(
            best=self._best(), dirs=['/tmp'], timeout=1, read_errors=[],
            focus='projects', proj_cursor=0, alert_cursor=0, show_help=False)
        assert 'since:' in buf[0]
        assert [r[1].hostname for r in rows if r[0] == 'project'] == ['h-new']
        assert '1 project(s) hidden' in '\n'.join(buf)
        assert all('h-old' not in msg for _, msg in alerts)


class TestActionWatchStartingTime:
    @pytest.fixture
    def run_watch(self, tmp_path, monkeypatch, capsys):
        """Two projects whose archives arrived today at 14:00 (host0) and
        15:30 (host1); run action_watch for a single refresh."""
        from SRE import params
        today = datetime.now().date()
        for i, (hour, minute) in enumerate([(14, 0), (15, 30)]):
            rln = _rln(start_ts=f'2026051610000{i}')
            _write_archive(tmp_path / f'host{i}' / _archive_name(rln, '20260516100000'),
                           hostname=f'host{i}', login='alice', running_lab_name=rln,
                           mtime=datetime(today.year, today.month, today.day, hour, minute).timestamp())

        def interrupt(_seconds):
            raise KeyboardInterrupt
        monkeypatch.setattr(watch.time, 'sleep', interrupt)
        monkeypatch.setattr(watch.sys, 'stdin', types.SimpleNamespace(isatty=lambda: False))

        def run(starting_time: str) -> str:
            args = params.SRE.args
            args.dirs = [str(tmp_path)]
            args.timeout = 90
            args.interval = 1
            args.hostname_filter = ''
            args.starting_time = starting_time
            args.only_last_instances = False
            watch.action_watch()
            return capsys.readouterr().out
        return run

    def test_option_hides_projects_updated_before(self, run_watch):
        out = run_watch('15:01')
        today = datetime.now().date()
        assert watch._starting_time == datetime(today.year, today.month, today.day, 15, 1)
        assert 'since:15:01' in out
        assert _row_hostnames(out) == ['host1']
        assert '1 project(s) hidden' in out

    def test_no_option_keeps_all(self, run_watch):
        out = run_watch('')
        assert watch._starting_time is None
        assert 'since:' not in out
        assert _row_hostnames(out) == ['host0', 'host1']

    def test_invalid_value_exits_with_message(self, run_watch, capsys):
        with pytest.raises(SystemExit) as exc:
            run_watch('15h01')
        assert exc.value.code == 1
        assert "invalid starting time '15h01'" in capsys.readouterr().err
        assert watch._starting_time is None


class TestPromptValue:
    @pytest.fixture(autouse=True)
    def no_terminal(self, monkeypatch):
        """Stub the terminal handling so the prompts run under pytest."""
        monkeypatch.setattr(watch.termios, 'tcsetattr', lambda *a: None)
        monkeypatch.setattr(watch.tty, 'setcbreak', lambda *a: None)
        monkeypatch.setattr(watch.readline, 'set_pre_input_hook', lambda *a: None)
        monkeypatch.setattr(watch.sys, 'stdin', types.SimpleNamespace(fileno=lambda: 0))
        monkeypatch.setattr(watch.select, 'select', lambda *a: ([], [], []))

    @staticmethod
    def _typed(monkeypatch, text):
        monkeypatch.setattr('builtins.input', lambda _prompt='': text)

    def test_returns_parsed_value(self, monkeypatch):
        self._typed(monkeypatch, ' 42 ')
        assert watch._prompt_value(None, "Title", ["help"], 'cur', "Value", int) == 42

    def test_empty_input_is_passed_to_parse(self, monkeypatch):
        self._typed(monkeypatch, '')
        assert watch._prompt_value(None, "Title", [], '', "Value", lambda raw: ('set', raw)) == ('set', '')

    def test_parse_error_returns_none_and_shows_message(self, monkeypatch, capsys):
        self._typed(monkeypatch, 'x')
        assert watch._prompt_value(None, "Title", [], '', "Value", int) is None
        assert 'Invalid value' in capsys.readouterr().out

    def test_cancel_returns_none(self, monkeypatch):
        def interrupt(_prompt=''):
            raise KeyboardInterrupt
        monkeypatch.setattr('builtins.input', interrupt)
        assert watch._prompt_value(None, "Title", [], '', "Value", int) is None

    def test_regexp_prompt(self, monkeypatch):
        self._typed(monkeypatch, '^pc')
        pattern, regex = watch._prompt_regexp(None)
        assert pattern == '^pc' and regex.search('pc-1')
        self._typed(monkeypatch, 'pc(')
        assert watch._prompt_regexp(None) is None

    def test_starting_time_prompt(self, monkeypatch):
        self._typed(monkeypatch, '15:01')
        (dt,) = watch._prompt_starting_time(None)
        assert (dt.date(), dt.hour, dt.minute) == (datetime.now().date(), 15, 1)
        self._typed(monkeypatch, '')
        assert watch._prompt_starting_time(None) == (None,)
        self._typed(monkeypatch, '15h01')
        assert watch._prompt_starting_time(None) is None


# ---------------------------------------------------------------------------
# One row per running instance; -L/--only-last-instances
# ---------------------------------------------------------------------------

_OLD_START, _NEW_START = '20260516100000', '20260516103000'


class TestLastInstances:
    def test_keeps_latest_start_per_host_and_lab(self):
        old = _rec(hostname='h1', instance_start=_OLD_START, path='/old.zst')
        new = _rec(hostname='h1', instance_start=_NEW_START, path='/new.zst')
        assert watch._last_instances({old.key: old, new.key: new}) == {new.key: new}

    def test_start_timestamp_wins_over_archive_age(self):
        old = _rec(hostname='h1', instance_start=_OLD_START, path='/old.zst')
        new = _rec(hostname='h1', instance_start=_NEW_START, path='/new.zst')
        old.file_mtime = new.file_mtime + 600
        assert list(watch._last_instances({old.key: old, new.key: new})) == [new.key]

    def test_different_labs_and_hosts_not_collapsed(self):
        a = _rec(hostname='h1', lab_name='lab/a', path='/a.zst')
        b = _rec(hostname='h1', lab_name='lab/b', path='/b.zst')
        c = _rec(hostname='h2', lab_name='lab/a', path='/c.zst')
        best = {r.key: r for r in (a, b, c)}
        assert watch._last_instances(best) == best

    def test_malformed_start_loses_to_wellformed(self):
        bad = _rec(hostname='h1', instance_start='', path='/bad.zst')
        good = _rec(hostname='h1', instance_start=_OLD_START, path='/good.zst')
        assert watch._last_instances({bad.key: bad, good.key: good}) == {good.key: good}

    def test_empty(self):
        assert watch._last_instances({}) == {}

    def test_falls_back_while_newest_instance_is_unreadable(self, tmp_path):
        rln_old, rln_new = _rln(start_ts=_OLD_START), _rln(start_ts=_NEW_START)
        _write_archive(tmp_path / _archive_name(rln_old, '20260516100100'),
                       hostname='h1', login='alice', running_lab_name=rln_old, grade=3.0)
        bad = tmp_path / _archive_name(rln_new, '20260516103100')
        bad.write_bytes(b'garbage')

        best, errors = _scan([str(tmp_path)])
        assert errors == [f"cannot read: {bad}"]
        assert list(watch._last_instances(best)) == [_key('h1', _OLD_START)]

        _write_archive(bad, hostname='h1', login='alice', running_lab_name=rln_new, grade=7.0)
        best, errors = _scan([str(tmp_path)])
        assert errors == []
        assert list(watch._last_instances(best)) == [_key('h1', _NEW_START)]


class TestInstanceStartLabel:
    def test_same_day_shows_time(self):
        assert watch._instance_start_label('20260910150100', _NOW) == '15:01:00'

    def test_other_day_shows_date_and_time(self):
        assert watch._instance_start_label(_OLD_START, _NOW) == '2026-05-16 10:00:00'

    def test_unknown_start(self):
        assert watch._instance_start_label('', _NOW) == '-'

    def test_not_a_date_is_returned_raw(self):
        assert watch._instance_start_label('123', _NOW) == '123'


class TestRenderInstances:
    @staticmethod
    def _records():
        old = _rec(hostname='h1', instance_start=_OLD_START, grade=3.0, path='/old.zst')
        new = _rec(hostname='h1', instance_start=_NEW_START, grade=7.0, path='/new.zst')
        other = _rec(hostname='h0', instance_start=_OLD_START, grade=5.0, path='/other.zst')
        return old, new, other

    @staticmethod
    def _render(best, timeout=60):
        return _render(best=best, dirs=['/tmp'], timeout=timeout, read_errors=[],
                       focus='projects', proj_cursor=0, alert_cursor=0, show_help=False)

    def test_rows_sorted_by_hostname_then_instance_start(self):
        old, new, other = self._records()
        rows, _, _, _ = self._render({r.key: r for r in (old, new, other)})
        assert [r[1].path for r in rows if r[0] == 'project'] == ['/other.zst', '/old.zst', '/new.zst']

    def test_started_column_and_instance_count(self):
        old, new, _ = self._records()
        _, _, buf, _ = self._render({old.key: old, new.key: new})
        text = '\n'.join(buf)
        assert 'STARTED' in next(l for l in buf if 'HOSTNAME' in l)
        assert '2026-05-16 10:00:00' in text and '2026-05-16 10:30:00' in text
        assert 'n=2' in text

    def test_only_last_instances_hides_older_row_and_its_alert(self):
        watch._only_last_instances = True
        old, new, other = self._records()
        old.file_mtime = 0.0    # long inactive: an alert if it were shown
        rows, alerts, buf, _ = self._render({r.key: r for r in (old, new, other)}, timeout=1)
        assert 'only-last-instances' in buf[0]
        assert [r[1].path for r in rows if r[0] == 'project'] == ['/other.zst', '/new.zst']
        alerted = {k[1:4] for k, _ in alerts}
        assert old.key not in alerted and new.key in alerted
        assert 'hidden' not in '\n'.join(buf)

    def test_dismissed_latest_instance_does_not_reveal_older(self):
        watch._only_last_instances = True
        old, new, _ = self._records()
        watch._DISMISSED_PROJECTS.add(new.key)
        rows, _, buf, _ = self._render({old.key: old, new.key: new})
        assert [r for r in rows if r[0] == 'project'] == []
        assert '1 project(s) hidden' in '\n'.join(buf)

    def test_dismissing_one_instance_keeps_the_other(self):
        old, new, _ = self._records()
        watch._DISMISSED_PROJECTS.add(old.key)
        assert set(watch._filter_best({old.key: old, new.key: new})) == {new.key}


class TestBuildAlertsInstances:
    def test_each_instance_has_its_own_alert_key(self):
        old = _rec(hostname='h1', instance_start=_OLD_START, path='/old.zst')
        new = _rec(hostname='h1', instance_start=_NEW_START, path='/new.zst')
        old.errors = new.errors = 1
        alerts = watch._build_alerts({old.key: old, new.key: new}, timeout=10**9)
        assert [k[0] for k, _ in alerts] == ['errors', 'errors']
        assert [k[1:4] for k, _ in alerts] == [old.key, new.key]
        assert all('started' in msg for _, msg in alerts)
        watch._DISMISSED_ALERTS.add(alerts[0][0])
        assert [k for k, _ in alerts if k not in watch._DISMISSED_ALERTS] == [alerts[1][0]]


class TestActionWatchOnlyLastInstances:
    @pytest.fixture
    def run_watch(self, tmp_path, monkeypatch, capsys):
        """host1 started the lab at 10:00:00 and again at 10:30:00; the
        older instance has the more recent archive."""
        from SRE import params
        rln_old, rln_new = _rln(start_ts=_OLD_START), _rln(start_ts=_NEW_START)
        _write_archive(tmp_path / _archive_name(rln_old, '20260516104000'),
                       hostname='host1', login='alice', running_lab_name=rln_old,
                       grade=3.0, mtime=_BASE_MTIME + 600)
        _write_archive(tmp_path / _archive_name(rln_new, '20260516103100'),
                       hostname='host1', login='alice', running_lab_name=rln_new,
                       grade=7.0, mtime=_BASE_MTIME)

        def interrupt(_seconds):
            raise KeyboardInterrupt
        monkeypatch.setattr(watch.time, 'sleep', interrupt)
        monkeypatch.setattr(watch.sys, 'stdin', types.SimpleNamespace(isatty=lambda: False))

        def run(only_last_instances: bool) -> str:
            args = params.SRE.args
            args.dirs = [str(tmp_path)]
            args.timeout = 90
            args.interval = 1
            args.hostname_filter = ''
            args.starting_time = ''
            args.only_last_instances = only_last_instances
            watch.action_watch()
            return capsys.readouterr().out
        return run

    def test_default_shows_every_instance(self, run_watch):
        out = run_watch(False)
        assert watch._only_last_instances is False
        assert 'only-last-instances' not in out
        assert _row_hostnames(out) == ['host1', 'host1']
        assert '3/10' in out and '7/10' in out

    def test_option_keeps_newest_started_instance(self, run_watch):
        out = run_watch(True)
        assert watch._only_last_instances is True
        assert 'only-last-instances' in out
        assert _row_hostnames(out) == ['host1']
        assert '7/10' in out and '3/10' not in out
        assert 'hidden' not in out


# ---------------------------------------------------------------------------
# Dashboard frame: exactly the terminal height, no wrapping, no trailing newline
# ---------------------------------------------------------------------------

class TestDashboardFrame:
    @pytest.fixture
    def frame(self, tmp_path, monkeypatch, capsys):
        """Render one refresh of three projects on a 40x6 terminal and return
        the printed frame (what follows the clear-screen sequence)."""
        from SRE import params
        _populate(tmp_path, n_instances=3, n_files=1)

        def interrupt(_seconds):
            raise KeyboardInterrupt
        monkeypatch.setattr(watch.time, 'sleep', interrupt)
        monkeypatch.setattr(watch.sys, 'stdin', types.SimpleNamespace(isatty=lambda: False))
        # watch.os is the os module itself: accept pytest's own fd argument too.
        monkeypatch.setattr(watch.os, 'get_terminal_size', lambda *_fd: os.terminal_size((40, 6)))
        args = params.SRE.args
        args.dirs = [str(tmp_path)]
        args.timeout = 90
        args.interval = 1
        args.hostname_filter = ''
        args.starting_time = ''
        args.only_last_instances = False
        watch.action_watch()
        out = capsys.readouterr().out
        assert out.endswith('\nStopped.\n')
        return out.split('\033[2J\033[H')[1].removesuffix('\nStopped.\n')

    def test_exactly_term_rows_lines_and_no_trailing_newline(self, frame):
        """As many newlines as the terminal has rows would scroll it by one
        and push the first line (the cursor row after scrolling up) away."""
        assert frame.count('\n') == 5
        assert not frame.endswith('\n')

    def test_lines_clipped_to_terminal_width(self, frame):
        assert all(len(watch._ANSI_RE.sub('', line)) <= 40 for line in frame.split('\n'))
        assert frame.split('\n')[0].startswith('=== SRE Watch')


# ---------------------------------------------------------------------------
# When the directories are read
# ---------------------------------------------------------------------------

class _ClockOfTheHost:
    """Stands for the `time` module in `watch` alone (the module itself is everybody's): a host
    up for *uptime* seconds, where the pauses of the dashboard last *pauses* seconds one after
    the other; the pause after the last one is the Ctrl-C that ends the command."""

    def __init__(self, uptime: float, pauses=()):
        self.now, self.pauses = uptime, list(pauses)

    def monotonic(self) -> float:
        return self.now

    def sleep(self, _seconds):
        if not self.pauses:
            raise KeyboardInterrupt
        self.now += self.pauses.pop(0)


class TestWhenTheDirectoriesAreRead:
    """`sre watch` reads its directories before its first frame, then once per interval.
    `time.monotonic()` counts from the boot of the host: a dashboard that took 0 for "never
    read" read nothing on a host up for less than its interval, and showed "waiting for
    archives…" until then (seen as four tests that failed on a machine restarted 40 minutes
    before, their interval being an hour)."""

    @pytest.fixture
    def run_watch(self, tmp_path, monkeypatch, capsys):
        """`sre watch --interval N` without a terminal, on a directory with one archive, with
        the clock given: what it printed, and the time of the clock at each reading."""
        rln = _rln(start_ts='20260516100000')
        _write_archive(tmp_path / _archive_name(rln, '20260516101000'), hostname='host1', login='alice',
                       running_lab_name=rln, grade=7.0)
        monkeypatch.setattr(watch.sys, 'stdin', types.SimpleNamespace(isatty=lambda: False))

        def run(clock: _ClockOfTheHost, interval: int) -> tuple:
            read_at, scan = [], watch._scan

            def noted(dirs):
                read_at.append(clock.now)
                return scan(dirs)
            monkeypatch.setattr(watch, 'time', clock)
            monkeypatch.setattr(watch, '_scan', noted)
            args = params.SRE.args
            args.dirs, args.timeout, args.interval = [str(tmp_path)], 90, interval
            args.hostname_filter, args.starting_time = '', ''
            args.only_last_instances = args.bonus_in_prefix = False
            watch.action_watch()
            return capsys.readouterr().out, read_at
        return run

    @pytest.mark.parametrize('uptime, interval', [(30.0, 3600), (0.0, 1), (0.5, 1), (7200.0, 3600)])
    def test_before_the_first_frame_whatever_the_clock_says(self, run_watch, uptime, interval):
        """Also on a host that has just started: up for less than the interval."""
        out, read_at = run_watch(_ClockOfTheHost(uptime), interval)
        assert read_at == [uptime]
        assert _row_hostnames(out) == ['host1'] and '7/10' in out
        assert 'waiting for archives' not in out

    def test_then_once_per_interval(self, run_watch):
        """Not before the interval has passed since the last reading, and as soon as it has."""
        out, read_at = run_watch(_ClockOfTheHost(30.0, pauses=[1.0, 3598.0, 1.0, 10.0, 3590.0]), 3600)
        assert read_at == [30.0, 3630.0, 7230.0]
        assert _row_hostnames(out.split('\033[2J\033[H')[-1]) == ['host1']


# ---------------------------------------------------------------------------
# The grades screen of one evaluation
# ---------------------------------------------------------------------------

def _penalty(kind: str, value: float, removed: float) -> dict:
    """The penalty of the hints of an element, as an archive stores it for one scope."""
    return {params.hint_penalty_kind_keyword: kind, params.hint_penalty_value_keyword: value,
            params.hint_penalty_points_keyword: removed}


class TestGradesScreen:
    """`_show_grades_screen`: the table of one evaluation, with the two columns of the hints
    when an element has a penalty rule for the instructor's evaluations."""

    @pytest.fixture
    def screen(self, monkeypatch):
        """The lines the screen draws (below its two header lines), and its header; one key
        is read, which closes it."""
        frames = []
        monkeypatch.setattr(watch, 'termios', types.SimpleNamespace(tcsetattr=lambda *a: None, TCSADRAIN=1))
        monkeypatch.setattr(watch, 'tty', types.SimpleNamespace(setcbreak=lambda *a: None))
        monkeypatch.setattr(watch.sys, 'stdin', types.SimpleNamespace(fileno=lambda: 0, isatty=lambda: False))
        monkeypatch.setattr(watch, '_read_key', lambda: 'q')
        monkeypatch.setattr(watch, '_BOLD_ENABLED', False)
        monkeypatch.setattr(watch.os, 'get_terminal_size', lambda *_fd: os.terminal_size((200, 60)))
        monkeypatch.setattr(watch, '_print_frame', lambda lines, columns: frames.append(list(lines)))

        def show(grades, parts=(), total=0.0, maximum=0.0, **options):
            frames.clear()
            watch._show_grades_screen(_rec(), list(grades), list(parts), total, maximum, None, **options)
            (frame,) = frames
            assert frame[1] == ''
            return frame[0], [line.rstrip() for line in frame[2:]]
        return show

    def hinted(self) -> list:
        exo, both = params.hint_penalty_exo_keyword, params.hint_penalty_self_keyword
        key = params.hint_penalty_keyword
        return [
            dict(_ge(title='a', description='Gateway', grade=4.0, max_grade=4.0, grade_part='p1'),
                 **{key: {both: _penalty('percent', 20, 0.8), exo: _penalty('percent', 35, 1.4)}}),
            dict(_ge(title='b', description='Mask', grade=1.5, max_grade=2.0, grade_part='p1'),
                 **{key: {exo: _penalty('points', 1, 1)}}),
            _ge(title='c', description='No rule', grade=2.0, max_grade=2.0, grade_part='p1'),
            dict(_ge(title='d', description='Third', grade=1.0, max_grade=1.0, grade_part='p2'),
                 **{key: {exo: _penalty('percent', 33, 0.33)}}),
            dict(_ge(title='e', description='Not taken', grade=1.0, max_grade=1.0, grade_part='p2'),
                 **{key: {exo: _penalty('percent', 0, 0)}}),
            dict(_ge(title='f', description='Extra', grade=1.0, max_grade=1.0, bonus=True),
                 **{key: {exo: _penalty('points', 0.5, 0.5)}}),
        ]

    PARTS = [_gp('p1', 'Part one'), _gp('p2', 'Part two')]

    def test_the_columns_of_the_hints(self, screen):
        # the total of an evaluation is the one after the hints: 10.5 earned, 3.23 removed
        header, lines = screen(self.hinted(), self.PARTS, total=7.27, maximum=10.0)
        assert header.startswith('── Grades: host1 / lab/x (alice, started ')
        assert '── 7.3/10.0  ──' in header
        assert lines == [
            '  Grade            Hints  Final  Label',
            '  ───────────────  ─────  ─────  ─────────────────────',
            ' ' * 33 + '── Part one ──',
            '  4.0/4.0          -35%   2.6      1. Gateway',
            '  1.5/2.0          -1     0.5      2. Mask',
            '  2.0/2.0                 2.0      3. No rule',
            '  7.5/8.0          -2.4   5.1    Subtotal for Part one',
            ' ' * 33 + '── Part two ──',
            '  1.0/1.0          -33%   0.67     4. Third',
            '  1.0/1.0                 1.0      5. Not taken',
            '  2.0/2.0          -0.33  1.67   Subtotal for Part two',
            '  1.0/1.0 (Bonus)  -0.5   0.5      6. Extra',
            '  ───────────────  ─────  ─────  ─────────────────────',
            '  10.5/10.0        -3.23  7.27   Total',
        ]

    def test_without_parts(self, screen):
        _, lines = screen(self.hinted()[:2], total=3.1, maximum=6.0)
        assert lines == [
            '  Grade    Hints  Final  Label',
            '  ───────  ─────  ─────  ────────────────────',
            '  4.0/4.0  -35%   2.6      1. Gateway',
            '  1.5/2.0  -1     0.5      2. Mask',
            '  ───────  ─────  ─────  ────────────────────',
            '  5.5/6.0  -2.4   3.1    Total',
        ]

    def test_a_lab_without_a_rule_has_the_screen_of_before(self, screen):
        plain = [{k: v for k, v in e.items() if k != params.hint_penalty_keyword} for e in self.hinted()]
        _, lines = screen(plain, self.PARTS, total=10.5, maximum=10.0)
        assert lines == [
            '  Grade            Label',
            '  ───────────────  ─────────────────────',
            '                   ── Part one ──',
            '  4.0/4.0            1. Gateway',
            '  1.5/2.0            2. Mask',
            '  2.0/2.0            3. No rule',
            '  7.5/8.0          Subtotal for Part one',
            '                   ── Part two ──',
            '  1.0/1.0            4. Third',
            '  1.0/1.0            5. Not taken',
            '  2.0/2.0          Subtotal for Part two',
            '  1.0/1.0 (Bonus)    6. Extra',
            '  ───────────────  ─────────────────────',
            '  10.5/10.0        Total',
        ]

    def test_a_rule_of_the_self_evaluations_alone_adds_no_column(self, screen):
        """The archive holds the grades of the instructor's evaluation: its rules are shown."""
        own = [dict(_ge(title='a', description='Gateway', grade=4.0, max_grade=4.0),
                    **{params.hint_penalty_keyword: {params.hint_penalty_self_keyword: _penalty('percent', 20, 0.8)}})]
        _, lines = screen(own, total=4.0, maximum=4.0)
        assert lines[0] == '  Grade    Label' and lines[-1] == '  4.0/4.0  Total'

    def test_a_rule_with_no_hint_taken_shows_the_columns_empty(self, screen):
        untouched = [dict(_ge(title='a', description='Gateway', grade=4.0, max_grade=4.0),
                          **{params.hint_penalty_keyword: {params.hint_penalty_exo_keyword: _penalty('percent', 0, 0)}})]
        _, lines = screen(untouched, total=4.0, maximum=4.0)
        assert lines == [
            '  Grade    Hints  Final  Label',
            '  ───────  ─────  ─────  ────────────────────',
            '  4.0/4.0         4.0      1. Gateway',
            '  ───────  ─────  ─────  ────────────────────',
            '  4.0/4.0         4.0    Total',
        ]

    def test_a_letter_and_a_missing_grade_have_no_final_grade(self, screen):
        rule = {params.hint_penalty_keyword: {params.hint_penalty_exo_keyword: _penalty('points', 1, 1)}}
        grades = [dict(_ge(title='a', description='Gateway', grade=4.0, max_grade=4.0), **rule),
                  _ge(title='b', description='Letter', grade_letter='OK'),
                  _ge(title='c', description='Not graded', max_grade=2.0)]
        _, lines = screen(grades, total=3.0, maximum=6.0)
        assert lines[2:5] == ['  4.0/4.0  -1     3.0      1. Gateway',
                              '  [OK]                     2. Letter',
                              '  ?/2.0                    3. Not graded']
        assert lines[-1] == '  4.0/6.0  -1     3.0    Total'

    def test_a_letter_that_still_holds_a_number(self, screen):
        """The cells of the hints go by what the row shows: a letter has none."""
        rule = {params.hint_penalty_keyword: {params.hint_penalty_exo_keyword: _penalty('points', 1, 1)}}
        grades = [dict(_ge(title='a', description='Gateway', grade=4.0, max_grade=4.0), **rule),
                  dict(_ge(title='b', description='Letter', grade=3.0, max_grade=4.0, grade_letter='MEH'), **rule)]
        _, lines = screen(grades, total=6.0, maximum=8.0)
        assert lines[2:4] == ['  4.0/4.0  -1     3.0      1. Gateway',
                              '  [MEH]                    2. Letter']

    def test_the_bonus_in_the_label(self, screen):
        _, lines = screen(self.hinted()[5:], total=0.5, maximum=0.0, bonus_in_prefix=True)
        assert lines[2] == '  1.0/1.0  -0.5   0.5      1. Bonus: Extra'
        assert lines[-1] == '  1.0/?    -0.5   0.5    Total'


# ---------------------------------------------------------------------------
# What the script of a lab adjusted when the project started: a line of the grades screen
# ---------------------------------------------------------------------------

class TestTheParametersAdjustedAtTheStart:
    """`sre watch`: the grades screen of an evaluation whose archive tells what the script of
    the lab adjusted when the project started has one line for it, under its title."""

    ADJUSTED = {'attributes': {'no_mark_on_self_grade': False, 'max_hint_level': 1,
                               'hint_penalties': ['20%', '30%']},
                'flavor': {'size': 'large'}, 'script': '/opt/sre/lab/course/adjust.py'}
    LINE = ('  Adjusted at the start of the project: hint_penalties=["20%", "30%"]; max_hint_level=1; '
            'no_mark_on_self_grade=false; flavor={"size": "large"}')
    GRADES = [_ge(title='a', description='Gateway', grade=4.0, max_grade=4.0)]
    TABLE = ['  Grade    Label', '  ───────  ' + '─' * 20, '  4.0/4.0    1. Gateway', '  ───────  ' + '─' * 20,
             '  4.0/4.0  Total']

    @pytest.fixture
    def frames(self, monkeypatch):
        """The frames `sre watch` draws at a terminal of 200 x 60, whose keys are *keys*."""
        drawn, keys = [], []
        monkeypatch.setattr(watch, 'termios', types.SimpleNamespace(
            tcsetattr=lambda *a: None, tcgetattr=lambda *a: ['settings'], TCSADRAIN=1))
        monkeypatch.setattr(watch, 'tty', types.SimpleNamespace(setcbreak=lambda *a: None))
        monkeypatch.setattr(watch.sys, 'stdin', types.SimpleNamespace(fileno=lambda: 0, isatty=lambda: True))
        monkeypatch.setattr(watch, '_read_key', lambda: keys.pop(0))
        monkeypatch.setattr(watch, '_BOLD_ENABLED', False)
        monkeypatch.setattr(watch.os, 'get_terminal_size', lambda *_fd: os.terminal_size((200, 60)))
        monkeypatch.setattr(watch, '_print_frame', lambda lines, columns: drawn.append([l.rstrip() for l in lines]))
        drawn_and_keys = types.SimpleNamespace(drawn=drawn, keys=keys)
        return drawn_and_keys

    def shown(self, frames, **options) -> list:
        frames.keys[:] = ['q']
        watch._show_grades_screen(_rec(), list(self.GRADES), [], 4.0, 4.0, None, **options)
        (frame,) = frames.drawn
        frames.drawn.clear()
        return frame

    def test_the_line_under_the_title(self, frames):
        frame = self.shown(frames, adjusted=self.ADJUSTED)
        assert frame[0].startswith('── Grades: host1 / lab/x (alice, started ')
        assert frame[1:] == [self.LINE, '', *self.TABLE]

    @pytest.mark.parametrize('options', [{}, {'adjusted': None}, {'adjusted': {}}])
    def test_the_screen_of_before_without_it(self, frames, options):
        frame = self.shown(frames, **options)
        assert frame[1:] == ['', *self.TABLE]

    def test_a_flavor_alone_and_attributes_alone(self, frames):
        assert self.shown(frames, adjusted={'attributes': {}, 'flavor': 'big'})[1] == \
            '  Adjusted at the start of the project: flavor="big"'
        assert self.shown(frames, adjusted={'attributes': {'no_hints': True}})[1] == \
            '  Adjusted at the start of the project: no_hints=true'

    def test_the_line_stays_while_the_table_scrolls(self, frames, monkeypatch):
        """The line is part of the header: on a short terminal the table scrolls below it."""
        monkeypatch.setattr(watch.os, 'get_terminal_size', lambda *_fd: os.terminal_size((200, 6)))
        frames.keys[:] = ['down', 'down', 'q']
        watch._show_grades_screen(_rec(), list(self.GRADES), [], 4.0, 4.0, None, adjusted=self.ADJUSTED)
        first, second, third = frames.drawn
        assert [frame[1:3] for frame in (first, second, third)] == [[self.LINE, '']] * 3
        assert first[3:] == self.TABLE[:3] and second[3:] == self.TABLE[1:4] and third[3:] == self.TABLE[2:]

    def run(self, frames, tmp_path, monkeypatch, extra) -> list:
        """`sre watch` on a directory with one archive (whose keys are also *extra*): down to
        its row (the first one is its lab's), Enter, any key to come back, q.  The frame of the
        grades screen."""
        rln = _rln(start_ts='20260516100000')
        _write_archive(tmp_path / _archive_name(rln, '20260516101000'), hostname='host1', login='alice',
                       running_lab_name=rln, grade=4.0, max_grade=4.0, grade_list=self.GRADES, extra=extra)
        monkeypatch.setattr(watch, '_CACHE', {})
        args = params.SRE.args
        args.dirs, args.timeout, args.interval = [str(tmp_path)], 90, 3600
        args.hostname_filter, args.starting_time = '', ''
        args.only_last_instances = args.bonus_in_prefix = False
        frames.keys[:] = ['down', '\n', 'x', 'q']
        watch.action_watch()
        assert frames.keys == []
        (grades,) = [frame for frame in frames.drawn if frame[0].startswith('── Grades: ')]
        return grades

    def test_the_dashboard_reads_it_in_the_archive(self, frames, tmp_path, monkeypatch, capsys):
        grades = self.run(frames, tmp_path, monkeypatch, {params.archive_adjusted_parameters_keyword: self.ADJUSTED})
        assert grades[1:] == [self.LINE, '', *self.TABLE]

    @pytest.mark.parametrize('extra', [None, {'adjusted_parameters': 'broken'},
                                       {'adjusted_parameters': {'attributes': {'no_hints': 'yes'}}}])
    def test_an_archive_that_tells_none_or_no_such_record(self, frames, tmp_path, monkeypatch, capsys, extra):
        """The screen of before: nothing of a record that is not one is shown."""
        grades = self.run(frames, tmp_path, monkeypatch, extra)
        assert grades[1:] == ['', *self.TABLE]


# ---------------------------------------------------------------------------
# The grade without hints: a column of the table of a lab whose hints cost points
# ---------------------------------------------------------------------------

_WITHOUT = params.archive_total_without_hints_exo_keyword
_HEADER = ('   HOSTNAME     LOGIN          LAB NAME                 STARTED                GRADE'
           '   ERR   WARN  AUTO-EVAL  LAST EVAL  TIME REMAINING')


def _table(records, lab='lab/x', **options) -> list:
    """The lines the dashboard draws for the table of *lab*: its header, then its rows."""
    watch._BOLD_ENABLED = False
    options = {'dirs': ['/tmp'], 'timeout': 60, 'read_errors': [], 'focus': 'projects', 'proj_cursor': -1,
               'alert_cursor': 0, 'show_help': False, **options}
    _rows, _alerts, buf, _cursor = _render(best={r.key: r for r in records}, **options)
    start = next(i for i, line in enumerate(buf) if line.strip().startswith(f"Lab: {lab} "))
    end = buf.index('', start)
    return buf[start + 1:end]


def _of(hostname, grade, without=None, max_grade=16.0, lab_name='lab/x', **over) -> Record:
    """A record of *hostname* whose archive tells *without* (``None``: it tells nothing)."""
    record = _rec(hostname=hostname, login=f"u{hostname}", lab_name=lab_name, grade=grade, max_grade=max_grade,
                  path=f"/{lab_name}/{hostname}.zst")
    return dataclasses.replace(record, grade_without_hints=without, **over)


class TestTheGradeWithoutHints:
    """`sre watch`: the grade an evaluation would have given without any hint, read in the
    archive (the key of the instructor's evaluations) and shown in a column of its own, in
    the table of a lab one of whose evaluations tells it."""

    @pytest.fixture(autouse=True)
    def bold_as_it_was(self, monkeypatch):
        monkeypatch.setattr(watch, '_BOLD_ENABLED', False)

    # -- read from the archive ---------------------------------------------------------------

    def record(self, tmp_path, **extra) -> Record:
        rln = _rln()
        path = _write_archive(tmp_path / _archive_name(rln, '20260516101000'), hostname='h1', login='alice',
                              running_lab_name=rln, grade=8.25, max_grade=16.0, extra=extra)
        return watch._parse_archive(path)

    def test_the_key_of_the_archive(self, tmp_path):
        record = self.record(tmp_path, **{_WITHOUT: 13.5, params.archive_mark_without_hints_exo_keyword: 16.9})
        assert (record.grade, record.max_grade, record.grade_without_hints) == (8.25, 16.0, 13.5)
        assert type(record.grade_without_hints) is float

    def test_an_archive_that_does_not_tell_it(self, tmp_path):
        assert self.record(tmp_path).grade_without_hints is None
        assert Record.__dataclass_fields__['grade_without_hints'].default is None

    def test_the_key_of_the_self_evaluations_is_not_the_one_of_the_dashboard(self, tmp_path):
        record = self.record(tmp_path, **{params.archive_total_without_hints_self_keyword: 11.5,
                                          params.archive_mark_without_hints_self_keyword: 16.5})
        assert record.grade_without_hints is None

    @pytest.mark.parametrize('value, expected', [
        (13, 13.0), (0, 0.0), (0.0, 0.0), (-1.5, -1.5),
        (None, None), (True, None), (False, None), ('13.5', None), ([13.5], None), ({'a': 1}, None),
        (float('nan'), None), (float('inf'), None), (float('-inf'), None),
    ])
    def test_a_value_that_is_no_number_is_no_value(self, tmp_path, value, expected):
        record = self.record(tmp_path, **{_WITHOUT: value})
        assert record is not None and record.grade_without_hints == expected
        assert (record.grade, record.max_grade) == (8.25, 16.0)          # the row is there all the same

    def test_scanned_with_the_rest(self, tmp_path):
        costly, free = _rln(start_ts='20260516100000'), _rln(start_ts='20260516103000')
        _write_archive(tmp_path / _archive_name(costly, '20260516101000'), hostname='h1', login='alice',
                       running_lab_name=costly, grade=8.25, max_grade=16.0, extra={_WITHOUT: 13.5})
        _write_archive(tmp_path / _archive_name(free, '20260516103100'), hostname='h2', login='bob',
                       running_lab_name=free, grade=12.0, max_grade=16.0)
        best, errors = _scan([str(tmp_path)])
        assert errors == []
        assert {key[0]: record.grade_without_hints for key, record in best.items()} == {'h1': 13.5, 'h2': None}

    # -- the table of a lab ------------------------------------------------------------------

    def test_a_table_without_the_value_is_the_table_of_before(self):
        """No evaluation of the lab tells it: the header and the rows of before, a whole
        number in GRADE, whatever the other labs of the dashboard have."""
        plain = [_of('h1', 7.6, max_grade=10.0), _of('h2', 10.0, max_grade=10.0, errors=2, warnings=1,
                                                      auto_eval_count=3),
                 _of('h3', 3.0, max_grade=0.0, time_remaining=3723)]
        expected = [
            _HEADER,
            '   h1           uh1            lab/x                    2026-05-16 10:00:00     8/10     -      -          -  12:00:00  NO EXAM',
            '   h2           uh2            lab/x                    2026-05-16 10:00:00    10/10    2!     1~          3  12:00:00  NO EXAM',
            '   h3           uh3            lab/x                    2026-05-16 10:00:00      3/?     -      -          -  12:00:00  01:02:03',
        ]
        assert _table(plain) == expected
        # ... beside a lab that has the column
        assert _table(plain + [_of('h1', 8.25, 13.5, lab_name='lab/y')]) == expected
        assert watch.WITHOUT_HINTS_HEADER not in '\n'.join(expected)

    def test_the_column_of_a_lab_whose_hints_cost_points(self):
        lines = _table([_of('h1', 8.25, 13.5), _of('h2', 16.0, 16.0), _of('h3', 12.0)])
        assert lines == [
            '   HOSTNAME     LOGIN          LAB NAME                 STARTED                GRADE  W/O HINTS   ERR   WARN  AUTO-EVAL  LAST EVAL  TIME REMAINING',
            '   h1           uh1            lab/x                    2026-05-16 10:00:00  8.25/16    13.5/16     -      -          -  12:00:00  NO EXAM',
            '   h2           uh2            lab/x                    2026-05-16 10:00:00    16/16      16/16     -      -          -  12:00:00  NO EXAM',
            # an evaluation that does not tell it (an archive of before): its grade, and nothing
            '   h3           uh3            lab/x                    2026-05-16 10:00:00    12/16                -      -          -  12:00:00  NO EXAM',
        ]
        assert watch.WITHOUT_HINTS_HEADER == 'W/O HINTS'

    def test_the_column_is_right_after_the_grade(self):
        header = _table([_of('h1', 8.25, 13.5)])[0].split()
        assert header[header.index('GRADE') + 1:][:3] == ['W/O', 'HINTS', 'ERR']
        assert header.count('HINTS') == 1

    def test_one_evaluation_that_tells_it_is_enough(self):
        with_one = _table([_of('h1', 12.0), _of('h2', 12.0), _of('h3', 0.0, 0.0)])
        assert watch.WITHOUT_HINTS_HEADER in with_one[0]
        # after the host, the login, the lab, the day and the time: the grade, then the cells up to ERR
        assert [line.split()[5:-6] for line in with_one[1:]] == [['12/16'], ['12/16'], ['0/16', '0/16']]
        assert watch.WITHOUT_HINTS_HEADER not in _table([_of('h1', 12.0), _of('h2', 12.0)])[0]

    def test_each_lab_has_its_own_table(self):
        records = [_of('h1', 8.25, 13.5, lab_name='lab/a'), _of('h1', 7.6, lab_name='lab/b'),
                   _of('h1', 4.0, 4.0, lab_name='lab/c', max_grade=4.0)]
        assert [watch.WITHOUT_HINTS_HEADER in _table(records, lab=lab)[0] for lab in ('lab/a', 'lab/b', 'lab/c')] == [
            True, False, True]
        assert _table(records, lab='lab/b')[0] == _HEADER

    def test_the_decimals_of_such_a_table(self):
        """A penalty leaves hundredths: the grades of a table that has the column keep them,
        without final zeros; the grades of every other table are whole numbers, as before."""
        cells = {}
        for grade, without, maximum in ((8.25, 13.5, 16.0), (16.0, 16.0, 16.0), (0.0, 0.0, 16.0), (8.3, 11.5, 14.0),
                                        (9.999, 10.004, 10.0), (0.125, 0.5, 2.5), (3.0, 5.0, 0.0), (-1.0, -0.5, 4.0)):
            line = _table([_of('h1', grade, without, max_grade=maximum)])[1]
            cells[(grade, without, maximum)] = line.split()[5:7]
        assert cells == {
            (8.25, 13.5, 16.0): ['8.25/16', '13.5/16'], (16.0, 16.0, 16.0): ['16/16', '16/16'],
            (0.0, 0.0, 16.0): ['0/16', '0/16'], (8.3, 11.5, 14.0): ['8.3/14', '11.5/14'],
            (9.999, 10.004, 10.0): ['10/10', '10/10'], (0.125, 0.5, 2.5): ['0.12/2.5', '0.5/2.5'],
            (3.0, 5.0, 0.0): ['3/?', '5/?'], (-1.0, -0.5, 4.0): ['-1/4', '-0.5/4'],
        }
        assert _table([_of('h1', 8.25, max_grade=16.0)])[1].split()[5] == '8/16'

    def test_a_wide_grade_in_a_table_that_has_no_such_column(self):
        """The table of a lab that does not tell the value is the one of before, a grade wider
        than its column included: its row alone is longer, the header does not move."""
        header, wide, plain = _table([_of('h1', 12345.0, max_grade=10000.0), _of('h2', 5.0, max_grade=10000.0)])
        assert header == _HEADER
        assert (wide.split()[5], plain.split()[5]) == ('12345/10000', '5/10000')
        assert len(wide) == len(plain) + len('12345/10000') - watch.GRADE_WIDTH
        # ... the grade of the other row still ends under the header
        assert plain[:header.index('GRADE') + len('GRADE')].endswith(' 5/10000')

    def test_the_columns_stay_aligned_whatever_the_width_of_a_cell(self):
        records = [_of('h1', 8.25, 13.5), _of('h2', 123.25, 1234.75, max_grade=2000.0), _of('h3', 5.0)]
        header, *rows = _table(records)
        assert len({len(line) for line in rows}) == 1
        places = {name: header.index(name) + len(name) for name in ('GRADE', watch.WITHOUT_HINTS_HEADER, 'ERR')}
        grades = ['8.25/16', '123.25/2000', '5/16']
        without = ['13.5/16', '1234.75/2000', '']
        for row, grade, other in zip(rows, grades, without):
            assert row[:places['GRADE']].endswith(' ' + grade)
            assert row[places['GRADE']:places[watch.WITHOUT_HINTS_HEADER]].strip() == other
            assert row[:places[watch.WITHOUT_HINTS_HEADER]].endswith(other or ' ')
            assert row[places[watch.WITHOUT_HINTS_HEADER]:places['ERR']].strip() == '-'
        assert watch.GRADE_WIDTH == 8 and places['GRADE'] - header.index('GRADE') == len('GRADE')

    def test_the_row_under_the_cursor(self):
        records = [_of('h1', 8.25, 13.5), _of('h2', 16.0, 16.0)]
        lines = _table(records, proj_cursor=2)
        assert [line[:3] for line in lines] == ['   ', '   ', ' ► ']
        assert lines[2][3:] == _table(records)[2][3:]

    def test_the_statistics_of_the_lab_are_those_of_the_grades(self):
        watch._BOLD_ENABLED = False
        records = [_of('h1', 8.25, 13.5), _of('h2', 16.0, 16.0)]
        _rows, _alerts, buf, _cursor = _render(best={r.key: r for r in records}, dirs=['/tmp'], timeout=60,
                                               read_errors=[], focus='projects', proj_cursor=-1, alert_cursor=0,
                                               show_help=False)
        (lab_line,) = [line for line in buf if 'Lab: lab/x' in line]
        assert lab_line.strip() == 'Lab: lab/x  |  n=2  avg=12.1/16  min=8.2  max=16.0'

    def test_the_help_names_the_column(self):
        text = ' '.join(watch._HELP.split())
        assert ('W/O HINTS (the table of a lab whose hints cost points): the grade the evaluation would have given '
                'had the student taken no hint; GRADE is the grade after the hints.') in text

    @pytest.mark.parametrize('value, whole, decimal', [
        (16.0, '16', '16'), (13.5, '14', '13.5'), (8.25, '8', '8.25'), (0.0, '0', '0'), (0.004, '0', '0'),
        (0.005001, '0', '0.01'), (11.999, '12', '12'), (100.10, '100', '100.1'), (-0.25, '-0', '-0.25'),
    ])
    def test_points_as_the_dashboard_prints_them(self, value, whole, decimal):
        assert (watch._points(value), watch._points(value, True)) == (whole, decimal)
        assert watch._points(value, decimal=False) == whole

    def test_the_text_of_a_grade(self):
        assert watch._grade_text(8.25, 16.0) == '8/16' and watch._grade_text(8.25, 16.0, True) == '8.25/16'
        assert watch._grade_text(3.0, 0.0) == '3/?' and watch._grade_text(3.5, 0.0, True) == '3.5/?'
        assert watch._grade_text(7.5, 12.5, True) == '7.5/12.5' and watch._grade_text(7.5, 12.5) == '8/12'
