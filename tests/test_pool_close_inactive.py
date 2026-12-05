"""The selection of ``sre-web-tool close-inactive-labs``: ``sreweb.portal.closeinactive`` (pure)
and the texts of the tool (``poolctl``).  The command itself, through a real portal and agent,
is in ``tests/test_pool_admin.py``."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'src'))

from sreweb.portal import closeinactive as CI   # noqa: E402
from sreweb.portal import poolctl   # noqa: E402

DAY = 24 * 3600


def row(rln='20261205100000@@@sre@dhcp.py@@@alice', *, host='a01', owner='alice', inactive=2 * DAY,
        instructor=False, managed=True, exam=None, **extra) -> dict:
    out = {'host': host, 'running_lab_name': rln, 'owner': owner, 'lab_name': 'sre@dhcp.py', 'title': 'DHCP',
           'managed': managed, 'exam': exam, 'inactive_s': inactive, 'owner_instructor': instructor}
    out.update(extra)
    return out


def names(entries) -> list:
    return [e[CI.KEY_RLN] for e in entries]


def reasons(entries) -> dict:
    return {e[CI.KEY_RLN]: e[CI.KEY_REASON] for e in entries}


class TestSelect:
    def test_a_student_inactive_for_the_time_is_selected(self):
        selected, kept, active = CI.select([row()], inactive_s=DAY)
        assert names(selected) == ['20261205100000@@@sre@dhcp.py@@@alice'] and kept == [] and active == 0
        assert selected[0] == {'host': 'a01', 'running_lab_name': '20261205100000@@@sre@dhcp.py@@@alice',
                               'owner': 'alice', 'lab_name': 'sre@dhcp.py', 'title': 'DHCP', 'inactive_s': 2 * DAY}

    def test_the_time_is_a_lower_bound(self):
        """Inactive for exactly the time: closed; a second less: active, only counted."""
        assert names(CI.select([row(inactive=DAY)], inactive_s=DAY)[0]) == [row()['running_lab_name']]
        selected, kept, active = CI.select([row(inactive=DAY - 1)], inactive_s=DAY)
        assert selected == [] and kept == [] and active == 1

    def test_an_active_project_is_never_listed_whatever_it_is(self):
        rows = [row('a', inactive=10, instructor=True), row('b', inactive=10, managed=True, exam={'id': '1'}),
                row('c', inactive=10, instructor=None)]
        assert CI.select(rows, inactive_s=DAY) == ([], [], 3)

    def test_instructors_kept_unless_asked(self):
        rows = [row('s'), row('i', owner='prof', instructor=True), row('u', owner='bob', instructor=None)]
        selected, kept, _ = CI.select(rows, inactive_s=DAY)
        assert names(selected) == ['s']
        assert reasons(kept) == {'i': CI.REASON_INSTRUCTOR, 'u': CI.REASON_ROLE_UNKNOWN}
        selected, kept, _ = CI.select(rows, inactive_s=DAY, instructors=True)
        assert sorted(names(selected)) == ['i', 's', 'u'] and kept == []

    def test_exams_kept_unless_asked(self):
        """An exam of the web site (the row's ``exam``) or a host in exam mode."""
        rows = [row('e', exam={'id': '7'}), row('h', host='a02'), row('s', host='a03')]
        selected, kept, _ = CI.select(rows, inactive_s=DAY, exam_hosts={'a02'})
        assert names(selected) == ['s'] and reasons(kept) == {'e': CI.REASON_EXAM, 'h': CI.REASON_EXAM}
        selected, kept, _ = CI.select(rows, inactive_s=DAY, exams=True, exam_hosts={'a02'})
        assert sorted(names(selected)) == ['e', 'h', 's'] and kept == []

    def test_an_instructors_exam_project_needs_both_options(self):
        rows = [row('x', instructor=True, exam={'id': '7'})]
        assert reasons(CI.select(rows, inactive_s=DAY)[1]) == {'x': CI.REASON_EXAM}
        assert reasons(CI.select(rows, inactive_s=DAY, exams=True)[1]) == {'x': CI.REASON_INSTRUCTOR}
        assert reasons(CI.select(rows, inactive_s=DAY, instructors=True)[1]) == {'x': CI.REASON_EXAM}
        assert names(CI.select(rows, inactive_s=DAY, instructors=True, exams=True)[0]) == ['x']

    def test_never_closed_whatever_the_options(self):
        """The Qt GUI (the agent knows nothing of its activity), an older agent, a project a
        close job is stopping already."""
        rows = [row('gui', managed=False, inactive=None), row('old'), row('busy')]
        del rows[1]['inactive_s']
        selected, kept, _ = CI.select(rows, inactive_s=DAY, instructors=True, exams=True,
                                      closing={('a01', 'busy')})
        assert selected == []
        assert reasons(kept) == {'gui': CI.REASON_NOT_WEB, 'old': CI.REASON_OLD_AGENT, 'busy': CI.REASON_CLOSING}
        assert [e[CI.KEY_INACTIVE] for e in kept] == [None, None, 2 * DAY]

    def test_figures_that_are_no_seconds(self):
        for value in (True, 'a day', -5, None):
            assert reasons(CI.select([row('x', inactive=value)], inactive_s=DAY)[1]) == {'x': CI.REASON_OLD_AGENT}

    def test_rows_that_are_not_projects_are_passed_over(self):
        assert CI.select([None, 'x', {}, {'running_lab_name': ''}], inactive_s=DAY) == ([], [], 0)

    def test_order(self):
        """The longest inactive first; the kept ones by reason, then host and name."""
        rows = [row('b', inactive=2 * DAY), row('a', inactive=3 * DAY), row('c', host='a00', inactive=2 * DAY),
                row('i', instructor=True), row('g', managed=False)]
        selected, kept, _ = CI.select(rows, inactive_s=DAY)
        assert names(selected) == ['a', 'c', 'b'] and names(kept) == ['g', 'i']


class TestBody:
    def test_good(self):
        assert CI.parse_body({'inactive': 86400}) == (86400.0, False, False, False)
        assert CI.parse_body({'inactive': 90.5, 'instructors': True, 'exams': True, 'dry_run': True}) == \
            (90.5, True, True, True)

    @pytest.mark.parametrize('body', [None, [], {}, {'inactive': 0}, {'inactive': -1}, {'inactive': True},
                                      {'inactive': '24h'}, {'inactive': float('inf')}, {'inactive': float('nan')},
                                      {'inactive': 60, 'exams': 1}, {'inactive': 60, 'dry_run': 'yes'},
                                      {'inactive': 60, 'force': True}])
    def test_refused(self, body):
        with pytest.raises(ValueError):
            CI.parse_body(body)


class TestToolTexts:
    def test_duration(self):
        assert [poolctl.duration_text(s) for s in (0, 59, 60, 3600 + 7 * 60, DAY, 2 * DAY + 3 * 3600 + 5 * 60)] == \
            ['0h00', '0h00', '0h01', '1h07', '1d00h00', '2d03h05']
        assert [poolctl.duration_text(v) for v in (None, -1, True, 'x')] == ['-'] * 4

    def test_kept_line(self):
        kept = [{CI.KEY_REASON: r} for r in (CI.REASON_EXAM, CI.REASON_INSTRUCTOR, CI.REASON_NOT_WEB,
                                              CI.REASON_INSTRUCTOR, CI.REASON_ROLE_UNKNOWN)]
        assert poolctl.kept_line(kept) == "kept: 5 (Qt GUI 1, instructor 2, owner's role unknown 1, exam 1)"

    def test_every_reason_has_a_text(self):
        assert set(poolctl.REASON_TEXTS) == set(CI.REASONS)

    def test_rows(self):
        entry = dict(CI.entry(row(), 2 * DAY + 60, CI.REASON_EXAM))
        assert poolctl.inactive_rows([entry, None]) == [
            {'host': 'a01', 'owner': 'alice', 'lab': 'sre@dhcp.py', 'inactive': '2d00h01', 'reason': 'exam'}]

    def test_time_argument(self):
        assert poolctl._inactive_time('24h') == DAY and poolctl._inactive_time('1d') == DAY
        assert poolctl._inactive_time(' 90m ') == 5400 and poolctl._inactive_time('3600') == 3600
        assert poolctl._inactive_time('24 h') == DAY     # the rule of the durations of web.toml
        for text in ('0', '0h', 'abc', '-5', '24x', '1h30'):
            with pytest.raises(Exception):
                poolctl._inactive_time(text)
