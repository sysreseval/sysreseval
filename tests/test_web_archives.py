"""Tests of the archives of the evaluations in the database (sreweb.portal.archives) without a
server: the rows built from the records of the agents, the filters and the SQL of the Archives
page, the sink on the archives table (a fake connection), the collector on a fake pool, the
``[archives]`` configuration.  The portal and the agent together are exercised by
test_web_portal.py (TestArchives), a real MariaDB / MySQL by test_web_accessdb_live.py."""
import asyncio
import json
import logging
import re
import time
from datetime import datetime, timezone

import pytest

pytest.importorskip('aiohttp', reason="aiohttp is not installed: the web front-end needs it: run `make venv`")

import shipped_examples  # noqa: E402  (the example files, their secrets set)
from fake_host_answers import Body, FakeAnswer, nested  # noqa: E402  (what an agent answers, as the portal reads it)
from sreweb.config import (ArchivesConfig, ConfigError, HostConfig, load_web_config, web_config_from_dict,  # noqa: E402
                           HOST_ANSWER_DEFAULT)
from sreweb.portal import archives as R  # noqa: E402
from sreweb.portal.accessdb import DatabaseSink, utc_datetime  # noqa: E402
from sreweb.portal.accesshistory import HistoryError  # noqa: E402
from sreweb.portal.pool import HostStatus, Pool  # noqa: E402
from test_web_accessdb import FakeServer, Down, Broken, config, wait_until  # noqa: E402

RLN = '20261025100000@@@sre@dhcp.py@@@alice'
NAME = f'20261025100102_{RLN}.zst'


def record(**over) -> dict:
    """A record of the agent (SRE.archive_summary.archive_record + managed)."""
    r = {
        'archive': NAME, 'running_lab_name': RLN, 'lab': 'sre/dhcp.py', 'eval_date': '2026-10-25T10:01:02+02:00',
        're_eval_date': None, 'login': 'alice', 'fullname': 'Alice A', 'group': 'INFO1', 'email': 'a@x.org',
        'hostname': 'pool1', 'language': 'fr', 'exam': False, 'exam_started_at': None, 'exam_duration': None,
        'exam_time_remaining': None, 'auto_eval_count': 3, 'answers_updated_at': '20261025100030',
        'grade': 1.0, 'max_grade': 3.0, 'mark': 6.7, 'maximum_mark': 20.0,
        'self_grade': 2.0, 'self_max_grade': 3.0, 'self_mark': 13.3,
        'errors': [{'category': 'ERROR', 'text': 'm1 unreachable'}, {'category': 'WARNING', 'text': 'slow'}],
        'error_count': 1, 'warning_count': 1,
        'elements': [{'key': '{"en": "both"}', 'title': {'en': 'both', 'fr': 'les deux'}, 'description': '', 'grade': 1.0,
                      'max_grade': 2.0, 'grade_letter': None, 'part': None, 'bonus': False, 'scope': 3}],
        'parts': [], 'managed': True,
    }
    r.update(over)
    return r


#: The hints a student had taken, as an archive (and so a record of the agent) lists them.
HINTS_TAKEN = [{'question': 'q1', 'level': 1, 'at': '2026-10-25T09:40:00+02:00', 'title': {'en': 'Gateway'}, 'levels': 2},
               {'question': 'q1', 'level': 2, 'at': '2026-10-25T09:55:00+02:00', 'title': {'en': 'Gateway'}, 'levels': 2}]
#: What an evaluation would have given without any hint, as the record of a lab whose hints cost
#: points tells it: the total and the mark of each scope.
WITHOUT_HINTS = {'grade_without_hints': 2.0, 'mark_without_hints': 13.4,
                 'self_grade_without_hints': 2.5, 'self_mark_without_hints': 16.7}
#: What the script of a lab adjusted when the project started, as the record of such a project
#: tells it.
ADJUSTED = {'attributes': {'max_hint_level': 1, 'no_mark_on_self_grade': False}, 'flavor': 'big',
            'script': '/opt/sre/lab/course/adjust.py'}
#: The details a record has only when its lab gives them.
OPTIONAL_DETAILS = {'hints', *WITHOUT_HINTS, 'adjusted_parameters'}


def json_value(details: str, key: str):
    """What ``JSON_VALUE(details, '$.key')`` answers on the server: the text of a scalar, NULL
    without the key, for a JSON null and for a list or an object."""
    value = json.loads(details).get(key)
    if value is None or isinstance(value, (dict, list)):
        return None
    if isinstance(value, bool):
        return '1' if value else '0'
    return value if isinstance(value, str) else json.dumps(value)


def json_values(sql: str) -> list:
    """The keys a statement reads out of the details with ``JSON_VALUE``, in its order."""
    return re.findall(r"JSON_VALUE\(t\.details, '\$\.(\w+)'\) AS \1", sql)


#: how the statement of a page ends, after the statement that chooses its rows
PAGE_TAIL = ') p STRAIGHT_JOIN `archives` t ON t.id = p.id ORDER BY t.id DESC'


def page_choice(sql: str) -> str:
    """The statement, inside the statement of a page, that chooses the rows of the page."""
    head, opening, rest = sql.partition(' FROM (')
    assert opening and 'FROM' not in head and rest.endswith(PAGE_TAIL), sql
    return rest[:-len(PAGE_TAIL)]


def hints_counted(details: str):
    """What ``HINTS_TAKEN_COLUMN`` answers on the server: the length of the ``hints`` list of the
    details, NULL without the key and for anything that is no list (a JSON null, a scalar, an
    object)."""
    value = json.loads(details).get('hints')
    return len(value) if isinstance(value, list) else None


def page_of(rows, sql: str = None) -> tuple:
    """``(names, rows)`` the server answers a statement that reads no details but through
    ``JSON_VALUE`` and the count of the hints (*sql*; the statement of a page of the table by
    default), for the full *rows* (``(id, *COLUMNS)``)."""
    keys = list(R.WITHOUT_HINTS_KEYS) if sql is None else json_values(sql)
    counted = [R.HINTS_TAKEN] if sql is None or R.HINTS_TAKEN_COLUMN in sql else []
    return (['id', *R.COLUMNS[:-1], *keys, *counted],
            [(*row[:-1], *(json_value(row[-1], key) for key in keys), *(hints_counted(row[-1]) for _ in counted))
             for row in rows])


class TestRows:
    def test_row_of_record(self):
        row = R.row_of_record('a01', record())
        assert len(row) == len(R.COLUMNS)
        assert row[0] == datetime(2026, 10, 25, 8, 1, 2)                  # UTC (the record says +02:00)
        assert row[1:10] == ('a01', NAME, RLN, 'sre/dhcp.py', 'sre/dhcp.py', 'alice', 'Alice A', 'INFO1', 'pool1')
        assert row[10:18] == (1.0, 3.0, 6.7, 20.0, 1, 1, 0, 3)
        details = json.loads(row[18])
        # (no `hints` key: the record of a lab without hints has none; nor what the evaluation
        # would have given without hints: the record of a lab whose hints are free tells none)
        assert set(details) == set(R.DETAIL_KEYS) - OPTIONAL_DETAILS
        assert details['elements'][0]['title'] == {'en': 'both', 'fr': 'les deux'}
        assert details['self_mark'] == 13.3 and details['managed'] is True and details['errors'][1]['category'] == 'WARNING'
        # the lab file really run next to the path started (an agent older than the key sends
        # none: the path itself, so the column is never empty)
        linked = R.row_of_record('a01', record(lab='s3/r306/dhcp.py', canonical_lab='sre/dhcp.py'))
        assert linked[4:6] == ('s3/r306/dhcp.py', 'sre/dhcp.py')
        old = record(lab='s3/r306/dhcp.py')
        old.pop('canonical_lab', None)
        assert R.row_of_record('a01', old)[4:6] == ('s3/r306/dhcp.py', 's3/r306/dhcp.py')
        assert R._describe_row(linked) == f'archive={NAME} login=alice'
        # the widths, the exam flag, the missing values
        long = record(archive='x' * 400, fullname='n' * 300, exam=True, mark=None, maximum_mark=None, auto_eval_count=None)
        row = R.row_of_record('h' * 70, long)
        assert (len(row[1]), len(row[2]), len(row[7])) == (64, 300, 255) and row[12:14] == (None, None)
        assert row[16] == 1 and row[17] is None
        assert R.row_of_record('a01', {'archive': NAME, 'running_lab_name': RLN})[10:18] == (0.0, 0.0, None, None, 0, 0, 0, None)
        # what an agent may send: a lone surrogate in a name, NaN / Infinity grades (MySQL refuses
        # the row): the text cleaned, the numbers defaulted (security review, last Low finding)
        odd = R.row_of_record('a01', {'archive': NAME, 'running_lab_name': RLN, 'fullname': 'Al\ud800ice',
                                      'grade': float('nan'), 'max_grade': float('inf'), 'mark': '12.5',
                                      'elements': [{'label': 'x\udc00'}]})
        assert odd[7] == 'Al?ice' and odd[10:14] == (0.0, 0.0, 12.5, None)
        assert '\ud800' not in odd[-1] and '\udc00' not in odd[-1] and '"x?"' in odd[-1]
        for value in odd:
            if isinstance(value, str):
                value.encode('utf-8')
        assert R._float('nan') is None and R._float('-inf', 0.0) == 0.0 and R._float(7) == 7.0

    def test_what_the_portal_writes_in_the_details_is_never_a_hosts(self):
        """Where a re-evaluation came from and when (``PORTAL_DETAIL_KEYS``) is written by the
        portal: the same keys in a record of a host are not stored, and the records made again
        from the rows, for a report built by a host, do not carry them."""
        assert set(R.PORTAL_DETAIL_KEYS) == {'updated_from', 'updated_at'}
        assert not set(R.PORTAL_DETAIL_KEYS) & set(R.DETAIL_KEYS)
        claimed = json.loads(R.row_of_record('a01', record(updated_from='b02', updated_at=1))[-1])
        assert not set(R.PORTAL_DETAIL_KEYS) & set(claimed) and claimed['self_mark'] == 13.3
        row = R.row_of_record('a01', record(updated_from='liar'), portal={'updated_from': 'b02', 'updated_at': 5, 'managed': 0})
        written = json.loads(row[-1])
        assert (written['updated_from'], written['updated_at'], written['managed']) == ('b02', 5, True)
        assert R.row_of_record('a01', record(), portal=None) == R.row_of_record('a01', record()) \
            == R.row_of_record('a01', record(), portal={})
        # details too large for the column: the elements go, what the portal wrote stays
        big = record(elements=[dict(record()['elements'][0], description='x' * 300) for _ in range(5000)])
        cut = json.loads(R.row_of_record('a01', big, portal={'updated_from': 'b02', 'updated_at': 5})[-1])
        assert cut['truncated'] is True and 'elements' not in cut and (cut['updated_from'], cut['updated_at']) == ('b02', 5)
        # the record given to the host that builds a report
        again = R.record_of_row(R.row_to_dict(['id', *R.COLUMNS], (7, *row)))
        assert not set(R.PORTAL_DETAIL_KEYS) & set(again)
        assert again['self_mark'] == 13.3 and again['managed'] is True and again['host'] == 'a01'

    def test_record_time(self):
        assert R.record_time(record()) == datetime(2026, 10, 25, 8, 1, 2, tzinfo=timezone.utc).timestamp()
        local = datetime(2026, 10, 25, 10, 1, 2).timestamp()               # a naive date: the portal's zone
        assert R.record_time(record(eval_date='2026-10-25T10:01:02')) == local
        assert R.record_time(record(eval_date='garbage')) == local         # the prefix of the name, local too
        assert abs(R.record_time({'archive': 'junk'}) - time.time()) < 5

    def test_details_capped(self):
        big = record(elements=[dict(record()['elements'][0], description='x' * 300) for _ in range(5000)])
        row = R.row_of_record('a01', big)
        details = json.loads(row[18])
        assert len(row[18].encode()) <= R.MAX_DETAILS and details['truncated'] is True
        assert 'elements' not in details and 'parts' not in details and details['self_mark'] == 13.3

    def test_row_to_dict(self):
        names = ['id', *R.COLUMNS]
        row = (7, *R.row_of_record('a01', record()))
        data = R.row_to_dict(names, row)
        assert data['id'] == 7 and data['ts'] == datetime(2026, 10, 25, 8, 1, 2, tzinfo=timezone.utc).timestamp()
        assert data['group'] == 'INFO1' and 'grp' not in data and data['exam'] is False
        assert data['details']['elements'][0]['key'] == '{"en": "both"}' and data['mark'] == 6.7
        short = R.row_to_dict(names[:-1], row[:-1])
        assert 'details' not in short and short['login'] == 'alice'
        bad = R.row_to_dict(names, row[:-1] + (b'{not json',))
        assert bad['details'] == {}


class TestFilters:
    def test_defaults_and_values(self):
        f = R.parse_archive_filters({})
        assert f == {'show': 'project', 'limit': 100}
        f = R.parse_archive_filters({'student': ' Ali ', 'group': 'INFO1', 'lab': 'dhcp', 'host': 'a01',
                                     'since': '1761400000', 'until': '1761500000.5', 'exam': '1', 'show': 'all',
                                     'before': '42', 'limit': '500'})
        assert f == {'student': 'Ali', 'group': 'INFO1', 'lab': 'dhcp', 'host': 'a01', 'since': 1761400000.0,
                     'until': 1761500000.5, 'exam': True, 'show': 'all', 'before': 42, 'limit': 500}
        assert R.FILTER_KEYS == ('student', 'login', 'group', 'lab', 'canonical_lab', 'host', 'since', 'until', 'exam',
                                 'show', 'before', 'limit')
        assert R.parse_archive_filters({'exam': '0'})['exam'] is False
        assert R.parse_archive_filters({'exam': ''}).get('exam') is None
        assert R.parse_archive_filters({}, default_show='student')['show'] == 'student'
        assert R.parse_archive_filters({'show': 'project'}, default_show='student')['show'] == 'project'
        assert len(R.parse_archive_filters({'student': 'x' * 400})['student']) == 255

    @pytest.mark.parametrize('query, key', [
        ({'since': 'yesterday'}, 'since'), ({'until': '2026-10-29'}, 'until'), ({'exam': 'maybe'}, 'exam'),
        ({'since': 'nan'}, 'since'), ({'until': 'inf'}, 'until'), ({'since': '-1'}, 'since'), ({'until': '1e30'}, 'until'),
        ({'show': 'best'}, 'show'), ({'before': 'x'}, 'before'), ({'limit': '0'}, 'limit'), ({'limit': '5000'}, 'limit'),
    ])
    def test_refused(self, query, key):
        with pytest.raises(ValueError, match=key):
            R.parse_archive_filters(query)


class TestSelect:
    def test_filters_and_show(self):
        f = R.parse_archive_filters({'student': 'al_i', 'group': 'INFO1', 'lab': 'dhcp%', 'host': 'a01',
                                     'since': '1761400000', 'until': '1761500000', 'exam': '1', 'before': '42',
                                     'limit': '2'})
        sql, params = R.build_archives_select('archives', f)
        assert sql.startswith('SELECT t.id, t.ts, t.host, t.archive, t.rln, t.lab, t.canonical_lab, t.login, t.fullname, t.grp') \
            and ', t.details' not in sql
        assert "(t.login LIKE %s ESCAPE '!' OR t.fullname LIKE %s ESCAPE '!')" in sql and 't.grp = %s' in sql
        # the lab filter matches the path started and the file really run
        assert "(t.lab LIKE %s ESCAPE '!' OR t.canonical_lab LIKE %s ESCAPE '!')" in sql
        assert 't.host = %s' in sql and 't.exam = %s' in sql
        assert 't.ts >= %s' in sql and 't.ts < %s' in sql and 't.id < %s' in sql
        # the newest of each project among the rows of the window, the host and the exam flag
        assert ("NOT EXISTS (SELECT 1 FROM `archives` t2 WHERE t2.rln = t.rln AND t2.id > t.id AND t2.ts >= %s "
                "AND t2.ts < %s AND t2.host = %s AND t2.exam = %s)") in sql
        # the rows of the page are chosen with every filter, newest first, and so given
        choice = page_choice(sql)
        assert choice.startswith('SELECT t.id FROM `archives` t WHERE ') and choice.endswith(' ORDER BY t.id DESC LIMIT %s')
        assert sql.endswith(' ORDER BY t.id DESC')
        since, until = utc_datetime(1761400000), utc_datetime(1761500000)
        assert params == ['al!_i%', '%al!_i%', 'INFO1', '%dhcp!%%', '%dhcp!%%', since, until, 'a01', 1, since, until, 'a01',
                          1, 42, 3]
        # the newest of each student and lab: the lab file really run (a symlinked copy is the same lab)
        student = R.build_archives_select('archives', R.parse_archive_filters({'show': 'student'}))
        assert page_choice(student[0]).endswith(
            "WHERE NOT EXISTS (SELECT 1 FROM `archives` t2 WHERE t2.login = t.login "
            "AND t2.canonical_lab = t.canonical_lab AND t2.id > t.id) ORDER BY t.id DESC LIMIT %s") and student[1] == [101]
        every = R.build_archives_select('archives', R.parse_archive_filters({'show': 'all', 'limit': '500'}))
        assert json_values(every[0]) == list(R.WITHOUT_HINTS_KEYS) == ['grade_without_hints', 'mark_without_hints']
        assert 'WHERE' not in every[0] and every[1] == [501]

    def test_summary_and_fixed_statements(self):
        sql, params = R.build_summary_select('t_arch', R.parse_archive_filters({'lab': 'dhcp'}, default_show='student'), 10)
        assert sql.startswith('SELECT ') and ', t.details FROM `t_arch` t WHERE' in sql
        assert sql.endswith(' ORDER BY t.login, t.canonical_lab, t.id DESC LIMIT %s') and params == ['%dhcp%', '%dhcp%', 11]
        assert R.LABS == "SELECT DISTINCT canonical_lab FROM `{table}` ORDER BY canonical_lab"
        for statement in (R.DDL, R.INSERT, R.SELECT_ROWS, R.SELECT_FULL, R.CURSORS, R.LABS, R.GROUPS, sql):
            assert '{table}' in statement or '`t_arch`' in statement
            assert not any(c == '%' and statement[i + 1] != 's' for i, c in enumerate(statement[:-1])), statement
        assert R.INSERT.count('%s') == len(R.COLUMNS) and R.INSERT.startswith('INSERT IGNORE INTO `{table}` (ts, host, archive')
        assert 'UPDATE' not in R.INSERT                      # the account has no UPDATE privilege
        assert 'UNIQUE KEY archive (archive)' in R.DDL and 'details         MEDIUMTEXT' in R.DDL
        for column in R.COLUMNS:
            assert f'\n  {column} ' in R.DDL, column


class _Canned:
    """A connection that answers each statement with the rows a test gave for it (``answers``:
    the statement → ``(names, rows)``) and keeps every statement with its values; a statement
    nobody gave an answer for is an error of the server."""

    def __init__(self, answers, statements):
        self.answers, self.statements = answers, statements

    def cursor(self):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, sql, params=()):
        self.statements.append((sql, list(params)))
        if sql not in self.answers:
            raise Broken(1064, 'a statement the test did not expect')
        names, self.result = self.answers[sql]
        self.description = [(n,) for n in names]

    def fetchall(self):
        return self.result

    def close(self):
        pass


def evaluation_row(row_id, *, lab='sre/dhcp.py', canonical='sre/dhcp.py', rln='p1', ts=None, grade=None, exam=False,
                   login='bob') -> dict:
    """A row of ``SELECT_LOGIN`` as ``row_to_dict`` gives it."""
    return {'id': row_id, 'ts': ts, 'host': 'a01', 'rln': rln, 'lab': lab, 'canonical_lab': canonical, 'login': login,
            'fullname': 'Bob', 'group': '1A', 'grade': grade, 'max_grade': 10.0, 'mark': None, 'maximum_mark': 20.0,
            'errors': 0, 'warnings': 0, 'exam': exam}


class TestTheUsersPage:
    """What the Users page reads of the table: a page of the evaluations of one login as it is
    spelled, the labs of one login, and what its list shows of every login.  The column compares
    without the case (``utf8mb4_unicode_ci``): each statement that names a login compares its
    bytes as well.  A real server is asked by test_web_accessdb_live.py."""

    def test_the_filter_of_one_login(self):
        f = R.parse_archive_filters({'login': ' bob ', 'canonical_lab': ' sre/dhcp.py ', 'show': 'all'})
        assert f == {'login': 'bob', 'canonical_lab': 'sre/dhcp.py', 'show': 'all', 'limit': 100}
        assert 'login' not in R.parse_archive_filters({'login': '  '})
        # the login and the lab file exactly: the equality the index serves, then the bytes
        sql, params = R.build_archives_select('archives', f)
        assert page_choice(sql) == (
            "SELECT t.id FROM `archives` t WHERE t.login = %s AND CAST(t.login AS BINARY) = %s "
            "AND t.canonical_lab = %s AND CAST(t.canonical_lab AS BINARY) = %s ORDER BY t.id DESC LIMIT %s")
        assert params == ['bob', 'bob', 'sre/dhcp.py', 'sre/dhcp.py', 101]
        # beside the filters of the Archives page, which keep their meaning (a prefix, a part)
        both = R.build_archives_select('archives', R.parse_archive_filters(
            {'student': 'bob', 'login': 'bob', 'lab': 'dhcp', 'show': 'all'}))
        assert page_choice(both[0]) == (
            "SELECT t.id FROM `archives` t WHERE (t.login LIKE %s ESCAPE '!' OR t.fullname LIKE %s ESCAPE '!') "
            "AND t.login = %s AND CAST(t.login AS BINARY) = %s "
            "AND (t.lab LIKE %s ESCAPE '!' OR t.canonical_lab LIKE %s ESCAPE '!') ORDER BY t.id DESC LIMIT %s")
        assert both[1] == ['bob%', '%bob%', 'bob', 'bob', '%dhcp%', '%dhcp%', 101]
        # the summary of the page (the rows with their details) takes the filter too
        summary = R.build_summary_select('archives', R.parse_archive_filters({'login': 'bob', 'show': 'all'}), 10)
        assert ' WHERE t.login = %s AND CAST(t.login AS BINARY) = %s ORDER BY ' in summary[0]
        assert summary[1] == ['bob', 'bob', 11]

    @pytest.mark.parametrize('login', ['bo b', 'bob%', "bob'", 'bob;', 'a/b', 'é', 'x' * 65, '%', 'bob*'])
    def test_a_login_that_is_none_is_refused(self, login):
        with pytest.raises(ValueError, match='login'):
            R.parse_archive_filters({'login': login})

    def test_the_newest_of_each_project_or_lab_of_that_login_only(self):
        """A row is hidden by a newer one of the same project (or of the same login and lab):
        for one login, the newer row must be of that login as it is spelled, or an evaluation of
        ``Bob`` would hide the last one of ``bob``."""
        project = R.build_archives_select('archives', R.parse_archive_filters({'login': 'bob'}))
        assert page_choice(project[0]) == (
            "SELECT t.id FROM `archives` t WHERE t.login = %s AND CAST(t.login AS BINARY) = %s "
            "AND NOT EXISTS (SELECT 1 FROM `archives` t2 WHERE t2.rln = t.rln AND CAST(t2.login AS BINARY) = %s "
            "AND t2.id > t.id) ORDER BY t.id DESC LIMIT %s")
        assert project[1] == ['bob', 'bob', 'bob', 101]
        student = R.build_archives_select('archives', R.parse_archive_filters(
            {'login': 'bob', 'show': 'student', 'since': '1761400000'}))
        assert page_choice(student[0]) == (
            "SELECT t.id FROM `archives` t WHERE t.login = %s AND CAST(t.login AS BINARY) = %s AND t.ts >= %s "
            "AND NOT EXISTS (SELECT 1 FROM `archives` t2 WHERE t2.login = t.login AND t2.canonical_lab = t.canonical_lab "
            "AND CAST(t2.login AS BINARY) = %s AND t2.id > t.id AND t2.ts >= %s) ORDER BY t.id DESC LIMIT %s")
        since = utc_datetime(1761400000)
        assert student[1] == ['bob', 'bob', since, 'bob', since, 101]
        # without the filter, the statements of the Archives page are those of before
        plain = R.build_archives_select('archives', R.parse_archive_filters({'student': 'bob', 'show': 'student'}))
        assert 'BINARY' not in plain[0] and plain[1] == ['bob%', '%bob%', 101]
        assert 'BINARY' not in R.build_archives_select('archives', R.parse_archive_filters({'student': 'bob'}))[0]

    def test_the_statements(self):
        assert R.SELECT_LOGIN == (
            "SELECT t.id, t.ts, t.host, t.rln, t.lab, t.canonical_lab, t.login, t.fullname, t.grp, t.grade, t.max_grade, "
            "t.mark, t.maximum_mark, t.errors, t.warnings, t.exam FROM `{table}` t "
            "WHERE t.login = %s AND CAST(t.login AS BINARY) = %s ORDER BY t.id DESC LIMIT %s")
        assert 'details' not in R.SELECT_LOGIN and 'archive' not in R.LOGIN_COLUMNS and set(R.LOGIN_COLUMNS) < set(
            ('id', *R.COLUMNS))
        # the details are read for the rows named alone, by the functions of a page of the table
        assert R.SELECT_LAST == (
            "SELECT t.id, JSON_VALUE(t.details, '$.grade_without_hints') AS grade_without_hints, "
            "JSON_VALUE(t.details, '$.mark_without_hints') AS mark_without_hints, "
            "CASE WHEN JSON_TYPE(JSON_EXTRACT(t.details, '$.hints')) = 'ARRAY' THEN JSON_LENGTH(t.details, '$.hints') END "
            "AS hints_taken, JSON_VALUE(t.details, '$.email') AS email FROM `{table}` t WHERE t.id IN ({ids})")
        # every login of the table: grouped by its bytes (Bob and bob are two users), the newest
        # row of each read by its id; no value from outside, nothing of the details
        assert R.LOGINS_SUMMARY == (
            "SELECT t.login, t.fullname, t.grp, t.ts, g.labs FROM (SELECT MAX(m.id) AS id, COUNT(*) AS labs FROM "
            "(SELECT CAST(login AS BINARY) AS login, MAX(id) AS id FROM `{table}` "
            "GROUP BY CAST(login AS BINARY), canonical_lab) m GROUP BY m.login) g "
            "STRAIGHT_JOIN `{table}` t ON t.id = g.id")
        assert '%' not in R.LOGINS_SUMMARY and 'details' not in R.LOGINS_SUMMARY
        for statement in (R.SELECT_LOGIN, R.SELECT_LAST, R.LOGINS_SUMMARY):
            assert not any(c == '%' and statement[i + 1] != 's' for i, c in enumerate(statement[:-1])), statement
        assert R.MAX_LOGIN_ROWS == 50000

    def test_the_labs_of_some_rows(self):
        rows = [evaluation_row(9, ts=900.0, grade=5.0),
                evaluation_row(8, lab='copy/dhcp.py', rln='p2', ts=800.0, grade=7.0),      # a link to the same file
                evaluation_row(7, lab='sre/dns.py', canonical='sre/dns.py', rln='p3', ts=700.0, grade=3.0, exam=True),
                evaluation_row(6, ts=600.0, grade=7.0),
                evaluation_row(5, lab='old.py', canonical='', rln='p4', ts=500.0),          # a row older than the column
                evaluation_row(4, lab='old.py', canonical=None, rln='p4')]                  # and one without time
        assert R.labs_of_rows(rows) == [
            # the lab evaluated last first; the name is the one it was last started under; the
            # best evaluation is the oldest of those with the highest grade
            {'canonical_lab': 'sre/dhcp.py', 'lab': 'sre/dhcp.py', 'evaluations': 3, 'projects': 2, 'first': 600.0,
             'exam': False, 'last': rows[0], 'best': rows[3]},
            {'canonical_lab': 'sre/dns.py', 'lab': 'sre/dns.py', 'evaluations': 1, 'projects': 1, 'first': 700.0,
             'exam': True, 'last': rows[2], 'best': rows[2]},
            {'canonical_lab': 'old.py', 'lab': 'old.py', 'evaluations': 2, 'projects': 1, 'first': 500.0,
             'exam': False, 'last': rows[4], 'best': rows[5]},
        ]
        assert R.labs_of_rows([]) == []

    @staticmethod
    def reader(answers):
        statements = []
        return R.ArchiveDatabase('archives', connect=lambda: _Canned(answers, statements)), statements

    def test_the_labs_of_one_login(self):
        def row(row_id, lab, rln, grade, hour):
            return (row_id, datetime(2026, 10, 25, hour, 0, 0), 'a01', rln, lab, lab, 'bob', 'Bob', '1A', grade, 10, None,
                    20, 0, 0, 0)

        rows = [row(9, 'sre/dhcp.py', 'p1', 5, 9), row(8, 'sre/dns.py', 'p2', 3, 8), row(7, 'sre/dhcp.py', 'p1', 7, 7)]
        answers = {
            R.SELECT_LOGIN.format(table='archives'): (list(R.LOGIN_COLUMNS), rows),
            R.SELECT_LAST.format(table='archives', ids='%s, %s'): (
                ['id', 'grade_without_hints', 'mark_without_hints', 'hints_taken', 'email'],
                # the server gives them in its own order; the newest row tells no address
                [(8, None, None, None, b' bob@example.org '), (9, '6.5', '13', 2, None)]),
        }
        reader, statements = self.reader(answers)
        found = reader.labs_of_login_sync('bob')
        assert statements == [(R.SELECT_LOGIN.format(table='archives'), ['bob', 'bob', R.MAX_LOGIN_ROWS + 1]),
                              (R.SELECT_LAST.format(table='archives', ids='%s, %s'), [9, 8])]
        assert found['evaluations'] == 3 and found['truncated'] is False and found['email'] == 'bob@example.org'
        dhcp, dns = found['labs']
        assert (dhcp['canonical_lab'], dhcp['evaluations'], dhcp['projects'], dhcp['best']['id']) == ('sre/dhcp.py', 2, 1, 7)
        nine = datetime(2026, 10, 25, 9, tzinfo=timezone.utc).timestamp()
        assert dhcp['last'] == {**evaluation_row(9, ts=nine, grade=5.0), 'grade_without_hints': 6.5,
                                'mark_without_hints': 13.0, 'hints_taken': 2}
        assert dhcp['first'] == nine - 7200
        # a lab without hints: the three keys are there and tell nothing
        assert dns['last']['id'] == 8 and dns['last']['hints_taken'] is None and dns['last']['grade_without_hints'] is None
        # the rows of an evaluation that is not the last of its lab keep to the columns
        assert 'hints_taken' not in dhcp['best'] and 'details' not in dhcp['last'] and 'email' not in dhcp['last']

        # more rows than asked: the newest ones are kept, and the answer tells it
        reader, statements = self.reader({**answers, R.SELECT_LAST.format(table='archives', ids='%s'): (['id'], [])})
        cut = reader.labs_of_login_sync('bob', limit=1)
        assert statements[0][1] == ['bob', 'bob', 2] and statements[1][1] == [9]
        assert cut['evaluations'] == 1 and cut['truncated'] is True and [e['last']['id'] for e in cut['labs']] == [9]
        assert cut['email'] == '' and 'hints_taken' not in cut['labs'][0]['last']       # a row that vanished meanwhile

        # nobody of that login: one statement, no row asked by an empty list of ids
        reader, statements = self.reader({R.SELECT_LOGIN.format(table='archives'): (list(R.LOGIN_COLUMNS), [])})
        assert reader.labs_of_login_sync('nobody') == {'labs': [], 'evaluations': 0, 'truncated': False, 'email': ''}
        assert len(statements) == 1
        # a server that cannot be used
        with pytest.raises(HistoryError):
            self.reader({})[0].labs_of_login_sync('bob')

    def test_every_login_of_the_table(self):
        at = datetime(2026, 10, 25, 8, 1, 2)
        seconds = at.replace(tzinfo=timezone.utc).timestamp()
        reader, statements = self.reader({R.LOGINS_SUMMARY.format(table='archives'): (
            ['login', 'fullname', 'grp', 'ts', 'labs'],
            [('alice', 'Alice Martin', '1A', at, 3), ('Bob', None, None, at, 1), ('bob', 'Bob', '', None, '2'),
             # what a host may have sent in place of a login: never a user of the list
             ('not a login', 'X', '', at, 1), ('', 'X', '', at, 1), (None, 'X', '', at, 1), ('a/b', 'X', '', at, 1),
             (b'carol', 'X', '', at, 1)])})
        assert reader.logins_summary_sync() == {
            'alice': {'labs': 3, 'last': seconds, 'fullname': 'Alice Martin', 'group': '1A'},
            'Bob': {'labs': 1, 'last': seconds, 'fullname': '', 'group': ''},
            'bob': {'labs': 2, 'last': None, 'fullname': 'Bob', 'group': ''},
        }
        assert statements == [(R.LOGINS_SUMMARY.format(table='archives'), [])]
        with pytest.raises(HistoryError):
            self.reader({})[0].logins_summary_sync()


class TestReports:
    """The downloads of the page: the rows back into records, the request body, the SQL."""

    def test_record_of_row_round_trip(self):
        rec = record()
        names = ['id', *R.COLUMNS]
        back = R.record_of_row(R.row_to_dict(names, (7, *R.row_of_record('a01', rec))))
        assert back['id'] == 7 and back['host'] == 'a01' and back['archive'] == NAME
        assert back['running_lab_name'] == RLN and back['lab'] == 'sre/dhcp.py'
        assert back['eval_date'] == '2026-10-25T08:01:02+00:00'      # the UTC ts of the row, aware
        for key in ('login', 'fullname', 'group', 'hostname', 'grade', 'max_grade', 'mark', 'maximum_mark', 'exam',
                    'auto_eval_count', 'error_count', 'warning_count', 'elements', 'parts', 'errors', 'self_grade',
                    'self_max_grade', 'self_mark', 'email', 'language', 'exam_time_remaining', 'managed'):
            assert back[key] == rec[key], key
        assert 'details' not in back and 'rln' not in back and 'grp' not in back and 'ts' not in back
        # a row whose details were truncated keeps the counts and says so
        big = record(elements=[dict(record()['elements'][0], description='x' * (R.MAX_DETAILS + 1))])
        back = R.record_of_row(R.row_to_dict(names, (8, *R.row_of_record('a01', big))))
        assert back['truncated'] is True and 'elements' not in back and back['error_count'] == 1
        # the rows of the page (without details) give a record too
        assert R.record_of_row(R.row_to_dict(['id', *R.COLUMNS[:-1]], (9, *R.row_of_record('a01', rec)[:-1])))['login'] == 'alice'

    def test_the_hints_of_a_record(self):
        """The hints the student had taken are a detail of the row (no column): kept as the agent
        gives them, given back to ``sre report``, and still there when the elements were too
        large to keep; ``[]`` (a lab with hints, none taken) is not the absence of the key."""
        names = ['id', *R.COLUMNS]
        for taken in (HINTS_TAKEN, []):
            rec = record(hints=taken)
            row = R.row_of_record('a01', rec)
            assert len(row) == len(R.COLUMNS)                              # a detail, not a column
            details = json.loads(row[18])
            assert set(details) == set(R.DETAIL_KEYS) - OPTIONAL_DETAILS | {'hints'} and details['hints'] == taken
            back = R.record_of_row(R.row_to_dict(names, (7, *row)))
            assert back['hints'] == taken
        assert 'hints' not in R.record_of_row(R.row_to_dict(names, (7, *R.row_of_record('a01', record()))))
        big = record(hints=HINTS_TAKEN, elements=[dict(record()['elements'][0], description='x' * (R.MAX_DETAILS + 1))])
        back = R.record_of_row(R.row_to_dict(names, (8, *R.row_of_record('a01', big))))
        assert back['truncated'] is True and 'elements' not in back and back['hints'] == HINTS_TAKEN

    def test_the_grade_without_hints_of_a_record(self):
        """What the evaluation would have given without any hint is a detail of the row (no
        column), each scope by itself: kept as the agent gives it, given back to ``sre report``,
        and still there when the elements were too large to keep; a record that tells none
        (the hints of its lab are free) has no such detail."""
        names = ['id', *R.COLUMNS]
        row = R.row_of_record('a01', record(**WITHOUT_HINTS))
        assert len(row) == len(R.COLUMNS)                                  # details, not columns
        details = json.loads(row[18])
        assert set(details) == set(R.DETAIL_KEYS) - OPTIONAL_DETAILS | set(WITHOUT_HINTS)
        assert {key: details[key] for key in WITHOUT_HINTS} == WITHOUT_HINTS
        back = R.record_of_row(R.row_to_dict(names, (7, *row)))
        assert {key: back[key] for key in WITHOUT_HINTS} == WITHOUT_HINTS
        # the hints cost points in one scope only: the two values of that scope, nothing of the other
        for scope in ('self_', ''):
            own = {key: value for key, value in WITHOUT_HINTS.items() if key.startswith('self_') is bool(scope)}
            assert len(own) == 2
            back = R.record_of_row(R.row_to_dict(names, (7, *R.row_of_record('a01', record(**own)))))
            assert {key: back[key] for key in WITHOUT_HINTS if key in back} == own
        plain = R.record_of_row(R.row_to_dict(names, (7, *R.row_of_record('a01', record()))))
        assert not set(WITHOUT_HINTS) & set(plain)
        big = record(**WITHOUT_HINTS, elements=[dict(record()['elements'][0], description='x' * (R.MAX_DETAILS + 1))])
        back = R.record_of_row(R.row_to_dict(names, (8, *R.row_of_record('a01', big))))
        assert back['truncated'] is True and 'elements' not in back
        assert {key: back[key] for key in WITHOUT_HINTS} == WITHOUT_HINTS

    def test_the_adjusted_parameters_of_a_record(self):
        """What the script of a lab adjusted when the project started is a detail of the row
        (no column), kept as the agent gives it, given back to ``sre report``, and still there
        when the elements were too large to keep; a record that tells none (no script, or
        nothing adjusted) has no such detail."""
        names = ['id', *R.COLUMNS]
        row = R.row_of_record('a01', record(adjusted_parameters=ADJUSTED))
        assert len(row) == len(R.COLUMNS)                                  # a detail, not a column
        details = json.loads(row[18])
        assert set(details) == set(R.DETAIL_KEYS) - OPTIONAL_DETAILS | {'adjusted_parameters'}
        assert details['adjusted_parameters'] == ADJUSTED
        assert R.DETAIL_KEYS[-1] == 'adjusted_parameters'
        back = R.record_of_row(R.row_to_dict(names, (7, *row)))
        assert back['adjusted_parameters'] == ADJUSTED
        plain = R.record_of_row(R.row_to_dict(names, (7, *R.row_of_record('a01', record()))))
        assert 'adjusted_parameters' not in plain
        big = record(adjusted_parameters=ADJUSTED,
                     elements=[dict(record()['elements'][0], description='x' * (R.MAX_DETAILS + 1))])
        back = R.record_of_row(R.row_to_dict(names, (8, *R.row_of_record('a01', big))))
        assert back['truncated'] is True and 'elements' not in back
        assert back['adjusted_parameters'] == ADJUSTED
        # the page of the table does not read it: the dialog of one evaluation does, with the details
        sql, _ = R.build_archives_select('archives', R.parse_archive_filters({}))
        assert 'adjusted' not in sql

    def test_a_page_of_the_table_reads_the_grade_without_hints_out_of_the_details(self):
        """The page of the Archives table shows the grade and the mark without hints of its
        rows: its statement, the only one, has the server read the two values out of the
        details (which it does not send); they come back as texts and are given as numbers."""
        sql, params = R.build_archives_select('archives', R.parse_archive_filters({}))
        assert sql == ("SELECT " + ', '.join(f't.{column}' for column in ('id', *R.COLUMNS[:-1]))
                       + ", JSON_VALUE(t.details, '$.grade_without_hints') AS grade_without_hints, "
                       "JSON_VALUE(t.details, '$.mark_without_hints') AS mark_without_hints, "
                       "CASE WHEN JSON_TYPE(JSON_EXTRACT(t.details, '$.hints')) = 'ARRAY' "
                       "THEN JSON_LENGTH(t.details, '$.hints') END AS hints_taken "
                       "FROM (SELECT t.id FROM `archives` t "
                       "WHERE NOT EXISTS (SELECT 1 FROM `archives` t2 WHERE t2.rln = t.rln AND t2.id > t.id) "
                       "ORDER BY t.id DESC LIMIT %s) p STRAIGHT_JOIN `archives` t ON t.id = p.id ORDER BY t.id DESC")
        assert ', t.details' not in sql and sql.count('JSON_VALUE') == 2 and params == [R.DEFAULT_LIMIT + 1]
        assert not any(c == '%' and sql[i + 1] != 's' for i, c in enumerate(sql[:-1]))
        others = [R.SELECT_ROWS, R.SELECT_FULL, R.build_summary_select('archives', R.parse_archive_filters({'lab': 'x'}))[0],
                  R.build_report_select('archives', [5], all_evaluations=True, limit=10)[0],
                  R.build_light_report_select('archives', [5], limit=10, remaining_time=True)[0],
                  R.build_details_select('archives', [5])[0]]
        assert not any('without_hints' in other for other in others)
        # through the reader, on a server that answers as the real one: texts, NULL without the key
        rows = [(5, *R.row_of_record('a01', record(**WITHOUT_HINTS))), (6, *R.row_of_record('a01', record(archive='b'))),
                (7, *R.row_of_record('a01', record(archive='c', self_grade_without_hints=2.5, self_mark_without_hints=16.7))),
                (8, *R.row_of_record('a01', record(archive='d', grade_without_hints=3, mark_without_hints='A')))]
        statements = []
        page = R.ArchiveDatabase('archives', connect=lambda: _Rows(rows, statements)).query_sync(R.parse_archive_filters({}))
        assert len(statements) == 1 and statements[0][0] == sql and page['more'] is False
        assert [(r['id'], r['grade_without_hints'], r['mark_without_hints']) for r in page['rows']] == [
            (5, 2.0, 13.4), (6, None, None), (7, None, None), (8, 3.0, None)]      # a letter is no number
        assert all('details' not in r and 'self_grade_without_hints' not in r for r in page['rows'])
        assert all(isinstance(r['grade_without_hints'], float) for r in page['rows'] if r['grade_without_hints'] is not None)
        # what the server may answer for such a column
        for answered, number in (('15.6', 15.6), ('4', 4.0), (b'4.5', 4.5), (7, 7.0), (None, None), ('A', None),
                                 ('', None), ('nan', None), ('inf', None), ('-inf', None), ('1e999', None),
                                 (True, None), (b'\xff', None)):
            row = R.row_to_dict(['grade_without_hints', 'mark_without_hints'], (answered, answered))
            assert (row['grade_without_hints'], row['mark_without_hints']) == (number, number), answered
        # the rows of the other statements have no such key
        assert not set(WITHOUT_HINTS) & set(R.row_to_dict(['id', *R.COLUMNS[:-1]], rows[0][:-1]))

    def test_a_page_of_the_table_counts_the_hints_of_each_row(self):
        """The page of the Archives table shows how many levels of hints the student had taken
        when each evaluation ran: the server counts the ``hints`` list of the details, which it
        does not send.  A list is counted, an empty one included (a lab with hints, none
        taken); a row without the key tells nothing (a lab without hints), and neither does a
        row whose details hold anything else under that name: the details keep what a host
        sent, and the length the server gives a scalar is 1."""
        assert R.HINTS_TAKEN == 'hints_taken'
        assert R.HINTS_TAKEN_COLUMN == ("CASE WHEN JSON_TYPE(JSON_EXTRACT(t.details, '$.hints')) = 'ARRAY' "
                                        "THEN JSON_LENGTH(t.details, '$.hints') END AS hints_taken")
        sql, _ = R.build_archives_select('archives', R.parse_archive_filters({'student': 'al', 'show': 'all'}))
        # read from the rows of the page, once: no filter nor limit follows it
        assert sql.count(R.HINTS_TAKEN_COLUMN) == 1 and R.HINTS_TAKEN_COLUMN not in page_choice(sql)
        assert 'hints' not in page_choice(sql) and ', t.details' not in sql
        others = [R.SELECT_ROWS, R.SELECT_FULL, R.build_summary_select('archives', R.parse_archive_filters({'lab': 'x'}))[0],
                  R.build_report_select('archives', [5], all_evaluations=True, limit=10)[0],
                  R.build_light_report_select('archives', [5], limit=10, remaining_time=True)[0],
                  R.build_details_select('archives', [5])[0]]
        assert not any('hints' in other or 'JSON_LENGTH' in other for other in others)
        # through the reader, on a server that answers as the real one
        told = [HINTS_TAKEN, [], HINTS_TAKEN[:1], None, 'two', 2, 2.5, True, {'question': 'q1', 'level': 1}]
        rows = [(9, *R.row_of_record('a01', record())),                    # a lab without hints: no key
                *((10 + i, *R.row_of_record('a01', record(archive=f'archive {i}', hints=hints)))
                  for i, hints in enumerate(told))]
        assert [json.loads(row[-1]).get('hints', 'no key') for row in rows] == ['no key', *told]     # kept as sent
        statements = []
        page = R.ArchiveDatabase('archives', connect=lambda: _Rows(rows, statements)).query_sync(
            R.parse_archive_filters({'show': 'all'}))
        assert len(statements) == 1 and R.HINTS_TAKEN_COLUMN in statements[0][0]
        assert [(r['id'], r['hints_taken']) for r in page['rows']] == [
            (9, None), (10, 2), (11, 0), (12, 1), (13, None), (14, None), (15, None), (16, None), (17, None), (18, None)]
        assert all('details' not in r and 'hints' not in r for r in page['rows'])
        assert all(type(r['hints_taken']) is int for r in page['rows'] if r['hints_taken'] is not None)
        # what a driver may answer for such a column
        from decimal import Decimal
        for answered, number in ((3, 3), ('3', 3), (b'3', 3), (Decimal('3'), 3), (3.0, 3), (0, 0), ('0', 0),
                                 (None, None), (-1, None), ('-1', None), (2.5, None), ('2.5', None), ('x', None),
                                 ('', None), (True, None), (False, None), ('nan', None), ('inf', None), (b'\xff', None)):
            row = R.row_to_dict(['hints_taken'], (answered,))
            assert row['hints_taken'] == number and type(row['hints_taken']) is type(number), answered
        # the rows of the other statements have no such key
        assert 'hints_taken' not in R.row_to_dict(['id', *R.COLUMNS[:-1]], rows[0][:-1])
        assert 'hints_taken' not in R.row_to_dict(['id', *R.COLUMNS], rows[1])

    @pytest.mark.parametrize('query', [
        {}, {'show': 'all'}, {'show': 'student'}, {'student': 'al'}, {'lab': 'dhcp', 'show': 'all'},
        {'student': 'al', 'group': 'INFO1', 'lab': 'dhcp', 'host': 'a01', 'since': '1761400000', 'until': '1761500000',
         'exam': '0', 'before': '9', 'limit': '7'}])
    def test_the_details_are_read_for_the_rows_of_the_page_alone(self, query):
        """The rows of a page are chosen first, by a statement inside the page's that names no
        details and holds every filter, and the two values are read from the rows it chose.
        A statement that filters and names the details at once has the server read the details
        of every row it examines to find the page: on a MariaDB 11.8 with 15 000 rows whose
        details have 14 KiB, the 20 evaluations of one student took 7 ms without the two
        values, 890 ms with them beside the filter, 6 ms chosen first."""
        filters = R.parse_archive_filters(query)
        sql, params = R.build_archives_select('archives', filters)
        parts, where = R.build_archives_where('archives', filters)
        choice = page_choice(sql)
        assert choice == ('SELECT t.id FROM `archives` t' + (' WHERE ' + ' AND '.join(parts) if parts else '')
                          + ' ORDER BY t.id DESC LIMIT %s')
        assert 'details' not in choice and params == where + [filters['limit'] + 1]
        # every value of the request is one of the choice: nothing filters, nor limits, outside it
        outside = sql.replace(choice, '')
        assert sql.count('%s') == choice.count('%s') == len(params)
        assert 'WHERE' not in outside and 'LIMIT' not in outside and outside.count('JSON_VALUE(t.details, ') == 2
        assert outside.count(R.HINTS_TAKEN_COLUMN) == 1            # the count of the hints: of these rows too
        assert outside.endswith(' FROM () p STRAIGHT_JOIN `archives` t ON t.id = p.id ORDER BY t.id DESC')
        # through the reader: the limit of the choice is the one of the page
        rows = [(9 - i, *R.row_of_record('a01', record(archive=f'archive {i}', grade_without_hints=float(i))))
                for i in range(4)]
        statements = []
        page = R.ArchiveDatabase('archives', connect=lambda: _Rows(rows, statements)).query_sync(
            R.parse_archive_filters({**query, 'limit': '3'}))
        assert len(statements) == 1 and statements[0][1][-1] == 4
        assert [r['grade_without_hints'] for r in page['rows']] == [0.0, 1.0, 2.0] and page['more'] is True

    def test_parse_report_request(self):
        kind, ids, options = R.parse_report_request({'kind': 'sheet', 'ids': [3, 1, 3], 'options': {'no_parts': True}})
        assert (kind, ids) == ('sheet', [3, 1])
        assert options == {'all_evaluations': True, 'separate_instances': False, 'bonus_in_prefix': False,
                           'no_timeline': False, 'remaining_time': False, 'no_parts': True, 'manifest': False}
        assert R.parse_report_request({'kind': 'outline', 'ids': [1]})[2]['all_evaluations'] is True
        assert R.parse_report_request({'kind': 'summary', 'ids': [1]})[0] == 'summary'
        assert R.parse_report_request({'kind': 'outline', 'ids': [1], 'options': {'all_evaluations': False}})[2]['all_evaluations'] is False
        for body, key in (([], 'object'), ({'kind': 'pdf', 'ids': [1]}, 'kind'), ({'kind': 'sheet'}, 'ids'),
                          ({'kind': 'sheet', 'ids': []}, 'ids'), ({'kind': 'sheet', 'ids': ['1']}, 'ids'),
                          ({'kind': 'sheet', 'ids': [-1]}, 'ids'), ({'kind': 'sheet', 'ids': [True]}, 'ids'),
                          ({'kind': 'sheet', 'ids': list(range(R.REPORT_MAX_IDS + 1))}, 'at most'),
                          ({'kind': 'sheet', 'ids': [1], 'options': []}, 'options'),
                          ({'kind': 'sheet', 'ids': [1], 'options': {'bogus': True}}, 'bogus'),
                          ({'kind': 'sheet', 'ids': [1], 'options': {'no_parts': 'yes'}}, 'no_parts')):
            with pytest.raises(ValueError, match=key):
                R.parse_report_request(body)

    def test_report_flags(self):
        """What goes to the agent: the portal's own option never, and ``manifest`` (a flag the
        agents learnt after the others) only when it is set: an agent not restarted since refuses
        an option it does not know, so a report that does not ask for it never names it."""
        options = R.parse_report_request({'kind': 'outline', 'ids': [1]})[2]
        assert R.report_flags(options) == {'separate_instances': False, 'bonus_in_prefix': False, 'no_timeline': False,
                                           'remaining_time': False, 'no_parts': False}
        options = R.parse_report_request({'kind': 'outline', 'ids': [1], 'options': {'manifest': True, 'no_parts': True}})[2]
        assert R.report_flags(options) == {'separate_instances': False, 'bonus_in_prefix': False, 'no_timeline': False,
                                           'remaining_time': False, 'no_parts': True, 'manifest': True}
        assert set(R.REPORT_LATER_FLAGS) <= set(R.REPORT_FLAG_OPTIONS)
        with pytest.raises(ValueError, match='manifest'):
            R.parse_report_request({'kind': 'outline', 'ids': [1], 'options': {'manifest': 'yes'}})

    def test_the_digest_a_report_with_a_manifest_gives_back(self):
        """The PDF reports asked with their manifest give back the digest of the reports the
        portal expects: required there, one report per student, and refused anywhere else."""
        digest = 'a' * 64

        def given(body):
            kind, _, options = R.parse_report_request({key: value for key, value in body.items() if key != 'expected'})
            return R.report_expected(body, kind, options)

        manifest = {'kind': 'outline', 'ids': [1], 'options': {'manifest': True}}
        assert given({**manifest, 'expected': digest}) == digest
        assert given({'kind': 'outline', 'ids': [1]}) is None and given({'kind': 'sheet', 'ids': [1]}) is None
        # the two spreadsheets have no manifest, whatever the option says: nothing to give back
        assert given({'kind': 'sheet', 'ids': [1], 'options': {'manifest': True}}) is None
        for bad in (None, '', 'a' * 63, 'a' * 65, 'A' * 64, 'g' * 64, 'a' * 63 + '\n', ' ' + 'a' * 63, 7, ['a' * 64], True):
            body = dict(manifest) if bad is None else {**manifest, 'expected': bad}
            with pytest.raises(ValueError, match='expected: the digest of the expected reports is required'):
                given(body)
        with pytest.raises(ValueError, match='manifest: not with separate_instances'):
            given({'kind': 'outline', 'ids': [1], 'expected': digest,
                   'options': {'manifest': True, 'separate_instances': True}})
        for body in ({'kind': 'outline', 'ids': [1], 'expected': digest}, {'kind': 'sheet', 'ids': [1], 'expected': digest},
                     {'kind': 'summary', 'ids': [1], 'options': {'manifest': True}, 'expected': digest}):
            with pytest.raises(ValueError, match='expected: only with the PDF reports and their manifest'):
                given(body)

    def test_the_request_of_the_expected_reports(self):
        ids, options = R.parse_expected_request({'ids': [3, 1, 3], 'options': {'all_evaluations': False, 'no_parts': True}})
        assert ids == [3, 1] and options['all_evaluations'] is False and options['no_parts'] is True
        assert R.parse_expected_request({'ids': [1]})[1]['all_evaluations'] is True
        for body, key in (([], 'object'), ({}, 'ids'), ({'ids': []}, 'ids'), ({'ids': ['1']}, 'ids'),
                          ({'ids': [1], 'kind': 'sheet'}, 'unknown key'), ({'ids': [1], 'expected': 'a' * 64}, 'unknown key'),
                          ({'ids': [1], 'options': {'bogus': True}}, 'bogus'),
                          ({'ids': [1], 'options': {'separate_instances': True}}, 'one per student'),
                          ({'ids': list(range(R.REPORT_MAX_IDS + 1))}, 'at most')):
            with pytest.raises(ValueError, match=key):
                R.parse_expected_request(body)

    def test_a_disagreement_told_by_a_page(self):
        assert R.parse_disagreement({'host': 'a02', 'count': 3}) == ('a02', 3)
        assert R.parse_disagreement({'host': 'a02', 'count': R.REPORT_MAX_DISAGREEMENTS, 'more': 1}) == ('a02', 100000)
        for body, key in (([], 'object'), ({'count': 1}, 'host'), ({'host': '', 'count': 1}, 'host'),
                          ({'host': 3, 'count': 1}, 'host'), ({'host': 'x' * 65, 'count': 1}, 'host'),
                          ({'host': 'a02'}, 'count'), ({'host': 'a02', 'count': 0}, 'count'),
                          ({'host': 'a02', 'count': -1}, 'count'), ({'host': 'a02', 'count': True}, 'count'),
                          ({'host': 'a02', 'count': 1.0}, 'count'), ({'host': 'a02', 'count': '1'}, 'count'),
                          ({'host': 'a02', 'count': R.REPORT_MAX_DISAGREEMENTS + 1}, 'count')):
            with pytest.raises(ValueError, match=key):
                R.parse_disagreement(body)

    def test_report_select(self):
        sql, params = R.build_report_select('archives', [5, 9], all_evaluations=True, limit=100)
        assert sql.startswith('SELECT t.id, t.ts') and ', t.details FROM `archives` t WHERE' in sql
        assert sql.endswith("WHERE t.rln IN (SELECT s.rln FROM `archives` s WHERE s.id IN (%s, %s)) "
                            "ORDER BY t.rln, t.id LIMIT %s")
        assert params == [5, 9, 101]
        sql, params = R.build_report_select('archives', [5], all_evaluations=False, limit=10)
        assert sql.endswith('WHERE t.id IN (%s) ORDER BY t.rln, t.id LIMIT %s') and params == [5, 11]
        assert not any(c == '%' and sql[i + 1] != 's' for i, c in enumerate(sql[:-1]))

    def test_report_rows(self):
        server = FakeServer(table_exists=True)
        server.select_names = ['id', *R.COLUMNS]
        server.select_rows = [(5, *R.row_of_record('a01', record())), (6, *R.row_of_record('a01', record(login='bob')))]
        reader = R.ArchiveDatabase('archives', connect=server.connect)
        page = reader.report_rows_sync([5], all_evaluations=True, limit=10)
        assert [r['login'] for r in page['rows']] == ['alice', 'bob'] and page['truncated'] is False
        assert page['rows'][0]['details']['elements'][0]['title'] == {'en': 'both', 'fr': 'les deux'}
        assert reader.report_rows_sync([5], all_evaluations=False, limit=1) == {'rows': page['rows'][:1], 'truncated': True}

    def test_light_selects(self):
        sql, params = R.build_light_report_select('archives', [5, 9], limit=100)
        assert sql.startswith('SELECT t.id, t.ts') and 'details' not in sql
        assert sql.endswith("FROM `archives` t WHERE t.rln IN (SELECT s.rln FROM `archives` s WHERE s.id IN (%s, %s)) "
                            "ORDER BY t.rln, t.id LIMIT %s") and params == [5, 9, 101]
        sql, params = R.build_light_report_select('archives', [5], limit=10, remaining_time=True)
        assert ", JSON_VALUE(t.details, '$.exam_time_remaining') AS exam_time_remaining FROM `archives` t WHERE" in sql
        assert params == [5, 11]
        sql, params = R.build_details_select('archives', [7, 3])
        assert ', t.details FROM `archives` t WHERE t.id IN (%s, %s) ORDER BY t.id' in sql and params == [7, 3]
        assert (R._number('1200'), R._number(b'1.5'), R._number('soon'), R._number(None), R._number(3)) == \
            (1200, 1.5, 'soon', None, 3)

    def test_best_candidates(self):
        def row(i, grade, ts, rln='p1', login='alice', hostname='h'):
            return {'id': i, 'rln': rln, 'login': login, 'hostname': hostname, 'grade': grade, 'ts': ts}

        rows = [row(1, 1.0, 100.0), row(2, 3.0, 200.2), row(3, 3.0, 200.9), row(4, 3.0, 300.0), row(5, 2.0, 50.0),
                row(6, 0.0, 10.0, rln='p2'), row(7, None, 5.0, rln='p2'), row(8, 0.0, 5.5, rln='p2'),
                row(9, 4.0, 1.0, rln='p3', login='bob'), row(10, 9.0, 2.0, rln='p3', login='bob', hostname='other')]
        # the highest grade, its earliest second with the ties; a missing grade counts as 0; a
        # project whose rows name two hosts gives a candidate for each
        assert R.best_candidates(rows) == [2, 3, 7, 8, 9, 10]
        assert R.best_candidates([]) == []
        assert R.best_candidates([row(1, 2.0, 9.0), row(2, 2.0, None)]) == [2]      # no date: the command's first

    def test_light_report_records(self):
        names = ['id', *R.COLUMNS]
        first = R.row_to_dict(names, (5, *R.row_of_record('a01', record(grade=1.0))))
        best = R.row_to_dict(names, (6, *R.row_of_record('a01', record(archive='b', grade=2.0, exam_time_remaining=600))))
        light = [{**{k: v for k, v in r.items() if k != 'details'}, 'exam_time_remaining': t}
                 for r, t in ((first, 900), (best, 600))]
        records, full = R.light_report_records(light, [best])
        assert full == 1 and [r['id'] for r in records] == [5, 6]
        assert 'elements' not in records[0] and 'errors' not in records[0] and 'details' not in records[0]
        assert 'archive' not in records[0] and 'host' not in records[0] and 'lab' not in records[0]
        assert records[0]['email'] == 'a@x.org' and records[0]['language'] == 'fr'        # of the project's full row
        assert records[0]['exam_time_remaining'] == 900 and records[0]['error_count'] == 1
        assert records[0]['running_lab_name'] == RLN and records[0]['eval_date'] == '2026-10-25T08:01:02+00:00'
        assert records[1] == R.record_of_row(best) and records[1]['elements']
        # a best row gone meanwhile: light records alone
        alone, full = R.light_report_records(light, [])
        assert full == 0 and [r['id'] for r in alone] == [5, 6] and not any('elements' in r or 'email' in r for r in alone)
        body = json.loads(R.report_body(records, {'no_parts': True}))
        assert body == {'records': records, 'options': {'no_parts': True}} and b', ' not in R.report_body([{'a': 1, 'b': 2}], {})


class _Rows:
    """A connection answering the statements of a light report from a list of full rows."""

    def __init__(self, rows, statements):
        self.rows, self.statements = rows, statements

    def cursor(self):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, sql, params=()):
        self.statements.append((sql, list(params)))
        names = ['id', *R.COLUMNS]
        if ', t.details FROM' in sql:
            self.description = [(n,) for n in names]
            self.result = [r for r in self.rows if 's.id IN' in sql or r[0] in params]
        elif 'JSON_VALUE' in sql:
            description, self.result = page_of(self.rows, sql)
            self.description = [(n,) for n in description]
        else:
            self.description = [(n,) for n in names[:-1]]
            self.result = [r[:-1] for r in self.rows]
        # the limit of a statement is its last value; the one of a page is in the choice of its rows
        limited = sql.endswith('LIMIT %s') or ' LIMIT %s) p ' in sql
        self.result = self.result[:params[-1]] if limited else self.result

    def fetchall(self):
        return self.result

    def close(self):
        pass


class TestLightReports:
    """The PDF reports and their summary from light records: the same files as from every
    record with its details."""

    @staticmethod
    def _database(tmp_path, monkeypatch, hostnames=None):
        test_report = pytest.importorskip('test_report')
        test_report._fill(tmp_path, hostnames)
        records = test_report._records(tmp_path)
        # more evaluations around the best ones: a later tie of bob's best grade, a lower one of alice
        extra = []
        for rec in records:
            later = dict(rec, archive=rec['archive'] + '.later', eval_date=rec['eval_date'].replace('2026-09-10', '2026-09-11'))
            extra.append(later)
            if rec['login'] == 'alice':
                extra.append(dict(later, archive=rec['archive'] + '.lower', grade=1.0, exam_time_remaining=300,
                                  eval_date=rec['eval_date'].replace('2026-09-10', '2026-09-09')))
        rows = [(i + 1, *R.row_of_record('a01', rec)) for i, rec in enumerate(records + extra)]
        rows.sort(key=lambda r: (r[4], r[0]))
        statements = []
        return R.ArchiveDatabase('archives', connect=lambda: _Rows(rows, statements)), rows, statements, test_report

    @staticmethod
    def _pdf(data: bytes) -> bytes:
        import re
        # without the creation date and the file id made of it
        return re.sub(rb'/CreationDate \([^)]*\)|/ID \[[^\]]*\]', b'', data)

    # bob's two instances on one host, then on two (what a pool gives): the report merges them
    # whatever the host, the best candidates are taken per project and host all the same
    @pytest.mark.parametrize('hostnames', [None, ('hb', 'hc')])
    @pytest.mark.parametrize('flags', [{}, {'separate_instances': True}, {'remaining_time': True}])
    def test_same_files_as_the_full_records(self, tmp_path, monkeypatch, flags, hostnames):
        import io
        import zipfile
        from SRE.command import report
        reader, rows, statements, test_report = self._database(tmp_path, monkeypatch, hostnames)
        ids = [rows[0][0], rows[-1][0]]
        whole = [R.record_of_row(r) for r in reader.report_rows_sync(ids, all_evaluations=True)['rows']]
        del statements[:]
        page = reader.light_report_sync(ids, remaining_time=bool(flags.get('remaining_time')))
        assert page['truncated'] is False and page['count'] == len(rows) == len(whole)
        assert page['projects'] == len({r[4] for r in rows}) and 0 < page['full'] < len(rows) / 2
        assert ('JSON_VALUE' in statements[0][0]) is bool(flags.get('remaining_time'))
        assert len(statements) == 2 and len(statements[1][1]) == page['full']
        light = json.loads(R.report_body(page['records'], {}))['records']
        assert sum(1 for r in light if 'elements' in r) == page['full']
        assert len(R.report_body(light, {})) < len(R.report_body(whole, {}))
        for kind in ('outline', 'summary'):
            expected = report.generate_report(kind, whole, lang='en', **flags)
            got = report.generate_report(kind, light, lang='en', **flags)
            if kind == 'summary':
                assert test_report._tables(got) == test_report._tables(expected)
                continue
            with zipfile.ZipFile(io.BytesIO(expected)) as a, zipfile.ZipFile(io.BytesIO(got)) as b:
                assert a.namelist() == b.namelist() and len(a.namelist()) >= 3
                for name in a.namelist()[:-1]:
                    assert self._pdf(b.read(name)) == self._pdf(a.read(name)), name
                assert test_report._tables(b.read(a.namelist()[-1])) == test_report._tables(a.read(a.namelist()[-1]))

    @pytest.mark.parametrize('hostnames', [None, ('hb', 'hc')])
    def test_same_manifest_as_the_full_records(self, tmp_path, monkeypatch, hostnames):
        """The zip of the Moodle dialog: who each report goes to and with which result is the
        same from the light records (the e-mail of a light record is the one of its project)."""
        import io
        import zipfile
        from SRE import params
        from SRE.command import report
        reader, rows, statements, test_report = self._database(tmp_path, monkeypatch, hostnames)
        ids = [rows[0][0], rows[-1][0]]
        whole = [R.record_of_row(r) for r in reader.report_rows_sync(ids, all_evaluations=True)['rows']]
        light = json.loads(R.report_body(reader.light_report_sync(ids)['records'], {}))['records']
        manifests = []
        for records in (whole, light):
            with zipfile.ZipFile(io.BytesIO(report.generate_report('outline', records, lang='en', manifest=True))) as z:
                manifests.append(json.loads(z.read(params.report_manifest_name)))
                assert z.namelist()[-1] == params.report_manifest_name
        assert manifests[0] == manifests[1] and len(manifests[0]['reports']) == 2
        alice = manifests[0]['reports'][0]
        assert (alice['login'], alice['email'], alice['mark']) == ('alice', 'alice@example.org', 20.0)

    def test_cap(self, tmp_path, monkeypatch):
        reader, rows, statements, _ = self._database(tmp_path, monkeypatch)
        page = reader.light_report_sync([1], limit=len(rows) - 1)
        assert page == {'records': [], 'count': 0, 'projects': 0, 'full': 0, 'truncated': True} and len(statements) == 1

    @pytest.mark.parametrize('hostnames', [None, ('hb', 'hc')])
    def test_what_the_portal_expects_is_what_the_command_writes(self, tmp_path, monkeypatch, hostnames):
        """The reports the portal expects of the records it sends, full or light, are the
        manifest the real command writes from them."""
        reader, rows, statements, test_report = self._database(tmp_path, monkeypatch, hostnames)
        ids = [rows[0][0], rows[-1][0]]
        whole = [R.record_of_row(r) for r in reader.report_rows_sync(ids, all_evaluations=True)['rows']]
        light = json.loads(R.report_body(reader.light_report_sync(ids)['records'], {}))['records']
        told = TestExpectedReports.manifest(whole)
        assert R.expected_reports(whole) == R.expected_reports(light) == TestExpectedReports.told(told)
        assert [r['login'] for r in told] == ['alice', 'bob'] and told[0]['mark'] == 20.0


def evaluation(login='alice', lab='sre@dhcp.py', start='20261025100000', at='2026-10-25T10:01:02+02:00', **over) -> dict:
    """A record of one evaluation of a project of *login* started at *start*."""
    rln = f'{start}@@@{lab}@@@{login}'
    return record(running_lab_name=rln, archive=f"{re.sub(r'[^0-9]', '', at)[:14]}_{rln}.zst", lab=lab.replace('@', '/'),
                  login=login, eval_date=at, fullname=over.pop('fullname', login.title()),
                  email=over.pop('email', f'{login}@example.org'), **over)


class TestExpectedReports:
    """What the portal expects of the PDF reports of a selection: per student and lab, who the
    report is for and the result of the best evaluation, from the records it sends.  Written
    again from the command that builds the reports, and compared here with the manifest that
    command writes: the page takes these values and refuses a zip whose manifest says otherwise."""

    @staticmethod
    def manifest(records: list) -> list:
        import io
        import zipfile
        pytest.importorskip('test_report')      # what the real reports need: fpdf2, the fonts
        from SRE import params
        from SRE.command import report
        with zipfile.ZipFile(io.BytesIO(report.generate_report('outline', records, lang='en', manifest=True))) as z:
            return json.loads(z.read(params.report_manifest_name))['reports']

    @staticmethod
    def told(manifest: list) -> list:
        """What the entries of a manifest tell of what the portal expects, in the portal's
        order (the manifest lists its reports by file name)."""
        return sorted(({key: entry[key] for key in R.EXPECTED_KEYS} for entry in manifest),
                      key=lambda report: (report['lab_name'], report['login']))

    #: name -> the records of a selection, in the order the portal sends them
    CASES = {
        'the highest total': [evaluation(grade=1.0, mark=6.7), evaluation(at='2026-10-25T10:05:00+02:00', grade=3.0, mark=20.0),
                              evaluation(at='2026-10-25T10:09:00+02:00', grade=2.0, mark=13.3)],
        'the earliest of two equal totals': [
            evaluation(at='2026-10-25T10:09:00+02:00', grade=2.0, mark=13.3, max_grade=4.0),
            evaluation(at='2026-10-25T10:05:00+02:00', grade=2.0, mark=10.0, max_grade=4.0),
            evaluation(at='2026-10-25T10:01:00+02:00', grade=1.0, mark=5.0, max_grade=4.0)],
        'the first of two equal totals at one second': [
            evaluation(grade=2.0, mark=11.0, hostname='hb'), evaluation(start='20261025090000', grade=2.0, mark=12.0, hostname='hc')],
        'two projects on two hosts': [
            evaluation(grade=1.0, mark=6.7, hostname='hb'),
            evaluation(start='20261026080000', at='2026-10-26T08:30:00+01:00', grade=2.0, mark=13.3, hostname='hc')],
        'two labs and two students': [
            evaluation('bob', grade=3.0, mark=20.0), evaluation('alice', 'sre@sub@tcp.py', grade=1.0, mark=5.0),
            evaluation('alice', grade=2.0, mark=13.3), evaluation('bob', 'sre@sub@tcp.py', grade=0.0, mark=0.0)],
        'one address whatever its case': [evaluation(email='Alice@Example.org'), evaluation(at='2026-10-25T10:05:00+02:00', email=' alice@example.ORG ')],
        'two addresses': [evaluation(email='alice@example.org'), evaluation(at='2026-10-25T10:05:00+02:00', email='a@elsewhere.org')],
        'an address told once': [evaluation(email=''), evaluation(at='2026-10-25T10:05:00+02:00', email='alice@example.org'),
                                 evaluation(at='2026-10-25T10:06:00+02:00', email=None)],
        'no address': [evaluation(email='')],
        'the first full name told': [evaluation(fullname=''), evaluation(at='2026-10-25T10:05:00+02:00', fullname='Alice A'),
                                     evaluation(at='2026-10-25T10:06:00+02:00', fullname='Alice Other', grade=3.0)],
        'no full name': [evaluation(fullname='')],
        'no mark': [evaluation(mark=None, maximum_mark=None)],
        'whole and other numbers': [evaluation(grade=2.5, max_grade=3.0, mark=16.67, maximum_mark=20.0),
                                    evaluation('bob', grade=3.0, max_grade=3.0, mark=20.0, maximum_mark=20.0)],
        'no point at all': [evaluation(grade=0.0, mark=0.0), evaluation(at='2026-10-25T10:05:00+02:00', grade=0.0, mark=0.0)],
        'a login with other characters': [evaluation('élodie.d-m_2'), evaluation('o\'brien', fullname="Pat O'Brien")],
    }

    @pytest.mark.parametrize('name', sorted(CASES))
    def test_the_manifest_of_the_real_command(self, name):
        records = json.loads(json.dumps(self.CASES[name]))      # as a host gets them
        expected = R.expected_reports(records)
        assert expected == self.told(self.manifest(records)), name
        assert all(set(report) == set(R.EXPECTED_KEYS) for report in expected) and expected

    def test_the_cases_tell_what_they_say(self):
        """The cases above are compared with the command; here, what each one gives."""
        def of(name):
            return R.expected_reports(self.CASES[name])
        assert [(r['grade'], r['mark']) for r in of('the highest total')] == [(3.0, 20.0)]
        assert [(r['grade'], r['mark']) for r in of('the earliest of two equal totals')] == [(2.0, 10.0)]
        assert [r['mark'] for r in of('the first of two equal totals at one second')] == [11.0]
        assert [(r['login'], r['mark']) for r in of('two projects on two hosts')] == [('alice', 13.3)]
        assert [(r['lab_name'], r['login'], r['grade']) for r in of('two labs and two students')] == [
            ('sre/dhcp', 'alice', 2.0), ('sre/dhcp', 'bob', 3.0), ('sre/sub/tcp', 'alice', 1.0), ('sre/sub/tcp', 'bob', 0.0)]
        assert [r['email'] for r in of('one address whatever its case')] == ['Alice@Example.org']
        assert [r['email'] for r in of('two addresses')] == [''] == [r['email'] for r in of('no address')]
        assert [r['email'] for r in of('an address told once')] == ['alice@example.org']
        assert [(r['fullname'], r['grade']) for r in of('the first full name told')] == [('Alice A', 3.0)]
        assert [r['fullname'] for r in of('no full name')] == ['']
        assert [(r['mark'], r['maximum_mark']) for r in of('no mark')] == [(None, None)]

    def test_records_the_table_never_gives(self):
        """What no row holds, but a record could: no total, no date, numbers that are none, a
        project name that is not one; nothing raises, and nothing but a finite number goes out."""
        odd = [evaluation(grade=None, max_grade=None, mark='12', maximum_mark=True), evaluation(grade=None),
               evaluation(mark=7.0), evaluation(mark=8.0)]
        for rec, date in zip(odd, (7, '', 'not a date', None)):
            rec['eval_date'] = date
        # the two records with a total have no date one can read: the first of them is taken
        assert R.expected_reports(odd) == [{'login': 'alice', 'fullname': 'Alice', 'email': 'alice@example.org',
                                            'lab_name': 'sre/dhcp', 'grade': 1.0, 'max_grade': 3.0, 'mark': 7.0,
                                            'maximum_mark': 20.0}]
        report = R.expected_reports(odd[:2])[0]
        assert (report['grade'], report['max_grade'], report['mark'], report['maximum_mark']) == (0.0, 0.0, None, None)
        report = R.expected_reports([evaluation(grade=float('nan'), mark=float('inf'), maximum_mark=float('-inf'))])[0]
        assert (report['grade'], report['max_grade'], report['mark'], report['maximum_mark']) == (0.0, 3.0, None, None)
        assert [r['lab_name'] for r in R.expected_reports([record(running_lab_name='odd.py'), record(running_lab_name=None)])] == ['', 'odd']
        assert [(r['login'], r['fullname']) for r in R.expected_reports([record(login=None, fullname=None)])] == [('', '')]
        assert R.expected_reports([]) == []
        # a record without a date is the earliest of its total, as the command has it
        dated, undated = evaluation(mark=1.0), evaluation(mark=2.0)
        undated['eval_date'] = ''
        assert R.expected_reports([dated, undated])[0]['mark'] == 2.0

    def test_digest(self):
        """One digest for one list of reports, whatever the kind of a whole number and the order
        of the keys; another one as soon as a value differs."""
        reports = R.expected_reports(self.CASES['two labs and two students'])
        digest = R.expected_digest(reports)
        assert re.fullmatch(r'[0-9a-f]{64}', digest) and R.expected_digest(json.loads(json.dumps(reports))) == digest
        assert R.expected_digest([dict(reversed(list(r.items()))) for r in reports]) == digest
        whole = [evaluation(grade=3, max_grade=3, mark=20, maximum_mark=20)]
        assert R.expected_digest(R.expected_reports(whole)) == R.expected_digest(
            R.expected_reports([evaluation(grade=3.0, max_grade=3.0, mark=20.0, maximum_mark=20.0)]))
        seen = {digest, R.expected_digest([]), R.expected_digest(reports[:-1]), R.expected_digest(reports[::-1])}
        for key in R.EXPECTED_KEYS:
            for other in ('x', 7.5, None):
                changed = [dict(reports[0], **{key: other})] + reports[1:]
                if changed != reports:
                    seen.add(R.expected_digest(changed))
        assert len(seen) == 4 + 3 * len(R.EXPECTED_KEYS)
        assert R.expected_digest(R.expected_reports([evaluation('\udcff')]))       # a name that is no text


class TestSink:
    """The sink of accessdb.py on the archives table: its own statements and words."""

    def test_rows_written_in_the_archives_table(self, caplog):
        server = FakeServer()
        cfg = config(table='access_log')
        sink = DatabaseSink(cfg, connect=server.connect, transient=(Down,), spec=R.table_spec(ArchivesConfig()))
        sink.start()
        assert sink.table == 'archives' and sink.describe() == 'database sre on db.example.org:3306 (table archives, rows kept forever)'
        assert sink.put_row(R.row_of_record('a01', record()))
        assert sink.put_row(R.row_of_record('a01', record(archive='x' + NAME, login='bob')))
        assert sink.flush(5)
        assert server.created == 1 and server.statements_of('CREATE TABLE')[0][1].startswith('CREATE TABLE IF NOT EXISTS `archives`')
        kind, sql, rows = server.statements_of('INSERT')[-1]
        assert kind == 'many' and sql.startswith('INSERT IGNORE INTO `archives` (ts, host, archive') and len(rows) == 2
        assert [r[6] for r in server.committed] == ['alice', 'bob']
        assert not server.statements_of('DELETE')                      # keep = 0: no purge
        assert not server.statements_of('SELECT ts, host')             # a table just created is not probed for its columns
        # a refused row is named by its archive and login
        server.fail_next.append((lambda sql, args: sql.startswith('INSERT') and isinstance(args, list), Broken(1406, 'too long')))
        server.fail_next.append((lambda sql, args: sql.startswith('INSERT') and isinstance(args, tuple), Broken(1406, 'too long')))
        with caplog.at_level(logging.WARNING, logger='sreweb.portal'):
            sink.put_row(R.row_of_record('a01', record(archive='y' + NAME, login='carol')))
            assert sink.flush(5)
        assert any('archives database: row dropped' in r.message and f'archive=y{NAME} login=carol' in r.message
                   for r in caplog.records)
        sink.close()

    def test_table_of_an_older_release_keeps_the_rows(self, caplog):
        """An existing table is probed for the columns of the rows; one missing (the table was
        created before canonical_lab) fails the connection: the rows wait, one warning names the
        ALTER TABLE, and the writes resume once the column is there."""
        server = FakeServer(table_exists=True)
        server.missing_columns = True
        sink = DatabaseSink(config(), connect=server.connect, transient=(Down,), spec=R.table_spec(ArchivesConfig()),
                            sleep=lambda seconds: time.sleep(0.001))
        sink.start()
        with caplog.at_level(logging.WARNING, logger='sreweb.portal'):
            assert sink.put_row(R.row_of_record('a01', record()))
            assert not sink.flush(0.5)
        probes = server.statements_of('SELECT ts, host, archive, rln, lab, canonical_lab')
        assert probes and probes[0][1].endswith('FROM `archives` LIMIT 0') and not server.committed
        status = sink.status()                                     # the row waits in the writer's batch
        assert status['connected'] is False and status['dropped'] == 0
        assert status['last_error'].startswith('the table archives lacks a column') and 'ALTER TABLE' in status['last_error']
        warnings = [r.message for r in caplog.records if 'lacks a column' in r.message]
        assert len(warnings) == 1 and warnings[0].startswith('archives database: the table archives lacks a column')
        assert not server.statements_of('INSERT')
        server.missing_columns = False                                 # the administrator altered the table
        assert sink.flush(5)
        assert [r[6] for r in server.committed] == ['alice'] and sink.status()['connected'] is True
        sink.close()

    def test_purge_of_keep_days(self):
        server = FakeServer(table_exists=True)
        now = [time.time()]
        sink = DatabaseSink(config(), connect=server.connect, transient=(Down,), clock=lambda: now[0],
                            spec=R.table_spec(ArchivesConfig(keep=30)))
        sink.start()
        server.purge_counts = [3]
        sink.put_row(R.row_of_record('a01', record()))
        wait_until(lambda: server.statements_of('DELETE'))
        kind, sql, args = server.statements_of('DELETE')[0]
        assert sql.startswith('DELETE FROM `archives` WHERE ts < %s') and args == (utc_datetime(now[0] - 30 * 86400),)
        sink.close()


STORED_TS = datetime(2026, 10, 25, 8, 1, 2)          # the UTC DATETIME(3) of the row of NAME
OTHER_RLN = '20261025100000@@@sre@dhcp.py@@@bob'


def stored(row_id=7, rln=RLN, **over) -> tuple:
    """The ``_STORED_COLUMNS`` of a row of the table: what the first collection wrote."""
    row = {'id': row_id, 'rln': rln, 'ts': STORED_TS, 'host': 'a01', 'canonical_lab': 'sre/dhcp.py',
           'fullname': 'Alice Directory', 'grp': 'INFO1',
           'details': json.dumps({'managed': True, 'elements': [{'key': 'old', 'grade': 1.0}], 're_eval_date': None})}
    row.update(over)
    return tuple(row[c] for c in R._STORED_COLUMNS)


def re_evaluation(**over) -> dict:
    """The record ``sre re-eval --update-web`` queued for NAME on another host, later: new
    results, and what that host makes of the rest (its clock, its lab tree, no project)."""
    return record(**{'grade': 3.0, 'mark': 20.0, 'error_count': 0, 'warning_count': 0, 'errors': [],
                     're_eval_date': '2026-11-10T09:00:00', 'eval_date': '2026-10-25T11:01:02+03:00',
                     'fullname': 'alice a', 'group': '', 'managed': False, 'canonical_lab': 's3/r306/dhcp.py',
                     'elements': [{'key': 'new', 'grade': 3.0}], **over})


#: When the portal applies a re-evaluation, in these tests (seconds since the epoch).
NOW = 1794300000.75


def updated(stored_row: tuple, rec: dict, sender: str = 'a01', now: float = NOW) -> tuple:
    """``updated_row`` for the stored columns of a row and a re-evaluation sent by *sender*."""
    return R.updated_row(dict(zip(R._STORED_COLUMNS, stored_row)), rec, updated_from=sender, now=now)


class TableServer(FakeServer):
    """The archives table as far as the re-evaluations go: ``rows`` maps an archive name to the
    stored columns of its row; ``SELECT_STORED`` reads one, a ``REPLACE`` joins the pending rows
    of its connection (committed, or rolled back, with it)."""

    def __init__(self, rows):
        super().__init__(table_exists=True)
        self.rows = dict(rows)

    def dispatch(self, cursor, sql, args) -> bool:
        if sql.startswith('SELECT id, rln'):
            row = self.rows.get(args[0])
            cursor._rows = [row] if row is not None else []
            return True
        if sql.startswith('REPLACE INTO'):
            cursor.conn.pending.append(tuple(args))
            cursor.rowcount = 2
            return True
        return False


class TestUpdates:
    """The re-evaluations of ``sre re-eval --update-web``: the row of an archive written again."""

    def test_statements(self):
        assert R.SELECT_STORED.format(table='archives') == \
            "SELECT id, rln, ts, host, canonical_lab, fullname, grp, details FROM `archives` WHERE archive = %s"
        replace = R.REPLACE.format(table='archives')
        assert replace.startswith("REPLACE INTO `archives` (id, ts, host, archive, rln, lab, canonical_lab, login,")
        assert replace.count('%s') == len(R.COLUMNS) + 1
        assert 'UPDATE' not in replace.upper().replace('REPLACE', '')     # the account has no UPDATE privilege

    def test_updated_row(self):
        """The results are the re-evaluation's; the id, the time, the host, the lab file, the
        student's name and group and the `managed` detail stay those of the stored row."""
        row = dict(zip(('id',) + R.COLUMNS, updated(stored(), re_evaluation())))
        details = json.loads(row.pop('details'))
        assert row == {'id': 7, 'ts': STORED_TS, 'host': 'a01', 'archive': NAME, 'rln': RLN, 'lab': 'sre/dhcp.py',
                       'canonical_lab': 'sre/dhcp.py', 'login': 'alice', 'fullname': 'Alice Directory', 'grp': 'INFO1',
                       'hostname': 'pool1', 'grade': 3.0, 'max_grade': 3.0, 'mark': 20.0, 'maximum_mark': 20.0,
                       'errors': 0, 'warnings': 0, 'exam': 0, 'auto_eval_count': 3}
        assert details['managed'] is True and details['re_eval_date'] == '2026-11-10T09:00:00'
        assert details['elements'] == [{'key': 'new', 'grade': 3.0}] and details['errors'] == []
        assert set(details) == (set(R.DETAIL_KEYS) - OPTIONAL_DETAILS) | set(R.PORTAL_DETAIL_KEYS)
        assert (details['updated_from'], details['updated_at']) == ('a01', int(NOW))
        # what the evaluation would have given without hints is the re-evaluation's too: written by
        # it for an archive of before the keys, gone when the lab graded again has free hints
        first = stored(details=json.dumps({'managed': True, 'elements': []}))
        written = json.loads(updated(first, re_evaluation(**WITHOUT_HINTS))[-1])
        assert {key: written[key] for key in WITHOUT_HINTS} == WITHOUT_HINTS
        first = stored(details=json.dumps({'managed': True, 'elements': [], **WITHOUT_HINTS}))
        assert not set(WITHOUT_HINTS) & set(json.loads(updated(first, re_evaluation())[-1]))
        # the hints are those of the archive the re-evaluation read, as its record gives them
        again = dict(zip(('id',) + R.COLUMNS, updated(stored(), re_evaluation(hints=HINTS_TAKEN))))
        assert json.loads(again['details'])['hints'] == HINTS_TAKEN
        # what the script of the lab adjusted at the start of the project is the one the
        # re-evaluation read in the archive: written for a row of before, gone when it tells none
        first = stored(details=json.dumps({'managed': True, 'elements': []}))
        written = json.loads(updated(first, re_evaluation(adjusted_parameters=ADJUSTED))[-1])
        assert written['adjusted_parameters'] == ADJUSTED and written['managed'] is True
        first = stored(details=json.dumps({'managed': True, 'elements': [], 'adjusted_parameters': ADJUSTED}))
        assert 'adjusted_parameters' not in json.loads(updated(first, re_evaluation())[-1])

    def test_where_a_re_evaluation_came_from(self):
        """A replaced row keeps the host that reported the evaluation and says, in its details,
        which host sent the re-evaluation and when the portal applied it: the portal's own
        knowledge, whatever the record of the host claims; the last re-evaluation's."""
        row = dict(zip(('id',) + R.COLUMNS, updated(stored(), re_evaluation(updated_from='a01', updated_at=1), sender='b02')))
        details = json.loads(row['details'])
        assert row['host'] == 'a01' and (details['updated_from'], details['updated_at']) == ('b02', 1794300000)
        once = stored(details=row['details'])
        twice = json.loads(updated(once, re_evaluation(), sender='c03', now=NOW + 60)[-1])
        assert (twice['updated_from'], twice['updated_at']) == ('c03', 1794300060) and twice['managed'] is True
        # cut as the column of the host is, so that it reads as the `host` of a row does
        assert json.loads(updated(stored(), re_evaluation(), sender='h' * 70)[-1])['updated_from'] == 'h' * 64
        # a row whose details are too large: said all the same
        big = re_evaluation(elements=[{'key': 'k', 'description': 'x' * 300} for _ in range(5000)])
        cut = json.loads(updated(stored(), big, sender='b02')[-1])
        assert cut['truncated'] is True and cut['updated_from'] == 'b02' and cut['managed'] is True

    def test_updated_row_of_a_row_without_the_detail(self):
        """A row whose details say nothing of `managed` (or cannot be read) gets none from the
        re-evaluating host, which never ran the project."""
        for details in (json.dumps({'elements': []}), '', 'not JSON', b'{"elements": []}', json.dumps([1])):
            row = updated(stored(details=details), re_evaluation())
            assert 'managed' not in json.loads(row[-1]) and row[0] == 7

    def test_replaced_absent_refused(self):
        absent, other = '20261025100202_' + RLN + '.zst', '20261025100302_' + RLN + '.zst'
        server = TableServer({NAME: stored(), other: stored(row_id=9, rln=OTHER_RLN)})
        reader = R.ArchiveDatabase('archives', connect=server.connect)
        outcomes = reader.apply_updates_sync([re_evaluation(), re_evaluation(archive=absent),
                                              re_evaluation(archive=other)], host='a01')
        assert outcomes == {NAME: R.UPDATE_REPLACED, absent: R.UPDATE_ABSENT, other: R.UPDATE_REFUSED}
        assert [(s[1].split(' ')[0], s[2][0]) for s in server.statements] == [
            ('SELECT', NAME), ('REPLACE', 7), ('SELECT', absent), ('SELECT', other)]
        assert len(server.committed) == 1 and server.committed[0][:4] == (7, STORED_TS, 'a01', NAME)
        assert server.connects == 1 and server.closed == 1               # one transaction for the batch
        assert not server.statements_of('INSERT')                        # nothing is ever added

    def test_a_row_another_host_reported(self):
        """A host replaces the evaluations it reported itself.  A re-evaluation it sends for an
        evaluation another host reported changes nothing, whatever its record says, unless the
        site lets that host replace the evaluations of the others (``any_host``)."""
        mine, theirs = '20261025100202_' + RLN + '.zst', '20261025100302_' + RLN + '.zst'
        rows = {NAME: stored(), mine: stored(row_id=8, host='b02'), theirs: stored(row_id=9, rln=OTHER_RLN, host='c03')}
        server = TableServer(rows)
        reader = R.ArchiveDatabase('archives', connect=server.connect)
        batch = [re_evaluation(hostname='a01', updated_from='a01'), re_evaluation(archive=mine), re_evaluation(archive=theirs)]
        outcomes = reader.apply_updates_sync(batch, host='b02', now=NOW)
        # (a row of another project is refused as such, on any host)
        assert outcomes == {NAME: R.UPDATE_FOREIGN, mine: R.UPDATE_REPLACED, theirs: R.UPDATE_REFUSED}
        assert [(s[1].split(' ')[0], s[2][0]) for s in server.statements] == [
            ('SELECT', NAME), ('SELECT', mine), ('REPLACE', 8), ('SELECT', theirs)]
        assert len(server.committed) == 1 and server.committed[0][:4] == (8, STORED_TS, 'b02', mine)
        assert json.loads(server.committed[0][-1])['updated_from'] == 'b02'
        # the names are compared as they are written, and the one of the row is the whole of it
        for sender in ('A01', 'a0', 'a011', '', ' a01', 'a01 '):
            server = TableServer(rows)
            reader = R.ArchiveDatabase('archives', connect=server.connect)
            assert reader.apply_updates_sync([re_evaluation()], host=sender) == {NAME: R.UPDATE_FOREIGN}, sender
            assert server.committed == [] and not server.statements_of('REPLACE')
        # a name longer than the column of the host is known by what the column holds of it
        server = TableServer({NAME: stored(host='h' * 64)})
        reader = R.ArchiveDatabase('archives', connect=server.connect)
        assert reader.apply_updates_sync([re_evaluation()], host='h' * 70) == {NAME: R.UPDATE_REPLACED}
        assert json.loads(server.committed[0][-1])['updated_from'] == 'h' * 64
        # a host the site names: every row, which goes on naming the host that reported it
        server = TableServer(rows)
        reader = R.ArchiveDatabase('archives', connect=server.connect)
        outcomes = reader.apply_updates_sync(batch, host='b02', any_host=True, now=NOW)
        assert outcomes == {NAME: R.UPDATE_REPLACED, mine: R.UPDATE_REPLACED, theirs: R.UPDATE_REFUSED}
        first, second = server.committed
        assert first[:4] == (7, STORED_TS, 'a01', NAME) and second[:4] == (8, STORED_TS, 'b02', mine)
        details = json.loads(first[-1])
        assert (details['updated_from'], details['updated_at']) == ('b02', int(NOW))

    def test_the_sender_is_always_told(self):
        """No call replaces a row without naming the host the re-evaluation came from; the time
        written is the clock's when none is given."""
        server = TableServer({NAME: stored()})
        reader = R.ArchiveDatabase('archives', connect=server.connect)
        with pytest.raises(TypeError):
            reader.apply_updates_sync([re_evaluation()])
        with pytest.raises(TypeError):
            reader.apply_updates_sync([re_evaluation()], 'a01')
        with pytest.raises(TypeError):
            run(reader.apply_updates([re_evaluation()]))
        with pytest.raises(TypeError):
            R.updated_row(dict(zip(R._STORED_COLUMNS, stored())), re_evaluation())
        assert server.statements == []
        before = time.time()
        assert reader.apply_updates_sync([re_evaluation()], host='a01') == {NAME: R.UPDATE_REPLACED}
        assert int(before) <= json.loads(server.committed[0][-1])['updated_at'] <= time.time()

    def test_nothing_changed_when_a_statement_fails(self):
        later = '20261025100202_' + RLN + '.zst'
        server = TableServer({NAME: stored(), later: stored(row_id=8)})
        reader = R.ArchiveDatabase('archives', connect=server.connect)
        refused = [0]

        def second_replace(sql, args):
            refused[0] += sql.startswith('REPLACE')
            return refused[0] == 2

        server.fail_next.append((second_replace, Broken(1142, "REPLACE command denied to user 'sre_web'")))
        with pytest.raises(HistoryError, match='REPLACE command denied'):
            reader.apply_updates_sync([re_evaluation(), re_evaluation(archive=later)], host='a01')
        assert server.committed == [] and server.closed == 1             # the first REPLACE rolled back
        server.down = True
        with pytest.raises(HistoryError, match="Can't connect"):
            reader.apply_updates_sync([re_evaluation()], host='a01')

    def test_async(self):
        server = TableServer({NAME: stored()})
        reader = R.ArchiveDatabase('archives', connect=server.connect)
        assert run(reader.apply_updates([re_evaluation()], host='a01')) == {NAME: R.UPDATE_REPLACED}
        assert run(reader.apply_updates([], host='a01')) == {}
        assert run(reader.apply_updates([re_evaluation()], host='b02')) == {NAME: R.UPDATE_FOREIGN}
        assert run(reader.apply_updates([re_evaluation()], host='b02', any_host=True)) == {NAME: R.UPDATE_REPLACED}
        assert [json.loads(row[-1])['updated_from'] for row in server.committed] == ['a01', 'b02']


class FakeResponse(FakeAnswer):
    """What an agent answers: a status and the JSON text of its data, read by the portal's own
    reader of the answers of the hosts."""


class FakeSession:
    """``get()`` answers ``pages(after)`` -> (status, data) and records the calls.  The
    re-evaluations of the host (``/v1/archives/updates``) are apart: ``updates(after)`` answers
    the GETs, recorded in ``update_calls``, and ``ack(done)`` the POSTs, recorded in ``acks``."""

    def __init__(self, pages, updates=None, ack=None):
        self.pages = pages
        self.updates = updates
        self.ack = ack or (lambda done: (200, {'removed': len(done)}))
        self.calls = []
        self.update_calls = []
        self.acks = []

    def get(self, url, headers=None, params=None, timeout=None):
        if url.endswith('/v1/archives/updates'):
            self.update_calls.append((url, params['after'], params['limit']))
            return FakeResponse(*self.updates(params['after']))
        self.calls.append((url, params['after'], params['limit']))
        status, data = self.pages(params['after'])
        return FakeResponse(status, data)

    def post(self, url, headers=None, json=None, timeout=None):
        assert url.endswith('/v1/archives/updates')
        self.acks.append((url, json['done']))
        return FakeResponse(*self.ack(json['done']))


class FakePool:
    def __init__(self, session, names=('a01',)):
        self.session = session
        self.hosts = {n: HostConfig(name=n, url=f'http://{n}:8451', token='t' * 32) for n in names}
        self.status = {n: HostStatus(reachable=True) for n in names}

    host_answer_limit = HOST_ANSWER_DEFAULT
    read_answer = Pool.read_answer

    @staticmethod
    def headers(host, identity=None):
        return {'Authorization': 'Bearer x'}


class FakeSink:
    def __init__(self):
        self.rows = []

    def put_row(self, row):
        self.rows.append(row)
        return True


class FakeReader:
    """The cursors of the table, and its rows as far as the re-evaluations go: ``stored`` names
    the archives the table holds (the others are absent), ``refused`` those of another project,
    ``foreign`` those another host reported (replaced all the same for a host that may replace
    any); ``applied`` records the batches and ``senders`` who sent each, and whether it may."""

    def __init__(self, cursors=None, fail=False, stored=(), refused=(), foreign=()):
        self._cursors = cursors or {}
        self.fail = fail
        self.calls = 0
        self.stored = set(stored)
        self.refused = set(refused)
        self.foreign = set(foreign)
        self.applied = []
        self.senders = []
        self.fail_updates = False

    async def cursors(self):
        self.calls += 1
        if self.fail:
            raise HistoryError("down")
        return dict(self._cursors)

    async def apply_updates(self, records, *, host, any_host=False):
        if self.fail_updates:
            raise HistoryError("Can't connect to MySQL server")
        self.applied.append([r['archive'] for r in records])
        self.senders.append((host, any_host))
        return {r['archive']: R.UPDATE_REFUSED if r['archive'] in self.refused
                else R.UPDATE_FOREIGN if r['archive'] in self.foreign and not any_host
                else R.UPDATE_REPLACED if r['archive'] in self.stored | self.foreign else R.UPDATE_ABSENT for r in records}


def run(coro):
    return asyncio.run(coro)


class TestCollector:
    def test_cursors_then_pages(self, caplog):
        """The cursors read once from the database, then the pages of each host until the agent
        says no more, the cursor following the last name listed (an unreadable archive gives no
        record but is passed), the rows queued in the sink."""
        names = [f'2026102510010{i}_{RLN}.zst' for i in range(4)]

        def pages(after):
            listed = [n for n in names if n > after][:2]
            records = [record(archive=n) for n in listed if not n.startswith('20261025100102')]  # one unreadable
            return 200, {'archives': records, 'more': len([n for n in names if n > after]) > 2, 'last': listed[-1] if listed else ''}

        session = FakeSession(pages)
        pool = FakePool(session, names=('a01', 'b02'))
        pool.status['b02'] = HostStatus(reachable=False)
        sink, reader = FakeSink(), FakeReader({'a01': names[0], 'zzz': 'old'})
        collector = R.ArchiveCollector(pool, sink, reader, interval=1.0, page=2)

        async def go():
            await collector.tick()
            assert reader.calls == 1 and collector.cursors['a01'] == names[3] and collector.cursors['zzz'] == 'old'
            assert [c[1] for c in session.calls] == [names[0], names[2]] and all(c[2] == '2' for c in session.calls)
            assert [r[2] for r in sink.rows] == [names[1], names[3]] and collector.collected == 2
            assert all(c[0].startswith('http://a01:') for c in session.calls)         # b02 is not reachable
            await collector.tick()                                                   # nothing new
            assert reader.calls == 1 and len(session.calls) == 3 and len(sink.rows) == 2 and collector.ticks == 2
            assert collector.status() == {'hosts': 2, 'collected': 2, 'updated': 0, 'ticks': 2, 'cursors_known': True,
                                          'refused': []}
        run(go())

    def test_calls_per_tick_cap(self):
        names = [f'20261025{i:06d}_{RLN}.zst' for i in range(10)]

        def pages(after):
            listed = [n for n in names if n > after][:1]
            return 200, {'archives': [record(archive=n) for n in listed], 'more': len(listed) == 1
                         and listed[-1] != names[-1], 'last': listed[-1] if listed else ''}

        session = FakeSession(pages)
        sink = FakeSink()
        collector = R.ArchiveCollector(FakePool(session), sink, FakeReader(), page=1, calls_per_tick=3)

        async def go():
            await collector.tick()
            assert len(session.calls) == 3 and len(sink.rows) == 3 and collector.cursors['a01'] == names[2]
            await collector.tick()
            assert len(sink.rows) == 6
        run(go())

    def test_database_down_then_agent_failures(self, caplog):
        """Nothing is collected until the cursors are known; a host that fails (an agent without
        the route, a bad answer) is warned about once and skipped."""
        answers = {'a01': (404, {'error': 'not found'}), 'b02': (200, ['not', 'a', 'dict'])}
        session = FakeSession(lambda after: (200, {'archives': []}))
        pool = FakePool(session, names=('a01', 'b02'))
        session.get = lambda url, headers=None, params=None, timeout=None: FakeResponse(*answers[url.split('/')[2].split(':')[0]])
        reader = FakeReader(fail=True)
        collector = R.ArchiveCollector(pool, FakeSink(), reader)

        async def go():
            with caplog.at_level(logging.WARNING, logger='sreweb.portal'):
                await collector.tick()
                await collector.tick()
                assert collector.cursors is None and reader.calls == 2 and collector.ticks == 0
                assert sum('cannot read the cursors' in r.message for r in caplog.records) == 1    # warned once
                reader.fail = False
                await collector.tick()
                await collector.tick()
            assert collector.cursors == {} and collector.ticks == 2
            messages = [r.message for r in caplog.records]
            assert sum('a01: no /v1/archives' in m for m in messages) == 1
            assert sum('b02: GET /v1/archives: not a JSON object' in m for m in messages) == 1
        run(go())

    def test_a_page_the_portal_does_not_take(self, caplog):
        """A page of the archives of a host that is too long, nested too deep, with a number
        that is not finite or not JSON: nothing of it is stored and the cursor of that host
        stays, the other hosts are collected, one warning per host and reason; the same for
        the list of its re-evaluations."""
        names = [f'2026102510010{i}_{RLN}.zst' for i in range(2)]
        good = {'archives': [record(archive=n) for n in names], 'more': False, 'last': names[-1], 'updates': 1}
        text = json.dumps(good).encode()
        answers = {'a01': (200, good), 'b02': (200, good)}
        session = FakeSession(lambda after: (200, {'archives': []}), updates=lambda after: answers['updates'])
        pool = FakePool(session, names=('a01', 'b02'))
        pool.host_answer_limit = 1 << 20

        def page(after):
            listed = [n for n in names if n > after]
            return 200, {'archives': [record(archive=n) for n in listed], 'more': False,
                         'last': listed[-1] if listed else '', 'updates': 0}

        def get(url, headers=None, params=None, timeout=None):
            if url.endswith('/v1/archives/updates'):
                return FakeResponse(*answers['updates'])
            answer = answers[url.split('/')[2].split(':')[0]]
            return FakeResponse(*(answer(params['after']) if callable(answer) else answer))
        session.get = get
        not_taken = [(Body(text), 'answer that is not declared as JSON'), (b'{', 'answer that is not JSON'),
                     (nested(65), 'JSON nested deeper than 64 levels'),
                     (text.replace(b'"updates": 1', b'"updates": NaN'), 'JSON with a number that is not finite'),
                     (text + b' ' * ((1 << 20) + 1 - len(text)),
                      'answer longer than 1048576 bytes ([limits] max_host_answer)')]
        assert text.count(b'"updates": 1') == 1

        async def go():
            for raw, reason in not_taken:
                sink, reader = FakeSink(), FakeReader()
                collector = R.ArchiveCollector(pool, sink, reader)
                answers.update(a01=(200, raw), b02=page, updates=(200, {'updates': []}))
                caplog.clear()
                with caplog.at_level(logging.WARNING, logger='sreweb.portal'):
                    await collector.tick()
                    await collector.tick()
                assert [r.getMessage() for r in caplog.records] == [f"archives: a01: GET /v1/archives failed: {reason}"], raw
                assert [r[1] for r in sink.rows] == ['b02', 'b02'] and collector.cursors == {'b02': names[-1]}
                # the re-evaluations a host announces, then lists in an answer that is not taken
                answers.update(a01=(200, {'archives': [], 'updates': 1}), updates=(200, raw))
                caplog.clear()
                with caplog.at_level(logging.WARNING, logger='sreweb.portal'):
                    await collector.tick()
                    await collector.tick()
                assert [r.getMessage() for r in caplog.records] == [
                    f"archives: a01 (re-evaluations): GET /v1/archives/updates failed: {reason}"], raw
                assert reader.applied == [] and collector.updated == 0
            # an error of the host: its first characters, and no more than that is read of it
            for path, key in (('/v1/archives', 'a01'), ('/v1/archives/updates', 'a01 (re-evaluations)')):
                refusals = []
                real = session.get

                def get(url, real=real, path=path, refusals=refusals, **kw):
                    if url.endswith(path) and '//a01' in url:
                        refusals.append(FakeResponse(500, raw=b'x' * 100000, content_type='text/plain'))
                        return refusals[-1]
                    return real(url, **kw)
                session.get = get
                collector = R.ArchiveCollector(pool, FakeSink(), FakeReader())
                answers.update(a01=(200, {'archives': [], 'updates': 1}), b02=page, updates=(200, {'updates': []}))
                caplog.clear()
                with caplog.at_level(logging.WARNING, logger='sreweb.portal'):
                    await collector.tick()
                    await collector.tick()
                session.get = real
                assert [r.getMessage() for r in caplog.records] == [
                    f"archives: {key}: GET {path} answered 500: " + 'x' * 200], path
                assert [refusal.content.asked for refusal in refusals] == [800, 800], path
            # the longest page taken: exactly the limit
            sink = FakeSink()
            collector = R.ArchiveCollector(pool, sink, FakeReader())
            answers.update(a01=(200, text + b' ' * ((1 << 20) - len(text))), b02=(200, {'archives': []}),
                           updates=(200, {'updates': []}))
            await collector.tick()
            assert [r[1] for r in sink.rows] == ['a01', 'a01']
        run(go())

    # -- the re-evaluations (`sre re-eval --update-web`) --

    NAMES = [f'2026102510010{i}_{RLN}.zst' for i in range(4)]

    @staticmethod
    def _announcing(count):
        """The archive pages of a host with nothing new, saying *count* re-evaluations wait."""
        return lambda after: (200, {'archives': [], 'more': False, 'last': '', 'updates': count})

    @classmethod
    def _updates(cls, names=None, page=2):
        names = cls.NAMES if names is None else names

        def updates(after):
            left = [n for n in names if n > after]
            listed = left[:page]
            return 200, {'updates': [{'token': f't-{n[:14]}', 'record': record(archive=n)} for n in listed],
                         'more': len(left) > page, 'last': listed[-1] if listed else ''}
        return updates

    def test_re_evaluations_asked_only_when_announced(self):
        """An older agent says nothing of them, and most hosts hold none: no call for those."""
        for answer in ({'archives': [], 'more': False, 'last': ''},
                       {'archives': [], 'more': False, 'last': '', 'updates': 0},
                       {'archives': [], 'more': False, 'last': '', 'updates': 'many'}):
            session = FakeSession(lambda after, answer=answer: (200, answer), updates=self._updates())
            collector = R.ArchiveCollector(FakePool(session), FakeSink(), FakeReader())
            run(collector.tick())
            assert len(session.calls) == 1 and session.update_calls == [] and session.acks == []

    def test_re_evaluations_applied_then_acknowledged(self, caplog):
        """The pages of the host's updates, each applied to the table then acknowledged: the
        replaced ones and the one refused for good; the one whose evaluation is not in the table
        stays on the host, told once.  Nothing goes through the sink."""
        n = self.NAMES
        session = FakeSession(self._announcing(4), updates=self._updates())
        sink, reader = FakeSink(), FakeReader(stored={n[0], n[3]}, refused={n[1]})
        collector = R.ArchiveCollector(FakePool(session), sink, reader, page=2)
        url = 'http://a01:8451/v1/archives/updates'

        async def go():
            with caplog.at_level(logging.INFO, logger='sreweb.portal'):
                await collector.tick()
                assert session.update_calls == [(url, '', '2'), (url, n[1], '2')]
                assert reader.applied == [[n[0], n[1]], [n[2], n[3]]]
                assert session.acks == [
                    (url, [{'archive': n[0], 'token': 't-20261025100100'}, {'archive': n[1], 'token': 't-20261025100101'}]),
                    (url, [{'archive': n[3], 'token': 't-20261025100103'}])]
                assert collector.updated == 2 and collector.status()['updated'] == 2
                assert reader.senders == [('a01', False), ('a01', False)] and collector.status()['refused'] == []
                assert sink.rows == [] and collector.collected == 0 and collector.cursors == {'a01': ''}
                await collector.tick()                       # the same answers: said once
            messages = [r.message for r in caplog.records]
            assert sum('a01: 1 evaluation(s) replaced by their re-evaluation' in m for m in messages) == 4
            assert sum(f'the re-evaluation of {n[1]} is dropped' in m for m in messages) == 2
            assert sum('a01 (re-evaluations): 1 re-evaluation(s) of evaluations that are not in the table' in m
                       for m in messages) == 1
        run(go())

    def test_the_sender_of_a_re_evaluation_and_what_the_site_lets_it_replace(self):
        """Each batch is given to the table with the name of the host it came from, and the hosts
        ``[archives] update_hosts`` names are the only ones said to replace the evaluations of
        any host."""
        for named, expected in (((), {('a01', False), ('b02', False)}), (('b02',), {('a01', False), ('b02', True)}),
                                (('b02', 'a01'), {('a01', True), ('b02', True)}),
                                (('B02', 'b0', 'b021', 'a01.example.org'), {('a01', False), ('b02', False)})):
            session = FakeSession(self._announcing(1), updates=self._updates(self.NAMES[:1]))
            reader = FakeReader(stored=set(self.NAMES))
            collector = R.ArchiveCollector(FakePool(session, names=('a01', 'b02')), FakeSink(), reader, update_hosts=named)
            run(collector.tick())
            assert set(reader.senders) == expected and len(reader.senders) == 2, named
        assert R.ArchiveCollector(FakePool(FakeSession(None)), FakeSink(), FakeReader()).update_hosts == frozenset()

    def test_re_evaluations_of_the_evaluations_of_another_host(self, caplog):
        """A host that may not replace the evaluations of the others sends re-evaluations of
        some: they are settled for good (the host is told to forget them, so that its own ones
        behind them are reached), warned about once per page with their number, and counted for
        the Archives page for an hour after the last."""
        n = self.NAMES
        clock = [1000.0]
        session = FakeSession(self._announcing(4), updates=self._updates())
        sink, reader = FakeSink(), FakeReader(stored={n[1]}, foreign={n[0], n[2], n[3]})
        collector = R.ArchiveCollector(FakePool(session), sink, reader, page=2, clock=lambda: clock[0])
        url = 'http://a01:8451/v1/archives/updates'
        dropped = 're-evaluation(s) dropped: another host reported their evaluations, and [archives] update_hosts does not name a01'

        async def go():
            with caplog.at_level(logging.INFO, logger='sreweb.portal'):
                await collector.tick()
                assert reader.applied == [[n[0], n[1]], [n[2], n[3]]]
                assert session.acks == [
                    (url, [{'archive': n[0], 'token': 't-20261025100100'}, {'archive': n[1], 'token': 't-20261025100101'}]),
                    (url, [{'archive': n[2], 'token': 't-20261025100102'}, {'archive': n[3], 'token': 't-20261025100103'}])]
                assert collector.updated == 1 and sink.rows == []
            messages = [r.message for r in caplog.records]
            assert [m for m in messages if 'dropped' in m] == [f'archives: a01: 1 {dropped}', f'archives: a01: 2 {dropped}']
            assert all(r.levelno == logging.WARNING for r in caplog.records if 'dropped' in r.message)
            assert not any('not in the table' in m for m in messages)          # none of them waits
            assert collector.status()['refused'] == [{'host': 'a01', 'count': 3, 'age_s': 0}]
            assert R.REFUSED_SHOWN == 3600
            clock[0] += 3599.4
            assert collector.refused() == [{'host': 'a01', 'count': 3, 'age_s': 3599}]
            await collector.tick()                                           # the host sends them again
            assert collector.refused() == [{'host': 'a01', 'count': 6, 'age_s': 0}]
            clock[0] += 3600
            await collector.tick()                                           # after an hour without one: counted anew
            assert collector.refused() == [{'host': 'a01', 'count': 3, 'age_s': 0}]
            clock[0] += 3599.6
            assert collector.status()['refused'] == [{'host': 'a01', 'count': 3, 'age_s': 3600}]
            clock[0] += 0.4                                                  # an hour after the last: no longer told
            assert collector.refused() == [] and collector.status()['refused'] == [] and collector._refused == {}
            await collector.tick()
            clock[0] -= 50                                                   # (a clock set back: never a negative age)
            assert collector.refused() == [{'host': 'a01', 'count': 3, 'age_s': 0}]
        run(go())

    def test_the_refusals_of_each_host(self):
        """One count per host, in the order of the names; a host that may replace any is never
        counted."""
        n = self.NAMES
        clock = [5000.0]
        session = FakeSession(self._announcing(4), updates=self._updates())
        reader = FakeReader(foreign=set(n))
        pool = FakePool(session, names=('b02', 'a01', 'c03'))
        collector = R.ArchiveCollector(pool, FakeSink(), reader, update_hosts=['c03'], clock=lambda: clock[0])
        run(collector.tick())
        assert collector.refused() == [{'host': 'a01', 'count': 4, 'age_s': 0}, {'host': 'b02', 'count': 4, 'age_s': 0}]
        assert collector.updated == 4                                         # those of c03

    def test_a_name_of_update_hosts_that_is_no_host_of_the_pool(self, caplog):
        """Said once, and again when the names change (a host removed from the pool by hand)."""
        session = FakeSession(self._announcing(0))
        pool = FakePool(session, names=('a01', 'b02'))
        collector = R.ArchiveCollector(pool, FakeSink(), FakeReader(), update_hosts=['zz9', 'b02', 'aa0'])
        said = '[archives] update_hosts names no host of the pool: '

        async def go():
            with caplog.at_level(logging.WARNING, logger='sreweb.portal'):
                await collector.tick()
                await collector.tick()
                assert [r.message for r in caplog.records if said in r.message] == [said + 'aa0, zz9']
                del pool.hosts['b02']
                await collector.tick()
                await collector.tick()
                assert [r.message for r in caplog.records if said in r.message] == [said + 'aa0, zz9', said + 'aa0, b02, zz9']
                caplog.clear()
                known = R.ArchiveCollector(FakePool(session, names=('a01', 'b02')), FakeSink(), FakeReader(),
                                           update_hosts=['b02'])
                await known.tick()
                assert not [r for r in caplog.records if said in r.message]
        run(go())

    def test_re_evaluations_wait_for_the_database(self, caplog):
        """The table cannot be written: nothing is acknowledged, the host keeps its updates and
        the next tick applies them."""
        session = FakeSession(self._announcing(2), updates=self._updates(self.NAMES[:2]))
        reader = FakeReader(stored=set(self.NAMES))
        reader.fail_updates = True
        collector = R.ArchiveCollector(FakePool(session), FakeSink(), reader)

        async def go():
            with caplog.at_level(logging.WARNING, logger='sreweb.portal'):
                await collector.tick()
                await collector.tick()
                assert session.acks == [] and collector.updated == 0 and len(session.update_calls) == 2
                assert sum('the re-evaluations cannot be stored' in r.message for r in caplog.records) == 1
                reader.fail_updates = False
                await collector.tick()
            assert [len(done) for _, done in session.acks] == [2] and collector.updated == 2
            assert collector.ticks == 3                      # a failure here never fails the collection
        run(go())

    def test_re_evaluations_applied_again_after_a_lost_acknowledgement(self, caplog):
        """The agent did not take the acknowledgement: it serves the same updates at the next
        tick, applied again (the same row written again) and acknowledged."""
        answers = [(500, {'error': 'boom'}), (200, {'removed': 1})]
        session = FakeSession(self._announcing(1), updates=self._updates(self.NAMES[:1]),
                              ack=lambda done: answers.pop(0))
        reader = FakeReader(stored=set(self.NAMES))
        collector = R.ArchiveCollector(FakePool(session), FakeSink(), reader)

        async def go():
            with caplog.at_level(logging.WARNING, logger='sreweb.portal'):
                await collector.tick()
                assert 'POST /v1/archives/updates answered 500' in caplog.text
                await collector.tick()
            assert reader.applied == [[self.NAMES[0]], [self.NAMES[0]]] and len(session.acks) == 2
        run(go())

    def test_re_evaluations_of_a_failing_agent(self, caplog):
        """A bad answer to the updates call is warned about once and costs the archives of the
        host nothing; entries that are no update are ignored; a tick asks a bounded number of
        pages."""
        names = [f'2026102510010{i}_{RLN}.zst' for i in range(2)]
        pages = lambda after: (200, {'archives': [record(archive=x) for x in names if x > after], 'more': False,
                                     'last': names[-1], 'updates': 5})
        session = FakeSession(pages, updates=lambda after: (200, ['not', 'a', 'dict']))
        sink, reader = FakeSink(), FakeReader(stored=set(self.NAMES))
        collector = R.ArchiveCollector(FakePool(session), sink, reader, page=1, calls_per_tick=2)

        async def go():
            with caplog.at_level(logging.WARNING, logger='sreweb.portal'):
                await collector.tick()
                await collector.tick()
                assert sum('GET /v1/archives/updates: not a JSON object' in r.message for r in caplog.records) == 1
                assert [r[2] for r in sink.rows] == names and collector.cursors['a01'] == names[-1]
                session.updates = lambda after: (200, {'updates': [
                    'x', {'token': 5, 'record': record()}, {'token': 't', 'record': 'r'},
                    {'token': 't', 'record': {'archive': NAME}}], 'more': False, 'last': NAME})
                await collector.tick()
                assert reader.applied == [] and session.acks == []
                session.updates = self._updates(page=1)
                before = len(session.update_calls)
                await collector.tick()
            assert len(session.update_calls) - before == 2 and reader.applied == [[self.NAMES[0]], [self.NAMES[1]]]
        run(go())

    def test_start_and_stop(self):
        session = FakeSession(lambda after: (200, {'archives': [], 'more': False, 'last': ''}))
        collector = R.ArchiveCollector(FakePool(session), FakeSink(), FakeReader(), interval=0.02)

        async def go():
            collector.start()
            await asyncio.sleep(0.1)
            await collector.stop()
            assert collector.ticks >= 2 and collector._task is None
            ticks = collector.ticks
            await asyncio.sleep(0.05)
            assert collector.ticks == ticks
        run(go())


class NewDatabase(FakeServer):
    """A database whose archives table may not exist yet: the cursors of the collector fail as
    MariaDB does (errno 1146) until it is created (the base server fails only the probe of
    ``ensure_table``), then answer ``rows``."""

    def __init__(self, table_exists=False, rows=()):
        super().__init__(table_exists=table_exists)
        self.rows = list(rows)

    def dispatch(self, cursor, sql, args) -> bool:
        if not sql.startswith('SELECT host, MAX(archive)'):
            return False
        if not self.table_exists:
            raise Broken(1146, "Table 'sre.archives' doesn't exist")
        cursor.description = [('host',), ('archive',)]
        cursor._rows = list(self.rows)
        return True


class TestCursorsOfANewDatabase:
    """The cursors are the first read of the collector, before it takes any archive, and the
    sink creates the table with its first row only: on a new database the read creates the
    table, or the collection never starts (a new portal, 2026-12-08: `Table 'sre.archives'
    doesn't exist` at every tick and an empty Archives page while the archives piled up on the
    host)."""

    def test_the_table_is_created_then_read(self, caplog):
        server = NewDatabase()
        reader = R.ArchiveDatabase('archives', connect=server.connect)
        with caplog.at_level(logging.INFO, logger='sreweb.portal'):
            assert reader.cursors_sync() == {}
        assert server.created == 1
        assert [s[1].split(' FROM ')[0] for s in server.statements] == [
            'SELECT 1', R.DDL.format(table='archives'), 'SELECT host, MAX(archive) AS archive']
        assert [r.message for r in caplog.records] == ['archives database: table archives created']
        assert server.connects == server.closed == 1
        server.rows = [('a01', NAME), ('', 'x'), ('b02', None)]
        assert reader.cursors_sync() == {'a01': NAME}
        assert server.created == 1                                    # read again, not created again

    def test_an_existing_table_is_only_read(self):
        server = NewDatabase(table_exists=True, rows=[('a01', NAME)])
        assert run(R.ArchiveDatabase('archives', connect=server.connect).cursors()) == {'a01': NAME}
        assert server.created == 0 and not server.statements_of('CREATE')

    def test_without_the_create_privilege(self):
        """An account that may not create the table (the table to be made by hand, as the
        documentation allows): the read fails as before, the server's message in the error."""
        server = NewDatabase()
        server.fail_next.append((lambda sql, args: sql.startswith('CREATE TABLE'),
                                 Broken(1142, "CREATE command denied to user 'sre_web'@'localhost' for table `archives`")))
        with pytest.raises(HistoryError, match='CREATE command denied'):
            R.ArchiveDatabase('archives', connect=server.connect).cursors_sync()
        assert server.created == 0 and server.connects == server.closed == 1

    def test_the_first_collection_of_a_new_database(self):
        """The store as the portal builds it (its reader, its sink, its collector) on one new
        database: the first tick creates the table, takes the archives of the host, and the
        sink writes them."""
        names = [f'2026102510010{i}_{RLN}.zst' for i in range(3)]

        def pages(after):
            listed = [n for n in names if n > after]
            return 200, {'archives': [record(archive=n) for n in listed], 'more': False,
                         'last': listed[-1] if listed else ''}

        server = NewDatabase()
        store = R.ArchiveStore(config(), ArchivesConfig(), connect=server.connect, transient=(Down,))
        store.open()

        async def go():
            store.start(FakePool(FakeSession(pages)))
            await store.tick()
            await store.stop()
        try:
            run(go())
            assert store.sink.flush(5)
        finally:
            store.close()
        assert server.created == 1 and [row[2] for row in server.committed] == names
        assert store.collector.cursors == {'a01': names[-1]} and store.collector.collected == 3


class TestConfig:
    BASE = {'secret': 's' * 32}

    def test_defaults_and_values(self):
        cfg = web_config_from_dict(dict(self.BASE))
        assert cfg.archives == ArchivesConfig() and cfg.archives.table == 'archives' and cfg.archives.keep == 0
        cfg = web_config_from_dict({**self.BASE, 'archives': {'table': 'evals', 'keep': 30, 'poll_interval': '2m'}})
        assert (cfg.archives.table, cfg.archives.keep, cfg.archives.poll_interval) == ('evals', 30, 120.0)

    def test_the_hosts_that_replace_the_evaluations_of_the_others(self, tmp_path):
        """``update_hosts``: none by default; names of hosts, not compared with the pool here (a
        host may be added by hand later)."""
        assert web_config_from_dict(dict(self.BASE)).archives.update_hosts == [] == ArchivesConfig().update_hosts
        named = web_config_from_dict({**self.BASE, 'archives': {'update_hosts': ['a01', 'later']}})
        assert named.archives.update_hosts == ['a01', 'later']
        for bad in ('a01', ['a01', 3], [''], [['a01']], {'a01': True}, 1, True, [None]):
            with pytest.raises(ConfigError, match='archives.update_hosts must be a list of host names'):
                web_config_from_dict({**self.BASE, 'archives': {'update_hosts': bad}})
        # the example file: the key is there, commented out, and reads as written once it is not
        text = shipped_examples.usable('web.toml')
        example = shipped_examples.usable_file(tmp_path / 'example', 'web.toml')
        assert load_web_config(example).archives.update_hosts == []
        line = '# update_hosts = ["a01"]\n'
        assert text.count(line) == 1 and text.index('[archives]') < text.index(line) < text.index('[groups]')
        copy = tmp_path / 'web.toml'
        copy.write_text(text.replace(line, line[2:]), encoding='utf-8')
        assert load_web_config(str(copy)).archives.update_hosts == ['a01']

    def test_the_hosts_that_build_the_reports(self, tmp_path):
        """``report_hosts``: none by default (any host of the pool); names of hosts, not compared
        with the pool here."""
        assert web_config_from_dict(dict(self.BASE)).archives.report_hosts == [] == ArchivesConfig().report_hosts
        named = web_config_from_dict({**self.BASE, 'archives': {'report_hosts': ['a01', 'later'], 'update_hosts': ['a02']}})
        assert (named.archives.report_hosts, named.archives.update_hosts) == (['a01', 'later'], ['a02'])
        for bad in ('a01', ['a01', 3], [''], [['a01']], {'a01': True}, 1, True, [None]):
            with pytest.raises(ConfigError, match='archives.report_hosts must be a list of host names'):
                web_config_from_dict({**self.BASE, 'archives': {'report_hosts': bad}})
        text = shipped_examples.usable('web.toml')
        example = shipped_examples.usable_file(tmp_path / 'example', 'web.toml')
        assert load_web_config(example).archives.report_hosts == []
        line = '# report_hosts = ["a01"]\n'
        assert text.count(line) == 1 and text.index('[archives]') < text.index(line) < text.index('[groups]')
        copy = tmp_path / 'web.toml'
        copy.write_text(text.replace(line, line[2:]), encoding='utf-8')
        loaded = load_web_config(str(copy)).archives
        assert loaded.report_hosts == ['a01'] and loaded.update_hosts == []

    def test_directory_of_the_archive_files(self, tmp_path):
        """``directory``: an absolute path, normalised; nothing is looked at when the file is
        loaded (a directory mounted after the portal starts must not stop it)."""
        assert web_config_from_dict(dict(self.BASE)).archives.directory == ''
        for given, kept in ((str(tmp_path), str(tmp_path)), ('/srv/sre-archives/', '/srv/sre-archives'),
                            ('/srv/./archives/../sre', '/srv/sre'), ('/nonexistent/not/mounted/yet', '/nonexistent/not/mounted/yet'),
                            ('', '')):
            cfg = web_config_from_dict({**self.BASE, 'archives': {'directory': given}})
            assert cfg.archives.directory == kept, given

    @pytest.mark.parametrize('given, kept', [
        ('/var/lib/sre/archives@@@day', '/var/lib/sre/archives'), ('/var/lib/sre/archives@@@day/', '/var/lib/sre/archives'),
        ('/srv/./x/../archives@@@day', '/srv/archives'), ('/srv/archives@@@days', '/srv/archives@@@days'),
        ('/srv/@@@day/archives', '/srv/@@@day/archives'), ('/@@@day', '/'),
        ('/var/lib/sre/archives@@@start', '/var/lib/sre/archives'), ('/var/lib/sre/archives@@@daystart', '/var/lib/sre/archives'),
        ('/srv/archives@@@day@@@start', '/srv/archives'), ('/srv/archives@@@daystart@@@start/', '/srv/archives'),
        ('/srv/archives@@@start@@@daystart', '/srv/archives'), ('/srv/x/../archives@@@start@@@day', '/srv/archives'),
        ('/srv/archives@@@started', '/srv/archives@@@started'), ('/srv/@@@start/archives', '/srv/@@@start/archives'),
        ('/srv/archives@@@start@@@x', '/srv/archives@@@start@@@x'),
    ])
    def test_directory_by_day(self, given, kept):
        """``directory`` written as the entry of archive_dirs of the hosts, with the suffixes of
        a directory that has subdirectories (per day, per project): the directory itself is
        what is read (a file is looked up by its name in the whole tree)."""
        assert web_config_from_dict({**self.BASE, 'archives': {'directory': given}}).archives.directory == kept

    def test_the_suffix_is_the_one_of_sre(self):
        """The portal imports nothing of SRE: its copy of the suffixes is kept equal here, and it
        drops them as SRE reads them (the same directory for every entry)."""
        from SRE import params
        from sreweb import config
        assert config.ARCHIVE_DIR_SUFFIXES == params.archive_dir_suffixes
        suffixes = ('',) + params.archive_dir_suffixes
        ends = [a + b + c for a in suffixes for b in suffixes for c in suffixes]
        # '': an entry that is nothing but suffixes, the first of which is then the name
        for directory in ('/srv/archives', '/srv/a@@@day/b', '/@@@start', '/srv/@@@daystart', '/srv/x@@@days', ''):
            for end in ends:
                for slash in ('', '/'):
                    entry = directory + end + slash
                    if not entry.strip('/'):
                        continue
                    where = params.split_archive_dir(entry)
                    expected = where.directory if where.structured else entry.rstrip('/')
                    assert config.without_archive_dir_suffixes(entry) == expected, entry

    @pytest.mark.parametrize('value', ['archives', './archives', '~/archives', 3, True, ['/srv/a'], '/srv/a\0b'])
    def test_directory_refused(self, value):
        with pytest.raises(ConfigError, match='archives.directory must be the absolute path'):
            web_config_from_dict({**self.BASE, 'archives': {'directory': value}})

    @pytest.mark.parametrize('data, key', [
        ({'archives': 3}, 'archives'), ({'archives': {'typo': 1}}, 'typo'), ({'archives': {'table': 'drop;'}}, 'table'),
        ({'archives': {'table': ''}}, 'table'), ({'archives': {'keep': -1}}, 'keep'), ({'archives': {'keep': True}}, 'keep'),
        ({'archives': {'poll_interval': 0}}, 'poll_interval'), ({'archives': {'poll_interval': 'soon'}}, 'poll_interval'),
    ])
    def test_refused(self, data, key):
        with pytest.raises(ConfigError, match=key):
            web_config_from_dict({**self.BASE, **data})
