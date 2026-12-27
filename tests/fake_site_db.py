"""A model of the tables of the portal's database for the tests of the Users page: the
connection log and the archives of the evaluations, behind the fake server of
test_web_accessdb.py and beside the custom groups of test_web_groups.py.

``SiteServer`` answers the statements the routes of the page send (``usersroutes.py``) from the
rows a test gave it, **as a real server would**: the text columns of the two tables compare
without the case (``utf8mb4_unicode_ci``), so ``login = 'bob'`` matches the rows of ``Bob``, and
only ``CAST(login AS BINARY) = 'bob'`` tells them apart.  A statement whose exact form the model
does not know, and that compares bytes as those of the page all do, is refused (an error of the
server) and kept in ``unknown``: a test ends by checking that list, so a statement changed in
the sources fails here instead of being answered by a guess.  The other statements the model
does not know (those of the collector of the archives, of the Archives page) keep the generic
answers of the base.  What a real MariaDB answers to the statements of the page is checked by
test_web_accessdb_live.py.

The rows: ``access_row()`` (a line of the connection log) and ``archive_row()`` (an evaluation,
from a record of the agent) build them; ids are given by the test (the order of the tables).
"""
import json
import re
from datetime import datetime, timezone

from sreweb.portal import accesshistory as H
from sreweb.portal import archives as R
from sreweb.portal.accessdb import utc_datetime

from test_web_accessdb import Broken, NAMES
from test_web_archives import hints_counted, json_value, record
from test_web_groups import FakeGroupsServer

ACCESS_TABLE, ARCHIVES_TABLE = 'access_log', 'archives'
ARCHIVE_NAMES = ('id', *R.COLUMNS)
#: errno of a statement the server cannot run (a syntax error): what an unknown statement gets
SYNTAX_ERROR = 1064


def access_row(row_id: int, at: float, event: str, login: str, *, addr='10.0.0.1', host='', rln='', lab='',
               status='', duration=None, **details) -> tuple:
    """A line of the connection log written at *at* (seconds since the epoch), in ``NAMES`` order."""
    return (row_id, utc_datetime(at), event, login, addr, host, rln, lab, status, duration, json.dumps(details))


def session_row(row_id: int, closed: float, login: str, *, seconds: float = 600, addr='10.0.0.1', role='student',
                name='', group='', reason='logout', requests=3, projects=()) -> tuple:
    """The closing line of a session of *login* that lasted *seconds* and ended at *closed*."""
    since = datetime.fromtimestamp(closed - seconds, timezone.utc).astimezone().strftime('%Y-%m-%dT%H:%M:%S%z')
    return access_row(row_id, closed, 'session_close', login, addr=addr, duration=float(seconds), role=role, name=name,
                      group=group, reason=reason, since=since, requests=requests, projects=list(projects))


def archive_row(row_id: int, at: float, login: str, lab: str = 'sre/dhcp.py', *, start: str = '20261025100000',
                host: str = 'a01', **over) -> tuple:
    """The row of an evaluation of *login* in *lab* made at *at*, of the project started at
    *start* (the 14 digits of a running lab name): ``(id, *COLUMNS)``, as the portal stores the
    record of an agent (*over*: the keys of the record)."""
    rln = f"{start}@@@{lab.replace('/', '@')}@@@{login}"
    when = datetime.fromtimestamp(at, timezone.utc).astimezone()
    rec = record(archive=f"{when.strftime('%Y%m%d%H%M%S')}_{rln}.zst", running_lab_name=rln, lab=lab,
                 eval_date=when.isoformat(timespec='seconds'), login=login, **over)
    return (row_id, *R.row_of_record(host, rec))


def same(a, b) -> bool:
    """What ``=`` answers between two texts of these tables: the case does not count."""
    return str(a).lower() == str(b).lower()


def split_and(where: str) -> list:
    """The predicates of a WHERE clause joined by AND; what is between parentheses stays whole."""
    parts, depth, start, i = [], 0, 0, 0
    while i < len(where):
        if where[i] == '(':
            depth += 1
        elif where[i] == ')':
            depth -= 1
        elif depth == 0 and where.startswith(' AND ', i):
            parts.append(where[start:i])
            start = i = i + 5
            continue
        i += 1
    parts.append(where[start:])
    return parts


class Unknown(Exception):
    """A statement, or a piece of one, that the model does not know."""


COMPARE = {'>=': lambda a, b: a >= b, '<': lambda a, b: a < b, '>': lambda a, b: a > b, '<=': lambda a, b: a <= b}


def bind(predicate: str, names: tuple, args, alias: str = '') -> callable:
    """What *predicate* (one of ``split_and``) answers for a row of *names*, its parameters taken
    from the iterator *args*; the columns may carry *alias* (``t.``)."""
    column = rf'(?:{re.escape(alias)})?(\w+)' if alias else r'(\w+)'
    m = re.fullmatch(rf'{column} = %s', predicate)
    if m:
        at, value = names.index(m.group(1)), next(args)
        if isinstance(value, str):
            return lambda row: same(row[at], value)
        return lambda row: row[at] == value
    m = re.fullmatch(rf'CAST\({column} AS BINARY\) = %s', predicate)
    if m:
        at, value = names.index(m.group(1)), next(args)
        return lambda row: row[at] == value
    m = re.fullmatch(rf'{column} IN \((%s(?:, %s)*)\)', predicate)
    if m:
        at, values = names.index(m.group(1)), [next(args) for _ in m.group(2).split(', ')]
        return lambda row: any(same(row[at], value) for value in values)
    m = re.fullmatch(rf'{column} (>=|<=|<|>) %s', predicate)
    if m:
        at, compare, value = names.index(m.group(1)), COMPARE[m.group(2)], next(args)
        return lambda row: row[at] is not None and compare(row[at], value)
    raise Unknown(predicate)


class SiteServer(FakeGroupsServer):
    """The connection log (``access``: rows of ``access_row`` / ``session_row``) and the archives
    (``archives``: rows of ``archive_row``), newest id last or in any order; the custom groups of
    the base.  ``unknown``: the statements refused because the model does not know them."""

    def __init__(self, **kw):
        super().__init__(**kw)
        self.access = []
        self.archives = []
        self.unknown = []
        self.reads = []          # the kind of each statement answered from the two tables, in order

    # -- the two tables ---------------------------------------------------------------------------

    def _answer(self, cursor, names, rows, kind):
        self.reads.append(kind)
        cursor.description = [(name,) for name in names]
        cursor._rows = list(rows)

    @staticmethod
    def _refuse(sql):
        raise Unknown(sql)

    def _where(self, sql, where, names, args, alias=''):
        try:
            tests = [bind(p, names, args, alias) for p in split_and(where)]
        except (ValueError, StopIteration):
            self._refuse(sql)
        return lambda row: all(test(row) for test in tests)

    def _access(self, cursor, sql, args):
        if sql == H.SESSIONS_BY_LOGIN.format(table=ACCESS_TABLE):
            event, since, after = args
            last = {}
            for row in self.access:
                if same(row[2], event) and row[1] >= since and row[0] > after and row[0] > last.get(row[3], (0,))[0]:
                    last[row[3]] = row
            self._answer(cursor, ('id', 'login', 'ts', 'details'),
                         [(row[0], row[3], row[1], row[10]) for row in last.values()], 'sessions of every login')
            return
        m = re.fullmatch(rf"SELECT {', '.join(NAMES)} FROM `{ACCESS_TABLE}` WHERE (.*) ORDER BY id DESC LIMIT %s", sql)
        if not m:
            self._refuse(sql)
        values = iter(args[:-1])
        keep = self._where(sql, m.group(1), tuple(NAMES), values)
        if list(values):
            self._refuse(sql)
        rows = sorted((row for row in self.access if keep(row)), key=lambda row: -row[0])
        self._answer(cursor, NAMES, rows[:args[-1]], 'lines of the log')

    def _page(self, sql, where, args):
        """The ids of a page of the archives table: the rows *where* keeps, newest first."""
        values = iter(args[:-1])
        tests = []
        for predicate in split_and(where):
            m = re.fullmatch(rf'NOT EXISTS \(SELECT 1 FROM `{ARCHIVES_TABLE}` t2 WHERE (.*)\)', predicate)
            if m:
                tests.append(self._no_newer(sql, m.group(1), values))
            else:
                tests.append(self._where(sql, predicate, ARCHIVE_NAMES, values, 't.'))
        if list(values):
            self._refuse(sql)
        rows = sorted((row for row in self.archives if all(test(row) for test in tests)), key=lambda row: -row[0])
        return rows[:args[-1]]

    def _no_newer(self, sql, where, values):
        """``NOT EXISTS`` of the choice "the last evaluation of each …": no other row *where* keeps."""
        both, alone = [], []
        for predicate in split_and(where):
            m = re.fullmatch(r't2\.(\w+) = t\.\1', predicate)
            if m:
                at = ARCHIVE_NAMES.index(m.group(1))
                both.append(lambda other, row, at=at: same(other[at], row[at]))
            elif predicate == 't2.id > t.id':
                both.append(lambda other, row: other[0] > row[0])
            else:
                alone.append(self._where(sql, predicate, ARCHIVE_NAMES, values, 't2.'))
        return lambda row: not any(all(test(other, row) for test in both) and all(test(other) for test in alone)
                                   for other in self.archives)

    def _archives(self, cursor, sql, args):
        at = ARCHIVE_NAMES.index
        if sql == R.LOGINS_SUMMARY.format(table=ARCHIVES_TABLE):
            last, labs = {}, {}
            for row in self.archives:
                login = row[at('login')]
                labs.setdefault(login, set()).add(row[at('canonical_lab')].lower())
                if row[0] > last.get(login, (0,))[0]:
                    last[login] = row
            self._answer(cursor, ('login', 'fullname', 'grp', 'ts', 'labs'),
                         [(login, row[at('fullname')], row[at('grp')], row[at('ts')], len(labs[login]))
                          for login, row in last.items()], 'evaluations of every login')
            return
        if sql == R.SELECT_LOGIN.format(table=ARCHIVES_TABLE):
            asked, exact, limit = args
            rows = sorted((row for row in self.archives if same(row[at('login')], asked) and row[at('login')] == exact),
                          key=lambda row: -row[0])
            self._answer(cursor, R.LOGIN_COLUMNS, [tuple(row[at(c)] for c in R.LOGIN_COLUMNS) for row in rows[:limit]],
                         'evaluations of one login')
            return
        if sql == R.SELECT_LAST.format(table=ARCHIVES_TABLE, ids=', '.join(['%s'] * len(args))):
            rows = [row for row in self.archives if row[0] in args]
            self._answer(cursor, ('id', *R.WITHOUT_HINTS_KEYS, R.HINTS_TAKEN, 'email'),
                         [(row[0], *(json_value(row[-1], key) for key in R.WITHOUT_HINTS_KEYS), hints_counted(row[-1]),
                           json_value(row[-1], 'email')) for row in rows], 'details of the last evaluations')
            return
        if sql == R.SELECT_FULL.format(table=ARCHIVES_TABLE) + " WHERE t.id = %s":
            self._answer(cursor, ARCHIVE_NAMES, [row for row in self.archives if row[0] == args[0]], 'one evaluation')
            return
        head, tail = R.SELECT_PAGE.format(table=ARCHIVES_TABLE, page='\0').split('\0')
        head += R.SELECT_PAGE_IDS.format(table=ARCHIVES_TABLE) + ' WHERE '
        tail = ' ORDER BY t.id DESC LIMIT %s' + tail
        if sql.startswith(head) and sql.endswith(tail):
            rows = self._page(sql, sql[len(head):len(sql) - len(tail)], args)
            self._answer(cursor, ('id', *R.COLUMNS[:-1], *R.WITHOUT_HINTS_KEYS, R.HINTS_TAKEN),
                         [(*row[:-1], *(json_value(row[-1], key) for key in R.WITHOUT_HINTS_KEYS), hints_counted(row[-1]))
                          for row in rows], 'page of evaluations')
            return
        self._refuse(sql)

    def dispatch(self, cursor, sql, args) -> bool:
        table = sql.split('`')[1] if '`' in sql else ''
        if table in (ACCESS_TABLE, ARCHIVES_TABLE) and sql.startswith('SELECT') and not sql.startswith('SELECT 1 FROM') \
                and not sql.endswith(' LIMIT 0'):
            try:
                (self._access if table == ACCESS_TABLE else self._archives)(cursor, sql, list(args or ()))
                return True
            except Unknown:
                if 'BINARY' in sql:
                    self.unknown.append(sql)
                    raise Broken(SYNTAX_ERROR, "the fake server does not know this statement: " + sql) from None
        return super().dispatch(cursor, sql, args)
