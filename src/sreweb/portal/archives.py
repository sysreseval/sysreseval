"""The archives of the evaluations in the database of the connection log (``[archives]`` of
web.toml, the connection of ``[access_log.database]``): every archive ``sre eval`` writes on a
pool host (``params.archive_dirs``: the students' self-evaluations, the periodic ones of the
agent, an instructor's, the final one of a closing project, those of the Qt GUI) becomes one
row of the ``archives`` table, the results without the answers; the Archives page of the
instructors reads it (``routes.py``: ``/api/archives...``).

**Collection.** The portal pulls: every ``poll_interval`` seconds the collector asks each
reachable host ``GET /v1/archives?after=<name>&limit=<page>`` (``sreweb.agent``: the archives
whose file name is greater than *after*, in the order of the names, as the records of
``SRE.archive_summary.archive_record``), repeated while the agent says ``more`` up to
``CALLS_PER_TICK`` times per host and tick.  One cursor per host is kept in memory: the greatest
name taken from that host, initialised from the table itself (``SELECT host, MAX(archive) ...
GROUP BY host``) at the first tick after a start — nothing is collected while the database does
not answer, so a restart never re-imports a host; that first read creates the table when it is
missing (a new database: the sink creates it with its first row, and no row comes before the
cursors) — and advanced to the last name the agent
listed whatever the insert outcome: the name of an archive is unique in the table (``UNIQUE
(archive)``, ``INSERT IGNORE``), so two hosts sharing an archive directory, or a restart with
rows still queued, only cost a harmless re-insert.  An archive
rewritten in place (``sre re-eval -p ''``) or named below the cursor (a host clock set back) is
not taken again, as ``sre watch`` would not see it either.  The ``group`` and ``fullname`` an
archive lacks (the projects of the Qt GUI) are completed from the directory when the portal
has one (``roles.complete_owners``, as on the Watch page).

**Re-evaluations.** ``sre re-eval --update-web`` queues the new results of the archives it
re-grades on its host (``SRE.web_updates``), under the names of the original archives; the
answer of ``GET /v1/archives`` says how many wait there (``updates``; an older agent says
nothing and is asked nothing).  The collector then reads them (``GET /v1/archives/updates``, in
pages), writes the row of each archive again in one transaction per page
(``ArchiveDatabase.apply_updates``: ``REPLACE`` under the id of the row, since the account has
INSERT and DELETE but no UPDATE) and tells the agent which ones are settled (``POST``), so that
it forgets them.  A row keeps its id — its place on the page, the links to it — and what only
the first collection knew (``KEPT_COLUMNS``: the time, the host, the lab file, the student's
name and group; the ``managed`` detail); the results are the re-evaluation's.  Nothing is added:
a re-evaluation whose archive has no row waits on its host until the row is there (the agent
gives it up after a day), and one whose row is of another project is dropped.  The updates do
not go through the sink — the acknowledgement follows the commit — and are applied at least
once: a failure of the database or of the agent leaves them on the host for the next round.

**Which host replaces what.** A host is believed for the evaluations it reports, under its own
name (the ``host`` column), and for nothing else: a re-evaluation is taken from the host that
reported the row, and from another host only when ``[archives] update_hosts`` names it (the
machine a site grades the archives of the others again on).  Any other one is dropped
(``UPDATE_FOREIGN``) with a warning that names the setting, and counted for the Archives page
(``ArchiveCollector.status()['refused']``): before, any host replaced the results of any
evaluation of the site, and the row went on naming the host that first reported it.  A row
that was replaced says from where and when in its details (``UPDATED_FROM``, ``UPDATED_AT``:
written by the portal, never taken from what a host sends).

**Storage.** The writer is a second ``accessdb.DatabaseSink`` (a queue, one thread, batches,
backoff, the daily purge of ``keep`` days when set) with the ``TableSpec`` of the table: the
filters of the page in columns (``ts`` = the evaluation time in UTC, ``host`` = the pool host,
``archive``, ``rln``, ``lab`` in the form of the lab list, ``canonical_lab`` (the lab file really
run, symlinks resolved by the agent, ``lab`` when an older agent sends none: what the Summary
view and the "newest of each student and lab" filter group by, so that a course directory's link
to a lab and the lab itself are one lab), ``login``, ``fullname``, ``grp`` (the
student group: ``group`` is a reserved word), ``hostname`` (the one the archive names), the
exo-eval ``grade`` / ``max_grade`` / ``mark`` / ``maximum_mark``, the ``errors`` / ``warnings``
counts, ``exam``, ``auto_eval_count``) and the rest as JSON in ``details`` (the elements with
their raw titles, the parts, the error list, the self-eval totals, the metadata).  The reader
runs each query on a fresh connection in a thread like ``accesshistory.AccessDatabase``; the
"show" filter picks every row, the newest of each project or the newest of each student and
lab among the rows matching the other filters (a ``NOT EXISTS`` on the same table).

**Reports.** The downloads of the page (``POST /api/archives/report``: the spreadsheet of ``sre
sheet``, the PDF reports of ``sre outline`` or their summary spreadsheet alone, what ``sre outline
-o`` gives) are built from the rows, not from the archive files
of the hosts (which may sleep): the rows the instructor ticked, expanded to every evaluation of
the same projects unless asked otherwise (``build_report_select``, one statement), become the
records of ``archive_record`` again (``record_of_row``) and one agent of the pool turns them
into the file through ``sre report`` (``sreweb.agent.reports``).

**The Users page** (``usersroutes.py``) reads the table three ways: a page of the evaluations of
one student through the filter ``login`` (that login exactly, where ``student`` is a prefix or a
part of a name), the labs of one student (``labs_of_login``: their rows without the details,
grouped here by lab file), and what the list shows of everybody (``logins_summary``: the labs
and the last evaluation of each login, one statement that walks an index and reads one row per
login).
"""
import asyncio
import hashlib
import json
import logging
import re
import time
from datetime import datetime, timezone

import aiohttp

from .accessdb import DatabaseSink, TableSpec, utc_datetime, epoch, clean_text, ensure_table, transaction
from .accesshistory import (HistoryError, escape_like, fetch, parse_epoch, DEFAULT_LIMIT, MAX_LIMIT, MAX_TEXT,
                            LIKE_ESCAPE, EXACT_LOGIN, EXACT_TEXT)
from .hostanswers import read_text
from .roles import complete_owners
from ..config import AccessDatabaseConfig, ArchivesConfig
from ..identity import is_valid_login

log = logging.getLogger('sreweb.portal')

#: The columns of a row, in the order of ``row_of_record()`` and of ``INSERT``.
COLUMNS = ('ts', 'host', 'archive', 'rln', 'lab', 'canonical_lab', 'login', 'fullname', 'grp', 'hostname', 'grade',
           'max_grade', 'mark', 'maximum_mark', 'errors', 'warnings', 'exam', 'auto_eval_count', 'details')
#: The widths of the text columns: a longer value is truncated (a strict ``sql_mode`` would
#: refuse the row).  An archive name is 19 characters plus the running lab name.
WIDTHS = {'host': 64, 'archive': 300, 'rln': 255, 'lab': 255, 'canonical_lab': 255, 'login': 64, 'fullname': 255,
          'grp': 64, 'hostname': 64}
MAX_DETAILS = 1 << 20          # bytes of JSON (MEDIUMTEXT holds 16 MB; a lab has tens of elements)
#: The keys of a record kept in ``details`` (the others have a column).
DETAIL_KEYS = ('elements', 'parts', 'errors', 'self_grade', 'self_max_grade', 'self_mark', 'email', 'language',
               'answers_updated_at', 're_eval_date', 'exam_started_at', 'exam_duration', 'exam_time_remaining',
               'managed',
               # the hints the student had taken (``[{question, level, at, title, levels}]``; absent for a
               # lab without hints): the detail dialog of the Archives page and the reports
               'hints',
               # what the evaluation would have given without any hint, the total and the mark of each
               # scope (absent unless the hints of the lab cost points there): a column of the Archives
               # page, the lab summary, the spreadsheets of the reports
               'grade_without_hints', 'mark_without_hints', 'self_grade_without_hints', 'self_mark_without_hints',
               # what the script of the lab adjusted when the evaluated project started (``{attributes,
               # flavor, script}``; absent for a project without it): the detail dialog of the
               # Archives page, the spreadsheets of the reports
               'adjusted_parameters')
#: Those of them a page of the table shows: read out of the details by the statement of the page.
WITHOUT_HINTS_KEYS = ('grade_without_hints', 'mark_without_hints')
#: The key of a row of a page of the table that tells how many levels of hints the student had
#: taken when the evaluation ran: the length of the ``hints`` list of its details, counted by the
#: statement of the page (``None`` for a row without the list: a lab without hints).
HINTS_TAKEN = 'hints_taken'
#: The lab summary (the matrix of the students): the rows with their details, at most.
MAX_SUMMARY_ROWS = 500
#: ``GET /v1/archives``: archives asked per call, and calls per host and tick.
PAGE = 50
CALLS_PER_TICK = 10
AGENT_TIMEOUT = 30.0           # seconds: the agent reads the archives of a page in a thread
#: The ``show`` filter: every row, the newest of each project, the newest of each student and lab.
SHOW_ALL, SHOW_PROJECT, SHOW_STUDENT = 'all', 'project', 'student'
SHOW_MODES = (SHOW_PROJECT, SHOW_STUDENT, SHOW_ALL)
FILTER_KEYS = ('student', 'login', 'group', 'lab', 'canonical_lab', 'host', 'since', 'until', 'exam', 'show',
               'before', 'limit')
#: The reports (``POST /api/archives/report``): the kinds, how many rows an instructor may tick
#: (the biggest page of the table), how many rows a request may expand to (every evaluation of
#: the selected projects; 413 beyond), the body the agent accepts
#: (``sreweb.agent.reports.MAX_REPORT_BODY``), the options (``all_evaluations`` is the portal's,
#: the others become the flags of ``sre report``).
REPORT_KINDS = ('sheet', 'outline', 'summary')
#: kind -> ``(content type, name)`` of the download, both the portal's: the type whatever the
#: host that built the report says, the name when that host gives none that will do
#: (``relay.download_name``).  The types are those of ``sreweb.agent.reports.KINDS``, written
#: again here (that module reads ``SRE``, which the portal never imports).
REPORT_ODS = 'application/vnd.oasis.opendocument.spreadsheet'
REPORT_FILES = {'sheet': (REPORT_ODS, 'evaluations.ods'), 'outline': ('application/zip', 'reports.zip'),
                'summary': (REPORT_ODS, 'summary.ods')}
REPORT_MAX_IDS = 1000
REPORT_MAX_ROWS = 5000
#: The PDF reports and their summary read the elements of the best evaluation of each student
#: only: every other evaluation of the selected projects is sent as a *light* record (the
#: columns, without the details), so that a request may expand to many more rows.
REPORT_LIGHT_KINDS = ('outline', 'summary')
REPORT_MAX_LIGHT_ROWS = 150_000    # about 300 bytes of JSON each: under REPORT_MAX_BODY
#: What a light record keeps of its row (``row_to_dict``): what ``sre report`` reads of an
#: evaluation that is not the best one (``SRE.archive_summary.raw_from_record``), and the id.
LIGHT_COLUMNS = ('id', 'ts', 'rln', 'login', 'fullname', 'group', 'hostname', 'grade', 'max_grade', 'mark',
                 'maximum_mark', 'errors', 'warnings', 'exam', 'exam_time_remaining')
REPORT_DETAILS_CHUNK = 500     # ids per SELECT of the details of the best evaluations
REPORT_MAX_BODY = 64 << 20
REPORT_EXPAND_OPTION = 'all_evaluations'
REPORT_FLAG_OPTIONS = ('separate_instances', 'bonus_in_prefix', 'no_timeline', 'remaining_time', 'no_parts',
                       'manifest')
#: The flags the agents learnt after the others (``manifest``: the zip of ``outline`` tells whose
#: report each PDF is, for the Moodle dialog of the page): sent only when set.  An agent that was
#: not restarted since refuses an option it does not know, and a report that does not ask for
#: the flag must still be built there.
REPORT_LATER_FLAGS = ('manifest',)
REPORT_OPTIONS = (REPORT_EXPAND_OPTION,) + REPORT_FLAG_OPTIONS
#: The manifest of a zip of PDF reports is written by the host that built them: the page that
#: reads it (the Moodle dialog) first asks the portal what the reports must say
#: (``expected_reports``) and gives back the digest of that answer (``REPORT_EXPECTED``, a
#: SHA-256 in hexadecimal) with the request of the zip, which is refused when the evaluations
#: changed meanwhile.  ``REPORT_MANIFEST_KIND``: the one kind whose zip has a manifest.
REPORT_MANIFEST_OPTION = 'manifest'
REPORT_MANIFEST_KIND = 'outline'
REPORT_INSTANCES_OPTION = 'separate_instances'
REPORT_EXPECTED = 'expected'
_DIGEST_RE = re.compile(r'[0-9a-f]{64}', re.ASCII)
#: What an expected report tells: the student, the lab, and the result of the best evaluation.
EXPECTED_KEYS = ('login', 'fullname', 'email', 'lab_name', 'grade', 'max_grade', 'mark', 'maximum_mark')
#: The header of the answer of a report that names the host that built it, and the kinds of the
#: two other requests of a report in the connection log (the ``kind`` of a ``report`` line).
REPORT_HOST_HEADER = 'X-SRE-Report-Host'
REPORT_KIND_EXPECTED = 'expected'
REPORT_KIND_DISAGREEMENT = 'disagreement'
REPORT_MAX_DISAGREEMENTS = 100_000

DDL = """\
CREATE TABLE IF NOT EXISTS `{table}` (
  id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  ts              DATETIME(3)     NOT NULL,
  host            VARCHAR(64)     NOT NULL DEFAULT '',
  archive         VARCHAR(300)    NOT NULL,
  rln             VARCHAR(255)    NOT NULL DEFAULT '',
  lab             VARCHAR(255)    NOT NULL DEFAULT '',
  canonical_lab   VARCHAR(255)    NOT NULL DEFAULT '',
  login           VARCHAR(64)     NOT NULL DEFAULT '',
  fullname        VARCHAR(255)    NOT NULL DEFAULT '',
  grp             VARCHAR(64)     NOT NULL DEFAULT '',
  hostname        VARCHAR(64)     NOT NULL DEFAULT '',
  grade           DOUBLE          NOT NULL DEFAULT 0,
  max_grade       DOUBLE          NOT NULL DEFAULT 0,
  mark            DOUBLE          NULL,
  maximum_mark    DOUBLE          NULL,
  errors          INT             NOT NULL DEFAULT 0,
  warnings        INT             NOT NULL DEFAULT 0,
  exam            TINYINT         NOT NULL DEFAULT 0,
  auto_eval_count INT             NULL,
  details         MEDIUMTEXT      NOT NULL,
  PRIMARY KEY (id),
  UNIQUE KEY archive (archive),
  KEY ts (ts),
  KEY login_lab_id (login, lab, id),
  KEY login_canonical_id (login, canonical_lab, id),
  KEY rln_id (rln, id),
  KEY lab_ts (lab, ts),
  KEY canonical_lab_ts (canonical_lab, ts),
  KEY grp_ts (grp, ts),
  KEY host_archive (host, archive)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"""
#: One ``VALUES (...)`` group (PyMySQL's ``executemany`` makes one multi-row statement of it);
#: an archive already there (the unique name) is skipped by ``IGNORE``: an ``ON DUPLICATE KEY
#: UPDATE`` no-op would need the UPDATE privilege the account of the portal does not have.  The
#: rows are typed and cut to the columns here, so the data errors ``IGNORE`` would also demote to
#: warnings (a NULL in a NOT NULL column, a value too long) cannot come from them.
INSERT = ("INSERT IGNORE INTO `{table}` (" + ', '.join(COLUMNS) + ") VALUES (" + ', '.join(['%s'] * len(COLUMNS))
          + ")")
_SUMMARY_COLUMNS = ('id',) + COLUMNS[:-1]
SELECT_ROWS = "SELECT " + ', '.join(f"t.{c}" for c in _SUMMARY_COLUMNS) + " FROM `{table}` t"
SELECT_FULL = "SELECT " + ', '.join(f"t.{c}" for c in _SUMMARY_COLUMNS + ('details',)) + " FROM `{table}` t"
#: The remaining exam time of a row out of its details (the history table of a PDF report with
#: its "Time Remaining" column): the server reads the details of the rows of the chosen projects.
REMAINING_COLUMN = "JSON_VALUE(t.details, '$.exam_time_remaining') AS exam_time_remaining"
#: The grade and the mark without hints of a row out of its details, for a page of the table;
#: NULL for a row whose details have no such key.
WITHOUT_HINTS_COLUMNS = ', '.join(f"JSON_VALUE(t.details, '$.{key}') AS {key}" for key in WITHOUT_HINTS_KEYS)
#: How many hints a row lists in its details (``HINTS_TAKEN``), for a page of the table: the
#: length of the list, NULL for a row whose details have no ``hints`` key.  The details hold what
#: a host sent under that key, and ``JSON_LENGTH`` answers 1 for a scalar and the number of
#: members of an object: only a list is counted (NULL for anything else, a JSON null included).
#: MariaDB >= 10.2.3, MySQL >= 5.7: older than what ``JSON_VALUE`` asks.
HINTS_TAKEN_COLUMN = ("CASE WHEN JSON_TYPE(JSON_EXTRACT(t.details, '$.hints')) = 'ARRAY' "
                      "THEN JSON_LENGTH(t.details, '$.hints') END AS " + HINTS_TAKEN)
#: The ids of the rows of a page, chosen from the columns alone (the filters and the order are
#: added by ``build_archives_select``).
SELECT_PAGE_IDS = "SELECT t.id FROM `{table}` t"
#: A page of the table: its rows are chosen first (``{page}``, a ``SELECT_PAGE_IDS`` statement
#: with its filters and its limit), then read with the values of their details, ``limit +
#: 1`` rows at most.  One statement that both filters and names the details has the server read
#: the details of every row it examines to find the page, not of the page alone: measured on
#: MariaDB 11.8 with 15 000 rows whose details have 14 KiB, the 20 evaluations of one student
#: (a filter no index serves) took 7 ms without the two values and 890 ms with them, 6 ms this
#: way.  ``STRAIGHT_JOIN``: the page first, whatever the optimizer makes of the sizes; ``t``
#: inside the parentheses is the table as the filters name it, another ``t`` than outside.
SELECT_PAGE = (SELECT_ROWS.replace(" FROM `{table}` t", ", " + WITHOUT_HINTS_COLUMNS + ", " + HINTS_TAKEN_COLUMN, 1)
               + " FROM ({page}) p STRAIGHT_JOIN `{table}` t ON t.id = p.id ORDER BY t.id DESC")
CURSORS = "SELECT host, MAX(archive) AS archive FROM `{table}` GROUP BY host"
#: A re-evaluation (``sre re-eval --update-web``) replaces the results of the row of its archive
#: and leaves what the first collection alone knows: when and on which host the evaluation ran,
#: the lab file it resolved to, the name and the group the directory gave the student — next to
#: the ``id`` (the order of the page, the links to a row) and the ``managed`` detail.
KEPT_COLUMNS = ('ts', 'host', 'canonical_lab', 'fullname', 'grp')
KEPT_DETAIL = 'managed'
_STORED_COLUMNS = ('id', 'rln') + KEPT_COLUMNS + ('details',)
SELECT_STORED = "SELECT " + ', '.join(_STORED_COLUMNS) + " FROM `{table}` WHERE archive = %s"
#: The whole row written again under its id: ``REPLACE`` deletes the row of that id (which is
#: the one of that archive name) and inserts this one, so the INSERT and DELETE privileges of
#: the account are enough where an ``UPDATE`` would need a third.
REPLACE = ("REPLACE INTO `{table}` (id, " + ', '.join(COLUMNS) + ") VALUES ("
           + ', '.join(['%s'] * (len(COLUMNS) + 1)) + ")")
#: What became of an update: its row replaced, no row of that archive in the table (it waits on
#: its host), or a row of another project under that name (dropped).
UPDATE_REPLACED, UPDATE_ABSENT, UPDATE_REFUSED = 'replaced', 'absent', 'refused'
#: ... or a row another host reported, sent by a host ``[archives] update_hosts`` does not name
#: (dropped as well: left on its host, it would be read again at every round, before the host's
#: own ones).
UPDATE_FOREIGN = 'foreign'
#: What the portal itself writes in the details of a row it replaced: the pool host the
#: re-evaluation came from, and when it was applied (seconds since the epoch, the portal's
#: clock).  They are no key of a record (``DETAIL_KEYS``): what a host sends under these names
#: is never stored, and they are left out of the records given to a host for a report.
UPDATED_FROM, UPDATED_AT = 'updated_from', 'updated_at'
PORTAL_DETAIL_KEYS = (UPDATED_FROM, UPDATED_AT)
#: How long the Archives page tells that re-evaluations of a host were refused (seconds after
#: the last one).
REFUSED_SHOWN = 3600.0
LABS = "SELECT DISTINCT canonical_lab FROM `{table}` ORDER BY canonical_lab"
#: What the Users page lists of each login: how many lab files they were evaluated in, and when
#: last, with the name and the group of that last row.  The innermost statement gives the newest
#: row of each login and lab file from the index ``login_canonical_id`` alone, the next one counts
#: the labs of each login and keeps its newest row, which is then read by its id.  The logins are
#: grouped by their bytes: the column compares without the case, and ``Bob`` and ``bob`` are two
#: users, as they are everywhere else on the site (the lab files are counted as the table compares
#: them).  The price is the index read whole: 0.77 s for 1.5 million rows on MariaDB 11.8, where a
#: statement grouping by the column itself reads one entry per login and lab (0.19 s) and gives
#: one row for the two logins.
LOGINS_SUMMARY = ("SELECT t.login, t.fullname, t.grp, t.ts, g.labs FROM "
                  "(SELECT MAX(m.id) AS id, COUNT(*) AS labs FROM "
                  "(SELECT CAST(login AS BINARY) AS login, MAX(id) AS id FROM `{table}` "
                  "GROUP BY CAST(login AS BINARY), canonical_lab) m "
                  "GROUP BY m.login) g STRAIGHT_JOIN `{table}` t ON t.id = g.id")
#: The evaluations of one login without their details, newest first (``labs_of_login``): the
#: columns of a row of the page, for the two evaluations of each lab the Users page opens.
LOGIN_COLUMNS = ('id', 'ts', 'host', 'rln', 'lab', 'canonical_lab', 'login', 'fullname', 'grp', 'grade', 'max_grade',
                 'mark', 'maximum_mark', 'errors', 'warnings', 'exam')
SELECT_LOGIN = ("SELECT " + ', '.join(f"t.{c}" for c in LOGIN_COLUMNS) + " FROM `{table}` t WHERE "
                + EXACT_LOGIN.format(column='t.login') + " ORDER BY t.id DESC LIMIT %s")
#: The evaluations of one login read at most (``truncated`` beyond: the oldest are missing).
MAX_LOGIN_ROWS = 50000
#: What the details of the last evaluation of each lab tell, read for those rows alone: the two
#: values without hints, the hints taken, and the e-mail address the student had then.
SELECT_LAST = ("SELECT t.id, " + WITHOUT_HINTS_COLUMNS + ", " + HINTS_TAKEN_COLUMN
               + ", JSON_VALUE(t.details, '$.email') AS email FROM `{table}` t WHERE t.id IN ({ids})")
GROUPS = "SELECT DISTINCT grp FROM `{table}` WHERE grp <> '' ORDER BY grp"


def _describe_row(row: tuple) -> str:
    return f"archive={row[2]} login={row[6]}"


#: The name of the table in the log lines of its writer and of its creation.
TABLE_LABEL = 'archives database'


def table_spec(cfg: ArchivesConfig) -> TableSpec:
    return TableSpec(name=cfg.table, ddl=DDL, insert=INSERT, keep=cfg.keep, label=TABLE_LABEL,
                     thread_name='sreweb-archives-db', describe_row=_describe_row, columns=COLUMNS)


# -- the rows ---------------------------------------------------------------------------------

def record_time(record: dict) -> float:
    """The evaluation time of a record as seconds since the epoch: its ISO ``eval_date`` (aware
    as the agent sends it; a naive one is read as the portal's local time), else the 14-digit
    prefix of the archive name (the clock of the host, read as local time), else now."""
    value = record.get('eval_date')
    if isinstance(value, str) and value:
        try:
            return datetime.fromisoformat(value).timestamp()
        except ValueError:
            pass
    name = str(record.get('archive') or '')
    try:
        return datetime.strptime(name[:14], '%Y%m%d%H%M%S').timestamp()
    except ValueError:
        return time.time()


def _text(value, width: int) -> str:
    return '' if value is None else clean_text(str(value)[:width])


def _float(value, default=None):
    """A number of a record, *default* for ``None``, a non-number, ``NaN`` or an infinity (an
    agent may send them as JSON: MySQL refuses the row)."""
    try:
        number = default if value is None else float(value)
    except (TypeError, ValueError):
        return default
    if number is not None and (number != number or number in (float('inf'), float('-inf'))):
        return default
    return number


def _int(value, default=None):
    if isinstance(value, bool):
        return default
    try:
        return default if value is None else int(value)
    except (TypeError, ValueError):
        return default


def row_of_record(host: str, record: dict, *, portal: dict | None = None) -> tuple:
    """The row of an archive record of the agent (``archive_record`` + ``managed``) reported by
    the pool host *host*, in ``COLUMNS`` order; the keys of ``DETAIL_KEYS`` as JSON in
    ``details`` (the elements, parts and errors dropped with ``truncated`` when it exceeds
    ``MAX_DETAILS``).  *portal*: what the portal itself adds to the details
    (``PORTAL_DETAIL_KEYS``); a record never brings these keys, they are none of ``DETAIL_KEYS``."""
    details = {key: record.get(key) for key in DETAIL_KEYS if key in record}
    details.update({key: value for key, value in (portal or {}).items() if key in PORTAL_DETAIL_KEYS})
    text = clean_text(json.dumps(details, ensure_ascii=False, separators=(',', ':'), default=str))
    if len(text.encode('utf-8')) > MAX_DETAILS:
        for key in ('elements', 'parts', 'errors'):
            details.pop(key, None)
        details['truncated'] = True
        text = clean_text(json.dumps(details, ensure_ascii=False, separators=(',', ':'), default=str))
    return (utc_datetime(record_time(record)), _text(host, WIDTHS['host']), _text(record.get('archive'), WIDTHS['archive']),
            _text(record.get('running_lab_name'), WIDTHS['rln']), _text(record.get('lab'), WIDTHS['lab']),
            _text(record.get('canonical_lab') or record.get('lab'), WIDTHS['canonical_lab']),
            _text(record.get('login'), WIDTHS['login']), _text(record.get('fullname'), WIDTHS['fullname']),
            _text(record.get('group'), WIDTHS['grp']), _text(record.get('hostname'), WIDTHS['hostname']),
            _float(record.get('grade'), 0.0), _float(record.get('max_grade'), 0.0),
            _float(record.get('mark')), _float(record.get('maximum_mark')),
            _int(record.get('error_count'), 0), _int(record.get('warning_count'), 0),
            1 if record.get('exam') else 0, _int(record.get('auto_eval_count')), text)


def updated_row(stored: dict, record: dict, *, updated_from: str, now: float) -> tuple:
    """The row replacing *stored* (the ``_STORED_COLUMNS`` of the row of an archive) by the
    re-evaluation *record* of the same archive, in ``('id',) + COLUMNS`` order (``REPLACE``):
    the row of the record, with the ``KEPT_COLUMNS`` and the ``managed`` detail of the stored
    row, under its id.  *updated_from* (the pool host that sent the re-evaluation) and *now*
    (seconds since the epoch) go in the details: the row keeps the name of the host that
    reported the evaluation, and these tell who changed its results since."""
    details = stored.get('details')
    if isinstance(details, (bytes, bytearray)):
        details = details.decode('utf-8', 'replace')
    try:
        old = json.loads(details) if details else {}
    except ValueError:
        old = {}
    record = {key: value for key, value in record.items() if key != KEPT_DETAIL}
    if isinstance(old, dict) and KEPT_DETAIL in old:
        record[KEPT_DETAIL] = old[KEPT_DETAIL]
    row = list(row_of_record(stored.get('host'), record,
                             portal={UPDATED_FROM: _text(updated_from, WIDTHS['host']), UPDATED_AT: int(now)}))
    for column in KEPT_COLUMNS:
        row[COLUMNS.index(column)] = stored[column]
    return (stored['id'], *row)


def _json_number(value):
    """The number of a column read with ``JSON_VALUE`` (the server gives its text, as a string
    or as bytes: ``float()`` reads both): ``None`` for no key, a JSON null, and anything that is
    no finite number."""
    return None if isinstance(value, bool) else _float(value)


def _json_count(value):
    """The count of a column the server computed (``HINTS_TAKEN_COLUMN``; an integer, which a
    driver may also give as a text, as bytes or as a decimal): a whole number from 0, ``None``
    for NULL and for anything else."""
    number = _json_number(value)
    return int(number) if number is not None and number >= 0 and number == int(number) else None


def row_to_dict(names: list, row: tuple) -> dict:
    """A JSON-able row: ``ts`` as seconds since the epoch, ``group`` for the ``grp`` column,
    ``exam`` a bool, ``details`` a dict when selected (``{}`` when unreadable); of a page of the
    table, the two values without hints as numbers and ``hints_taken`` as a count, or ``None``."""
    data = dict(zip(names, row))
    ts = data.get('ts')
    if isinstance(ts, datetime):
        data['ts'] = epoch(ts)
    if 'grp' in data:
        data['group'] = data.pop('grp')
    data['exam'] = bool(data.get('exam'))
    for key in ('grade', 'max_grade', 'mark', 'maximum_mark'):
        if data.get(key) is not None:
            data[key] = float(data[key])
    for key in WITHOUT_HINTS_KEYS:
        if key in data:
            data[key] = _json_number(data[key])
    if HINTS_TAKEN in data:
        data[HINTS_TAKEN] = _json_count(data[HINTS_TAKEN])
    if 'details' in data:
        details = data['details']
        if isinstance(details, (bytes, bytearray)):
            details = details.decode('utf-8', 'replace')
        try:
            parsed = json.loads(details) if details else {}
        except ValueError:
            parsed = {}
        data['details'] = parsed if isinstance(parsed, dict) else {}
    return data


#: The columns given back under their record name by ``record_of_row`` (the others keep theirs).
_ROW_TO_RECORD = {'rln': 'running_lab_name', 'errors': 'error_count', 'warnings': 'warning_count'}


def record_of_row(row: dict) -> dict:
    """The record of ``archive_record`` rebuilt from a row of ``row_to_dict`` read with its
    details: the inverse of ``row_of_record``, what the agent feeds ``sre report`` with for the
    rows an instructor selected.  ``eval_date`` is the UTC ``ts`` as an aware ISO string, the
    columns come back under their record names, the keys of ``details`` (``DETAIL_KEYS``,
    ``truncated``) are spread; ``id``, ``host`` and ``archive`` are kept too.  What the portal
    wrote in the details for itself (``PORTAL_DETAIL_KEYS``) is no part of a record."""
    record = {}
    for key, value in row.items():
        if key == 'details':
            continue
        if key == 'ts':
            if value is not None:
                record['eval_date'] = datetime.fromtimestamp(float(value), timezone.utc).isoformat(timespec='seconds')
            continue
        record[_ROW_TO_RECORD.get(key, key)] = value
    details = row.get('details')
    if isinstance(details, dict):
        for key, value in details.items():
            if key not in PORTAL_DETAIL_KEYS:
                record.setdefault(key, value)
    return record


# -- the queries ------------------------------------------------------------------------------

def parse_archive_filters(query, *, default_show: str = SHOW_PROJECT) -> dict:
    """The filters of the Archives page from the query parameters (an aiohttp MultiDict or a
    dict): ``student`` (a login prefix or a part of a name), ``login`` (that login exactly, as it
    is spelled: the Users page), ``group`` (exact), ``lab`` (a part of the name),
    ``canonical_lab`` (that lab file exactly), ``host`` (exact), ``since`` / ``until`` (seconds
    since the epoch, on the evaluation time), ``exam`` (``1`` / ``0``), ``show`` (``SHOW_MODES``),
    ``before`` (the id cursor) and ``limit``; ``ValueError`` on a bad value."""
    filters: dict = {}
    for key in ('student', 'group', 'lab', 'canonical_lab', 'host'):
        value = str(query.get(key, '') or '').strip()
        if value:
            filters[key] = value[:MAX_TEXT]
    login = str(query.get('login', '') or '').strip()
    if login:
        if not is_valid_login(login):
            raise ValueError("login: a login is expected")
        filters['login'] = login
    for key in ('since', 'until'):
        value = str(query.get(key, '') or '').strip()
        if value:
            filters[key] = parse_epoch(key, value)
    exam = str(query.get('exam', '') or '').strip().lower()
    if exam:
        if exam not in ('1', '0', 'true', 'false'):
            raise ValueError("exam: 1 or 0 is expected")
        filters['exam'] = exam in ('1', 'true')
    show = str(query.get('show', '') or '').strip() or default_show
    if show not in SHOW_MODES:
        raise ValueError("show: " + ', '.join(SHOW_MODES[:-1]) + f" or {SHOW_MODES[-1]} is expected")
    filters['show'] = show
    before = str(query.get('before', '') or '').strip()
    if before:
        if not before.isdigit():
            raise ValueError("before: the id of a row is expected")
        filters['before'] = int(before)
    limit = str(query.get('limit', '') or '').strip()
    if limit:
        if not limit.isdigit() or not 1 <= int(limit) <= MAX_LIMIT:
            raise ValueError(f"limit: a number from 1 to {MAX_LIMIT} is expected")
        filters['limit'] = int(limit)
    else:
        filters['limit'] = DEFAULT_LIMIT
    return filters


def parse_report_request(data) -> tuple[str, list, dict]:
    """``(kind, ids, options)`` of the body of ``POST /api/archives/report``: ``kind`` of
    ``REPORT_KINDS``, ``ids`` a non-empty list of row ids (at most ``REPORT_MAX_IDS``, the
    duplicates dropped), ``options`` every boolean of ``REPORT_OPTIONS`` with its default
    (``all_evaluations`` true, the flags false); ``ValueError`` on anything else."""
    if not isinstance(data, dict):
        raise ValueError("a JSON object is expected")
    kind = data.get('kind')
    if kind not in REPORT_KINDS:
        raise ValueError("kind: " + ' or '.join(REPORT_KINDS) + " is expected")
    ids = data.get('ids')
    if not isinstance(ids, list) or not ids:
        raise ValueError("ids: a non-empty list of row ids is expected")
    if len(ids) > REPORT_MAX_IDS:
        raise ValueError(f"ids: at most {REPORT_MAX_IDS} rows may be selected")
    clean, seen = [], set()
    for value in ids:
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValueError("ids: row ids are expected")
        if value not in seen:
            seen.add(value)
            clean.append(value)
    options = data.get('options')
    if options is None:
        options = {}
    if not isinstance(options, dict):
        raise ValueError("options: an object is expected")
    unknown = set(options) - set(REPORT_OPTIONS)
    if unknown:
        raise ValueError(f"unknown option(s): {', '.join(sorted(unknown))}")
    for key, value in options.items():
        if not isinstance(value, bool):
            raise ValueError(f"option {key}: true or false is expected")
    result = {REPORT_EXPAND_OPTION: True, **{key: False for key in REPORT_FLAG_OPTIONS}}
    result.update(options)
    return kind, clean, result


def report_expected(data, kind: str, options: dict) -> str | None:
    """The digest a request of a report gives back (``REPORT_EXPECTED`` of the body *data*, after
    ``parse_report_request``): required for the PDF reports with their manifest, and then one
    report per student whatever the host (the group ``expected_reports`` computes), refused with
    anything else; ``None`` for a report without manifest.  ``ValueError`` otherwise."""
    digest = data.get(REPORT_EXPECTED) if isinstance(data, dict) else None
    if not (kind == REPORT_MANIFEST_KIND and options.get(REPORT_MANIFEST_OPTION)):
        if digest is not None:
            raise ValueError(f"{REPORT_EXPECTED}: only with the PDF reports and their manifest")
        return None
    if options.get(REPORT_INSTANCES_OPTION):
        raise ValueError(f"option {REPORT_MANIFEST_OPTION}: not with {REPORT_INSTANCES_OPTION}")
    if not isinstance(digest, str) or not _DIGEST_RE.fullmatch(digest):
        raise ValueError(f"{REPORT_EXPECTED}: the digest of the expected reports is required with a manifest")
    return digest


def parse_expected_request(data) -> tuple[list, dict]:
    """``(ids, options)`` of the body of ``POST /api/archives/report/expected``: the ``ids`` and
    ``options`` of the request of the PDF reports that will follow (``parse_report_request``),
    nothing else, and never one report per instance; ``ValueError`` on anything else."""
    if not isinstance(data, dict):
        raise ValueError("a JSON object is expected")
    unknown = set(data) - {'ids', 'options'}
    if unknown:
        raise ValueError(f"unknown key(s): {', '.join(sorted(map(str, unknown)))}")
    _, ids, options = parse_report_request({'kind': REPORT_MANIFEST_KIND, **data})
    if options[REPORT_INSTANCES_OPTION]:
        raise ValueError(f"option {REPORT_INSTANCES_OPTION}: the expected reports are one per student")
    return ids, options


def parse_disagreement(data) -> tuple[str, int]:
    """``(host, count)`` of the body of ``POST /api/archives/report/disagreement``: the name of
    the host whose manifest did not agree, as the answer of the report gave it, and how many
    reports differed; ``ValueError`` on anything else."""
    if not isinstance(data, dict):
        raise ValueError("a JSON object is expected")
    host, count = data.get('host'), data.get('count')
    if not isinstance(host, str) or not host or len(host) > WIDTHS['host']:
        raise ValueError("host: the name of a host is expected")
    if isinstance(count, bool) or not isinstance(count, int) or not 1 <= count <= REPORT_MAX_DISAGREEMENTS:
        raise ValueError("count: a number of reports is expected")
    return host, count


def report_flags(options: dict) -> dict:
    """What the agent is sent of the *options* of ``parse_report_request``, with the records:
    its flags (``all_evaluations`` is the portal's own), one of ``REPORT_LATER_FLAGS`` only when
    it is set."""
    return {key: value for key, value in options.items()
            if key != REPORT_EXPAND_OPTION and (value or key not in REPORT_LATER_FLAGS)}


def build_report_select(table: str, ids: list, *, all_evaluations: bool, limit: int) -> tuple[str, list]:
    """The rows (with their details) of a report of *ids*: every row of the same projects when
    *all_evaluations* (the ``rln`` of the selected rows, by a subquery: one statement, the
    ``rln_id`` index), else the selected rows alone; by project and id, ``limit + 1`` rows so
    that the caller sees the cap exceeded."""
    marks = ', '.join(['%s'] * len(ids))
    if all_evaluations:
        where = f" WHERE t.rln IN (SELECT s.rln FROM `{table}` s WHERE s.id IN ({marks}))"
    else:
        where = f" WHERE t.id IN ({marks})"
    return SELECT_FULL.format(table=table) + where + " ORDER BY t.rln, t.id LIMIT %s", [*ids, limit + 1]


def build_light_report_select(table: str, ids: list, *, limit: int, remaining_time: bool = False) -> tuple[str, list]:
    """Every row of the projects of *ids* without its details (the light records of a PDF
    report or of its summary), by project and id, ``limit + 1`` rows; with *remaining_time*
    the remaining exam time is read out of the details (``REMAINING_COLUMN``)."""
    marks = ', '.join(['%s'] * len(ids))
    select = SELECT_ROWS
    if remaining_time:
        select = select.replace(" FROM ", ", " + REMAINING_COLUMN + " FROM ", 1)
    return (select.format(table=table) + f" WHERE t.rln IN (SELECT s.rln FROM `{table}` s WHERE s.id IN ({marks}))"
            " ORDER BY t.rln, t.id LIMIT %s", [*ids, limit + 1])


def build_details_select(table: str, ids: list) -> tuple[str, list]:
    """The rows *ids* with their details."""
    marks = ', '.join(['%s'] * len(ids))
    return SELECT_FULL.format(table=table) + f" WHERE t.id IN ({marks}) ORDER BY t.id", list(ids)


def _number(value):
    """The number a ``JSON_VALUE`` text stands for (the text itself when it is none)."""
    if isinstance(value, (bytes, bytearray)):
        value = value.decode('utf-8', 'replace')
    if not isinstance(value, str):
        return value
    for convert in (int, float):
        try:
            return convert(value)
        except ValueError:
            pass
    return value


def best_candidates(rows: list) -> list:
    """The ids of the rows (``row_to_dict``) one of which ``sre report outline`` / ``summary``
    takes as the best evaluation of its group, hence the only ones whose elements are read:
    per project, login and hostname, the rows of the highest grade, and among them those of
    the earliest second (the command takes the highest total, then the earliest date; a tie
    keeps every row of it).  The group of a report (lab and login whatever the host, or the
    project with ``separate_instances``) is a union of those, so its best row is one of them:
    the key here is finer than either on purpose.  (The command
    compares local naive dates: two rows of the best grade on either side of the hour repeated
    at the end of the summer time may be told apart the other way.)"""
    best: dict = {}
    for row in rows:
        key = (row.get('rln'), row.get('login'), row.get('hostname'))
        grade = row.get('grade') or 0
        ts = row.get('ts')
        when = float('-inf') if ts is None else int(ts)
        entry = best.get(key)
        if entry is None or grade > entry[0] or (grade == entry[0] and when < entry[1]):
            best[key] = [grade, when, [row.get('id')]]
        elif grade == entry[0] and when == entry[1]:
            entry[2].append(row.get('id'))
    return sorted(i for entry in best.values() for i in entry[2] if i is not None)


def light_report_records(rows: list, full_rows: list) -> tuple[list, int]:
    """``(records, number of full ones)`` of a PDF report: one record per row of *rows* (light
    rows, in their order), the full record (``record_of_row`` with the details) for those of
    *full_rows*, else a light one: the columns, plus the ``email`` and ``language`` of a full
    row of the same project (the reports read the name and e-mail of the first record of a
    student, not of the best)."""
    full = {row.get('id'): row for row in full_rows}
    shared: dict = {}
    for row in full_rows:
        details = row.get('details') if isinstance(row.get('details'), dict) else {}
        shared.setdefault(row.get('rln'), {key: details[key] for key in ('email', 'language') if details.get(key)})
    records, count = [], 0
    for row in rows:
        whole = full.get(row.get('id'))
        if whole is not None:
            record = record_of_row(whole)
            if row.get('exam_time_remaining') is not None:
                record.setdefault('exam_time_remaining', row['exam_time_remaining'])
            count += 1
        else:
            record = record_of_row({key: row[key] for key in LIGHT_COLUMNS if key in row})
            for key, value in shared.get(row.get('rln'), {}).items():
                record.setdefault(key, value)
        records.append(record)
    return records, count


def _lab_name_of(rln: str) -> str:
    """The lab of a running lab name as a report names it (``<timestamp>@@@<lab>@@@<login>``:
    the lab without ``.py``, with ``/``)."""
    parts = rln.split('@@@')
    name = parts[1] if len(parts) == 3 else rln
    return name.removesuffix('.py').replace('@', '/')


def _record_text(value) -> str:
    return str(value) if value else ''


def _record_epoch(record: dict) -> float:
    """The time of the evaluation of a record as the reports order it: 0 without a date."""
    value = record.get('eval_date')
    if not isinstance(value, str) or not value:
        return 0.0
    try:
        return datetime.fromisoformat(value).timestamp()
    except (ValueError, OverflowError, OSError):
        return 0.0


def _finite(value):
    """A number of a record for an expected report, as a float (one digest whatever the record
    held, ``3`` or ``3.0``): ``None`` for anything else."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    number = float(value)
    return number if number == number and number not in (float('inf'), float('-inf')) else None


def expected_reports(records: list) -> list:
    """What the manifest of the PDF reports of *records* must say (``sre report outline
    --manifest`` run by a host on these very records): one entry per student and lab whatever
    the hosts their projects ran on, ``{login, fullname, email, lab_name, grade, max_grade,
    mark, maximum_mark}`` (``EXPECTED_KEYS``), by lab then login.  Written again here from
    ``SRE.command.outline`` (the portal imports nothing of ``SRE``; a test compares the two on
    the manifest the real command writes): the lab is the one of the project name; the best
    evaluation of a group is the one of the highest total, then of the earliest date, the first
    of the records among equals; the full name is the first one told; the e-mail is the one
    address the records of the group agree on (case apart), none when they tell several.  The
    page that hands each report to its student takes these values, not the manifest's: the
    manifest is the host's.  (The command orders by local naive dates: two evaluations of the
    best total on either side of the hour repeated when the summer time ends may be told apart
    the other way; they have the same total.)"""
    groups: dict = {}
    for record in records:
        key = (_lab_name_of(_record_text(record.get('running_lab_name'))), _record_text(record.get('login')))
        groups.setdefault(key, []).append(record)
    reports = []
    for (lab_name, login), group in sorted(groups.items()):
        best = max(group, key=lambda r: (_finite(r.get('grade')) or 0.0, -_record_epoch(r)))
        emails: dict = {}
        for record in group:
            email = record.get('email')
            if isinstance(email, str) and email.strip():
                emails.setdefault(email.strip().lower(), email.strip())
        reports.append({'login': login,
                        'fullname': next((_record_text(r.get('fullname')) for r in group if r.get('fullname')), ''),
                        'email': next(iter(emails.values())) if len(emails) == 1 else '',
                        'lab_name': lab_name,
                        'grade': _finite(best.get('grade')) or 0.0,
                        'max_grade': _finite(best.get('max_grade')) or 0.0,
                        'mark': _finite(best.get('mark')), 'maximum_mark': _finite(best.get('maximum_mark'))})
    return reports


def expected_digest(reports: list) -> str:
    """The digest of the reports of ``expected_reports``: what a page gives back with the
    request of the zip, so that the records the host is sent are those the page was told of."""
    text = json.dumps(reports, sort_keys=True, separators=(',', ':'), ensure_ascii=False)
    return hashlib.sha256(text.encode('utf-8', 'surrogatepass')).hexdigest()


def report_body(records: list, flags: dict) -> bytes:
    """The body of ``POST /v1/reports/{kind}`` of the agent (compact: it may hold many records)."""
    return json.dumps({'records': records, 'options': flags}, separators=(',', ':')).encode('utf-8')


def _scope_predicates(filters: dict, prefix: str) -> tuple:
    """The predicates every row and its challengers share (the time window, the host, the exam
    flag), on the table aliased *prefix* (``t.`` or ``t2.``)."""
    parts, params = [], []
    if filters.get('since') is not None:
        parts.append(f"{prefix}ts >= %s")
        params.append(utc_datetime(float(filters['since'])))
    if filters.get('until') is not None:
        parts.append(f"{prefix}ts < %s")
        params.append(utc_datetime(float(filters['until'])))
    if filters.get('host'):
        parts.append(f"{prefix}host = %s")
        params.append(filters['host'])
    if filters.get('exam') is not None:
        parts.append(f"{prefix}exam = %s")
        params.append(1 if filters['exam'] else 0)
    return parts, params


def build_archives_where(table: str, filters: dict) -> tuple:
    """``(fragments, params)`` of the ``WHERE`` clause of *filters* on the table aliased ``t``
    (joined with ``AND``).  ``show`` = ``project`` keeps the newest row of each project among
    those matching the time window, host and exam filters, ``student`` the newest of each login
    and lab (a ``NOT EXISTS`` of a newer row with the same filters), ``all`` every row."""
    like = f"LIKE %s ESCAPE '{LIKE_ESCAPE}'"
    parts, params = [], []
    if filters.get('student'):
        parts.append(f"(t.login {like} OR t.fullname {like})")
        params.extend([escape_like(filters['student']) + '%', '%' + escape_like(filters['student']) + '%'])
    if filters.get('login'):
        parts.append(EXACT_LOGIN.format(column='t.login'))
        params.extend([filters['login']] * 2)
    if filters.get('group'):
        parts.append("t.grp = %s")
        params.append(filters['group'])
    if filters.get('lab'):
        parts.append(f"(t.lab {like} OR t.canonical_lab {like})")
        params.extend(['%' + escape_like(filters['lab']) + '%'] * 2)
    if filters.get('canonical_lab'):
        parts.append(EXACT_TEXT.format(column='t.canonical_lab'))
        params.extend([filters['canonical_lab']] * 2)
    scope, scope_params = _scope_predicates(filters, 't.')
    parts.extend(scope)
    params.extend(scope_params)
    show = filters.get('show', SHOW_PROJECT)
    if show != SHOW_ALL:
        same = ["t2.rln = t.rln"] if show == SHOW_PROJECT else ["t2.login = t.login", "t2.canonical_lab = t.canonical_lab"]
        if filters.get('login'):
            # the newer row that hides one must be of that login as it is spelled too
            same.append("CAST(t2.login AS BINARY) = %s")
            params.append(filters['login'])
        inner, inner_params = _scope_predicates(filters, 't2.')
        parts.append(f"NOT EXISTS (SELECT 1 FROM `{table}` t2 WHERE " + " AND ".join([*same, "t2.id > t.id", *inner])
                     + ")")
        params.extend(inner_params)
    if filters.get('before') is not None:
        parts.append("t.id < %s")
        params.append(int(filters['before']))
    return parts, params


def build_archives_select(table: str, filters: dict) -> tuple:
    """``(sql, params)`` of a page of the table: the rows of *filters* without their details,
    newest first, ``limit + 1`` of them (the extra one tells there are older rows), each with
    its grade and mark without hints read out of the details (``WITHOUT_HINTS_COLUMNS``) and
    the number of hints they list (``HINTS_TAKEN_COLUMN``), which the server reads for the rows
    of the page alone (``SELECT_PAGE``)."""
    parts, params = build_archives_where(table, filters)
    page = SELECT_PAGE_IDS.format(table=table)
    if parts:
        page += " WHERE " + " AND ".join(parts)
    page += " ORDER BY t.id DESC LIMIT %s"
    params.append(int(filters.get('limit', DEFAULT_LIMIT)) + 1)
    return SELECT_PAGE.format(table=table, page=page), params


def build_summary_select(table: str, filters: dict, limit: int = MAX_SUMMARY_ROWS) -> tuple:
    """``(sql, params)`` of the lab summary: the rows of *filters* with their details, by
    student then newest first, ``limit + 1`` of them."""
    parts, params = build_archives_where(table, filters)
    sql = SELECT_FULL.format(table=table)
    if parts:
        sql += " WHERE " + " AND ".join(parts)
    sql += " ORDER BY t.login, t.canonical_lab, t.id DESC LIMIT %s"
    params.append(int(limit) + 1)
    return sql, params


def _best_of(row: dict, best: dict) -> dict:
    """The better of two evaluations of a lab, *row* being the older one: the highest grade,
    the oldest among equals (the evaluation a report keeps)."""
    return row if float(row.get('grade') or 0) >= float(best.get('grade') or 0) else best


def labs_of_rows(rows: list) -> list:
    """One entry per lab file of *rows* (the evaluations of one login as ``row_to_dict`` gives
    them, newest first), the lab evaluated last first: ``canonical_lab`` (the lab file; the lab
    name for a row older than the column), ``lab`` (the name it was last started under),
    ``evaluations`` and ``projects`` (how many), ``first`` (the time of the oldest one),
    ``exam`` (one of them was an exam's), ``last`` and ``best`` (the rows of the newest
    evaluation and of the one with the highest grade, the oldest among equals)."""
    labs: dict = {}
    for row in rows:
        key = row.get('canonical_lab') or row.get('lab') or ''
        entry = labs.get(key)
        if entry is None:
            entry = labs[key] = {'canonical_lab': key, 'lab': row.get('lab') or '', 'evaluations': 0, 'projects': set(),
                                 'first': None, 'exam': False, 'last': row, 'best': row}
        else:
            entry['best'] = _best_of(row, entry['best'])
        entry['evaluations'] += 1
        entry['projects'].add(row.get('rln'))
        if row.get('ts') is not None and (entry['first'] is None or row['ts'] < entry['first']):
            entry['first'] = row['ts']
        entry['exam'] = entry['exam'] or bool(row.get('exam'))
    return [{**entry, 'projects': len(entry['projects'])} for entry in labs.values()]


class ArchiveDatabase:
    """The queries of the Archives page, each on a fresh connection of *connect* in a worker
    thread (``HistoryError`` when the server cannot be used)."""

    def __init__(self, table: str, *, connect):
        self.table = table
        self.connect = connect

    def query_sync(self, filters: dict) -> dict:
        """``{'rows': [...], 'more': bool}`` of *filters* (``parse_archive_filters``)."""
        sql, params = build_archives_select(self.table, filters)
        limit = int(filters.get('limit', DEFAULT_LIMIT))
        names, rows = fetch(self.connect, sql, params)
        rows = [row_to_dict(names, row) for row in rows]
        return {'rows': rows[:limit], 'more': len(rows) > limit}

    def summary_sync(self, filters: dict, limit: int = MAX_SUMMARY_ROWS) -> dict:
        """``{'rows': [...with details], 'truncated': bool}`` of *filters* for the lab summary."""
        sql, params = build_summary_select(self.table, filters, limit)
        names, rows = fetch(self.connect, sql, params)
        rows = [row_to_dict(names, row) for row in rows]
        return {'rows': rows[:limit], 'truncated': len(rows) > limit}

    def get_sync(self, row_id: int) -> dict | None:
        """One row with its details, or ``None``."""
        names, rows = fetch(self.connect, SELECT_FULL.format(table=self.table) + " WHERE t.id = %s", [int(row_id)])
        return row_to_dict(names, rows[0]) if rows else None

    def report_rows_sync(self, ids: list, *, all_evaluations: bool, limit: int = REPORT_MAX_ROWS) -> dict:
        """``{'rows': [...with details], 'truncated': bool}`` of a report (``build_report_select``)."""
        sql, params = build_report_select(self.table, ids, all_evaluations=all_evaluations, limit=limit)
        names, rows = fetch(self.connect, sql, params)
        rows = [row_to_dict(names, row) for row in rows]
        return {'rows': rows[:limit], 'truncated': len(rows) > limit}

    async def report_rows(self, ids: list, *, all_evaluations: bool, limit: int = REPORT_MAX_ROWS) -> dict:
        return await asyncio.to_thread(self.report_rows_sync, ids, all_evaluations=all_evaluations, limit=limit)

    def light_report_sync(self, ids: list, *, limit: int = REPORT_MAX_LIGHT_ROWS, remaining_time: bool = False) -> dict:
        """``{'records', 'count', 'projects', 'full', 'truncated'}`` of a PDF report or of its
        summary on every evaluation of the projects of *ids*: the light rows
        (``build_light_report_select``), then the details of the best candidates alone
        (``best_candidates``, ``REPORT_DETAILS_CHUNK`` ids per statement), turned into records
        by ``light_report_records``; ``truncated`` (and no record) above *limit* rows."""
        sql, params = build_light_report_select(self.table, ids, limit=limit, remaining_time=remaining_time)
        names, rows = fetch(self.connect, sql, params)
        if len(rows) > limit:
            return {'records': [], 'count': 0, 'projects': 0, 'full': 0, 'truncated': True}
        rows = [row_to_dict(names, row) for row in rows]
        for row in rows:
            if 'exam_time_remaining' in row:
                row['exam_time_remaining'] = _number(row['exam_time_remaining'])
        wanted, full_rows = best_candidates(rows), []
        for start in range(0, len(wanted), REPORT_DETAILS_CHUNK):
            sql, params = build_details_select(self.table, wanted[start:start + REPORT_DETAILS_CHUNK])
            names, chunk = fetch(self.connect, sql, params)
            full_rows.extend(row_to_dict(names, row) for row in chunk)
        chosen = set(wanted)
        records, full = light_report_records(rows, [row for row in full_rows if row.get('id') in chosen])
        return {'records': records, 'count': len(rows), 'projects': len({row.get('rln') for row in rows}),
                'full': full, 'truncated': False}

    async def light_report(self, ids: list, *, limit: int = REPORT_MAX_LIGHT_ROWS, remaining_time: bool = False) -> dict:
        return await asyncio.to_thread(self.light_report_sync, ids, limit=limit, remaining_time=remaining_time)

    def options_sync(self) -> dict:
        """``{'labs': [...], 'groups': [...]}``: the distinct labs and student groups of the table."""
        _, labs = fetch(self.connect, LABS.format(table=self.table))
        _, groups = fetch(self.connect, GROUPS.format(table=self.table))
        return {'labs': [str(r[0]) for r in labs if r and r[0]], 'groups': [str(r[0]) for r in groups if r and r[0]]}

    def cursors_sync(self) -> dict:
        """``{host: greatest archive name}`` of the rows of the table (the cursors of the
        collector after a start); rows without the two values are skipped.  The table is
        created first when it does not exist (``ensure_table``, the ``CREATE`` privilege once,
        as for the sink): the collector reads the cursors before it takes any archive, and the
        sink creates the table only with its first row, so on a new database neither came and
        the collection never started (``Table '…archives' doesn't exist`` at every tick)."""
        def work(cur):
            ensure_table(cur, self.table, DDL, label=TABLE_LABEL)
            cur.execute(CURSORS.format(table=self.table))
            return cur.fetchall()

        rows = transaction(self.connect, work)
        cursors = {}
        for row in rows:
            if row and len(row) >= 2 and row[0] and row[1]:
                cursors[str(row[0])] = str(row[1])
        return cursors

    async def query(self, filters: dict) -> dict:
        return await asyncio.to_thread(self.query_sync, filters)

    async def summary(self, filters: dict, limit: int = MAX_SUMMARY_ROWS) -> dict:
        return await asyncio.to_thread(self.summary_sync, filters, limit)

    async def get(self, row_id: int) -> dict | None:
        return await asyncio.to_thread(self.get_sync, row_id)

    async def options(self) -> dict:
        return await asyncio.to_thread(self.options_sync)

    async def cursors(self) -> dict:
        return await asyncio.to_thread(self.cursors_sync)

    def logins_summary_sync(self) -> dict:
        """``{login: {'labs', 'last', 'fullname', 'group'}}`` of every login of the table: how
        many lab files they were evaluated in, when last (seconds since the epoch), and the name
        and the group their last row tells (``LOGINS_SUMMARY``; the list of the Users page).  A
        row whose login is no login is left out."""
        names, rows = fetch(self.connect, LOGINS_SUMMARY.format(table=self.table))
        found = {}
        for row in rows:
            data = row_to_dict(names, row)
            login = data.get('login')
            if not isinstance(login, str) or not is_valid_login(login):
                continue
            found[login] = {'labs': _int(data.get('labs'), 0), 'last': data.get('ts'),
                            'fullname': str(data.get('fullname') or ''), 'group': str(data.get('group') or '')}
        return found

    async def logins_summary(self) -> dict:
        return await asyncio.to_thread(self.logins_summary_sync)

    def labs_of_login_sync(self, login: str, limit: int = MAX_LOGIN_ROWS) -> dict:
        """``{'labs', 'evaluations', 'truncated', 'email'}`` of the evaluations of exactly
        *login*: one entry per lab file (``labs_of_rows``), whose ``last`` row also tells what
        its details do (``SELECT_LAST``: the grade and the mark without hints, ``hints_taken``),
        how many evaluations were read (the newest *limit* at most: ``truncated`` beyond) and
        the e-mail address of the newest one that tells one (``''`` when none does)."""
        names, rows = fetch(self.connect, SELECT_LOGIN.format(table=self.table), [login, login, int(limit) + 1])
        truncated = len(rows) > limit
        labs = labs_of_rows([row_to_dict(names, row) for row in rows[:limit]])
        email = ''
        ids = [entry['last']['id'] for entry in labs if entry['last'].get('id') is not None]
        if ids:
            names, last = fetch(self.connect, SELECT_LAST.format(table=self.table, ids=', '.join(['%s'] * len(ids))),
                                ids)
            told = {}
            for row in last:
                data = row_to_dict(names, row)
                told[data.get('id')] = data
            for entry in labs:
                data = told.get(entry['last'].get('id'))
                if data is None:
                    continue
                entry['last'] = {**entry['last'], **{key: data.get(key) for key in WITHOUT_HINTS_KEYS + (HINTS_TAKEN,)}}
                if not email and isinstance(data.get('email'), (str, bytes)):
                    value = data['email'].decode('utf-8', 'replace') if isinstance(data['email'], bytes) else data['email']
                    email = value.strip()[:MAX_TEXT]
        return {'labs': labs, 'evaluations': min(len(rows), limit), 'truncated': truncated, 'email': email}

    async def labs_of_login(self, login: str, limit: int = MAX_LOGIN_ROWS) -> dict:
        return await asyncio.to_thread(self.labs_of_login_sync, login, limit)

    def apply_updates_sync(self, records: list, *, host: str, any_host: bool = False, now: float | None = None) -> dict:
        """Replace the rows of the archives of *records* (the re-evaluations of ``sre re-eval
        --update-web``, as records of the agent) sent by the pool host *host* by their new
        results, in one transaction: ``{archive name: outcome}``.  A row is looked up by the
        archive name and written again under the id just read (``updated_row``, ``REPLACE``);
        an archive without a row is ``UPDATE_ABSENT`` — nothing is added: the collector takes
        the archives, in their order —, one whose row is of another project ``UPDATE_REFUSED``,
        and one whose row another host reported ``UPDATE_FOREIGN`` unless *any_host* (*host* is
        one the site lets replace the evaluations of the others).  *now*: the time written in a
        replaced row (the clock when not given).  ``HistoryError`` (and nothing changed) when
        the server cannot be used."""
        select, replace = SELECT_STORED.format(table=self.table), REPLACE.format(table=self.table)
        sender = _text(host, WIDTHS['host'])
        when = time.time() if now is None else now

        def work(cur) -> dict:
            outcomes = {}
            for record in records:
                archive = str(record.get('archive') or '')
                cur.execute(select, (_text(archive, WIDTHS['archive']),))
                rows = cur.fetchall()
                if not rows:
                    outcomes[archive] = UPDATE_ABSENT
                    continue
                stored = dict(zip(_STORED_COLUMNS, rows[0]))
                if str(stored['rln']) != _text(record.get('running_lab_name'), WIDTHS['rln']):
                    outcomes[archive] = UPDATE_REFUSED
                    continue
                if not any_host and str(stored['host']) != sender:
                    outcomes[archive] = UPDATE_FOREIGN
                    continue
                cur.execute(replace, updated_row(stored, record, updated_from=sender, now=when))
                outcomes[archive] = UPDATE_REPLACED
            return outcomes

        return transaction(self.connect, work)

    async def apply_updates(self, records: list, *, host: str, any_host: bool = False) -> dict:
        return await asyncio.to_thread(self.apply_updates_sync, records, host=host, any_host=any_host)


# -- the collector ----------------------------------------------------------------------------

class ArchiveCollector:
    """The task pulling the archives of the pool hosts into the sink (see the module
    docstring).  *pool* gives the hosts, their reachability, the headers and the client
    session; *roles* (``roles.RoleCache`` or ``None``) completes the student groups and names;
    *update_hosts* (``[archives] update_hosts``) names the hosts whose re-evaluations replace the
    evaluations of any host, every other one replacing its own only."""

    def __init__(self, pool, sink: DatabaseSink, reader: ArchiveDatabase, *, interval: float = 30.0, roles=None,
                 page: int = PAGE, calls_per_tick: int = CALLS_PER_TICK, timeout: float = AGENT_TIMEOUT,
                 update_hosts=(), clock=time.time):
        self.pool = pool
        self.sink = sink
        self.reader = reader
        self.interval = interval
        self.roles = roles
        self.page = page
        self.calls_per_tick = calls_per_tick
        self.timeout = timeout
        self.cursors: dict | None = None       # host -> the greatest archive name taken; None until read
        self.collected = 0                     # records queued since the start
        self.updated = 0                       # rows replaced by a re-evaluation since the start
        self.ticks = 0
        self._task: asyncio.Task | None = None
        self._warned: dict = {}                # host (or 'database') -> the message warned about
        self.update_hosts = frozenset(update_hosts)
        self.clock = clock
        self._refused: dict = {}               # host -> [re-evaluations refused, time of the last]
        self._unknown_update_hosts: tuple = ()  # the names already said to be no host of the pool

    def start(self):
        self._task = asyncio.ensure_future(self._loop())

    async def stop(self):
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None

    async def _loop(self):
        while True:
            await asyncio.sleep(self.interval)
            try:
                await self.tick()
            except Exception:
                log.exception("archives: collection failed")

    async def tick(self):
        """One collection: the cursors read first when unknown (nothing collected until the
        database answers), then every reachable host, concurrently."""
        if self.cursors is None:
            try:
                self.cursors = await self.reader.cursors()
            except HistoryError as e:
                self._warn('database', f"cannot read the cursors of the hosts: {e}")
                return
            self._warned.pop('database', None)
            log.info("archives: collecting from the pool (%d host(s) already in the table)", len(self.cursors))
        unknown = tuple(sorted(self.update_hosts - set(self.pool.hosts)))
        if unknown != self._unknown_update_hosts:
            self._unknown_update_hosts = unknown
            if unknown:
                log.warning("[archives] update_hosts names no host of the pool: %s", ', '.join(unknown))
        hosts = [h for h in list(self.pool.hosts.values())
                 if h.name in self.pool.status and self.pool.status[h.name].reachable]
        await asyncio.gather(*(self._collect(h) for h in hosts))
        self.ticks += 1

    async def _collect(self, host):
        """The new archives of *host*, then the re-evaluations it says wait there."""
        if await self._collect_archives(host):
            await self._collect_updates(host)
        else:
            self._warned.pop(self._updates_key(host), None)

    async def _collect_archives(self, host) -> int:
        """The pages of archives of *host* after its cursor; how many re-evaluations the agent
        said it holds for the portal (0 from an older agent, which says nothing)."""
        after = self.cursors.get(host.name, '')
        updates = 0
        for _ in range(self.calls_per_tick):
            data = await self._fetch(host, after)
            if data is None:
                break
            updates = max(0, _int(data.get('updates'), 0))
            records = [r for r in (data.get('archives') or []) if isinstance(r, dict)
                       and r.get('archive') and r.get('running_lab_name')]
            if records and self.roles is not None:
                await complete_owners(records, self.roles, login_key='login')
            for record in records:
                self.sink.put_row(row_of_record(host.name, record))
            self.collected += len(records)
            last = data.get('last') if isinstance(data.get('last'), str) else ''
            after = max([after, last, *(str(r['archive']) for r in records)])
            self.cursors[host.name] = after
            if not data.get('more'):
                break
        return updates

    @staticmethod
    def _updates_key(host) -> str:
        """The key of the warnings about the re-evaluations of *host* (apart from the one of its
        archives, which every good page clears)."""
        return f"{host.name} (re-evaluations)"

    async def _collect_updates(self, host):
        """The re-evaluations queued on *host* by ``sre re-eval --update-web`` (``GET
        /v1/archives/updates``, in pages from the first one at every tick): the row of each
        archive replaced in the table (``ArchiveDatabase.apply_updates``), then the agent told
        which ones are settled — replaced, or refused for good: the row is of another project,
        or another host reported it and ``update_hosts`` does not name this one — so that it
        forgets them (``POST``).  The others stay on the host for the next tick: one whose
        archive has no row yet (not collected so far; the agent gives it up after a day), and
        all of them when the database or the agent fails here — applying one twice changes
        nothing."""
        key = self._updates_key(host)
        after, waiting = '', 0
        for _ in range(self.calls_per_tick):
            data = await self._updates_call(host, key, params={'after': after, 'limit': str(self.page)})
            if data is None:
                return
            entries = [e for e in (data.get('updates') or []) if isinstance(e, dict) and isinstance(e.get('token'), str)
                       and isinstance(e.get('record'), dict) and e['record'].get('archive')
                       and e['record'].get('running_lab_name')]
            if entries:
                try:
                    outcomes = await self.reader.apply_updates([e['record'] for e in entries], host=host.name,
                                                               any_host=host.name in self.update_hosts)
                except HistoryError as e:
                    self._warn(key, f"the re-evaluations cannot be stored: {e}")
                    return
                done, replaced, foreign = [], 0, 0
                for entry in entries:
                    archive = str(entry['record']['archive'])
                    outcome = outcomes.get(archive)
                    if outcome == UPDATE_REPLACED:
                        replaced += 1
                    elif outcome == UPDATE_REFUSED:
                        log.warning("archives: %s: the re-evaluation of %s is dropped: the evaluation stored under "
                                    "that name is the one of another project", host.name, archive)
                    elif outcome == UPDATE_FOREIGN:
                        foreign += 1
                    else:
                        waiting += 1
                        continue
                    done.append({'archive': archive, 'token': entry['token']})
                if replaced:
                    self.updated += replaced
                    log.info("archives: %s: %d evaluation(s) replaced by their re-evaluation", host.name, replaced)
                if foreign:
                    self._note_refused(host.name, foreign)
                    log.warning("archives: %s: %d re-evaluation(s) dropped: another host reported their evaluations, "
                                "and [archives] update_hosts does not name %s", host.name, foreign, host.name)
                if done and await self._updates_call(host, key, body={'done': done}) is None:
                    return
            last = data.get('last') if isinstance(data.get('last'), str) else ''
            after = max([after, last, *(str(e['record']['archive']) for e in entries)])
            if not data.get('more'):
                break
        if waiting:
            self._warn(key, f"{waiting} re-evaluation(s) of evaluations that are not in the table: they wait on the "
                            f"host until their archive is collected, a day at most")
        else:
            self._warned.pop(key, None)

    async def _updates_call(self, host, key: str, *, params: dict | None = None, body: dict | None = None) -> dict | None:
        """``GET /v1/archives/updates`` of *host* (*params*), or its ``POST`` with *body*: the
        JSON object answered, ``None`` (warned once under *key*) on any failure."""
        method = 'GET' if body is None else 'POST'
        call = self.pool.session.get if body is None else self.pool.session.post
        kwargs = {'params': params} if body is None else {'json': body}
        try:
            async with call(f"{host.url}/v1/archives/updates", headers=self.pool.headers(host),
                            timeout=aiohttp.ClientTimeout(total=self.timeout), **kwargs) as resp:
                if resp.status != 200:
                    self._warn(key, f"{method} /v1/archives/updates answered {resp.status}: {await read_text(resp, 200)}")
                    return None
                data = await self.pool.read_answer(resp)
        except (aiohttp.ClientError, asyncio.TimeoutError, ValueError) as e:
            self._warn(key, f"{method} /v1/archives/updates failed: {e or type(e).__name__}")
            return None
        if not isinstance(data, dict):
            self._warn(key, f"{method} /v1/archives/updates: not a JSON object")
            return None
        return data

    async def _fetch(self, host, after: str) -> dict | None:
        try:
            async with self.pool.session.get(f"{host.url}/v1/archives", headers=self.pool.headers(host),
                                             params={'after': after, 'limit': str(self.page)},
                                             timeout=aiohttp.ClientTimeout(total=self.timeout)) as resp:
                if resp.status == 404:
                    self._warn(host.name, "no /v1/archives: the agent is to be updated")
                    return None
                if resp.status != 200:
                    self._warn(host.name, f"GET /v1/archives answered {resp.status}: {await read_text(resp, 200)}")
                    return None
                data = await self.pool.read_answer(resp)
        except (aiohttp.ClientError, asyncio.TimeoutError, ValueError) as e:
            self._warn(host.name, f"GET /v1/archives failed: {e or type(e).__name__}")
            return None
        if not isinstance(data, dict):
            self._warn(host.name, "GET /v1/archives: not a JSON object")
            return None
        self._warned.pop(host.name, None)
        return data

    def _warn(self, key: str, message: str):
        """Once per distinct message of a host (or of the database) until it recovers."""
        if self._warned.get(key) != message:
            self._warned[key] = message
            log.warning("archives: %s: %s", key, message)

    def _note_refused(self, name: str, count: int):
        """*count* re-evaluations of *name* refused now: added to those of the last
        ``REFUSED_SHOWN`` seconds, which start again from *count* after a longer pause."""
        now = self.clock()
        entry = self._refused.get(name)
        if entry is None or now - entry[1] >= REFUSED_SHOWN:
            entry = self._refused[name] = [0, now]
        entry[0] += count
        entry[1] = now

    def refused(self) -> list:
        """``[{'host', 'count', 'age_s'}]``, by host: the re-evaluations refused because their
        host may not replace the evaluations of another one, as long as the last is younger
        than ``REFUSED_SHOWN`` (the notice of the Archives page)."""
        now = self.clock()
        for name in [n for n, (_, at) in self._refused.items() if now - at >= REFUSED_SHOWN]:
            del self._refused[name]
        return [{'host': name, 'count': count, 'age_s': max(0, round(now - at))}
                for name, (count, at) in sorted(self._refused.items())]

    def status(self) -> dict:
        return {'hosts': len(self.cursors or {}), 'collected': self.collected, 'updated': self.updated,
                'ticks': self.ticks, 'cursors_known': self.cursors is not None, 'refused': self.refused()}


class ArchiveStore:
    """The sink, the reader and the collector of the archives table, owned by the portal
    (``Portal.archives``, ``None`` without a database)."""

    def __init__(self, db: AccessDatabaseConfig, cfg: ArchivesConfig, *, connect, transient=(), clock=time.time):
        self.db = db
        self.cfg = cfg
        self.sink = DatabaseSink(db, connect=connect, transient=transient, clock=clock, spec=table_spec(cfg))
        self.reader = ArchiveDatabase(cfg.table, connect=connect)
        self.collector: ArchiveCollector | None = None

    def open(self):
        self.sink.start()

    def start(self, pool, roles=None):
        """Start the collector on *pool* (after its first refresh: its client session exists)."""
        self.collector = ArchiveCollector(pool, self.sink, self.reader, interval=self.cfg.poll_interval, roles=roles,
                                          update_hosts=self.cfg.update_hosts)
        self.collector.start()

    async def tick(self):
        """One collection now (the tests)."""
        if self.collector is not None:
            await self.collector.tick()

    async def stop(self):
        if self.collector is not None:
            await self.collector.stop()

    def close(self):
        self.sink.close()

    def describe(self) -> str:
        return f"{self.sink.describe()}, collected from the agents every {self.cfg.poll_interval:g} s"

    def status(self) -> dict:
        """For the Archives page: the writer's state and the collector's."""
        status = self.sink.status()
        if self.collector is not None:
            status['collector'] = self.collector.status()
        return status
