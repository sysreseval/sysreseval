"""The database of the connection log against a real MariaDB / MySQL server, skipped unless
``SRE_TEST_MYSQL`` names one: ``mysql://user:password@host:3306/db`` or
``mysql://user:password@/db?unix_socket=/run/mysqld/mysqld.sock`` (the account needs ``SELECT,
INSERT, DELETE`` and ``CREATE`` / ``DROP``: a table of its own is created and dropped), or
``docker`` / ``docker:<image>``: a MariaDB (``mariadb:11`` by default) or MySQL container started
for the module on a port of the loopback and removed afterwards with its volume, what ``make
docker-tests`` does (a reachable Docker daemon: root or the docker group; skipped without one).
The offline tests are in test_web_accessdb.py."""
import math
import os
import secrets
import time
import urllib.parse

import pytest

pymysql = pytest.importorskip('pymysql')
pytest.importorskip('aiohttp', reason="aiohttp is not installed: the web front-end needs it: run `make venv`")

from sreweb.config import AccessDatabaseConfig  # noqa: E402
from sreweb.portal.accessdb import DatabaseSink, connector  # noqa: E402
from sreweb.portal.accesshistory import AccessDatabase, parse_filters  # noqa: E402
from sreweb.portal.accesslog import ALL_EVENTS  # noqa: E402

DSN = os.environ.get('SRE_TEST_MYSQL', '')
DOCKER_MODE = 'docker'
DEFAULT_IMAGE = 'mariadb:11'
READY_TIMEOUT = 90.0        # the first start of the image initialises its data directory
pytestmark = pytest.mark.skipif(not DSN, reason="set SRE_TEST_MYSQL=mysql://user:password@host:3306/db, or "
                                                "SRE_TEST_MYSQL=docker for a MariaDB container, to run against "
                                                "a MariaDB / MySQL server")


def docker_image(dsn: str) -> str | None:
    """The image of ``docker`` / ``docker:<image>``, None for a server given by its URL."""
    if dsn == DOCKER_MODE:
        return DEFAULT_IMAGE
    if dsn.startswith(DOCKER_MODE + ':'):
        return dsn[len(DOCKER_MODE) + 1:]
    return None


@pytest.fixture(scope='module')
def dsn():
    """The URL of the server: SRE_TEST_MYSQL itself, or that of the container it asks for."""
    image = docker_image(DSN)
    if image is None:
        yield DSN
        return
    docker = pytest.importorskip('docker')
    try:
        client = docker.from_env()
        client.ping()
    except Exception as e:  # noqa: BLE001 - any failure means "no usable daemon"
        pytest.skip(f"Docker daemon not reachable: {e}")
    try:
        client.images.get(image)
    except docker.errors.ImageNotFound:
        client.images.pull(image)
    password = secrets.token_hex(8)
    # the MYSQL_* names of the mysql image, which the mariadb image accepts too
    container = client.containers.run(
        image, detach=True, name=f"sre-test-mysql-{os.getpid()}", labels={'sre-test': 'mysql'},
        environment={'MYSQL_ROOT_PASSWORD': password, 'MYSQL_DATABASE': 'sre_test',
                     'MYSQL_USER': 'sre_test', 'MYSQL_PASSWORD': password},
        ports={'3306/tcp': ('127.0.0.1', None)})     # a free port of the loopback
    try:
        container.reload()
        port = int(container.ports['3306/tcp'][0]['HostPort'])
        url = f"mysql://sre_test:{password}@127.0.0.1:{port}/sre_test"
        _wait_for_server(container, image, config_from_dsn(url, 'unused'))
        yield url
    finally:
        # with the volume the image declares for its data directory: without v it stays in the
        # store of the daemon, one more at each run
        container.remove(force=True, v=True)


def _wait_for_server(container, image: str, cfg: AccessDatabaseConfig):
    """Until the server accepts the account.  The images initialise their data directory on a
    temporary server without networking, so a TCP connection means the final one, with the
    account and the database created."""
    deadline = time.monotonic() + READY_TIMEOUT
    while True:
        try:
            pymysql.connect(host=cfg.host, port=cfg.port, user=cfg.user, password=cfg.password,
                            database=cfg.name, connect_timeout=2).close()
            return
        except Exception as e:  # noqa: BLE001 - not up yet
            error = e
        container.reload()
        if container.status != 'running':
            logs = container.logs(tail=20).decode(errors='replace')
            pytest.fail(f"the {image} container is {container.status}:\n{logs}")
        if time.monotonic() >= deadline:
            pytest.fail(f"the {image} server does not answer after {READY_TIMEOUT:.0f} s: {error}")
        time.sleep(0.5)


def config_from_dsn(dsn: str, table: str) -> AccessDatabaseConfig:
    url = urllib.parse.urlsplit(dsn)
    query = urllib.parse.parse_qs(url.query)
    return AccessDatabaseConfig(host=url.hostname or '', port=url.port or 3306,
                                unix_socket=query.get('unix_socket', [''])[0],
                                user=urllib.parse.unquote(url.username or ''),
                                password=urllib.parse.unquote(url.password or ''),
                                name=url.path.lstrip('/'), table=table, keep=1)


@pytest.fixture
def cfg(dsn):
    cfg = config_from_dsn(dsn, f"sre_test_{os.getpid()}_{int(time.time())}")
    yield cfg
    connect, _ = connector(cfg)
    conn = connect()
    try:
        with conn.cursor() as cur:
            cur.execute(f"DROP TABLE IF EXISTS `{cfg.table}`")
        conn.commit()
    finally:
        conn.close()


def wait_until(predicate, timeout=10.0):
    deadline = time.monotonic() + timeout
    while not predicate():
        assert time.monotonic() < deadline, "timeout"
        time.sleep(0.05)


class TestLive:
    def test_round_trip(self, cfg):
        connect, transient = connector(cfg)
        sink = DatabaseSink(cfg, connect=connect, transient=transient)
        sink.start()
        now = time.time()
        sink.put(now - 10 * 86400, 'login', {'login': 'old', 'addr': '10.0.0.1'})        # purged (keep = 1 day)
        for i, event in enumerate(ALL_EVENTS):
            sink.put(now + i * 0.001, event, {'login': 'alice', 'addr': '10.0.1.7', 'host': 'a01',
                                               'rln': '1761466323@@@dhcp@@@alice', 'n': i})
        sink.put(now + 1, 'start', {'login': 'bob_1', 'addr': '2001:db8::7', 'lab': 'sre/dhcp%.py', 'instructor': False,
                                    'host': 'a01', 'placement': 'load', 'result': 'created', 'status': 200,
                                    'duration': 12.345, 'name': 'Émile Dupont'})
        sink.put(now + 2, 'session_close', {'login': 'alice', 'addr': '10.0.1.7', 'reason': 'idle',
                                            'projects': ['a', 'b'], 'duration': 3, 'status': 'abort'})
        sink.put(now + 3, 'denied', {'login': '-', 'addr': '10.0.2.3', 'method': 'GET', 'path': '/watch',
                                     'status': 403, 'ua': 'x' * 200})
        assert sink.flush(10), sink.status()
        db = AccessDatabase(cfg, connect=connect)

        def rows_of(**query) -> list:
            return db.query_sync(parse_filters({k: str(v) for k, v in query.items()}))['rows']

        wait_until(lambda: 'old' not in {r['login'] for r in rows_of(limit=1000)})   # the purge follows the batch
        page = db.query_sync(parse_filters({'limit': '1000'}))
        rows = page['rows']
        assert not page['more'] and len(rows) == len(ALL_EVENTS) + 3
        assert [r['id'] for r in rows] == sorted((r['id'] for r in rows), reverse=True)
        start = next(r for r in rows if r['event'] == 'start' and r['login'] == 'bob_1')
        assert abs(start['ts'] - math.floor((now + 1) * 1000) / 1000) < 0.002
        assert start['details'] == {'instructor': False, 'placement': 'load', 'result': 'created', 'name': 'Émile Dupont'}
        assert (start['lab'], start['status'], start['duration'], start['addr']) == ('sre/dhcp%.py', '200', 12.345, '2001:db8::7')
        closed = next(r for r in rows if r['event'] == 'session_close')
        assert closed['details']['projects'] == ['a', 'b'] and closed['status'] == 'abort' and closed['duration'] == 3.0
        denied = next(r for r in rows if r['event'] == 'denied')
        assert denied['login'] == '' and len(denied['details']['ua']) == 200
        # the filters: prefixes with the wildcards escaped, events, host, substrings, the time window
        assert [r['login'] for r in rows_of(login='bob_')] == ['bob_1']
        assert rows_of(login='bob%') == [] and rows_of(login='BOB') != []               # case-insensitive collation
        assert [r['event'] for r in rows_of(lab='%.py')] == ['start'] and rows_of(lab='dhcp_py') == []
        assert len(rows_of(addr='10.0.1.')) == len(ALL_EVENTS) + 1 and len(rows_of(addr='10.0.1.7')) == len(ALL_EVENTS) + 1
        # two of each: one per name of ALL_EVENTS (alice) and the explicit rows (bob_1, nobody)
        assert sorted(r['event'] for r in rows_of(event='denied,start')) == ['denied', 'denied', 'start', 'start']
        assert [r['login'] for r in rows_of(event='start', login='bob')] == ['bob_1']
        assert len(rows_of(host='a01')) == len(ALL_EVENTS) + 1 and rows_of(host='a0') == []
        assert len(rows_of(rln='@@@dhcp@@@')) == len(ALL_EVENTS)
        assert [r['event'] for r in rows_of(since=now + 0.5, until=now + 2.5)] == ['session_close', 'start']
        # the cursor pages
        seen, before, pages = [], None, 0
        while True:
            query = {'limit': '4', **({'before': str(before)} if before else {})}
            page = db.query_sync(parse_filters(query))
            seen.extend(r['id'] for r in page['rows'])
            pages += 1
            if not page['more']:
                break
            before = page['rows'][-1]['id']
        assert len(seen) == len(set(seen)) == len(rows) and pages == math.ceil(len(rows) / 4)
        sink.close()

    def test_table_definition(self, cfg):
        connect, transient = connector(cfg)
        sink = DatabaseSink(cfg, connect=connect, transient=transient)
        sink.start()
        sink.put(time.time(), 'login', {'login': 'alice'})
        assert sink.flush(10), sink.status()
        sink.close()
        conn = connect()
        try:
            with conn.cursor() as cur:
                cur.execute(f"SHOW CREATE TABLE `{cfg.table}`")
                definition = cur.fetchall()[0][1].lower()
        finally:
            conn.close()
        assert 'utf8mb4' in definition and 'datetime(3)' in definition and 'login_ts' in definition
        # a second sink finds the table (no CREATE needed any more)
        again = DatabaseSink(cfg, connect=connect, transient=transient)
        again.start()
        again.put(time.time(), 'login', {'login': 'bob'})
        assert again.flush(10)
        again.close()
        assert len(AccessDatabase(cfg, connect=connect).query_sync(parse_filters({}))['rows']) == 2


class TestLiveArchives:
    """The archives of the evaluations on a real server: the table, a duplicate name left as it
    is, the queries of the Archives page (the newest of each project / student among the rows of
    the filters, the student / group / lab / host / exam filters, the cursor pages, the detail,
    the options, the cursors of the collector)."""

    @pytest.fixture
    def archives_cfg(self, cfg):
        from sreweb.config import ArchivesConfig
        acfg = ArchivesConfig(table=cfg.table + '_archives')
        yield acfg
        connect, _ = connector(cfg)
        conn = connect()
        try:
            with conn.cursor() as cur:
                cur.execute(f"DROP TABLE IF EXISTS `{acfg.table}`")
            conn.commit()
        finally:
            conn.close()

    def test_round_trip(self, cfg, archives_cfg):
        from datetime import datetime, timezone
        from sreweb.portal.archives import ArchiveDatabase, row_of_record, table_spec, parse_archive_filters
        from test_web_archives import record, RLN
        other = '20261025110000@@@sre@dhcp.py@@@alice'
        bob = '20261025100000@@@sre@dhcp.py@@@bob'
        carol = '20261025100000@@@other.py@@@carol'
        names = [f'20261025100102_{RLN}.zst', f'20261025100500_{RLN}.zst', f'20261025110500_{other}.zst',
                 f'20261025100300_{bob}.zst', f'20261025100400_{carol}.zst']
        records = [
            record(archive=names[0], eval_date='2026-10-25T10:01:02+02:00', grade=1.0),
            record(archive=names[1], eval_date='2026-10-25T10:05:00+02:00', grade=2.0, exam_time_remaining=600),
            record(archive=names[2], running_lab_name=other, eval_date='2026-10-25T11:05:00+02:00', grade=3.0),
            record(archive=names[3], running_lab_name=bob, login='bob', fullname='Bob B', group='INFO2',
                   eval_date='2026-10-25T10:03:00+02:00', grade=0.5, exam=True),
            record(archive=names[4], running_lab_name=carol, lab='other.py', login='carol', fullname='Carol C',
                   group='', eval_date='2026-10-25T10:04:00+02:00', grade=5.0),
        ]
        connect, transient = connector(cfg)
        sink = DatabaseSink(cfg, connect=connect, transient=transient, spec=table_spec(archives_cfg))
        sink.start()
        for r in records:
            sink.put_row(row_of_record('a01', r))
        sink.put_row(row_of_record('b02', records[0]))            # the same archive seen from another host: left as it is
        assert sink.flush(10), sink.status()
        db = ArchiveDatabase(archives_cfg.table, connect=connect)

        def rows_of(**query) -> list:
            return db.query_sync(parse_archive_filters({k: str(v) for k, v in query.items()}))['rows']

        every = rows_of(show='all')
        assert [r['archive'] for r in every] == names[::-1] and {r['host'] for r in every} == {'a01'}
        assert every[-1]['ts'] == datetime(2026, 10, 25, 8, 1, 2, tzinfo=timezone.utc).timestamp()
        assert (every[-1]['group'], every[-1]['exam'], every[1]['exam'], every[-1]['mark']) == ('INFO1', False, True, 6.7)
        assert 'details' not in every[0]
        # the newest of each project, of each student and lab
        assert [r['archive'] for r in rows_of()] == [names[4], names[3], names[2], names[1]]
        assert [(r['login'], r['archive']) for r in rows_of(show='student')] == \
            [('carol', names[4]), ('bob', names[3]), ('alice', names[2])]
        # among the rows of the window: alice's first project at 10:01, bob's at 10:03
        until = datetime(2026, 10, 25, 8, 4, tzinfo=timezone.utc).timestamp()
        assert [r['archive'] for r in rows_of(until=until)] == [names[3], names[0]]
        assert [r['archive'] for r in rows_of(show='student', until=until)] == [names[3], names[0]]
        # the student (a login prefix or a part of a name, case-insensitive), group, lab, host and exam filters
        assert [r['login'] for r in rows_of(student='ali', show='all')] == ['alice'] * 3
        assert [r['login'] for r in rows_of(student='ob b')] == ['bob'] and rows_of(student='zz') == []
        assert [r['login'] for r in rows_of(group='INFO2')] == ['bob'] and rows_of(group='INFO') == []
        assert [r['login'] for r in rows_of(lab='other')] == ['carol'] and len(rows_of(lab='dhcp', show='all')) == 4
        assert [r['login'] for r in rows_of(exam=1)] == ['bob'] and len(rows_of(exam=0, show='all')) == 4
        assert rows_of(host='b02') == [] and len(rows_of(host='a01', show='all')) == 5
        # the detail, the options, the cursors of the collector
        full = db.get_sync(every[-1]['id'])
        assert full['details']['elements'][0]['title'] == {'en': 'both', 'fr': 'les deux'} and full['login'] == 'alice'
        assert db.get_sync(999999999) is None
        assert db.options_sync() == {'labs': ['other.py', 'sre/dhcp.py'], 'groups': ['INFO1', 'INFO2']}
        assert db.cursors_sync() == {'a01': max(names)}
        # the summary: by student, with the details, capped
        summary = db.summary_sync(parse_archive_filters({'lab': 'dhcp'}, default_show='student'), limit=1)
        assert summary['truncated'] is True and [r['login'] for r in summary['rows']] == ['alice']
        assert summary['rows'][0]['archive'] == names[2] and summary['rows'][0]['details']['managed'] is True
        # a PDF report on every evaluation of alice's first project: the rows without their
        # details (the remaining exam time read out of them by the server), the best one in full
        page = db.light_report_sync([every[-1]['id']], remaining_time=True)
        assert (page['count'], page['projects'], page['full'], page['truncated']) == (2, 1, 1, False)
        first, best = page['records']
        assert (first['grade'], 'elements' in first, first['exam_time_remaining'], first['email']) == (1.0, False, None, 'a@x.org')
        assert (best['grade'], best['exam_time_remaining'], best['archive']) == (2.0, 600, names[1])
        assert best['elements'][0]['title'] == {'en': 'both', 'fr': 'les deux'}
        assert db.light_report_sync([every[-1]['id']], limit=1)['truncated'] is True
        # the cursor pages of every row
        seen, before = [], None
        while True:
            page = db.query_sync(parse_archive_filters({'show': 'all', 'limit': '2', **({'before': str(before)} if before else {})}))
            seen.extend(r['id'] for r in page['rows'])
            if not page['more']:
                break
            before = page['rows'][-1]['id']
        assert len(seen) == len(set(seen)) == 5
        sink.close()
        conn = connect()
        try:
            with conn.cursor() as cur:
                cur.execute(f"SHOW CREATE TABLE `{archives_cfg.table}`")
                definition = cur.fetchall()[0][1].lower()
        finally:
            conn.close()
        assert 'unique key `archive`' in definition and 'mediumtext' in definition and 'login_lab_id' in definition

    def test_re_evaluation_replaces_in_place(self, cfg, archives_cfg):
        """`sre re-eval --update-web` on a real server (``REPLACE`` under the id of the row): the
        results change, the row keeps its id — the same rows in the same order on the page — and
        what the first collection knew; an archive without a row is not added, one whose row is
        of another project is left alone; applied twice it is the same row, and the sink's later
        re-insert of that archive is still ignored."""
        from sreweb.portal.archives import (ArchiveDatabase, row_of_record, table_spec, parse_archive_filters,
                                            UPDATE_REPLACED, UPDATE_ABSENT, UPDATE_REFUSED)
        from test_web_archives import record, RLN
        bob = '20261025100000@@@sre@dhcp.py@@@bob'
        names = [f'20261025100102_{RLN}.zst', f'20261025100500_{RLN}.zst', f'20261025100300_{bob}.zst']
        records = [
            record(archive=names[0], grade=1.0),
            record(archive=names[1], eval_date='2026-10-25T10:05:00+02:00', grade=2.0),
            record(archive=names[2], running_lab_name=bob, login='bob', fullname='Bob B', group='INFO2',
                   eval_date='2026-10-25T10:03:00+02:00', grade=0.5),
        ]
        connect, transient = connector(cfg)
        sink = DatabaseSink(cfg, connect=connect, transient=transient, spec=table_spec(archives_cfg))
        sink.start()
        for r in records:
            sink.put_row(row_of_record('a01', r))
        assert sink.flush(10), sink.status()
        db = ArchiveDatabase(archives_cfg.table, connect=connect)

        def page() -> list:
            return db.query_sync(parse_archive_filters({'show': 'all'}))['rows']

        before = page()
        ids = {r['archive']: r['id'] for r in before}
        old = next(r for r in before if r['archive'] == names[0])
        # the re-evaluation, as another host queued it later: its clock, its lab tree, no project, no directory
        again = record(archive=names[0], grade=3.0, mark=20.0, error_count=0, warning_count=0, errors=[],
                       re_eval_date='2026-11-10T09:00:00', eval_date='2026-10-25T11:01:02+03:00',
                       fullname='alice a', group='', managed=False, canonical_lab='s3/r306/dhcp.py')
        absent = record(archive=f'20261025100900_{RLN}.zst', grade=3.0)
        stolen = record(archive=names[2], grade=3.0)                # alice's project under the name of bob's archive
        assert db.apply_updates_sync([again, absent, stolen], host='a01') == {
            names[0]: UPDATE_REPLACED, absent['archive']: UPDATE_ABSENT, names[2]: UPDATE_REFUSED}
        assert [(r['id'], r['archive']) for r in page()] == [(r['id'], r['archive']) for r in before]
        row = db.get_sync(ids[names[0]])
        assert (row['grade'], row['mark'], row['errors'], row['warnings']) == (3.0, 20.0, 0, 0)
        assert all(row[key] == old[key] for key in ('ts', 'host', 'canonical_lab', 'fullname', 'group', 'rln', 'login'))
        assert (row['host'], row['canonical_lab'], row['fullname'], row['group']) == ('a01', 'sre/dhcp.py', 'Alice A', 'INFO1')
        assert row['details']['managed'] is True and row['details']['re_eval_date'] == '2026-11-10T09:00:00'
        assert row['details']['errors'] == [] and row['details']['updated_from'] == 'a01'
        untouched = db.get_sync(ids[names[2]])
        assert (untouched['grade'], untouched['login'], untouched['rln']) == (0.5, 'bob', bob)
        assert db.get_sync(ids[names[1]])['grade'] == 2.0
        # again: the same row; and the archive seen again by a collector changes nothing
        assert db.apply_updates_sync([again], host='a01') == {names[0]: UPDATE_REPLACED}
        sink.put_row(row_of_record('b02', records[0]))
        assert sink.flush(10), sink.status()
        sink.close()
        assert [(r['id'], r['archive']) for r in page()] == [(r['id'], r['archive']) for r in before]
        assert (db.get_sync(ids[names[0]])['grade'], db.get_sync(ids[names[0]])['host']) == (3.0, 'a01')
        assert db.cursors_sync() == {'a01': max(names)}

    def test_re_evaluation_sent_by_another_host(self, cfg, archives_cfg):
        """On a real server: the rows of two hosts; a host that sends re-evaluations of both
        replaces its own and leaves the other as it is, to the byte; the same batch from a host
        the site lets replace any row replaces both, each row keeping the host that reported it
        and saying, in its details, where its results came from and when."""
        from sreweb.portal.archives import (ArchiveDatabase, row_of_record, table_spec, parse_archive_filters,
                                            UPDATE_REPLACED, UPDATE_FOREIGN)
        from test_web_archives import record, RLN
        bob = '20261025100000@@@sre@dhcp.py@@@bob'
        names = [f'20261025100102_{RLN}.zst', f'20261025100300_{bob}.zst']
        records = [record(archive=names[0], grade=1.0),
                   record(archive=names[1], running_lab_name=bob, login='bob', fullname='Bob B', group='INFO2',
                          eval_date='2026-10-25T10:03:00+02:00', grade=0.5)]
        connect, transient = connector(cfg)
        sink = DatabaseSink(cfg, connect=connect, transient=transient, spec=table_spec(archives_cfg))
        sink.start()
        sink.put_row(row_of_record('a01', records[0]))
        sink.put_row(row_of_record('b02', records[1]))
        assert sink.flush(10), sink.status()
        sink.close()
        db = ArchiveDatabase(archives_cfg.table, connect=connect)
        ids = {r['archive']: r['id'] for r in db.query_sync(parse_archive_filters({'show': 'all'}))['rows']}
        alice_before, bob_before = db.get_sync(ids[names[0]]), db.get_sync(ids[names[1]])
        # what the host b02 queued: better results for both, and a record that claims the other host
        batch = [record(archive=names[0], grade=3.0, mark=20.0, hostname='a01', re_eval_date='2026-11-10T09:00:00',
                        updated_from='a01', updated_at=1),
                 record(archive=names[1], running_lab_name=bob, login='bob', grade=3.0, mark=20.0,
                        re_eval_date='2026-11-10T09:00:00')]
        assert db.apply_updates_sync(batch, host='b02', now=1794300000.4) == {
            names[0]: UPDATE_FOREIGN, names[1]: UPDATE_REPLACED}
        assert db.get_sync(ids[names[0]]) == alice_before                      # the whole row, its details included
        mine = db.get_sync(ids[names[1]])
        assert (mine['id'], mine['host'], mine['grade'], mine['mark']) == (bob_before['id'], 'b02', 3.0, 20.0)
        assert (mine['details']['updated_from'], mine['details']['updated_at']) == ('b02', 1794300000)
        # the same from a host that is no host of any row: nothing
        assert db.apply_updates_sync(batch, host='c03') == {names[0]: UPDATE_FOREIGN, names[1]: UPDATE_FOREIGN}
        assert db.get_sync(ids[names[0]]) == alice_before and db.get_sync(ids[names[1]]) == mine
        # a host the site names: both, under the names of the hosts that reported them
        assert db.apply_updates_sync(batch, host='c03', any_host=True, now=1794300060) == {
            names[0]: UPDATE_REPLACED, names[1]: UPDATE_REPLACED}
        alice_after, bob_after = db.get_sync(ids[names[0]]), db.get_sync(ids[names[1]])
        assert (alice_after['id'], alice_after['host'], alice_after['grade']) == (alice_before['id'], 'a01', 3.0)
        assert all(alice_after[key] == alice_before[key] for key in ('ts', 'canonical_lab', 'fullname', 'group', 'login'))
        assert bob_after['host'] == 'b02'
        for row in (alice_after, bob_after):
            assert (row['details']['updated_from'], row['details']['updated_at']) == ('c03', 1794300060)
        assert db.cursors_sync() == {'a01': names[0], 'b02': names[1]}
        # what the page of the table reads, and the records made again for a report: no key of the portal
        from sreweb.portal.archives import record_of_row, PORTAL_DETAIL_KEYS
        assert not set(PORTAL_DETAIL_KEYS) & set(record_of_row(alice_after))


    def test_the_grade_without_hints_of_a_page(self, cfg, archives_cfg):
        """The page of the Archives table on a real server: the grade and the mark without
        hints of a row are read out of its details by the server (``JSON_VALUE``, which answers
        a text): numbers for the rows that tell them, nothing for the others, the same under
        every filter and beside large details; a re-evaluation replaces them."""
        from sreweb.portal.archives import (ArchiveDatabase, row_of_record, table_spec, parse_archive_filters,
                                            UPDATE_REPLACED)
        from test_web_archives import record, RLN
        bob = '20261025100000@@@sre@dhcp.py@@@bob'
        carol = '20261025100000@@@other.py@@@carol'
        names = [f'20261025100102_{RLN}.zst', f'20261025100500_{RLN}.zst', f'20261025100300_{bob}.zst',
                 f'20261025100400_{carol}.zst', f'20261025100600_{carol}.zst', f'20261025100700_{bob}.zst']
        large = [{'key': f'element {i}', 'title': {'en': 'x' * 400, 'fr': 'y' * 400}, 'description': 'z' * 400,
                  'grade': 1.0, 'max_grade': 2.0, 'grade_letter': None, 'part': None, 'bonus': False, 'scope': 3}
                 for i in range(500)]
        records = [
            # both scopes told
            record(archive=names[0], grade=1.0, grade_without_hints=2.0, mark_without_hints=13.4,
                   self_grade_without_hints=2.5, self_mark_without_hints=16.7),
            # a lab whose hints are free: no key
            record(archive=names[1], eval_date='2026-10-25T10:05:00+02:00', grade=2.0),
            # nothing obtained: zero is a value; details of 600 kB
            record(archive=names[2], running_lab_name=bob, login='bob', fullname='Bob B', group='INFO2',
                   eval_date='2026-10-25T10:03:00+02:00', grade=0.0, grade_without_hints=0, mark_without_hints=0.0,
                   elements=large),
            # a lab graded in letters, then one that has no mark
            record(archive=names[3], running_lab_name=carol, lab='other.py', login='carol', fullname='Carol C', group='',
                   eval_date='2026-10-25T10:04:00+02:00', grade=3.0, grade_without_hints=3, mark_without_hints='A'),
            record(archive=names[4], running_lab_name=carol, lab='other.py', login='carol', fullname='Carol C', group='',
                   eval_date='2026-10-25T10:06:00+02:00', grade=3.0, grade_without_hints=3.5, mark_without_hints=None),
            # the hints cost in the self-evaluations alone: nothing for the page
            record(archive=names[5], running_lab_name=bob, login='bob', fullname='Bob B', group='INFO2',
                   eval_date='2026-10-25T10:07:00+02:00', grade=0.5, self_grade_without_hints=2.5,
                   self_mark_without_hints=16.7),
        ]
        expected = {names[0]: (2.0, 13.4), names[1]: (None, None), names[2]: (0.0, 0.0), names[3]: (3.0, None),
                    names[4]: (3.5, None), names[5]: (None, None)}
        connect, transient = connector(cfg)
        sink = DatabaseSink(cfg, connect=connect, transient=transient, spec=table_spec(archives_cfg))
        sink.start()
        for r in records:
            sink.put_row(row_of_record('a01', r))
        assert sink.flush(10), sink.status()
        db = ArchiveDatabase(archives_cfg.table, connect=connect)

        def page(**query) -> list:
            return db.query_sync(parse_archive_filters({k: str(v) for k, v in query.items()}))['rows']

        def told(rows) -> dict:
            return {r['archive']: (r['grade_without_hints'], r['mark_without_hints']) for r in rows}

        every = page(show='all')
        assert told(every) == expected
        assert [r['id'] for r in every] == sorted((r['id'] for r in every), reverse=True)      # newest first, as before
        assert all(isinstance(value, float) for pair in told(every).values() for value in pair if value is not None)
        assert all('details' not in r and 'self_grade_without_hints' not in r for r in every)
        # the same under every filter of the page, and in its cursor pages
        for query in ({}, {'show': 'student'}, {'lab': 'dhcp', 'show': 'all'}, {'student': 'ali', 'show': 'all'},
                      {'group': 'INFO2', 'show': 'all'}, {'host': 'a01', 'exam': 0, 'show': 'all'}):
            rows = page(**query)
            assert rows and told(rows) == {name: expected[name] for name in told(rows)}, query
        assert told(page()) == {names[1]: expected[names[1]], names[4]: expected[names[4]], names[5]: expected[names[5]]}
        seen, order, before = {}, [], None
        while True:
            answer = db.query_sync(parse_archive_filters({'show': 'all', 'limit': '2',
                                                          **({'before': str(before)} if before else {})}))
            seen.update(told(answer['rows']))
            order.append([r['id'] for r in answer['rows']])
            if not answer['more']:
                break
            before = answer['rows'][-1]['id']
        assert seen == expected
        # three pages of two rows, the rows of the table from the newest to the oldest
        assert [len(ids) for ids in order] == [2, 2, 2] and sum(order, []) == [r['id'] for r in every]
        # the other readers are those of before: the two values are details of the row
        ids = {r['archive']: r['id'] for r in every}
        full = db.get_sync(ids[names[0]])
        assert 'grade_without_hints' not in full
        assert {key: value for key, value in full['details'].items() if 'without_hints' in key} == {
            'grade_without_hints': 2.0, 'mark_without_hints': 13.4, 'self_grade_without_hints': 2.5,
            'self_mark_without_hints': 16.7}
        assert len(db.get_sync(ids[names[2]])['details']['elements']) == 500
        # a re-evaluation: the values of the lab as it grades now; then a lab whose hints became free
        again = record(archive=names[0], grade=1.5, grade_without_hints=2.5, mark_without_hints=16.7)
        assert db.apply_updates_sync([again], host='a01') == {names[0]: UPDATE_REPLACED}
        assert told(page(show='all')) == {**expected, names[0]: (2.5, 16.7)}
        free = record(archive=names[0], grade=2.5)
        assert db.apply_updates_sync([free], host='a01') == {names[0]: UPDATE_REPLACED}
        assert told(page(show='all')) == {**expected, names[0]: (None, None)}
        sink.close()

    def test_the_hints_taken_of_a_page(self, cfg, archives_cfg):
        """The page of the Archives table on a real server: how many levels of hints the student
        of a row had taken is the length of the ``hints`` list of its details, counted by the
        server: a whole number for a list (0 for an empty one: a lab with hints, none taken),
        nothing without the key (a lab without hints) and for anything that is no list, which a
        server would count as 1; the same under every filter, in the cursor pages and beside
        large details; a re-evaluation replaces it."""
        from sreweb.portal.archives import (ArchiveDatabase, row_of_record, table_spec, parse_archive_filters,
                                            UPDATE_REPLACED)
        from test_web_archives import record, RLN, HINTS_TAKEN
        bob = '20261025100000@@@sre@dhcp.py@@@bob'
        carol = '20261025100000@@@other.py@@@carol'
        names = [f'202610251001{i:02d}_{rln}.zst' for i, rln in enumerate((RLN, RLN, bob, carol, carol, bob, bob, carol, RLN))]
        large = [{'key': f'element {i}', 'title': {'en': 'x' * 400, 'fr': 'y' * 400}, 'description': 'z' * 400,
                  'grade': 1.0, 'max_grade': 2.0, 'grade_letter': None, 'part': None, 'bonus': False, 'scope': 3}
                 for i in range(500)]
        given = dict(HINTS_TAKEN[1], level=3, levels=3, **{'from': '20261025090000@@@sre@dhcp.py@@@alice'})
        of_bob = {'running_lab_name': bob, 'login': 'bob', 'fullname': 'Bob B', 'group': 'INFO2'}
        of_carol = {'running_lab_name': carol, 'lab': 'other.py', 'login': 'carol', 'fullname': 'Carol C', 'group': ''}
        told_by_hosts = [
            ({}, [*HINTS_TAKEN, given], 3),                    # two levels, and one taken in another project
            ({}, [], 0),                                       # a lab with hints, none taken
            (of_bob, 'no key', None),                          # a lab without hints
            (of_carol, None, None),                            # what a host should never send
            (of_carol, 'two', None), (of_bob, 2, None), (of_bob, True, None),
            (of_carol, {'question': 'q1', 'level': 1}, None),
            ({'elements': large}, HINTS_TAKEN[:1], 1),         # beside details of 600 kB
        ]
        records = [record(archive=name, eval_date=f'2026-10-25T10:01:{i:02d}+02:00',
                          **over, **({} if hints == 'no key' else {'hints': hints}))
                   for i, (name, (over, hints, _)) in enumerate(zip(names, told_by_hosts))]
        expected = {name: count for name, (_, _, count) in zip(names, told_by_hosts)}
        connect, transient = connector(cfg)
        sink = DatabaseSink(cfg, connect=connect, transient=transient, spec=table_spec(archives_cfg))
        sink.start()
        for r in records:
            sink.put_row(row_of_record('a01', r))
        assert sink.flush(10), sink.status()
        db = ArchiveDatabase(archives_cfg.table, connect=connect)

        def page(**query) -> list:
            return db.query_sync(parse_archive_filters({k: str(v) for k, v in query.items()}))['rows']

        def told(rows) -> dict:
            return {r['archive']: r['hints_taken'] for r in rows}

        every = page(show='all')
        assert told(every) == expected
        assert [r['id'] for r in every] == sorted((r['id'] for r in every), reverse=True)      # newest first, as before
        assert all(type(value) is int for value in told(every).values() if value is not None)
        assert all('details' not in r and 'hints' not in r for r in every)
        # the same under every filter of the page, and in its cursor pages
        for query in ({}, {'show': 'student'}, {'lab': 'dhcp', 'show': 'all'}, {'student': 'ali', 'show': 'all'},
                      {'group': 'INFO2', 'show': 'all'}, {'host': 'a01', 'exam': 0, 'show': 'all'}):
            rows = page(**query)
            assert rows and told(rows) == {name: expected[name] for name in told(rows)}, query
        assert told(page(student='ali', show='all')) == {names[0]: 3, names[1]: 0, names[8]: 1}
        seen, order, before = {}, [], None
        while True:
            answer = db.query_sync(parse_archive_filters({'show': 'all', 'limit': '4',
                                                          **({'before': str(before)} if before else {})}))
            seen.update(told(answer['rows']))
            order.append([r['id'] for r in answer['rows']])
            if not answer['more']:
                break
            before = answer['rows'][-1]['id']
        assert seen == expected
        assert [len(ids) for ids in order] == [4, 4, 1] and sum(order, []) == [r['id'] for r in every]
        # the other readers are those of before: the list is a detail of the row, kept as it came
        ids = {r['archive']: r['id'] for r in every}
        full = db.get_sync(ids[names[0]])
        assert 'hints_taken' not in full and full['details']['hints'] == [*HINTS_TAKEN, given]
        assert db.get_sync(ids[names[1]])['details']['hints'] == [] and 'hints' not in db.get_sync(ids[names[2]])['details']
        assert len(db.get_sync(ids[names[8]])['details']['elements']) == 500
        # a re-evaluation writes the list of its archive back; then a lab that no longer has hints
        again = record(archive=names[0], grade=1.5, hints=HINTS_TAKEN)
        assert db.apply_updates_sync([again], host='a01') == {names[0]: UPDATE_REPLACED}
        assert told(page(show='all')) == {**expected, names[0]: 2}
        without = record(archive=names[0], grade=2.5)
        assert db.apply_updates_sync([without], host='a01') == {names[0]: UPDATE_REPLACED}
        assert told(page(show='all')) == {**expected, names[0]: None}
        sink.close()

    def test_upgrade_of_a_table_created_before_canonical_lab(self, cfg, archives_cfg, caplog):
        """A table of a release before the canonical_lab column, with a row of that release: the
        sink probes the columns, keeps its row and warns once (nothing dropped); the ALTER TABLE
        and the UPDATE of web-configuration.md (*Upgrading*) then let the writes through, the old
        row keeping its path as the file run, the new one its real file, and the lab list merging them."""
        import logging
        from sreweb.portal import archives as R
        from sreweb.portal.archives import ArchiveDatabase, row_of_record, table_spec, parse_archive_filters
        from test_web_archives import record, RLN, NAME
        table = archives_cfg.table
        old_ddl = '\n'.join(line for line in R.DDL.splitlines() if 'canonical_lab' not in line)   # the column, its two keys
        old_columns = [c for c in R.COLUMNS if c != 'canonical_lab']
        old_row = [v for c, v in zip(R.COLUMNS, row_of_record('a01', record(lab='s3/r306/dhcp.py'))) if c != 'canonical_lab']
        connect, transient = connector(cfg)
        conn = connect()
        try:
            with conn.cursor() as cur:
                cur.execute(old_ddl.format(table=table))
                cur.execute(f"INSERT INTO `{table}` ({', '.join(old_columns)}) VALUES ({', '.join(['%s'] * len(old_columns))})",
                            old_row)
            conn.commit()
        finally:
            conn.close()
        sink = DatabaseSink(cfg, connect=connect, transient=transient, spec=table_spec(archives_cfg),
                            sleep=lambda seconds: time.sleep(0.2))
        sink.start()
        linked = '20261109104225@@@s3@r306@dhcp.py@@@wbouzga'
        new = record(archive=f'20261109104300_{linked}.zst', running_lab_name=linked, login='wbouzga', lab='s3/r306/dhcp.py',
                     canonical_lab='sre/dhcp.py')
        with caplog.at_level(logging.WARNING, logger='sreweb.portal'):
            assert sink.put_row(row_of_record('a01', new))
            assert not sink.flush(3)
        status = sink.status()
        assert status['connected'] is False and status['dropped'] == 0, status
        assert status['last_error'].startswith(f'the table {table} lacks a column') and 'canonical_lab' in status['last_error']
        assert len([r for r in caplog.records if 'lacks a column' in r.message]) == 1
        # the administrator runs the statements of the documentation
        conn = connect()
        try:
            with conn.cursor() as cur:
                cur.execute(f"ALTER TABLE `{table}` ADD COLUMN canonical_lab VARCHAR(255) NOT NULL DEFAULT '' AFTER lab, "
                            "ADD KEY login_canonical_id (login, canonical_lab, id), ADD KEY canonical_lab_ts (canonical_lab, ts)")
                cur.execute(f"UPDATE `{table}` SET canonical_lab = lab WHERE canonical_lab = ''")
            conn.commit()
        finally:
            conn.close()
        assert sink.flush(20), sink.status()
        assert sink.status()['connected'] is True and sink.status()['dropped'] == 0
        db = ArchiveDatabase(table, connect=connect)
        rows = db.query_sync(parse_archive_filters({'show': 'all'}))['rows']
        assert sorted((r['archive'], r['lab'], r['canonical_lab']) for r in rows) == \
            [(NAME, 's3/r306/dhcp.py', 's3/r306/dhcp.py'), (new['archive'], 's3/r306/dhcp.py', 'sre/dhcp.py')]
        assert db.options_sync()['labs'] == ['s3/r306/dhcp.py', 'sre/dhcp.py']
        assert [r['login'] for r in db.query_sync(parse_archive_filters({'lab': 'sre/dhcp'}))['rows']] == ['wbouzga']
        sink.close()


class TestLiveExams:
    """The exams of the Exams page on a real server: the two tables created at the first
    operation, an exam inserted then updated, its members replaced, everything read back as it
    was kept, the deletion of an exam with its members, the purge of the past ones."""

    @pytest.fixture
    def exams_cfg(self, cfg):
        from sreweb.config import ExamsConfig
        xcfg = ExamsConfig(table=cfg.table + '_exams')
        yield xcfg
        connect, _ = connector(cfg)
        conn = connect()
        try:
            with conn.cursor() as cur:
                cur.execute(f"DROP TABLE IF EXISTS `{xcfg.members_table}`")
                cur.execute(f"DROP TABLE IF EXISTS `{xcfg.table}`")
            conn.commit()
        finally:
            conn.close()

    def test_round_trip(self, cfg, exams_cfg):
        import ipaddress
        from sreweb.identity import Identity
        from sreweb.portal.exams import Exam, ExamLab, Member
        from sreweb.portal.examstore import ExamStore
        connect, _ = connector(cfg)
        now = math.floor(time.time() * 1000) / 1000
        store = ExamStore(cfg, exams_cfg, connect=connect, clock=lambda: now)
        assert store.load_all() == []                                  # the tables created
        exam = Exam(id=0, title='Partiel réseau', created_by='prof', created_at=now, updated_at=now,
                    logins={'dave'}, groups={'department:INFO1', 'custom:TP lundi'},
                    labs=[ExamLab('sre/_EXAM_/exam1.py', 'hard'), ExamLab('s4/tp_ssh')],
                    duration=5400.0, start_after=now + 3600, end_before=now + 9000, lead=720.0, pre_start=300.0,
                    networks=[ipaddress.ip_network('10.0.0.0/8')], eval_interval=30.0)
        exam.id = store.save_exam(exam)
        assert exam.id > 0
        alice = Member('alice', first_seen=now, started_at=now + 3600, extra_minutes=5, address='10.0.0.5',
                       projects={'sre/_EXAM_/exam1.py': {'host': 'a01', 'rln': 'r1', 'synced': None}})
        bob = Member('bob', labs=[ExamLab('s4/tp_ssh')], ended_at=now + 4000, dismissed_at=now + 4001)
        store.save_member(exam.id, alice)
        store.save_member(exam.id, bob)
        alice.extra_minutes = 10                                        # replaced, not duplicated
        store.save_member(exam.id, alice)
        exam.ended_at = now + 5000
        exam.title = 'Partiel'
        store.save_exam(exam)
        loaded = store.load_all()
        assert len(loaded) == 1
        back = loaded[0]
        assert (back.id, back.title, back.created_by, back.created_at) == (exam.id, 'Partiel', 'prof', now)
        assert (back.logins, back.groups) == ({'dave'}, {'department:INFO1', 'custom:TP lundi'})
        assert back.labs == exam.labs and back.networks == exam.networks
        assert (back.duration, back.start_after, back.end_before, back.ended_at) == (5400.0, now + 3600, now + 9000, now + 5000)
        assert (back.lead, back.pre_start, back.eval_interval) == (720.0, 300.0, 30.0)
        a, b = back.members['alice'], back.members['bob']
        assert (a.first_seen, a.started_at, a.extra_minutes, a.address, a.labs) == (now, now + 3600, 10, '10.0.0.5', None)
        assert a.projects == alice.projects and a.orphans == []
        assert (b.labs, b.ended_at, b.dismissed_at, b.started_at) == ([ExamLab('s4/tp_ssh')], now + 4000, now + 4001, None)
        assert store.status() == {'connected': True, 'last_error': None}
        # the purge: a past exam last changed before the limit goes, with its members
        assert store.purge(now - 1) == 0
        assert store.purge(now + 1) == 1 and store.load_all() == []
        other = Exam(id=0, title='Other', created_by='prof', created_at=now, updated_at=now, logins=set(), groups=set(),
                     labs=[ExamLab('s4/tp_ssh')], duration=600.0, start_after=None, end_before=None, lead=0.0,
                     pre_start=0.0, networks=[], eval_interval=60.0)
        other.id = store.save_exam(other)
        store.save_member(other.id, Member('carol'))
        store.delete_exam(other.id)
        assert store.load_all() == []
        assert Identity(login='prof', role='instructor').is_instructor   # the identity the agents are called with


class TestLiveGroups:
    """The custom groups of the Groups page on a real server: the two tables created at the first
    operation, the exact names and logins (binary collation), a duplicate, the members, a rename,
    the deletion of a group with its members."""

    @pytest.fixture
    def groups_cfg(self, cfg):
        from sreweb.config import GroupsConfig
        gcfg = GroupsConfig(table=cfg.table + '_groups')
        yield gcfg
        connect, _ = connector(cfg)
        conn = connect()
        try:
            with conn.cursor() as cur:
                cur.execute(f"DROP TABLE IF EXISTS `{gcfg.members_table}`")
                cur.execute(f"DROP TABLE IF EXISTS `{gcfg.table}`")
            conn.commit()
        finally:
            conn.close()

    def test_round_trip(self, cfg, groups_cfg):
        from sreweb.portal.groups import GroupStore, GroupExists, GroupNotFound
        connect, _ = connector(cfg)
        store = GroupStore(cfg, groups_cfg, connect=connect)
        assert store.list_sync() == []                         # the tables created
        group = store.create_sync('TP lundi', 'Lundi 8h', 'prof')
        assert group.name == 'TP lundi' and group.members == 0 and group.id > 0
        with pytest.raises(GroupExists):
            store.create_sync('TP lundi', '', 'prof')
        other = store.create_sync('tp lundi', '', 'prof')      # binary collation: another name
        assert other.id != group.id
        assert store.add_members_sync('TP lundi', ['alice', 'bob', 'alice'], 'prof') == (2, 2)
        assert store.add_members_sync('TP lundi', ['bob', 'carol'], 'prof') == (1, 3)
        assert store.add_members_sync('TP lundi', ['Alice'], 'prof') == (1, 4)    # the logins are exact too
        found, members = store.get_sync('TP lundi')
        assert found.members == 4 and [m['login'] for m in members] == ['Alice', 'alice', 'bob', 'carol']
        assert members[0]['added_by'] == 'prof' and members[0]['added_at'].endswith('+00:00')
        assert [(g.name, g.members) for g in store.list_sync()] == [('TP lundi', 4), ('tp lundi', 0)]
        renamed = store.update_sync('TP lundi', new_name='TP mardi', description='Mardi')
        assert (renamed.name, renamed.description, renamed.members) == ('TP mardi', 'Mardi', 4)
        with pytest.raises(GroupExists):
            store.update_sync('TP mardi', new_name='tp lundi')
        store.remove_member_sync('TP mardi', 'Alice')
        with pytest.raises(GroupNotFound):
            store.remove_member_sync('TP mardi', 'Alice')
        assert store.memberships_sync() == {'TP mardi': frozenset({'alice', 'bob', 'carol'}), 'tp lundi': frozenset()}
        assert store.remove_members_sync('TP mardi', ['bob', 'Alice', 'zed']) == (1, 2)   # Alice gone, zed never there
        assert store.remove_members_sync('TP mardi', []) == (0, 2)
        with pytest.raises(GroupNotFound):
            store.remove_members_sync('nope', ['alice'])
        assert store.memberships_sync() == {'TP mardi': frozenset({'alice', 'carol'}), 'tp lundi': frozenset()}
        store.delete_sync('TP mardi')
        with pytest.raises(GroupNotFound):
            store.get_sync('TP mardi')
        assert store.memberships_sync() == {'tp lundi': frozenset()}
        conn = connect()
        try:
            with conn.cursor() as cur:
                cur.execute(f"SELECT COUNT(*) FROM `{groups_cfg.members_table}`")
                assert cur.fetchone()[0] == 0                  # the members went with the group
                cur.execute(f"SHOW CREATE TABLE `{groups_cfg.table}`")
                assert 'utf8mb4_bin' in cur.fetchone()[1]
        finally:
            conn.close()
        assert store.status() == {'connected': True, 'last_error': None}
