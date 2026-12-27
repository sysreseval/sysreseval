"""lib/postgresql.py: the psql scripts of the grader and the readers of what PostgreSQL 17 answers."""
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_REPO / 'lib'))

import postgresql as pg  # noqa: E402
from mariadb import digest  # noqa: E402

S = pg.SEPARATOR


def _answer(key, *rows, state=pg.SUCCESS):
    return "\n".join([f"{pg.QUERY_MARK} {key}", *(S.join(r) for r in rows), f"{pg.STATE_MARK} {key} {state}"]) + "\n"


def _result(*rows, state=pg.SUCCESS):
    return pg.parse_sql(_answer("k", *rows, state=state))["k"]


class TestLiteral:
    @pytest.mark.parametrize('value, text', [
        (None, "NULL"), (True, "true"), (False, "false"), (12, "12"), (1.5, "1.5"), ("a", "'a'"),
        ("O'Brien", "'O''Brien'"), ("", "''")])
    def test_values(self, value, text):
        assert pg.literal(value) == text


class TestScripts:
    def test_the_lines_of_a_query(self):
        assert pg.ask("n", "SELECT 1;") == [f"\\echo {pg.QUERY_MARK} n", "SELECT 1;", f"\\echo {pg.STATE_MARK} n :SQLSTATE"]
        assert pg.attempt("n", "SELECT 1") == pg.ask("n", "SELECT 1;")

    @pytest.mark.parametrize('key', ["", "a b", "a'b", "a\nb"])
    def test_a_bad_key(self, key):
        with pytest.raises(ValueError):
            pg.ask(key, "SELECT 1")

    def test_undone(self):
        assert pg.rolled_back(["a;", "b;"]) == ["BEGIN;", "a;", "b;", "ROLLBACK;"]

    def test_one_line_as_the_superuser(self):
        command = pg.script_cmd(pg.ask("n", "SELECT 'it''s'"), "my db", 5433)
        assert "\n" not in command and command.endswith("true")
        assert "runuser -u postgres -- psql -X -qAt -p 5433 -d 'my db' -f -" in command

    @pytest.mark.parametrize('line', ["SELECT 1;\nSELECT 2;", "SELECT '@@@';"])
    def test_a_line_a_test_command_cannot_hold(self, line):
        with pytest.raises(ValueError):
            pg.script_cmd([line])

    @pytest.mark.skipif(shutil.which('bash') is None, reason="needs bash")
    def test_the_shell_hands_the_script_over_unchanged(self, tmp_path):
        """The real shell, with stand-ins for runuser and timeout: what psql would read."""
        for name, body in (("runuser", "cat"), ("timeout", 'shift; exec "$@"')):
            (tmp_path / name).write_text(f"#!/bin/sh\n{body}\n")
            (tmp_path / name).chmod(0o755)
        lines = ["SELECT 'it''s $HOME `id` \\ %s \"x\"';", "\\echo :SQLSTATE"]
        out = subprocess.run(['bash', '-c', pg.script_cmd(lines)], capture_output=True, text=True,
                             env={'PATH': f"{tmp_path}:/usr/bin:/bin"}).stdout.splitlines()
        assert out == ["\\set ON_ERROR_ROLLBACK on", "\\pset fieldsep '\\037'", "SET lock_timeout = '4s';", *lines]


class TestParseSql:
    def test_rows_values_and_states(self):
        got = pg.parse_sql(_answer("two", ("1", "a"), ("2", "")) + "noise\n" + _answer("none")
                           + _answer("bad", state="23505"))
        assert got["two"].rows == [("1", "a"), ("2", "")] and got["two"].ok and got["two"].value == "1"
        assert got["none"].ok and got["none"].rows == [] and got["none"].value is None
        assert (got["bad"].state, got["bad"].ok, got["bad"].value) == ("23505", False, None)

    def test_a_refused_statement_has_no_value_even_with_rows(self):
        assert _result(("1",), state="57014").value is None

    @pytest.mark.parametrize('output', [None, "", "psql: error", f"{pg.QUERY_MARK} a\n1", f"{pg.STATE_MARK} a 00000",
                                        f"{pg.QUERY_MARK} a\n1\n{pg.STATE_MARK} b 00000",
                                        f"{pg.QUERY_MARK} a\n1\n{pg.STATE_MARK} a"])
    def test_a_statement_that_did_not_end_never_ran(self, output):
        got = pg.parse_sql(output)
        assert dict(got) == {} and got["a"] == pg.SqlResult() and not got["a"].ok and got["a"].state is None

    def test_a_missing_key_is_not_added(self):
        got = pg.SqlResults()
        assert got["x"].rows == [] and "x" not in got

    def test_json(self):
        assert _result(('[{"a": 1}]',)).json == [{"a": 1}]
        assert _result(("{",)).json is None and _result(('{}',), state="42601").json is None


class TestCopyAndOverlap:
    def test_the_copy_is_made_used_and_dropped(self):
        command = pg.on_copy_cmd("shop", "scratch", {"one": "echo 1"})
        drop = "runuser -u postgres -- dropdb -f --if-exists scratch"
        assert command.count(drop) == 2 and command.index(drop) < command.index("createdb scratch")
        assert command.index("pg_dump") < command.index("echo 1") < command.rindex(drop)
        assert "\n" not in command

    def test_never_on_the_database_itself(self):
        with pytest.raises(ValueError):
            pg.on_copy_cmd("shop", "shop", {})

    @pytest.mark.skipif(shutil.which('bash') is None, reason="needs bash")
    def test_two_sessions_told_apart(self):
        first = "sleep 0.3; printf '%s\\n' '===SRE-Q a' one '===SRE-E a 00000'"
        second = "printf '%s\\n' '===SRE-Q a' two '===SRE-E a 00000'"
        out = subprocess.run(['bash', '-c', pg.overlap_cmd(first, second)], capture_output=True, text=True).stdout
        a, b = pg.parse_overlap(out)
        assert (a["a"].value, b["a"].value) == ("one", "two")

    @pytest.mark.parametrize('output', [None, "", "nothing"])
    def test_no_output(self, output):
        assert pg.parse_overlap(output) == ({}, {})


class TestDigest:
    def test_the_statement(self):
        assert pg.digest_sql("t", ("id", "name"), where="id < 9") == (
            "SELECT count(*), coalesce(md5(string_agg(concat_ws(':', id, name), ',' ORDER BY id)), '') "
            "FROM t WHERE id < 9")

    def test_read_as_the_digest_of_python_rows(self):
        rows = [(1, "a"), (2, "b")]
        count, md5 = digest(rows)
        assert pg.parse_digest(_result((str(count), md5))) == digest(rows)

    @pytest.mark.parametrize('result', [pg.SqlResult(), _result(), _result(("1",)), _result(("x", "y")),
                                        _result(("1", "y"), state="42P01")])
    def test_nothing_to_read(self, result):
        assert pg.parse_digest(result) is None


class TestClusters:
    OUT = ("17  main  5432 online          postgres /var/lib/postgresql/17/main /var/log/postgresql/x.log\n"
           "17  spare 5433 online,recovery postgres /var/lib/postgresql/17/spare /var/log/postgresql/y.log\n"
           "17  old   5434 down            postgres /var/lib/postgresql/17/old /var/log/postgresql/z.log\n"
           "15  main  5435 online          postgres /var/lib/postgresql/15/main /var/log/postgresql/w.log\n")

    def test_the_clusters_of_version_17(self):
        got = pg.parse_clusters(self.OUT)
        assert {n: (c.port, c.online) for n, c in got.items()} == {
            "main": (5432, True), "spare": (5433, True), "old": (5434, False)}
        assert got["spare"].status == ("online", "recovery") and got["main"].directory == pg.data_dir("main")

    @pytest.mark.parametrize('output', [None, "", "Error: x\n"])
    def test_none(self, output):
        assert pg.parse_clusters(output) == {}


class TestSettings:
    @pytest.mark.parametrize('value, unit, size', [
        ("16384", "8kB", 128 * 1024 ** 2), ("65536", "kB", 64 * 1024 ** 2), ("3", "MB", 3 * 1024 ** 2),
        ("1", "GB", 1024 ** 3), ("5", "B", 5), ("-1", "kB", -1024), ("100", "ms", None), ("100", "", None),
        ("on", "kB", None)])
    def test_sizes(self, value, unit, size):
        assert pg.Setting(value, unit).bytes == size

    def test_rows(self):
        got = pg.parse_settings(_result(("work_mem", "4096", "kB", "/etc/x.conf", "f"),
                                        ("max_connections", "70", "", "", "t")))
        assert got["work_mem"] == pg.Setting("4096", "kB", "/etc/x.conf", False)
        assert got["max_connections"].pending
        assert pg.parse_settings(pg.SqlResult()) == {}


class TestLogin:
    def test_the_command_never_prompts_nor_reads_a_pgpass(self):
        command = pg.login_cmd("db", "ann", "shop", "p'w")
        assert " -w " in command and "PGPASSFILE=/dev/null" in command and "PGSSLMODE=require" in command
        assert "PGPASSWORD=" not in pg.login_cmd("db", "ann", "shop")

    # what psql 17 said in the lab machines
    @pytest.mark.parametrize('text, reason', [
        ('FATAL:  no pg_hba.conf entry for host "10.0.0.2", user "x", database "y", no encryption', "rule"),
        ('FATAL:  pg_hba.conf rejects connection for host "10.0.0.2", user "x", database "y", SSL encryption', "rule"),
        ('FATAL:  password authentication failed for user "x"', "password"),
        ('fe_sendauth: no password supplied', "password"),
        ('FATAL:  SASL authentication failed', "password"),
        ('FATAL:  permission denied for database "y"', "database"),
        ('FATAL:  too many connections for role "x"', "limit"),
        ('failed: Connection refused', "unreachable"), ('failed: timeout expired', "unreachable"),
        ('something else', "other")])
    def test_refusals(self, text, reason):
        got = pg.parse_login(f'psql: error: connection to server at "db" (10.0.0.1), port 5432 failed: {text}\n===RC 2')
        assert (got.accepted, got.reason, got.refused_by_rule) == (False, reason, reason == "rule")

    def test_accepted(self):
        got = pg.parse_login("ann\n\n===RC 0")
        assert got.accepted and got.text == "ann" and not got.refused_by_rule

    @pytest.mark.parametrize('output', [None, "", "ann"])
    def test_a_command_that_did_not_end_is_neither(self, output):
        got = pg.parse_login(output)
        assert not got.accepted and not got.refused_by_rule and got.reason == ""


class TestPlans:
    PLAN = [{"Plan": {"Node Type": "Limit", "Plans": [
        {"Node Type": "Sort", "Plans": [
            {"Node Type": "Bitmap Heap Scan", "Plans": [{"Node Type": "Bitmap Index Scan", "Index Name": "i"}]}]}]}}]

    def test_the_nodes_parents_first(self):
        nodes = pg.plan_nodes(_result((json.dumps(self.PLAN),)))
        assert [n["Node Type"] for n in nodes] == ["Limit", "Sort", "Bitmap Heap Scan", "Bitmap Index Scan"]
        assert all("Plans" not in n for n in nodes) and pg.plan_indexes(nodes) == ["i"]
        assert not pg.reads_whole_table(nodes)

    def test_a_sequential_scan(self):
        assert pg.reads_whole_table(pg.plan_nodes(_result((json.dumps([{"Plan": {"Node Type": "Seq Scan"}}]),))))

    @pytest.mark.parametrize('result', [pg.SqlResult(), _result(("[]",)), _result(("{}",)), _result(("[1]",)),
                                        _result(("[{}]",))])
    def test_no_plan_counts_as_reading_the_table(self, result):
        assert pg.plan_nodes(result) == [] and pg.reads_whole_table([])

    def test_indexes(self):
        got = pg.parse_indexes(_result(("i", "t", "btree", "2 0", "lower(email)", "(status = 'x'::text)", "t", "f")))
        assert got["i"] == pg.Index("i", "t", "btree", (2, 0), "lower(email)", "(status = 'x'::text)", True, False)
        assert pg.parse_indexes(pg.SqlResult()) == {}


class TestReplication:
    def _read(self, standby, receiver=(), senders=(), slots=(), wal=""):
        return pg.parse_replication(pg.parse_sql(
            _answer("standby", (standby,)) + _answer("system", ("777",)) + _answer("receiver", *receiver)
            + _answer("senders", *senders) + _answer("slots", *slots) + _answer("wal", (wal,))))

    def test_a_primary(self):
        got = self._read("f", senders=[("10.0.0.2", "streaming"), ("10.0.0.3", "startup")],
                         slots=[("a", "physical", "t"), ("b", "physical", "f"), ("c", "logical", "t")],
                         wal="0000000A0000000000000003")
        assert got.primary and got.timeline == 10 and got.system == "777"
        assert got.replicas == ("10.0.0.2",) and got.active_slots == ("a",)

    def test_a_standby(self):
        got = self._read("t", receiver=[("streaming", "a", "10.0.0.1", "2")])
        assert not got.primary and got.standby and (got.status, got.slot, got.sender, got.timeline) == (
            "streaming", "a", "10.0.0.1", 2)

    def test_a_standby_that_receives_nothing(self):
        got = self._read("t")
        assert (got.status, got.timeline) == ("", 0)

    def test_a_server_that_does_not_answer_is_neither(self):
        got = pg.parse_replication(pg.SqlResults())
        assert got == pg.Replication() and not got.primary and got.standby is None

    def test_heartbeat(self):
        assert pg.parse_heartbeat(pg.parse_sql(_answer("beat", ("3",)))) == 3
        assert pg.parse_heartbeat(pg.parse_sql(_answer("beat", state="42P01"))) is None
        assert pg.parse_heartbeat(pg.SqlResults()) is None
        for lines in (pg.heartbeat_write_lines(), pg.heartbeat_drop_lines(), pg.heartbeat_read_lines()):
            assert lines[1] == "\\if :standby" and lines[-1] == "\\endif"


class TestPatroni:
    # Patroni 4.0.7 in the lab machines
    CLUSTER = {"scope": "17-x", "members": [
        {"name": "ha1", "role": "replica", "state": "streaming", "timeline": 2, "lag": 0},
        {"name": "ha2", "role": "leader", "state": "running", "timeline": 2}]}

    def test_a_cluster(self):
        assert pg.parse_patroni(json.dumps(self.CLUSTER)) == pg.PatroniCluster("17-x", "ha2", ("ha1",), 2)

    def test_a_replica_that_does_not_stream_and_a_leader_that_starts(self):
        cluster = json.loads(json.dumps(self.CLUSTER))
        cluster["members"][0]["state"], cluster["members"][1]["state"] = "stopped", "starting"
        assert pg.parse_patroni(json.dumps(cluster)) == pg.PatroniCluster("17-x", "", (), 0)

    @pytest.mark.parametrize('output', [None, "", "[]", "{}", '{"members": 1}', "x"])
    def test_no_cluster(self, output):
        assert pg.parse_patroni(output) == pg.PatroniCluster()

    def test_history(self):
        assert pg.parse_patroni_history('[[1, 100, "no recovery target", "2026-01-01", "ha2"], [2, 200, "x"]]') == ["ha2"]
        for output in (None, "", "{}", "[]"):
            assert pg.parse_patroni_history(output) == []

    def test_the_first_host_that_answers(self):
        assert pg.patroni_cmd(("a", "b"), "cluster") == (
            "for u in http://a:8008/cluster http://b:8008/cluster; do curl -sf -m 4 $u && break; done; true")


class TestProbe:
    def test_the_command_and_its_answer(self):
        assert pg.probe_cmd("app", 6432, "portal", "web", "p w", 30) == (
            f"python3 {pg.PROBE_PATH} app 6432 portal web 'p w' 30 2>&1; true")
        assert pg.parse_probe('warning\n{"served": 30, "backends": 3, "errors": []}\n')["served"] == 30
        for output in (None, "", "Traceback", "[1]"):
            assert pg.parse_probe(output) == {}

    def test_the_source_is_python(self):
        compile(pg.probe_source(), "postgresql_probe.py", "exec")


class FakeServer:
    """Stands in for psycopg2: a pooler with *pool* server connections, in transaction mode or in session mode."""

    def __init__(self, pool, session=False, refused=False):
        import threading
        self.free = threading.Semaphore(pool)
        self.lock, self.pids, self.pool = threading.Lock(), list(range(pool)), pool
        self.session, self.refused = session, refused

    class Error(Exception):
        pass

    def connect(self, **_kwargs):
        if self.refused:
            raise self.Error("password authentication failed")
        return FakeClient(self)


class FakeClient:
    def __init__(self, server):
        self.server, self.pid = server, None

    def _take(self):
        if self.pid is None:
            if not self.server.free.acquire(timeout=1.2):
                raise self.server.Error("query_wait_timeout")
            with self.server.lock:
                self.pid = self.server.pids.pop()

    def _give(self):
        if self.pid is not None:
            with self.server.lock:
                self.server.pids.append(self.pid)
            self.pid = None
            self.server.free.release()

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        if not self.server.session:
            self._give()

    def cursor(self):
        client = self

        class Cursor:
            def __enter__(self):
                return self

            def __exit__(self, *_exc):
                pass

            def execute(self, _query):
                client._take()

            def fetchone(self):
                return (client.pid, "")
        return Cursor()

    def close(self):
        self._give()


class TestTheProbeItself:
    def _run(self, monkeypatch, capsys, server, clients=12):
        import types
        monkeypatch.setitem(sys.modules, 'psycopg2', types.SimpleNamespace(Error=server.Error, connect=server.connect))
        monkeypatch.delitem(sys.modules, 'postgresql_probe', raising=False)
        import postgresql_probe
        monkeypatch.setattr(postgresql_probe, 'PATIENCE', 2.5)
        try:
            postgresql_probe.main(["h", "1", "d", "u", "p", str(clients)])
        finally:
            sys.modules.pop('postgresql_probe', None)
        return pg.parse_probe(capsys.readouterr().out)

    def test_transaction_mode_serves_everybody(self, monkeypatch, capsys):
        got = self._run(monkeypatch, capsys, FakeServer(3))
        assert got["served"] == 12 and 1 <= got["backends"] <= 3 and got["errors"] == []

    def test_session_mode_serves_its_pool_only(self, monkeypatch, capsys):
        got = self._run(monkeypatch, capsys, FakeServer(3, session=True))
        assert got["served"] < 12 and "query_wait_timeout" in got["errors"]

    def test_nobody(self, monkeypatch, capsys):
        got = self._run(monkeypatch, capsys, FakeServer(3, refused=True))
        assert (got["served"], got["backends"], got["errors"]) == (0, 0, ["password authentication failed"])
