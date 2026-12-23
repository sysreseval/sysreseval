"""lib/mariadb.py: the parsers on the outputs captured on s14 (tests/mock_data/mariadb/: the evaluations
of an untouched project, of one after `final`, and of one with wrong or other solutions), and the
commands run by sh against stand-ins of mariadb, mariadb-binlog and the backup script."""
import gzip
import json
import os
import random
import re
import subprocess
import sys
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_REPO / 'lib'))

import mariadb as md  # noqa: E402
import web_hosting as wh  # noqa: E402

MOCK = _REPO / 'tests' / 'mock_data' / 'mariadb'


def _captured(kind):
    return json.loads((MOCK / f'{kind}.json').read_text())


def _output(kind, machine, start, step=1):
    """The stdout of the first command of *machine* (at *step*) that starts with (or contains) *start*."""
    for command, (out, _code) in _captured(kind)['outputs'][f"{machine} {step}"].items():
        if command.startswith(start) or start in command:
            return out
    raise KeyError(start)


def _data(kind):
    """The fields of the project's Data (the addresses under "ips")."""
    return json.loads(_captured(kind)['data'])['data']


def _db1_sections(kind):
    return wh.parse_sections(_output(kind, 'db1', "SET SESSION group_concat_max_len"))


def _stub(tmp_path, name, script):
    bin_dir = tmp_path / 'bin'
    bin_dir.mkdir(exist_ok=True)
    path = bin_dir / name
    path.write_text('#!/bin/sh\n' + script)
    path.chmod(0o755)
    return bin_dir


def _sh(command, bin_dir=None, cwd=None):
    env = dict(os.environ)
    if bin_dir is not None:
        env['PATH'] = f"{bin_dir}:{env['PATH']}"
    done = subprocess.run(['sh', '-c', command], capture_output=True, text=True, env=env, cwd=cwd)
    return done.stdout, done.returncode


class TestPasswords:
    def test_the_policy_of_simple_password_check(self):
        rng = random.Random(7)
        for _ in range(200):
            pw = md.strong_password(14, rng)
            assert len(pw) == 14
            assert re.search(r'[A-Z]', pw) and re.search(r'[a-z]', pw) and re.search(r'[0-9]', pw)
            assert re.search(r'[-_.+]', pw)
            assert pw[0] not in md.PASSWORD_SPECIALS
            assert re.fullmatch(r'[A-Za-z0-9_.+-]+', pw)

    def test_too_short(self):
        with pytest.raises(ValueError):
            md.strong_password(3)


class TestOptionFiles:
    TEXT = ("--socket=/run/mysqld/mysqld.sock\n--bind-address=127.0.0.1\n--max-connections=100\n"
            "--max_connections=375\n--skip-name-resolve\n--slow_query_log=ON\n--max_allowed_packet=32M\n"
            "--loose-simple_password_check_minimal_length=12\n--read_only=0\nnot an option\n")

    def test_parse(self):
        options = md.parse_print_defaults(self.TEXT)
        assert options['max_connections'] == '375'           # the last one wins
        assert options['skip_name_resolve'] is None
        assert options['bind_address'] == '127.0.0.1'
        assert options['simple_password_check_minimal_length'] == '12'   # loose- dropped
        assert md.option_true(options, 'skip_name_resolve') and md.option_true(options, 'slow_query_log')
        assert not md.option_true(options, 'read_only') and not md.option_true(options, 'log_bin')
        assert md.option_bytes(options, 'max_allowed_packet') == 32 * 1024 * 1024
        assert md.option_bytes(options, 'innodb_buffer_pool_size') is None

    def test_an_option_whose_lines_add_up(self):
        text = ("--plugin_load_add=simple_password_check\n--plugin-load-add=password_reuse_check\n"
                "--skip_name_resolve\n--max_connections=375\n")
        assert md.option_values(text, 'plugin_load_add') == ['simple_password_check', 'password_reuse_check']
        assert md.parse_print_defaults(text)['plugin_load_add'] == 'password_reuse_check'
        assert md.option_values(text, 'skip_name_resolve') == [] == md.option_values(text, 'plugin_load')
        assert md.option_values('', 'plugin_load_add') == [] == md.option_values(None, 'plugin_load_add')

    def test_captured(self):
        options = md.parse_print_defaults(_output('final', 'db2', 'my_print_defaults'))
        assert options['server_id'] == '2' and md.option_true(options, 'read_only')
        untouched = md.parse_print_defaults(_output('untouched', 'db2', 'my_print_defaults'))
        assert 'read_only' not in untouched


class TestVariablesAndAccounts:
    def test_variables(self):
        v = md.parse_variables(_db1_sections('final')['vars'])
        assert v['skip_name_resolve'] == 'ON' and v['slow_query_log_file'] == '/var/log/mysql/mariadb-slow.log'
        assert md.variable_on(v, 'log_bin') and not md.variable_on(v, 'read_only')
        assert md.parse_variables(None) == {}

    def test_variables_sql(self):
        assert "IN ('MAX_CONNECTIONS', 'LOG_BIN')" in md.variables_sql(['max_connections', 'log_bin'])

    def test_accounts_final(self):
        accounts = {(a.user, a.host): a for a in md.parse_accounts(_db1_sections('final')['accounts'])}
        assert accounts[('mariadb.sys', 'localhost')].locked            # JSON_VALUE gives 1 for true
        assert accounts[('reporting', '')].is_role
        assert accounts[('root', 'localhost')].alternatives == 2
        assert not any(a.without_authentication for a in accounts.values())

    def test_accounts_left_by_the_previous_administrator(self):
        accounts = md.parse_accounts(_db1_sections('untouched').get('accounts'))
        assert accounts == []                                             # db1 stopped
        row = wh.SqlResult(rows=[['dev', '%', 'mysql_native_password', '', 'false', 'false', '0'],
                                 ['', 'localhost', 'mysql_native_password', '', 'false', 'false', '0']], rc=0)
        assert all(a.without_authentication for a in md.parse_accounts(row))

    def test_grants(self):
        result = wh.SqlResult(rows=[["GRANT USAGE ON *.* TO `reporting`"],
                                    ["GRANT SELECT, SHOW VIEW ON `history`.* TO `reporting`"],
                                    ["GRANT `reporting` TO `analyst`@`10.0.0.5`"],
                                    ["GRANT ALL PRIVILEGES ON *.* TO `dev`@`%` WITH GRANT OPTION"]], rc=0)
        grants = md.parse_grants(result)
        assert grants.exists and grants.grantable
        assert grants.privileges['history.*'] == {'SELECT', 'SHOW VIEW'}
        assert grants.roles == {'reporting'}
        assert grants.real_privileges() == {'history.*': {'SELECT', 'SHOW VIEW'}, '*.*': {'ALL'}}
        assert not md.parse_grants(wh.SqlResult(errors=[1141], rc=0)).exists

    def test_captured_grants_of_the_role(self):
        grants = md.parse_grants(_db1_sections('final')['reporting_grants'])
        assert grants.privileges.get('history.*') == {'SELECT'}


class TestReplication:
    def test_replica_status(self):
        status = md.parse_replica_status(_output('final', 'db2', 'mariadb -E'))
        assert status.configured and status.io_running and status.sql_running
        assert status.using_gtid == 'Slave_Pos'
        assert status.source_host == _data('final')['ips']['db1'].split('/')[0]

    def test_not_a_replica_or_stopped(self):
        assert not md.parse_replica_status('\n===RC 0').configured
        assert md.parse_replica_status(_output('untouched', 'db2', 'mariadb -E')).rc != 0   # db2 down
        assert not md.parse_replica_status('').io_running

    def test_heartbeat_through_stubs(self, tmp_path):
        bin_dir = _stub(tmp_path, 'mariadb', 'cat > "$STDIN_COPY"\n')
        os.environ['STDIN_COPY'] = str(tmp_path / 'stdin')
        try:
            out, code = _sh(md.heartbeat_write_cmd(), bin_dir)
        finally:
            del os.environ['STDIN_COPY']
        nonce = wh.parse_nonce(out)
        assert code == 0 and nonce.startswith('sre')
        assert f"INSERT INTO heartbeat.beats (nonce) VALUES ('{nonce}');" in (tmp_path / 'stdin').read_text()
        with pytest.raises(ValueError):
            md.heartbeat_write_cmd('bad name')

    def test_captured_heartbeat(self):
        nonce = wh.parse_nonce(_output('final', 'db1', 'n=sre'))
        beats = wh.parse_sql(_output('final', 'db2', 'sleep 3;', step=2))
        assert nonce and nonce in beats.column(0)


class TestSchema:
    def test_columns(self):
        columns = md.parse_columns(_db1_sections('final')['libris_columns'])
        assert columns['orders']['id'].base_type == 'int unsigned'
        assert 'auto_increment' in columns['orders']['id'].extra
        assert columns['orders']['status'].default == "'new'"
        assert columns['order_items']['quantity'].base_type == 'smallint unsigned'
        assert not columns['order_items']['unit_price'].nullable

    def test_indexes_and_keys(self):
        sections = _db1_sections('final')
        indexes = md.parse_indexes(sections['libris_indexes'])
        assert md.primary_key(indexes, 'order_items') == ['order_id', 'book_id']
        assert md.primary_key(indexes, 'nothing') == []
        keys = md.parse_foreign_keys(sections['libris_fks'])
        assert md.find_foreign_key(keys, 'order_items', ['order_id'], 'orders').delete_rule == 'CASCADE'
        assert md.find_foreign_key(keys, 'orders', ['customer_id'], 'customers').restricts_delete()
        assert md.find_foreign_key(keys, 'orders', ['id'], 'customers') is None

    def test_checks(self):
        checks = md.parse_checks(_db1_sections('final')['libris_checks'])
        assert checks['order_items'] == ['quantity>0'] and checks['books'] == ['price>=0']
        variants = md.parse_checks(_db1_sections('variants')['libris_checks'])
        assert variants['order_items'] == ['quantity>=1']


class TestExplain:
    def test_with_and_without_indexes(self):
        final = _db1_sections('final')
        rows = md.parse_explain(final['explain_orders'])
        orders = md.explain_row(rows, 'orders')
        assert orders.uses_index and orders.key == 'idx_customer_date'
        assert md.explain_row(md.parse_explain(final['explain_customers']), 'customers').type == 'const'
        assert md.explain_row(rows, 'books') is None
        assert md.parse_explain(None) == []
        full_scan = md.ExplainRow('orders', 'ALL', 'NULL', 'NULL', '3000', 'Using where')
        assert not full_scan.uses_index
        indexes = md.parse_indexes(final['history_indexes'])
        assert indexes[('customers', 'uq_email')].unique and indexes[('customers', 'uq_email')].columns == ['email']
        assert indexes[('orders', 'idx_customer_date')].columns == ['customer_id', 'ordered_at']


class TestDigests:
    def test_python_twin(self):
        assert md.digest([]) == (0, '')
        count, value = md.digest([(1, 'a', '2.50'), (2, 'b', '1.00')])
        assert count == 2 and value == __import__('hashlib').md5(b'1:a:2.50,2:b:1.00').hexdigest()

    def test_sql(self):
        sql = md.digest_sql('warehouse.items', ['id', 'quantity'], where='id <= 50')
        assert "CONCAT_WS(':', id, quantity) ORDER BY id SEPARATOR ','" in sql and sql.endswith('WHERE id <= 50')

    def test_parse(self):
        assert md.parse_digest(wh.SqlResult(rows=[['400', 'abc']], rc=0)) == (400, 'abc')
        assert md.parse_digest(wh.SqlResult(errors=[1146], rc=0)) is None
        assert md.parse_digest(None) is None


class TestBackups:
    def test_captured_runs(self):
        final = md.parse_backup_run(sys_marked(_output('final', 'stock', "echo '===SRE-CMD backup'"), 'backup'))
        assert final.rc == 0 and final.valid_dump and final.tables == {'items', 'movements'}
        assert final.procedures == {'restock'}
        assert final.present == {'warehouse-sre-probe-old.sql.gz': False, 'warehouse-sre-probe-recent.sql.gz': True,
                                 'warehouse-full.sql.gz': True}
        untouched = md.parse_backup_run(sys_marked(_output('untouched', 'stock', "echo '===SRE-CMD backup'"),
                                                   'backup'))
        assert untouched.rc is None and not untouched.new_file and not untouched.valid_dump

    def test_bad_names(self):
        with pytest.raises(ValueError):
            md.backup_run_cmd('/s', '/d', 'w-', 'a b', 'c')

    @pytest.mark.skipif(sys.platform != 'linux', reason='GNU touch -d, timeout and zcat')
    def test_run_against_a_script(self, tmp_path):
        backups = tmp_path / 'backups'
        backups.mkdir()
        (backups / 'warehouse-full.sql.gz').write_bytes(gzip.compress(b'kept'))
        dump = "-- MariaDB dump\nCREATE TABLE `items` (id int);\nCREATE DEFINER=`root`@`localhost` PROCEDURE `p`()\n" \
               "-- Dump completed on 2026-12-01\n"
        script = tmp_path / 'backup'
        script.write_text(f"#!/bin/sh\nprintf '%s' '{dump}' | gzip > {backups}/warehouse-$(date +%s%N).sql.gz\n"
                          f"find {backups} -name 'warehouse-*.sql.gz' -mtime +7 -delete\n")
        script.chmod(0o755)
        command = md.backup_run_cmd(str(script), str(backups), 'warehouse-', 'warehouse-old.sql.gz',
                                    'warehouse-recent.sql.gz', ['warehouse-full.sql.gz'])
        run = md.parse_backup_run(_sh(command)[0])
        assert run.rc == 0 and run.valid_dump and run.tables == {'items'} and run.procedures == {'p'}
        assert run.present == {'warehouse-old.sql.gz': False, 'warehouse-recent.sql.gz': True,
                               'warehouse-full.sql.gz': True}
        assert sorted(p.name for p in backups.iterdir()) == ['warehouse-full.sql.gz']   # the run cleaned up

    def test_mariabackup_checkpoints(self):
        text = "backup_type = log-applied\nfrom_lsn = 0\nto_lsn = 45450\nHAS-WAREHOUSE\n"
        values = md.parse_mariabackup_checkpoints(text)
        assert values['backup_type'] in md.PREPARED_BACKUP_TYPES and values['to_lsn'] == '45450'
        captured = sys_marked(_output('final', 'stock', "echo '===SRE-CMD backup'"), 'physical')
        assert md.parse_mariabackup_checkpoints(captured)['backup_type'] == 'log-applied'


def sys_marked(output, key):
    import sysadmin
    return sysadmin.parse_marked(output)[key][0]


BINLOG = """# at 4
#261201 16:39:46 server id 3  end_log_pos 256 CRC32 0x1 	Start: binlog v 4
# at 256
#261201 16:39:46 server id 3  end_log_pos 299 CRC32 0x2 	Gtid list [0-3-6]
# at 389
#261201 16:39:47 server id 3  end_log_pos 431 CRC32 0x3 	GTID 0-3-7 trans thread_id=9
START TRANSACTION
INSERT INTO movements VALUES (131,53,40,'2026-12-01 06:03:00','delivery')
# at 11343
#261201  9:39:48 server id 3  end_log_pos 11385 CRC32 0x4 	GTID 0-3-39 trans thread_id=9
START TRANSACTION
# at 11385
UPDATE items SET quantity = 0
# at 11486
DELETE FROM movements
# at 11600
#261201 16:39:50 server id 3  end_log_pos 11642 CRC32 0x5 	GTID 0-3-40 trans thread_id=9
"""


class TestBinlog:
    def test_event_through_a_stub(self, tmp_path):
        (tmp_path / 'binlog.txt').write_text(BINLOG)
        bin_dir = _stub(tmp_path, 'mariadb-binlog', f'cat {tmp_path}/binlog.txt\n')
        out, _ = _sh("f=mariadb-bin.000002; " + md.binlog_event_cmd('/var/lib/mysql/$f', 'DELETE FROM movements'),
                     bin_dir)
        event = md.parse_binlog_event(out)
        assert event == md.BinlogEvent('09:39:48', '0-3-39', 11343, 11600)

    def test_last_transaction(self, tmp_path):
        (tmp_path / 'binlog.txt').write_text(BINLOG.rsplit('# at 11600', 1)[0])
        bin_dir = _stub(tmp_path, 'mariadb-binlog', f'cat {tmp_path}/binlog.txt\n')
        event = md.parse_binlog_event(_sh(md.binlog_event_cmd('/x', 'DELETE FROM movements'), bin_dir)[0])
        assert event.gtid == '0-3-39' and event.next_position is None

    def test_captured(self):
        out = sys_marked(_output('final', 'stock', "echo '===SRE-CMD backup'"), 'event')
        event = md.parse_binlog_event(out)
        assert event.gtid == _data('final')['warehouse']['gtid'] and event.position < event.next_position
        assert 'FILE mariadb-bin.000002' in out

    def test_normalize(self):
        assert md.normalize_time('9:5:3') == '09:05:03' and md.normalize_time('25:00:00') == ''
        assert md.normalize_gtid(' 0-3-039 ') == '0-3-39' and md.normalize_gtid('0-3') == ''
        assert md.parse_binlog_event('nothing') == md.BinlogEvent()

    def test_dump_position(self):
        line = "-- CHANGE MASTER TO MASTER_LOG_FILE='mariadb-bin.000002', MASTER_LOG_POS=389;"
        assert md.parse_dump_position(line) == ('mariadb-bin.000002', 389)
        assert md.parse_dump_position('') == ('', None)

    def test_bad_arguments(self):
        with pytest.raises(ValueError):
            md.binlog_event_cmd('/a b', 'X')
        with pytest.raises(ValueError):
            md.binlog_event_cmd('/a', "it's")


class TestClient:
    def test_options_and_stdin(self, tmp_path):
        bin_dir = _stub(tmp_path, 'mariadb', 'echo "ARGS $*"; cat\n')
        command = md.client_sql_cmd(["SELECT 'a b'", "SELECT 2;"], 'auditor', 'Pw-1abc', 'db1.libris.test',
                                    ['--ssl-verify-server-cert'], database='history')
        out, code = _sh(command, bin_dir)
        text, rc = wh.split_rc(out)
        assert rc == 0 and code == 0
        assert ("ARGS -N -B --connect-timeout=5 --ssl-verify-server-cert -h db1.libris.test -u auditor -pPw-1abc "
                "history") in text
        assert "SELECT 'a b';\nSELECT 2;" in text

    def test_captured_tls(self):
        verified = wh.parse_sql(_output('final', 'admin', '--ssl-verify-server-cert'))
        refused = wh.parse_sql(_output('final', 'admin', '--skip-ssl'))
        assert verified.ok and verified.first().startswith('TLSv1')
        assert 1045 in refused.errors
        without_certificate = wh.parse_sql(_output('variants', 'admin', '--ssl-verify-server-cert'))
        assert not without_certificate.ok
