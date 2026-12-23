"""lib/web_hosting.py: the parsers on the outputs captured on s12 (tests/mock_data/web_hosting/: the
evaluations of an untouched project and of one after `final`), and the commands run by sh against
stand-ins of systemctl, mariadb and curl."""
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_REPO / 'lib'))

import web_hosting as wh  # noqa: E402

MOCK = _REPO / 'tests' / 'mock_data' / 'web_hosting'


def _captured(kind):
    return json.loads((MOCK / f'{kind}.json').read_text())


def _data(kind):
    """The fields of the project's Data (the archive keeps them under "data", the addresses under "ips")."""
    return json.loads(_captured(kind)['data'])['data']


def _output(kind, machine, start, step=1):
    """The stdout of the first command of *machine* (at *step*) that starts with (or contains) *start*."""
    for command, (out, _code) in _captured(kind)['outputs'][f"{machine} {step}"].items():
        if command.startswith(start) or start in command:
            return out
    raise KeyError(start)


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


class TestRc:
    def test_split(self):
        assert wh.split_rc('a\nb\n\n===RC 3') == ('a\nb', 3)
        assert wh.split_rc('') == ('', None)
        assert wh.split_rc(None) == ('', None)
        assert wh.split_rc('no marker') == ('no marker', None)


class TestUnits:
    def test_parse(self):
        out = "UNIT apache2 active enabled\nUNIT php8.4-fpm inactive disabled\n"
        units = wh.parse_units(out)
        assert units['apache2'] == wh.UnitState(True, True)
        assert units['php8.4-fpm'] == wh.UnitState(False, False)
        assert wh.unit_state(out, 'nginx') == wh.UnitState()
        assert wh.unit_state(None, 'nginx') == wh.UnitState()

    def test_captured(self):
        assert wh.unit_state(_output('untouched', 'db', 'for u in'), 'mariadb') == wh.UnitState(True, False)
        assert wh.unit_state(_output('final', 'db', 'for u in'), 'mariadb') == wh.UnitState(True, True)
        apache = _output('final', 'apache', 'for u in')
        assert wh.unit_state(apache, 'apache2') == wh.UnitState(True, True) == wh.unit_state(apache, 'php8.4-fpm')

    def test_command(self, tmp_path):
        bin_dir = _stub(tmp_path, 'systemctl', 'case "$1 $2" in\n'
                                               '  "is-active a") echo active;;\n'
                                               '  "is-enabled a") echo enabled;;\n'
                                               '  "is-active b") echo inactive; exit 3;;\n'
                                               '  *) exit 1;;\n'
                                               'esac\n')
        out, _ = _sh(wh.units_cmd(['a', 'b']), bin_dir)
        assert out == "UNIT a active enabled\nUNIT b inactive unknown\n"
        assert wh.parse_units(out) == {'a': wh.UnitState(True, True), 'b': wh.UnitState(False, False)}


S_SCRATCH = """AH00558: apache2: Could not reliably determine the server's fully qualified domain name, using 172.17.0.2. Set the 'ServerName' directive globally to suppress this message
VirtualHost configuration:
*:80                   is a NameVirtualHost
         default server 172.17.0.2 (/etc/apache2/sites-enabled/000-default.conf:1)
         port 80 namevhost 172.17.0.2 (/etc/apache2/sites-enabled/000-default.conf:1)
         port 80 namevhost blog.example.test (/etc/apache2/sites-enabled/blog.conf:1)
ServerRoot: "/etc/apache2"
Main DocumentRoot: "/var/www/html"
"""


class TestApache:
    def test_vhosts_of_a_fresh_server(self):
        vhosts = wh.parse_apache_vhosts(S_SCRATCH)
        assert [(v.name, v.file, v.default) for v in vhosts] == [
            ('172.17.0.2', '/etc/apache2/sites-enabled/000-default.conf', True),
            ('blog.example.test', '/etc/apache2/sites-enabled/blog.conf', False)]
        assert wh.find_vhost(vhosts, 'blog.example.test').line == 1
        assert wh.find_vhost(vhosts, 'blog.example.test', port='443') is None

    def test_vhosts_captured(self):
        data = _data('final')
        a1, a2 = data['sites']['a1'], data['sites']['a2']
        out = _output('final', 'apache', 'apache2ctl -S')
        vhosts = wh.parse_apache_vhosts(out)
        www_a1 = wh.find_vhost(vhosts, f'www.{a1}.test')
        assert www_a1.aliases == [f'{a1}.test'] and www_a1.file == f'/etc/apache2/sites-enabled/{a1}.conf'
        assert wh.find_vhost(vhosts, f'{a1}.test') is www_a1
        assert wh.find_vhost(vhosts, f'{a2}.test').file == f'/etc/apache2/sites-enabled/{a2}.conf'
        defaults = [v for v in vhosts if v.default]
        assert {v.port for v in defaults} == {'80', '443'}
        assert [v.name for v in defaults if v.port == '80'] == ['apache.webnest.test']
        ssl = wh.find_vhost(vhosts, f'www.{a1}.test', port='443')
        assert ssl.file == f'/etc/apache2/sites-enabled/{a1}-ssl.conf'
        sites = wh.parse_enabled_sites(out)
        assert sites[f'/etc/apache2/sites-enabled/{a1}.conf'] == f'/etc/apache2/sites-available/{a1}.conf'

    def test_modules(self):
        untouched = wh.parse_apache_modules(_output('untouched', 'apache', 'apache2ctl -M'))
        final = wh.parse_apache_modules(_output('final', 'apache', 'apache2ctl -M'))
        assert {'mpm_prefork_module', 'php_module'} <= untouched and 'mpm_event_module' not in untouched
        assert {'mpm_event_module', 'proxy_fcgi_module', 'rewrite_module', 'headers_module', 'ssl_module',
                'http2_module'} <= final
        assert 'php_module' not in final and 'core_module' in final

    def test_configtest(self):
        untouched = _output('untouched', 'apache', 'apache2ctl configtest')
        final = _output('final', 'apache', 'apache2ctl configtest')
        assert wh.configtest_ok(untouched) and wh.servername_warning(untouched)
        assert wh.configtest_ok(final) and not wh.servername_warning(final)
        assert not wh.configtest_ok('AH00526: Syntax error on line 3')

    def test_directive_paths(self, tmp_path):
        (tmp_path / 'conf').mkdir()
        (tmp_path / 'conf' / 'site.conf').write_text('<Directory /x>\n    AuthUserFile /etc/apache2/htpasswd-x\n'
                                                    '    # AuthUserFile /var/www/old\n</Directory>\n')
        (tmp_path / 'site').mkdir()
        (tmp_path / 'site' / '.htaccess').write_text('authuserfile "/var/www/site/.htpasswd"\n')
        out, _ = _sh(wh.directive_paths_cmd('AuthUserFile', str(tmp_path / 'conf'), str(tmp_path / 'site'),
                                            str(tmp_path / 'absent')))
        assert sorted(wh.parse_directive_paths(out)) == ['/etc/apache2/htpasswd-x', '/var/www/site/.htpasswd']


class TestSql:
    def test_command_sends_one_statement_per_line(self, tmp_path):
        bin_dir = _stub(tmp_path, 'mariadb', 'echo "ARGS $*"; cat\n')
        statements = wh.sections_sql({'one': "SELECT 'it''s'", 'two': 'SELECT 2;'})
        out, _ = _sh(wh.sql_cmd(statements, user='shop', password='Pw1', host='10.0.0.3', database='shop',
                                force=True), bin_dir)
        lines = out.splitlines()
        assert lines[0] == 'ARGS -N -B --connect-timeout=5 --force -h 10.0.0.3 -u shop -pPw1 shop'
        assert lines[1:5] == ["SELECT '==S one';", "SELECT 'it''s';", "SELECT '==S two';", 'SELECT 2;']
        assert wh.split_rc(out)[1] == 0

    def test_one_statement(self, tmp_path):
        bin_dir = _stub(tmp_path, 'mariadb', 'echo "ARGS $*"; cat; exit 1\n')
        out, _ = _sh(wh.sql_cmd('SELECT 1'), bin_dir)
        assert out.splitlines()[:2] == ['ARGS -N -B --connect-timeout=5', 'SELECT 1;']
        assert wh.parse_sql(out).rc == 1

    def test_parse(self):
        result = wh.parse_sql("a\tb\nc\td\n\n===RC 0")
        assert result.ok and result.rows == [['a', 'b'], ['c', 'd']] and result.first() == 'a'
        assert result.column(1) == ['b', 'd']
        assert wh.parse_sql('') == wh.SqlResult()
        refused = wh.parse_sql("ERROR 1045 (28000): Access denied for user 'shop'@'10.0.0.9' (using password: YES)"
                               "\n\n===RC 1")
        assert refused.errors == [1045] and not refused.ok and refused.rows == []

    def test_refusal_inside_the_tls_error(self):
        out = _output('final', 'probe', 'SELECT name FROM products')
        result = wh.parse_sql(out)
        assert result.errors == [2002, 1130] and result.rows == []
        unreachable = wh.parse_sql(_output('untouched', 'probe', 'SELECT name FROM products'))
        assert unreachable.errors == [2002]

    @pytest.mark.parametrize('error, refused', [
        ("ERROR 1045 (28000): Access denied for user 'shop'@'10.0.0.9' (using password: YES)", True),
        ("ERROR 1698 (28000): Access denied for user 'shop'@'10.0.0.9'", True),
        ("ERROR 1130 (HY000): Host '10.0.0.9' is not allowed to connect to this MariaDB server", True),
        ("ERROR 2002 (HY000): Received error packet before completion of TLS handshake. The authenticity of the "
         "following error cannot be verified: 1130 - Host '10.0.0.9' is not allowed to connect to this MariaDB "
         "server", True),
        ("ERROR 2002 (HY000): Can't connect to server on '10.0.0.4' (115)", False),
        ("ERROR 1044 (42000): Access denied for user 'shop'@'10.0.0.9' to database 'shop'", False),
    ])
    def test_refused(self, error, refused):
        assert wh.parse_sql(f"{error}\n\n===RC 1").refused is refused

    def test_not_refused(self):
        assert not wh.parse_sql("1\n\n===RC 0").refused and not wh.parse_sql('').refused

    def test_sections_captured(self):
        data = _data('final')
        nginx = data['ips']['nginx'].split('/')[0]
        sections = wh.parse_sections(_output('final', 'db', '==S users'))
        assert sections['charset'].first() == 'utf8mb4'
        assert sections['count'].first() == str(len(data['products']))
        privileges = wh.parse_privileges(sections, 'shop')
        assert privileges.only_on('shop', {'SELECT', 'INSERT', 'UPDATE', 'DELETE'}) and not privileges.grantable
        assert not privileges.only_on('shop', {'SELECT'})
        assert privileges.hosts == [nginx]
        untouched = wh.parse_sections(_output('untouched', 'db', '==S users'))
        assert ['', 'localhost'] in untouched['users'].rows and ['root', '%'] in untouched['users'].rows
        assert untouched['count'].errors == [1146] and untouched['count'].rows == []    # the echoed statement left out
        assert untouched['token'].errors == [1146]
        assert wh.parse_privileges(untouched, 'shop') == wh.AccountPrivileges()
        assert 'test' in untouched['databases'].column(0)

    def test_wordpress_sections_captured(self):
        sections = wh.parse_sections(_output('final', 'cms', '==S options'))
        options = dict(row for row in sections['options'].rows)
        assert options['permalink_structure'] == '/%postname%/'
        assert '"administrator"' in sections['admin'].first()
        wp = wh.parse_privileges(sections, 'wpuser')
        assert wp.hosts == ['localhost'] and wp.no_global() and set(wp.schema_privileges['localhost']) == {'wordpress'}
        assert not wp.only_on('wordpress', {'SELECT'})

    def test_privileges(self):
        rows = {
            'u:accounts': wh.SqlResult(rows=[['10.0.0.5'], ['%']], rc=0),
            'u:global': wh.SqlResult(rows=[["'u'@'10.0.0.5'", 'USAGE', 'NO'], ["'u'@'%'", 'SELECT', 'NO']], rc=0),
            'u:schema': wh.SqlResult(rows=[["'u'@'10.0.0.5'", 'db\\_1', 'SELECT', 'YES']], rc=0),
        }
        privileges = wh.parse_privileges(rows, 'u')
        assert privileges.hosts == ['10.0.0.5', '%'] and privileges.grantable
        assert privileges.schema_privileges['10.0.0.5'] == {'db_1': {'SELECT'}}
        assert not privileges.no_global() and not privileges.only_on('db_1', {'SELECT'})

    def test_sql_str(self):
        assert wh.sql_str("it's \\ ok") == "'it''s \\\\ ok'"


class TestPhp:
    def test_probe_page(self):
        page = wh.php_probe_page('www.x.test', 'abc123')
        assert "hash('sha256', 'abc123')" in page and wh.sha256_hex('abc123') not in page
        assert wh.sha256_hex('abc123') == hashlib.sha256(b'abc123').hexdigest()
        with pytest.raises(ValueError):
            wh.php_probe_page('www.x.test', "a'b")

    def test_captured_page(self):
        data = _data('final')
        out = _output('final', 'probe', f"http://www.{data['sites']['a4']}.test/")
        assert f"HASH={wh.sha256_hex(data['salts']['a4'])}" in out and 'SAPI=fpm-fcgi' in out

    def test_ini_bytes(self):
        assert wh.ini_bytes('32M') == 32 * 1024 ** 2 and wh.ini_bytes('1G') == 1024 ** 3
        assert wh.ini_bytes('512k') == 512 * 1024 and wh.ini_bytes('8388608') == 8388608
        assert wh.ini_bytes('-1') == -1 and wh.ini_bytes('') is None and wh.ini_bytes(None) is None
        assert wh.ini_bytes('32MB') is None

    def test_path_set(self):
        assert wh.path_set('/var/www/x/:/tmp/') == {'/var/www/x', '/tmp'} == wh.path_set('/tmp:/var/www/x')
        assert wh.path_set('') == set() and wh.path_set('/') == {'/'}


class TestWordPressLogin:
    def test_command_is_valid_shell(self):
        command = wh.wp_login_cmd('http://blog.x.test', '10.0.0.4/24', "o'brien", 'p a$s')
        assert subprocess.run(['sh', '-n', '-c', command]).returncode == 0
        assert '--connect-to ::10.0.0.4:80' in command

    def test_command_runs(self, tmp_path):
        script = ('for a in "$@"; do case "$a" in pwd=*) echo "$a" >> "$LOG";; esac; done\n'
                  'case "$*" in *-w*) printf 403;; *-D*) printf "HTTP/1.1 302 Found\\r\\n'
                  'Set-Cookie: wordpress_logged_in_abc=secret; path=/\\r\\nLocation: http://blog.x.test/wp-admin/'
                  '\\r\\n\\r\\n";; esac\n')
        bin_dir = _stub(tmp_path, 'curl', script)
        os.environ['LOG'] = str(tmp_path / 'log')
        try:
            out, _ = _sh(wh.wp_login_cmd('http://blog.x.test', '10.0.0.4', 'boss', 'p a$s'), bin_dir)
        finally:
            del os.environ['LOG']
        assert 'secret' not in out
        login = wh.parse_wp_login(out)
        assert login.ok and login.admin_code == 403 and login.location == 'http://blog.x.test/wp-admin/'
        assert (tmp_path / 'log').read_text() == 'pwd=p a$s\n'

    def test_captured(self):
        final = wh.parse_wp_login(_output('final', 'probe', 'j=$(mktemp)'))
        assert final.ok and final.admin_code == 403
        untouched = wh.parse_wp_login(_output('untouched', 'probe', 'j=$(mktemp)'))
        assert untouched == wh.WpLogin()

    def test_wrong_password(self):
        login = wh.parse_wp_login("HTTP/1.1 200 OK\nADMIN 302\n")
        assert login.code == 200 and not login.ok and login.admin_code == 302


class TestLogsAndFiles:
    def test_nonce(self, tmp_path):
        bin_dir = _stub(tmp_path, 'curl', 'exit 0\n')
        command = wh.nonce_request_cmd('http://www.x.test/', '10.0.0.2/24')
        out, _ = _sh(command, bin_dir)
        nonce = wh.parse_nonce(out)
        assert nonce.startswith('sre') and len(nonce) > 12
        assert wh.nonce_logged(f'1.2.3.4 - - "GET /?probe={nonce} HTTP/1.1" 200', nonce)
        assert not wh.nonce_logged(f'tail: cannot open {nonce}', nonce) and not wh.nonce_logged('x', '')
        with pytest.raises(ValueError):
            wh.nonce_request_cmd('http://www.x.test/?a=1', '10.0.0.2')

    def test_nonce_captured(self):
        data = _data('final')
        nonce = wh.parse_nonce(_output('final', 'probe', 'n=sre'))
        log = _output('final', 'apache', f"/var/log/apache2/{data['sites']['a1']}-access.log", step=2)
        assert wh.nonce_logged(log, nonce)
        assert not wh.nonce_logged(_output('untouched', 'apache', 'tail -n', step=2),
                                   wh.parse_nonce(_output('untouched', 'probe', 'n=sre')))

    def test_file_mode(self):
        assert wh.parse_file_mode('MODE 640 root www-data\n') == (0o640, 'root', 'www-data')
        assert wh.parse_file_mode("stat: cannot statx '/x': No such file or directory") is None
        assert wh.parse_file_mode(_output('final', 'cms', 'stat -c')) == (0o640, 'root', 'www-data')

    def test_upload_probe(self, tmp_path):
        uploads = tmp_path / 'uploads'
        out, _ = _sh(wh.upload_probe_cmd(str(uploads), 'p.php', 'salt1'))
        assert out == 'ABSENT\n'
        uploads.mkdir()
        out, _ = _sh(wh.upload_probe_cmd(str(uploads), 'p.php', 'salt1'))
        assert out == 'CREATED\n'
        assert (uploads / 'p.php').read_text() == '<?php echo "EXEC-" . md5("salt1");\n'
        assert wh.upload_probe_value('salt1') == 'EXEC-' + hashlib.md5(b'salt1').hexdigest()
        out, _ = _sh(wh.upload_probe_remove_cmd(str(uploads), 'p.php'))
        assert out == 'REMOVED\n' and not (uploads / 'p.php').exists()
        with pytest.raises(ValueError):
            wh.upload_probe_cmd(str(uploads), 'p.php', 'a"b')
