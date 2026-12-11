"""Unit tests for lib/web_attacks.py: the vulnerable application's files and schema, the attack
payloads, and the ModSecurity / OWASP CRS / security-header parsers of the grader."""
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_REPO / 'lib'))

import web_attacks as wa  # noqa: E402
from http_proxy import parse_reply  # noqa: E402


def _spec(**over):
    base = dict(server_name='shop.test', version='2.3.4', admin_path='backup-ab12', listing_file='draft.txt',
                db_name='novashop', db_user='shop', db_pass='Sh0p-Pass_12', vault_user='vault_ro',
                vault_pass='Vault-Pass_34', api_key='nsk_deadbeef', admin_secret='dash_c0ffee',
                admin_token='a' * 32, traversal_flag='FLAG-ABCD', cmdi_token='CMD-WXYZ',
                victim_ip='10.9.9.9',
                books=((1, 'The Paper Lighthouse', 'Alice', 1800),
                       (2, 'Database Design: SELECT, JOIN and ORDER BY', 'Bruno', 3900)),
                users=(('admin', 'Adm1n-pw_aa'), ('clerk', 'Cl3rk-pw_bb')))
    base.update(over)
    return wa.AppSpec(**base)


def _reply(code, headers=None, body=''):
    from http_proxy import META_MARK
    lines = [f"HTTP/1.1 {code} X"] + [f"{k}: {v}" for k, v in (headers or {}).items()]
    raw = "\r\n".join(lines) + "\r\n\r\n" + body + f"\n{META_MARK}1.1 0.01\n===SRE_CODE {code}"
    return parse_reply(raw, 0)


# ---------------------------------------------------------------------------
# the application files and the schema
# ---------------------------------------------------------------------------


class TestAppFiles:
    def test_the_expected_endpoints_are_written(self):
        files = wa.php_files(_spec())
        for name in ('index.php', 'book.php', 'search.php', 'comments.php', 'admin.php', 'login.php',
                     'view.php', 'tools.php', 'botlogin.php', 'config.php', 'config.php.bak', 'vault.php',
                     'robots.txt', 'pages/about.txt'):
            assert name in files, name
        assert 'uploads/draft.txt' in files

    def test_book_is_injectable_search_reflects_comments_store(self):
        files = wa.php_files(_spec())
        assert '"SELECT id, title, author, price FROM books WHERE id = " . $id' in files['book.php']
        assert '"<form><input name=\\"q\\" value=\\"" . $q' in files['search.php']   # reflected, unescaped
        assert '. $r[\'body\']' in files['comments.php']                              # stored, unescaped

    def test_the_backup_leaks_only_the_shop_password(self):
        s = _spec()
        files = wa.php_files(s)
        assert s.db_pass in files['config.php.bak']
        assert s.vault_pass not in files['config.php.bak']

    def test_the_admin_secrets_are_in_no_web_file(self):
        s = _spec()
        joined = "".join(wa.php_files(s).values())
        assert s.admin_token not in joined
        assert s.admin_secret not in joined
        assert s.api_key not in joined                 # only in the database

    def test_robots_disallows_the_admin_path(self):
        files = wa.php_files(_spec())
        assert 'Disallow: /backup-ab12/' in files['robots.txt']


class TestSchema:
    def test_two_schemas_and_two_accounts(self):
        sql = wa.schema_sql(_spec())
        assert 'CREATE DATABASE IF NOT EXISTS novashop;' in sql
        assert 'CREATE DATABASE IF NOT EXISTS vault;' in sql
        assert "GRANT ALL ON novashop.* TO 'shop'@'127.0.0.1';" in sql
        assert "GRANT SELECT ON vault.* TO 'vault_ro'@'127.0.0.1';" in sql

    def test_the_api_key_is_in_novashop_and_the_admin_secret_in_the_vault(self):
        s = _spec()
        sql = wa.schema_sql(s)
        before_vault, _, after_vault = sql.partition('USE vault;')
        assert s.api_key in before_vault and s.api_key not in after_vault
        assert s.admin_secret in after_vault and s.admin_secret not in before_vault
        assert s.admin_token in after_vault

    def test_titles_with_quotes_are_escaped(self):
        s = _spec(books=((1, "O'Brien's Book", 'X', 100),))
        assert "'O''Brien''s Book'" in wa.schema_sql(s)


# ---------------------------------------------------------------------------
# the attack payloads
# ---------------------------------------------------------------------------


class TestPayloads:
    def test_union_reads_the_wanted_column_in_slot_two(self):
        url = wa.sqli_union_url(wa.EP_BOOK, 4, 'secrets', 'value')
        assert url.startswith('/book.php?id=')
        from urllib.parse import unquote
        payload = unquote(url.split('=', 1)[1])
        assert payload == '0 UNION SELECT 1,value,3,4 FROM secrets-- -'

    def test_traversal_climbs_to_the_absolute_target(self):
        from urllib.parse import unquote
        url = wa.traversal_url(target='/var/secret/flag')
        assert unquote(url.split('=', 1)[1]).endswith('../../../../../../var/secret/flag')

    def test_cmdi_chains_a_second_command(self):
        from urllib.parse import unquote
        assert '; cat /var/secret/token' in unquote(wa.cmdi_url().split('=', 1)[1])


# ---------------------------------------------------------------------------
# the grader's parsers
# ---------------------------------------------------------------------------


class TestModsec:
    def test_engine_state_takes_the_last_value(self):
        assert wa.sec_engine_state('SecRuleEngine DetectionOnly\nSecRuleEngine On\n') == 'On'
        assert wa.sec_engine_state('# nothing') is None

    def test_crs_included(self):
        assert wa.crs_included('IncludeOptional /usr/share/modsecurity-crs/*.load')
        assert wa.crs_included('Include /etc/modsecurity/crs/crs-setup.conf')
        assert not wa.crs_included('Include /etc/modsecurity/modsecurity.conf')

    def test_paranoia_level(self):
        assert wa.paranoia_level("setvar:'tx.blocking_paranoia_level=2'") == 2
        assert wa.paranoia_level('nothing') is None

    def test_audit_rule_ids(self):
        text = '...[id "942100"]... [msg "x"] ...[id "949110"]...'
        assert wa.audit_rule_ids(text) == ['942100', '949110']

    def test_modsec_blocked(self):
        assert wa.modsec_blocked(_reply(403))
        assert not wa.modsec_blocked(_reply(200))
        assert not wa.modsec_blocked(_reply(None))


class TestHeaders:
    def test_reflects(self):
        assert wa.reflects(_reply(200, body='<script>alert(1)</script>'), '<script>alert(1)</script>')
        assert not wa.reflects(_reply(200, body='&lt;script&gt;'), '<script>')

    def test_header_present_and_nosniff(self):
        r = _reply(200, headers={'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY'})
        assert wa.header_present(r, 'x-frame-options') and wa.nosniff(r)
        assert not wa.nosniff(_reply(200))

    def test_set_cookie_flags(self):
        hardened = _reply(302, headers={'Set-Cookie': f'{wa.COOKIE}=abc; Path=/; HttpOnly; SameSite=Strict'})
        assert wa.set_cookie_flags(hardened) == {'httponly': True, 'samesite': True}
        plain = _reply(302, headers={'Set-Cookie': f'{wa.COOKIE}=abc; Path=/'})
        assert wa.set_cookie_flags(plain) == {'httponly': False, 'samesite': False}

    def test_parse_status_lines(self):
        assert wa.parse_status_lines('401\n401\n429\n') == [401, 401, 429]


class TestLoginProbe:
    def test_login_attempts_cmd_loops_and_targets_login(self):
        cmd = wa.login_attempts_cmd('shop.test', '10.0.0.2', attempts=8)
        assert 'seq 1 8' in cmd and '/login.php' in cmd and '::10.0.0.2:' in cmd


# ---------------------------------------------------------------------------
# the scripts parse
# ---------------------------------------------------------------------------


@pytest.mark.skipif(shutil.which('sh') is None, reason='needs sh')
def test_the_bot_script_parses():
    done = subprocess.run(['sh', '-n'], input=wa.bot_script('shop.test'), text=True, capture_output=True)
    assert done.returncode == 0, done.stderr


@pytest.mark.skipif(shutil.which('php') is None, reason='no php on this host')
def test_the_php_files_parse():
    import tempfile
    files = wa.php_files(_spec())
    with tempfile.TemporaryDirectory() as d:
        for name, content in files.items():
            if not name.endswith('.php'):
                continue
            p = Path(d) / Path(name).name
            p.write_text(content)
            done = subprocess.run(['php', '-l', str(p)], capture_output=True, text=True)
            assert done.returncode == 0, f"{name}: {done.stdout}{done.stderr}"
