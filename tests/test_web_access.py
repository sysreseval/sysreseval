"""Unit tests of lib/web_access.py (the web access-control lab's application, repairs and helpers)
and lib/web_access_probe.py (the grader's probe tool).

The PHP and shell texts are checked with `php -l` / `sh -n` only where the binaries exist (skipped on
the Mac); everything else is pure Python."""
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_REPO / 'lib'))

import web_access as wa          # noqa: E402
import web_access_probe as wap   # noqa: E402


def _spec(**over):
    base = dict(student_pass='sp', victim_pass='vp', staff_pass='stp', agent_pass='ap',
                order_code='ORD-AAAA', door_code='1234', staff_hidden='RPT-BBBB', staff_cookie='CFG-CCCC',
                gift_code='GIFT-DDDD', stock_code='STK-EEEE', meta_key='mk_ffff', photo_key='pk_gggg',
                loyalty_number='654321', stock_ip='10.0.1.2', partner_ip='10.0.0.7',
                victim_order=4120, student_order=4117)
    base.update(over)
    return wa.AppSpec(**base)


class TestApplication:
    def test_each_site_has_its_pages(self):
        s = _spec()
        assert set(wa.site_php('orders', s)) >= {'lib.php', 'login.php', 'order.php', 'invoice.php', 'cancel.php'}
        assert 'transfer.php' in wa.site_php('account', s)
        assert 'fetch.php' in wa.site_php('covers', s)
        assert {'welcome.php', 'login.php', 'me.php', 'logout.php'} <= set(wa.site_php('members', s))

    def test_the_sites_ship_vulnerable(self):
        s = _spec()
        assert 'AND owner' not in wa.site_php('orders', s)['order.php']           # IDOR
        assert 'hash_equals' not in wa.site_php('account', s)['transfer.php']     # no CSRF token
        assert "session_id($_GET" in wa.site_php('members', s)['welcome.php']     # adopts ?sid
        assert 'getimagesize' not in wa.site_php('photos', s)['index.php']        # keeps the name

    def test_the_repairs_fix_the_flaw(self):
        s = _spec()
        assert 'AND owner = ?' in wa.fixed_files('orders', s)['order.php']
        assert 'hash_equals' in wa.fixed_files('account', s)['transfer.php']
        assert 'samesite' in wa.fixed_files('account', s)['lib.php'].lower()
        assert "session_id($_GET" not in wa.fixed_files('members', s)['welcome.php']
        assert 'session_regenerate_id' in wa.fixed_files('members', s)['login.php']
        assert 'session_destroy' in wa.fixed_files('members', s)['logout.php']
        assert 'getimagesize' in wa.fixed_files('photos', s)['index.php']
        assert wa.PARTNER_HOST in wa.fixed_files('covers', s)['fetch.php']

    def test_the_fixed_account_lib_has_one_begin_session(self):
        lib = wa.fixed_files('account', _spec())['lib.php']
        assert lib.count('function begin_session()') == 1

    def test_secret_files_are_per_site_and_outside_the_docroots(self):
        for part in ('backoffice', 'photos'):
            assert wa.secret_file(part).startswith(wa.SECRET_ROOT)
            assert not wa.secret_file(part).startswith(wa.docroot(part))
        # the photos pool confines open_basedir to its own secret dir, not the shared root
        pool = wa.photos_fpm_pool()
        assert wa.secret_dir('photos') in pool and wa.secret_dir('backoffice') not in pool

    def test_schema_seeds_the_accounts_and_the_targets(self):
        s = _spec()
        sql = wa.schema_sql([('orders', s, False), ('account', s, False), ('members', s, False),
                             ('backoffice', s, False)])
        assert wa.CUST_STUDENT in sql and wa.AGENT_USER in sql
        assert s.order_code in sql and s.gift_code in sql and s.loyalty_number in sql
        assert 'covers' not in sql.lower().split('database')[0]   # covers has no schema

    def test_quotes_are_escaped_in_the_schema(self):
        sql = wa.schema_sql([('orders', _spec(order_code="O'Brien"), False)])
        assert "O''Brien" in sql

    def test_order_ids_are_unique_and_the_victim_code_survives(self):
        import re
        # the decoy ids must never collide with the student's or the victim's (a collision would blank
        # the victim note via ON DUPLICATE KEY and hide the order code) — the old +7/+9 bug
        for vo in (4124, 4126, 4128, 4150, 4151):      # includes 4117+7 and 4117+9
            s = _spec(student_order=4117, victim_order=vo)
            sql = wa.schema_sql([('orders', s, False)])
            ids = [int(m) for m in re.findall(r'INSERT INTO orders .*VALUES \((\d+),', sql)]
            assert len(ids) == len(set(ids)), (vo, ids)
            assert f"Reorder code {s.order_code}" in sql


class TestAttackAndConfig:
    def test_invoice_ref_is_url_safe_base64(self):
        assert wa.invoice_ref(4117) == '-'.join(wa.invoice_ref(4117).split('-'))  # no exception
        import base64
        assert base64.b64decode(wa.invoice_ref(4117).replace('-', '+').replace('_', '/')) == b'4117'

    def test_egress_rule_names_the_partner_and_the_web_user(self):
        nft = wa.covers_egress_nft('10.0.0.7')
        assert 'skuid "www-data"' in nft and '10.0.0.7 accept' in nft and 'drop' in nft

    def test_photos_vhost_noexec_only_when_asked(self):
        assert 'Require all denied' not in wa.photos_vhost(noexec=False)
        # the no-exec repair denies script names (authz beats the FPM handler)
        assert 'Require all denied' in wa.photos_vhost(noexec=True)

    def test_csrf_page_targets_the_action(self):
        page = wa.csrf_page_html('http://account.shop.test/transfer.php', 'shopper')
        assert 'transfer.php' in page and 'shopper' in page and 'submit()' in page


class TestBonus:
    def test_reference_flags_the_enumerator_only(self):
        log = wa.sample_access_log('203.0.113.9', ['198.51.100.1', '198.51.100.2'],
                                   [10, 11, 12, 13, 14, 15])
        assert wa.idor_alert_reference(log, 4) == ['203.0.113.9']
        assert wa.idor_alert_reference(log, 99) == []

    def test_reference_ignores_non_order_lines(self):
        log = ('9.9.9.9 - - [d] "GET /index.php HTTP/1.1" 200 1 "-" "x"\n'
               '9.9.9.9 - - [d] "POST /order.php?id=1 HTTP/1.1" 200 1 "-" "x"\n')
        assert wa.idor_alert_reference(log, 0) == []        # a GET of index and a POST: not counted

    def test_the_reference_program_is_valid_python(self):
        import ast
        ast.parse(wa.IDOR_ALERT_REFERENCE)


class TestProbeParsing:
    def test_parse_probe_reads_the_last_json_line(self):
        facts = wap  # the parser lives in web_access
        f = wa.parse_probe('noise\n{"part": "orders", "ok": true, "foreign_blocked": true}\n')
        assert f.ok and f.flag('foreign_blocked') and not f.flag('missing')

    def test_parse_probe_empty_is_not_ok(self):
        assert not wa.parse_probe('').ok

    def test_probe_cmd_encodes_the_spec(self):
        cmd = wa.probe_cmd('orders', {'ip': '1.2.3.4'})
        assert cmd.startswith('python3') and 'web-access-probe orders ' in cmd

    def test_probe_cmd_refuses_an_unknown_part(self):
        with pytest.raises(ValueError):
            wa.probe_cmd('nope', {})


class TestProbeImages:
    def test_the_embedded_images_are_valid(self):
        assert wap.PNG_1x1[:8].hex() == '89504e470d0a1a0a'
        assert wap.JPEG_1x1[:2].hex() == 'ffd8' and wap.JPEG_1x1[-2:].hex() == 'ffd9'


@pytest.mark.skipif(shutil.which('php') is None, reason='no php on this host')
def test_every_php_file_parses():
    s = _spec()
    with tempfile.TemporaryDirectory() as d:
        n = 0
        for part in wa.SITES:
            files = dict(wa.site_php(part, s, desk_ip='10.0.0.5'))
            files.update(wa.fixed_files(part, s))
            for rel, content in files.items():
                path = Path(d) / f'{part}-{rel.replace("/", "_")}'
                path.write_text(content)
                r = subprocess.run(['php', '-l', str(path)], capture_output=True, text=True)
                assert r.returncode == 0, (part, rel, r.stdout + r.stderr)
                n += 1
        assert n > 20


@pytest.mark.skipif(shutil.which('sh') is None, reason='needs sh')
def test_the_helper_servers_and_detector_parse():
    import ast
    ast.parse(wa.stock_server('STK-X'))
    ast.parse(wa.partner_server())
    ast.parse(wa.IDOR_ALERT_REFERENCE)
