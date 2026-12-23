"""The web hosting lab (lab/sre/_DRAFT_misc/web-hosting.py) without Docker: its data, its topology, its
states, and its grading against a model of what the students did (the answers of the servers to the
probe's requests and the outputs of the commands the grader runs, built from the parts done), passed
through the multi-pass grade() like run_tests() does.  The real outputs of two evaluations on s12
(untouched, then `final`) are replayed by TestReplay (tests/mock_data/web_hosting/).
"""
import datetime
import importlib.util
import json
import re
import shlex
import sys
from pathlib import Path

import pytest

from SRE import params

_REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_REPO / 'lib'))

import web_hosting  # noqa: E402

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'web-hosting.py'
MOCK = _REPO / 'tests' / 'mock_data' / 'web_hosting'

POINTS = {'part1': 8, 'part2': 12, 'part3': 12, 'part4': 12, 'part5': 12, 'part6': 14, 'part7': 14, 'part8': 16,
          'bonus_https': 4, 'bonus_hardening': 4}
FEATURE = {'part1': 'p1', 'part2': 'p2', 'part3': 'p3', 'part4': 'p4', 'part5': 'p5', 'part6': 'p6',
           'part7': 'p7', 'part8': 'p8', 'bonus_https': 'https', 'bonus_hardening': 'hard'}
FORM_POINTS = {'part1': 1, 'part6': 1}
BONUS_PARTS = ('bonus_https', 'bonus_hardening')
SOLVE_STATE = {'part1': 'solve_part1', 'part2': 'solve_part2', 'part3': 'solve_part3', 'part4': 'solve_part4',
               'part5': 'solve_part5', 'part6': 'solve_part6', 'part7': 'solve_part7', 'part8': 'solve_part8',
               'bonus_https': 'solve_bonus_https', 'bonus_hardening': 'solve_bonus_hardening'}
ALL_FEATURES = set(FEATURE.values())
NONCE = 'sre1795886273000000000'


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('web_hosting_lab_under_test', _LAB_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope='module')
def data(lab):
    d = lab.Data.generate()
    d.compute_post_generate()
    return d


def _running_name():
    return params.get_running_lab_name(lab_name=_LAB_PATH.name, instance_start_date=datetime.datetime(2000, 1, 1),
                                       username='check')


def _text(t, lang='en'):
    return t.resolve(lang) if hasattr(t, 'resolve') else str(t)


def _state_ops(ns, name):
    """{(step, machine): [ops]} registered by the state method *name*."""
    ns._ops, ns._host_ops = {}, {}
    ns.reset_state_results()
    ns._pending = {}
    getattr(ns, name)()
    ops = {}
    for step in sorted(ns._ops):
        for machine, op_list in ns._ops[step].items():
            ops.setdefault((step, machine), []).extend(op_list)
    return ops


def _cmds(ops, machine=None, step=None):
    return [str(op) for (s, m), op_list in ops.items() for op in op_list
            if (machine is None or m == machine) and (step is None or s == step) and isinstance(op, str)]


def _files(ops, machine=None):
    return {(m, op.filename): (op.content.decode() if isinstance(op.content, bytes) else op.content)
            for (s, m), op_list in ops.items() for op in op_list
            if (machine is None or m == machine) and not isinstance(op, str)}


# ---------------------------------------------------------------------------
# the model
# ---------------------------------------------------------------------------

def _reply(code, headers=(), body='', version='1.1'):
    head = f"HTTP/{version} {code} X\r\n" + ''.join(f"{k}: {v}\r\n" for k, v in headers) + "\r\n"
    return f"{head}{body}\n===SRE_META {version} 0.010\n===SRE_CODE {code}", 0


CLOSED = ("curl: (52) Empty reply from server\n\n===SRE_META 0 0.001\n===SRE_CODE 000", 52)
REFUSED = ("curl: (7) Failed to connect to server port 80: Connection refused\n\n===SRE_META 0 0.001\n"
           "===SRE_CODE 000", 7)
RC0 = '\n===RC 0'


def _page(token):
    return f"<!DOCTYPE html>\n<html><body><p class=\"ref\">ref {token}</p></body></html>\n"


class World:
    """What the students did: *features* (``p1`` .. ``p8``, ``https``, ``hard``), plus variants for the
    negative tests: ``shop_anywhere`` (the account shop@'%'), ``socket_www_data`` (the pool's socket
    without listen.owner: 502), ``no_default_vhost`` (000-default.conf disabled), ``mod_php`` (part 4
    without leaving mod_php), ``editor_allowed`` (no DISALLOW_FILE_EDIT); and for right work done otherwise:
    ``refused_1698`` (the server names error 1698 to the account it does not know, as while 'root'@'%' is
    remembered), ``upstream`` (fastcgi_pass to an upstream whose server is the socket of the pool;
    ``upstream_www``: the one of Debian's pool)."""

    def __init__(self, ns, features, variants=()):
        self.ns = ns
        self.d = ns.data
        self.f = set(features)
        self.v = set(variants)

    # -- HTTP ------------------------------------------------------------------

    def http(self, url, ip, port, user=None, method=None):
        d, f, t = self.d, self.f, self.d.tokens
        m = re.match(r'(https?)://([^/]+)(/.*)$', url)
        _scheme, host, path = m.groups()
        if ip == d.ip('apache'):
            return self.apache(host, path, port, user)
        if ip == d.ip('nginx'):
            return self.nginx(host, path)
        if ip == d.ip('cms'):
            return self.cms(host, path, method)
        raise AssertionError(url)

    def apache_php(self):
        """A page of www.<a4> (run by PHP, or its source)."""
        d = self.d
        if 'p4' in self.f and 'mod_php' in self.v:
            sapi, memory, upload, post, tz = 'apache2handler', '128M', '2M', '8M', ''
        elif 'p4' in self.f:
            sapi, memory, upload, post, tz = 'fpm-fcgi', '256M', '32M', '32M', 'Europe/Paris'
        else:
            return web_hosting.php_probe_page(d.www('a4'), d.salts['a4'])
        return (f"SITE={d.www('a4')}\nHASH={web_hosting.sha256_hex(d.salts['a4'])}\nSAPI={sapi}\nUSER=www-data\n"
                f"MEMORY_LIMIT={memory}\nUPLOAD_MAX={upload}\nPOST_MAX={post}\nTZ={tz}\nOPEN_BASEDIR=\nROUTE=/\n")

    def apache(self, host, path, port, user):
        d, f, t = self.d, self.f, self.d.tokens
        up = f & {'p1', 'p2', 'p3', 'p4', 'https'}
        if not up:
            return REFUSED
        server = [('Server', 'Apache' if 'p1' in f else 'Apache/2.4.71 (Debian)')]
        if port == 443:
            if 'https' not in f:
                return REFUSED
            return _reply(200, server + [('Strict-Transport-Security', 'max-age=31536000')], _page(t['a1']),
                          version='1.1' if 'mod_php' in self.v else '2')
        sites = {}
        if 'p2' in f:
            sites.update({d.www('a1'): 'a1', f"{d.site('a1')}.test": 'a1', d.www('a2'): 'a2',
                          f"{d.site('a2')}.test": 'a2-bare'})
        if 'p3' in f:
            sites[d.www('a3')] = 'a3'
        if 'p4' in f:
            sites[d.www('a4')] = 'a4'
        site = sites.get(host)
        if site is None and 'no_default_vhost' in self.v:
            first = min((d.site(r), r) for r in ('a1', 'a2', 'a3', 'a4') if d.www(r) in sites)[1]
            site = first
        signature = '' if 'p1' in f else '<address>Apache/2.4.71 (Debian) Server at x Port 80</address>'
        if site is None:      # the default site
            if path == '/':
                return _reply(200, server, _page(t['default']) if 'p1' in f else '<table>Server ...</table>')
            return _reply(404, server, f"<h1>Not Found</h1>{signature}")
        if site in ('a1', 'a2'):
            if path in ('/', '/about.html'):
                return _reply(200, server, _page(t[site]))
            return _reply(404, server, f"<h1>Not Found</h1>{signature}")
        if site == 'a2-bare':
            return _reply(301, server + [('Location', f"http://{d.www('a2')}{path}")], 'Moved')
        if site == 'a4':
            if path == '/':
                return _reply(200, server, self.apache_php())
            return _reply(404, server, f"<h1>Not Found</h1>{signature}")
        # a3
        customer = [('X-Customer', t['customer'])]
        if path == '/':
            return _reply(200, server + customer, _page(t['a3']))
        if path == '/private/':
            if user is None:
                return _reply(401, server + customer + [('WWW-Authenticate', 'Basic realm="Staff only"')], '')
            if user == (web_hosting_lab().EDITOR, d.editor_password):
                return _reply(200, server + customer, _page(t['private']))
            return _reply(401, server + customer + [('WWW-Authenticate', 'Basic realm="Staff only"')], '')
        if path == '/files/':
            return _reply(403, server + customer, 'Forbidden')
        if path.startswith('/files/'):
            return _reply(200, server + customer, '%PDF-1.4')
        if path == '/old-prices':
            return _reply(301, server + customer + [('Location', f"http://{d.www('a3')}/prices.html")], '')
        return _reply(404, server + customer, _page(t['notfound']))

    def nginx(self, host, path):
        d, f, t = self.d, self.f, self.d.tokens
        if not f & {'p5', 'p6'}:
            return REFUSED
        server = [('Server', 'nginx' if 'p5' in f else 'nginx/1.30.0')]
        if host == d.www('n3') and 'p6' in f:
            if 'socket_www_data' in self.v and not path.startswith('/.') and not path.startswith('/uploads/'):
                return _reply(502, server, 'Bad Gateway')
            if path.startswith('/uploads/') or path.startswith('/.'):
                return _reply(403, server, 'Forbidden')
            return _reply(200, server,
                          f"SITE={d.www('n3')}\nHASH={web_hosting.sha256_hex(d.salts['n3'])}\nSAPI=fpm-fcgi\n"
                          f"USER={d.site('n3')}\nOPEN_BASEDIR=/var/www/{d.site('n3')}/:/tmp/\nROUTE={path}\n")
        if 'p5' in f:
            if host == d.www('n1'):
                return _reply(200, server, _page(t['n1']))
            if host == d.www('n2'):
                return _reply(200, server, _page(t['n2']))
            if host == f"{d.site('n1')}.test":
                return _reply(301, server + [('Location', f"http://{d.www('n1')}{path}")], '')
            return CLOSED
        return _reply(200, server, '<h1>Welcome to nginx!</h1>') if path == '/' else _reply(404, server, '')

    def cms(self, host, path, method):
        d, f, t = self.d, self.f, self.d.tokens
        if 'p8' not in f:
            return REFUSED
        server = [('Server', 'Apache/2.4.71 (Debian)')]
        if path == '/':
            return _reply(200, server, f"<title>{d.wp_title}</title><h2>{d.post_title}</h2>")
        if path == f"/{d.post_slug}/":
            return _reply(200, server, f"<h1>{d.post_title}</h1><p>Reference {t['post']}.</p>")
        if path == '/xmlrpc.php':
            return _reply(403, server, '') if 'hard' in f else _reply(200, server, '<methodResponse>')
        if path.startswith('/wp-content/uploads/'):
            if 'hard' in f:
                return _reply(403, server, 'Forbidden')
            return _reply(200, server, web_hosting.upload_probe_value(d.salts['upload']))
        return _reply(404, server, '')

    # -- the other commands --------------------------------------------------------

    def db_sections(self):
        d, f = self.d, self.f
        n = d.ip('nginx')
        if 'p7' in f:
            host = '%' if 'shop_anywhere' in self.v else n
            users = [('shop', host), ('mariadb.sys', 'localhost'), ('mysql', 'localhost'), ('root', 'localhost')]
            databases = ['information_schema', 'mysql', 'performance_schema', 'shop', 'sys']
            lines = ['==S users', *('\t'.join(u) for u in users), '==S databases', *databases,
                     '==S charset', 'utf8mb4', '==S count', str(len(d.products)), '==S token', d.token_product(),
                     '==S shop:accounts', host, '==S shop:global', f"'shop'@'{host}'\tUSAGE\tNO", '==S shop:schema',
                     *(f"'shop'@'{host}'\tshop\t{p}\tNO" for p in ('SELECT', 'INSERT', 'UPDATE', 'DELETE'))]
        else:
            lines = ['==S users', 'root\t%', '\tdb', '\tlocalhost', 'mariadb.sys\tlocalhost', 'mysql\tlocalhost',
                     'root\tlocalhost', '==S databases', 'information_schema', 'mysql', 'performance_schema', 'sys',
                     'test', '==S charset', '==S count', '--------------', 'SELECT COUNT(*) FROM shop.products',
                     '--------------', '', "ERROR 1146 (42S02) at line 8: Table 'shop.products' doesn't exist",
                     '==S token', "ERROR 1146 (42S02) at line 10: Table 'shop.products' doesn't exist",
                     '==S shop:accounts', '==S shop:global', '==S shop:schema']
        return '\n'.join(lines) + RC0, 0

    def wp_sections(self):
        d = self.d
        if 'p8' not in self.f:
            return "ERROR 2002 (HY000): Can't connect to local server through socket '/run/mysqld/mysqld.sock' (2)" \
                   "\n===RC 1", 0
        url = f"http://{d.blog_host()}"
        lines = ['==S options', f"blogname\t{d.wp_title}", f"home\t{url}", 'permalink_structure\t/%postname%/',
                 f"siteurl\t{url}", '==S admin', 'a:1:{s:13:"administrator";b:1;}', '==S post', d.post_slug,
                 '==S wpuser:accounts', 'localhost', '==S wpuser:global', "'wpuser'@'localhost'\tUSAGE\tNO",
                 '==S wpuser:schema', *(f"'wpuser'@'localhost'\twordpress\t{p}\tNO" for p in ('SELECT', 'INSERT',
                                                                                         'UPDATE', 'DELETE', 'CREATE',
                                                                                         'DROP', 'INDEX', 'ALTER'))]
        return '\n'.join(lines) + RC0, 0

    def output(self, machine, command, step):
        d, f = self.d, self.f
        if machine == 'probe' and command.startswith('curl '):
            words = shlex.split(command)
            url = next(w for w in words if w.startswith('http'))
            connect = words[words.index('--connect-to') + 1].split(':')
            user = tuple(words[words.index('-u') + 1].split(':', 1)) if '-u' in words else None
            method = words[words.index('-X') + 1] if '-X' in words else None
            expected_step = 2 if '/wp-content/uploads/' in url else 1
            assert step == expected_step, (url, step)
            return self.http(url, connect[2], int(connect[3]), user, method)
        if machine == 'probe' and command.startswith('n=sre'):
            return f"NONCE {NONCE}\n", 0
        if machine == 'probe' and command.startswith('j=$(mktemp)'):
            if 'p8' not in f:
                return "ADMIN 000\n", 0
            admin = 200 if 'hard' not in f or 'editor_allowed' in self.v else 403
            return (f"HTTP/1.1 302 Found\r\nSet-Cookie: wordpress_logged_in_0123abcd\r\n"
                    f"Location: http://{d.blog_host()}/wp-admin/\r\nADMIN {admin}\n"), 0
        if 'SELECT name FROM products' in command:
            if 'p7' not in f:
                return "ERROR 2002 (HY000): Can't connect to server on 'x' (115)\n\n===RC 1", 0
            if machine == 'nginx' or 'shop_anywhere' in self.v:
                return d.token_product() + "\n" + RC0, 0
            if 'refused_1698' in self.v:
                return f"ERROR 1698 (28000): Access denied for user 'shop'@'{d.ip('probe')}'\n\n===RC 1", 0
            return ("ERROR 2002 (HY000): Received error packet before completion of TLS handshake. The authenticity "
                    f"of the following error cannot be verified: 1130 - Host '{d.ip('probe')}' is not allowed to "
                    "connect to this MariaDB server\n\n===RC 1"), 0
        if command.startswith('for u in '):
            units = command.split(';')[0].split()[3:]
            active = {'apache': {'apache2': bool(f & {'p1', 'p2', 'p3', 'p4', 'https'}), 'php8.4-fpm': 'p4' in f},
                      'nginx': {'nginx': bool(f & {'p5', 'p6'}), 'php8.4-fpm': 'p6' in f},
                      'db': {'mariadb': True}, 'cms': {'mariadb': 'p8' in f}}[machine]
            enabled = {'apache': {'apache2': 'p1' in f, 'php8.4-fpm': 'p4' in f},
                       'nginx': {'nginx': 'p5' in f, 'php8.4-fpm': 'p6' in f},
                       'db': {'mariadb': 'p7' in f}, 'cms': {'mariadb': 'p8' in f}}[machine]
            return ''.join(f"UNIT {u} {'active' if active[u] else 'inactive'} "
                           f"{'enabled' if enabled[u] else 'disabled'}\n" for u in units), 0
        if machine == 'apache' and command.startswith('apache2ctl configtest'):
            warning = '' if 'p1' in f else "AH00558: apache2: Could not reliably determine the server's fully " \
                                           "qualified domain name, using 10.0.0.2\n"
            return warning + "Syntax OK\n", 0
        if machine == 'apache' and command.startswith('apache2ctl -S'):
            return self.apache_s(), 0
        if machine == 'apache' and command.startswith('apache2ctl -M'):
            event = bool(f & {'p4', 'https'}) and 'mod_php' not in self.v
            modules = ['core_module (static)', 'mpm_event_module (shared)' if event else 'mpm_prefork_module (shared)',
                       'rewrite_module (shared)']
            if not event:
                modules.append('php_module (shared)')
            return "Loaded Modules:\n" + ''.join(f" {m}\n" for m in modules), 0
        if machine == 'apache' and 'AuthUserFile' in command:
            return (f"PATH /etc/apache2/htpasswd-{d.site('a3')}\n" if 'p3' in f else ''), 0
        if command.startswith('tail -n'):
            assert step == 2
            logged = ('p2' in f) if machine == 'apache' else ('p5' in f)
            return (f'10.0.0.9 - - [x] "GET /?probe={NONCE} HTTP/1.1" 200 120\n' if logged
                    else 'tail: cannot open the file\n'), 0
        if machine == 'nginx' and command.startswith('nginx -T'):
            sock = self.ns.fpm_socket() if 'p6' in f else '/run/php/php8.4-fpm.sock'
            if self.v & {'upstream', 'upstream_www'}:
                server = sock if 'upstream' in self.v else '/run/php/php8.4-fpm.sock'
                return f"nginx: configuration file /etc/nginx/nginx.conf test is successful\n" \
                       f"upstream app {{\n    server unix:{server};\n}}\n        fastcgi_pass app;\n", 0
            return f"nginx: configuration file /etc/nginx/nginx.conf test is successful\n" \
                   f"        fastcgi_pass unix:{sock};\n", 0
        if machine == 'db' and command.startswith('ss '):
            address = '0.0.0.0' if 'p7' in f else '127.0.0.1'
            return f"LISTEN 0      80      {address}:3306  0.0.0.0:* uid:113 ino:1 sk:2 <->\n", 0
        if machine == 'db' and '==S users' in command:
            return self.db_sections()
        if machine == 'cms' and '-u wpuser' in command:
            return ("1\n" + RC0, 0) if 'p8' in f else ("ERROR 2002 (HY000): Can't connect\n\n===RC 1", 0)
        if machine == 'cms' and '==S options' in command:
            return self.wp_sections()
        if machine == 'cms' and command.startswith('stat '):
            if 'p8' not in f:
                return "stat: cannot statx: No such file or directory\n", 1
            return ("MODE 640 root www-data\n" if 'hard' in f else "MODE 644 root root\n"), 0
        if machine == 'cms' and command.startswith('test -d'):
            assert step == 1
            return ("CREATED\n" if 'p8' in f else "ABSENT\n"), 0
        if machine == 'cms' and command.startswith('rm -f'):
            assert step == 3
            return "REMOVED\n", 0
        raise AssertionError(f"unexpected command on {machine} (step {step}): {command}")

    def apache_s(self):
        d, f = self.d, self.f
        lines = ["VirtualHost configuration:", "*:80                   is a NameVirtualHost"]
        default = "000-default"
        names = []
        if 'no_default_vhost' not in self.v:
            names.append(("apache.webnest.test", default, []))
        if 'p2' in f:
            names += [(d.www('a1'), d.site('a1'), [f"{d.site('a1')}.test"]), (d.www('a2'), d.site('a2'), []),
                      (f"{d.site('a2')}.test", d.site('a2'), [])]
        if 'p3' in f:
            names.append((d.www('a3'), d.site('a3'), []))
        if 'p4' in f:
            names.append((d.www('a4'), d.site('a4'), []))
        if names:
            first = names[0]
            lines.append(f"         default server {first[0]} (/etc/apache2/sites-enabled/{first[1]}.conf:1)")
        for name, file, aliases in names:
            lines.append(f"         port 80 namevhost {name} (/etc/apache2/sites-enabled/{file}.conf:1)")
            lines += [f"                 alias {a}" for a in aliases]
        if 'https' in f:
            lines.append(f"*:443                  {d.www('a1')} (/etc/apache2/sites-enabled/{d.site('a1')}-ssl.conf:1)")
        lines.append('ServerRoot: "/etc/apache2"')
        files = {default} if 'no_default_vhost' not in self.v else set()
        files |= {file for _, file, _ in names}
        if 'https' in f:
            files.add(f"{d.site('a1')}-ssl")
        lines += [f"SITE /etc/apache2/sites-enabled/{n}.conf /etc/apache2/sites-available/{n}.conf"
                  for n in sorted(files)]
        return '\n'.join(lines) + '\n'


web_hosting_lab_module = None   # the module, set by the autouse fixture below (the World reads its constants)


def web_hosting_lab():
    return web_hosting_lab_module


@pytest.fixture(autouse=True)
def _lab_module(lab):
    global web_hosting_lab_module
    web_hosting_lab_module = lab


def _simulate(lab, data, tmp_pub_dir, features=ALL_FEATURES, variants=(), answers='final', instructor_mode=False,
              extra=None, outputs=None):
    """Multi-pass grade() like run_tests(): returns (grade, net_scheme).  *answers*: the state whose
    cheat answers fill the forms (None: no answer); *extra*: answers that replace them; *outputs*: a
    function (machine, command, step) → (stdout, code) in place of the World."""
    name = _running_name()
    marker = Path(params.instructor_mode_marker_filename(name))
    if instructor_mode:
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.touch()
    elif marker.exists():
        marker.unlink()
    ns = lab.NetScheme(data=data, running_lab_name=name)
    output = outputs or World(ns, features, variants).output
    grade = lab.Grade(net_scheme=ns)
    grade._default_language = lab.default_language
    keys, step = None, 1
    while True:
        grade.reset_before_grade()
        grade.grade()
        current = {(m, s): set(cmds) for (m, s), cmds in grade.get_tests().items()}
        if keys is None:
            keys = current
            grade._answers = dict(grade.get_cheat_answers(answers) or {}) if answers else {}
            for q_hash, fields in (extra or {}).items():   # a form's answers are stored as JSON
                grade._answers[q_hash] = json.dumps(dict(json.loads(grade._answers.get(q_hash, '{}')), **fields))
        else:
            assert current == keys, "the registered tests changed between two passes"
        if step > grade.max_step:
            break
        for (m, s), cmds in grade.get_tests().items():
            if s == step:
                for key in list(cmds):
                    cmds[key] = output(m, key[0], s)
        step += 1
    return grade, ns


def _grades(grade):
    return {str(e.title): (e.grade, e.max_grade) for e in grade.get_grade_list()}


def _totals(grade):
    elements = grade.get_grade_list()
    return (sum(e.grade for e in elements if not e.bonus), sum(e.grade for e in elements if e.bonus))


def _lost(grade):
    return {title for title, (got, best) in _grades(grade).items() if got != best}


def _parts(grade):
    result = {str(p.title): 0 for p in grade.get_grade_parts()}
    for e in grade.get_grade_list():
        result[str(e.grade_part)] += e.grade
    return result


def _form_hash(grade, field):
    for q in grade.get_questions_ordered():
        if field in [f['name'] for f in getattr(q, 'fields', None) or []]:
            return q.question_hash
    raise KeyError(field)


# ---------------------------------------------------------------------------
# data and topology
# ---------------------------------------------------------------------------


class TestData:
    def test_round_trip(self, lab, data):
        again = lab.Data.from_json(data.to_json())
        assert again.to_json() == data.to_json()

    def test_draws(self, lab):
        for _ in range(30):
            d = lab.Data.generate()
            assert len(set(d.sites.values())) == len(lab.SITE_ROLES) and set(d.sites) == set(lab.SITE_ROLES)
            assert set(d.sites.values()) <= set(lab.SITE_POOL)
            addresses = [d.ip(m) for m in ('client', 'apache', 'nginx', 'db', 'cms', 'probe')]
            assert len(set(addresses)) == 6
            assert all(getattr(d.ips, m) in d.nets.lan for m in ('client', 'apache', 'nginx', 'db', 'cms', 'probe'))
            for password in (d.editor_password, d.shop_password, d.wp_password, d.wp_admin_password):
                assert re.fullmatch(r'[A-Za-z0-9]{10,}', password)
            assert d.post_slug == d.post_title.lower().replace(' ', '-')
            assert [row[0] for row in d.products] == list(range(1, len(d.products) + 1))
            assert d.products[-1][1] == d.token_product() and d.products[-1][0] == d.shop_token_id
            assert len(set(d.tokens.values())) == len(d.tokens)
            for salt in d.salts.values():   # inserted in PHP pages between single quotes
                assert re.fullmatch(r'[a-z0-9]{16}', salt)

    def test_certificate(self, data):
        from cryptography import x509
        cert = x509.load_pem_x509_certificate(data.site_cert.encode())
        ca = x509.load_pem_x509_certificate(data.ca_cert.encode())
        names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(
            x509.DNSName)
        assert names == [data.www('a1')] or data.www('a1') in names
        assert cert.issuer == ca.subject


class TestTopology:
    def test_servers(self, lab):
        specs = lab.NetScheme._machine_specs
        for m in lab.INIT_MACHINES:
            assert specs[m]['privileged'] and specs[m]['entrypoint'] == '/sbin/init'
            assert specs[m]['image'] == params.sre_docker_image('web13')
        assert specs['probe']['hidden'] and specs['probe']['allow_connection'] is False
        assert specs['probe']['image'] == params.sre_docker_image('web13') and specs['probe']['weight'] == 1
        assert specs['client']['bridged'] and specs['client']['x11_host']

    def test_one_network(self, lab):
        assert set(lab.NetScheme._topology) == {'lan'}
        assert set(lab.NetScheme._topology['lan']) == set(lab.NetScheme._machine_specs)
        assert not set(lab.NetScheme._topology) & set(lab.NetScheme._machine_specs)

    def test_weight(self, lab, data):
        ns = lab.NetScheme(data=data, running_lab_name=_running_name())
        assert ns.get_weight() == 15 + 15 + 40 + 60 + 1 + 1


# ---------------------------------------------------------------------------
# states
# ---------------------------------------------------------------------------


class TestStates:
    def test_initial(self, lab, data, tmp_pub_dir):
        ns = lab.NetScheme(data=data, running_lab_name=_running_name())
        ops = _state_ops(ns, 'initial')
        files = _files(ops)
        for m in lab.NetScheme._machine_specs:
            assert (m, '/etc/hosts') in files
        hosts = files[('client', '/etc/hosts')]
        for role in ('a1', 'a2', 'a3', 'a4', 'n1', 'n2', 'n3'):
            assert data.www(role) in hosts
        assert data.blog_host() in hosts
        # whole addresses: that of probe may be the beginning of another one (172.24.255.15, 172.24.255.156)
        assert data.ip('probe') not in {line.split()[0] for line in hosts.splitlines() if line.strip()}
        # on apache its own name is alone on its line: Apache finds no FQDN for itself (AH00558)
        assert f"{data.ip('apache')}\tapache\n" in files[('apache', '/etc/hosts')]
        assert f"apache.{lab.DOMAIN} apache" in hosts
        assert files[('apache', f"/var/www/{data.site('a3')}/.htaccess")] == ns.htaccess_a3()
        assert data.salts['a4'] in files[('apache', f"/var/www/{data.site('a4')}/index.php")]
        assert web_hosting.sha256_hex(data.salts['a4']) not in files[('apache', f"/var/www/{data.site('a4')}/index.php")]
        assert files[('db', '/root/shop.sql')] == ns.shop_dump()
        assert "'root'@'%'" in ns.careless_sql() and 'CREATE DATABASE IF NOT EXISTS test' in ns.careless_sql()
        assert any(web_hosting.sql_cmd(ns.careless_sql()) in c for c in _cmds(ops, 'db'))
        assert not _cmds(ops, 'cms') or all('systemctl start' not in c for c in _cmds(ops, 'cms'))

    def test_final_is_the_union_of_the_solutions(self, lab, data, tmp_pub_dir):
        ns = lab.NetScheme(data=data, running_lab_name=_running_name())
        final = _state_ops(ns, 'final')
        files, cmds = set(_files(final)), set(_cmds(final))
        union_files, union_cmds = set(), set()
        for state in SOLVE_STATE.values():
            ops = _state_ops(ns, state)
            union_files |= set(_files(ops))
            union_cmds |= set(_cmds(ops))
        assert files == union_files and cmds == union_cmds

    def test_final_restarts_each_service_once(self, lab, data, tmp_pub_dir):
        ns = lab.NetScheme(data=data, running_lab_name=_running_name())
        final = _state_ops(ns, 'final')
        for machine in lab.INIT_MACHINES:
            restarts = [c for c in _cmds(final, machine, step=2) if 'systemctl restart' in c]
            assert len(restarts) == len(set(restarts))
        apache = [c for c in _cmds(final, 'apache', step=2) if 'systemctl restart' in c]
        assert [c.split('systemctl restart ')[1].split()[0] for c in apache] == ['php8.4-fpm', 'apache2']

    def test_wordpress_files(self, lab, data, tmp_pub_dir):
        ns = lab.NetScheme(data=data, running_lab_name=_running_name())
        files = _files(_state_ops(ns, 'final'))
        config = files[('cms', f"{lab.BLOG_ROOT}/wp-config.php")]
        assert f"'DB_PASSWORD', '{data.wp_password}'" in config and "DISALLOW_FILE_EDIT" in config
        assert config.index('DISALLOW_FILE_EDIT') < config.index("That's all")
        plain = _files(_state_ops(ns, 'solve_part8'))[('cms', f"{lab.BLOG_ROOT}/wp-config.php")]
        assert 'DISALLOW_FILE_EDIT' not in plain
        script = files[('cms', '/root/wp-install.php')]
        for value in (data.wp_title, data.wp_admin, data.wp_admin_password, data.post_slug, data.tokens['post']):
            assert value in script


# ---------------------------------------------------------------------------
# grading
# ---------------------------------------------------------------------------


class TestGrading:
    def test_nothing_done(self, lab, data, tmp_pub_dir):
        grade, _ = _simulate(lab, data, tmp_pub_dir, features=set(), answers=None)
        assert _totals(grade) == (0, 0)

    def test_everything(self, lab, data, tmp_pub_dir):
        grade, _ = _simulate(lab, data, tmp_pub_dir)
        assert _lost(grade) == set()
        assert _totals(grade) == (100, 8)
        assert _parts(grade) == POINTS

    @pytest.mark.parametrize('part', [p for p in POINTS if p != 'bonus_hardening'])
    def test_one_part_alone(self, lab, data, tmp_pub_dir, part):
        grade, _ = _simulate(lab, data, tmp_pub_dir, features={FEATURE[part]}, answers=SOLVE_STATE[part])
        assert _parts(grade) == {p: (POINTS[p] if p == part else 0) for p in POINTS}

    def test_hardening_after_part8(self, lab, data, tmp_pub_dir):
        grade, _ = _simulate(lab, data, tmp_pub_dir, features={'p8', 'hard'}, answers=None)
        assert _parts(grade) == {p: (POINTS[p] if p in ('part8', 'bonus_hardening') else 0) for p in POINTS}
        grade, _ = _simulate(lab, data, tmp_pub_dir, features={'hard'}, answers=None)
        assert _totals(grade) == (0, 0)

    @pytest.mark.parametrize('part', [p for p in POINTS if p not in BONUS_PARTS])
    def test_everything_but_one_part(self, lab, data, tmp_pub_dir, part):
        features = ALL_FEATURES - {FEATURE[part]}
        if part == 'part8':
            features -= {'hard'}
        grade, _ = _simulate(lab, data, tmp_pub_dir, features=features, answers='final')
        parts = _parts(grade)
        assert parts[part] == FORM_POINTS.get(part, 0)
        assert all(parts[p] == POINTS[p] for p in POINTS if p != part and not (part == 'part8'
                                                                            and p == 'bonus_hardening'))

    def test_other_draws(self, lab, tmp_pub_dir):
        for _ in range(5):
            d = lab.Data.generate()
            grade, _ = _simulate(lab, d, tmp_pub_dir)
            assert _totals(grade) == (100, 8), _lost(grade)

    @pytest.mark.parametrize('variant, lost', [
        ('shop_anywhere', {'db_account_refused_elsewhere', 'db_least_privilege'}),
        ('socket_www_data', {'app_php', 'app_pool_user', 'app_pool_socket', 'app_open_basedir', 'app_front_controller',
                             'app_uploads_no_php', 'app_git_hidden'}),
        ('no_default_vhost', {'apache_docroot', 'vhost_unknown_name'}),
        ('mod_php', {'fpm_used', 'apache_mpm_event', 'fpm_memory_limit', 'fpm_upload_size', 'fpm_timezone',
                     'https_http2'}),
        ('editor_allowed', {'hardening_file_edit'}),
        ('refused_1698', set()),
        ('upstream', set()),
        ('upstream_www', {'app_pool_socket'}),
    ])
    def test_variants(self, lab, data, tmp_pub_dir, variant, lost):
        grade, _ = _simulate(lab, data, tmp_pub_dir, variants={variant})
        assert _lost(grade) == lost

    def test_wrong_answers(self, lab, data, tmp_pub_dir):
        grade, _ = _simulate(lab, data, tmp_pub_dir)
        extra = {_form_hash(grade, 'p1_status'): {'p1_status': '404'}, _form_hash(grade, 'p6_status'):
                 {'p6_status': '504'}}
        grade, _ = _simulate(lab, data, tmp_pub_dir, extra=extra)
        assert _lost(grade) == {'answer_p1_status', 'answer_p6_status'}

    def test_cheat_answers_fill_the_forms(self, lab, data, tmp_pub_dir):
        grade, _ = _simulate(lab, data, tmp_pub_dir)
        answers = grade.get_cheat_answers('final')
        forms = [q for q in grade.get_questions_ordered() if getattr(q, 'fields', None)]
        assert len(forms) == 2
        for q in forms:
            stored = json.loads(answers[q.question_hash])
            for field in q.fields:
                assert stored[field['name']] in field['choices']


# ---------------------------------------------------------------------------
# texts
# ---------------------------------------------------------------------------


class TestTexts:
    def test_hashes_are_pinned(self, lab):
        source = _LAB_PATH.read_text()
        calls = re.findall(r'\.question_(?:form|text|dummy)\(', source)
        hashes = re.findall(r'hash="([0-9a-f]{16})"', source)
        assert len(calls) == len(hashes) == len(set(hashes)) == 11

    def test_written_in_english_first_with_french(self, lab):
        assert lab.default_language == 'en' and set(lab._TRANSLATIONS) == {'fr'}
        assert _text(lab.title).startswith('Web hosting: ')
        assert _text(lab.title, 'fr').startswith('Hébergement web : ')

    @pytest.mark.parametrize('lang', ['en', 'fr'])
    def test_values_of_the_instance_in_the_questions(self, lab, data, tmp_pub_dir, lang):
        grade, ns = _simulate(lab, data, tmp_pub_dir, instructor_mode=True)
        text = "\n".join(_text(q.description, lang) for q in grade.get_questions_ordered())
        for value in (*(data.www(r) for r in ('a1', 'a2', 'a3', 'a4', 'n1', 'n2', 'n3')), data.blog_host(),
                      data.editor_password, data.shop_password, data.wp_password, data.wp_admin,
                      data.wp_admin_password, data.wp_title, data.post_title, data.post_slug, data.tokens['post'],
                      ns.fpm_socket(), data.ip('nginx')):
            assert value in text, value
        # the instructor's view: the solutions
        for value in (f"htpasswd-{data.site('a3')}", f"'shop'@'{data.ip('nginx')}'"):
            assert value in text, value

    @pytest.mark.parametrize('lang', ['en', 'fr'])
    def test_student_view_hides_the_solutions(self, lab, data, tmp_pub_dir, lang):
        grade, _ = _simulate(lab, data, tmp_pub_dir)
        from SRE.instructor_text import strip_instructor
        text = "\n".join(strip_instructor(_text(q.description, lang)) for q in grade.get_questions_ordered())
        for value in (f"htpasswd-{data.site('a3')}", f"'shop'@'{data.ip('nginx')}'", 'AllowOverride FileInfo',
                      'listen.owner = nginx'):
            assert value not in text, value

    @pytest.mark.parametrize('lang', ['en', 'fr'])
    def test_course_holds_no_value_of_the_instance(self, lab, data, lang):
        other = lab.Data.generate()
        first = lab.NetScheme(data=data, running_lab_name=_running_name()).informations
        second = lab.NetScheme(data=other, running_lab_name=_running_name()).informations
        assert _text(first, lang) == _text(second, lang)

    @pytest.mark.parametrize('lang', ['en', 'fr'])
    def test_course_examples_outside_the_pool(self, lab, lang):
        course = _text(lab.NetScheme(data=lab.Data.generate(), running_lab_name=_running_name()).informations, lang)
        for name in lab.SITE_POOL:
            assert not re.search(rf'\b{name}\.test\b', course), name

    @pytest.mark.parametrize('lang', ['en', 'fr'])
    def test_commands_of_the_memo_can_be_copied(self, lab, data, lang):
        """The rendered table: the pipe inside a command neither splits the row nor keeps a backslash."""
        from SRE.instructor_text import markdown_to_html
        course = _text(lab.NetScheme(data=data, running_lab_name=_running_name()).informations, lang)
        html = markdown_to_html(course)
        assert '<code>nginx -T | grep server_name</code>' in html and '\\|' not in html

    @pytest.mark.parametrize('lang', ['en', 'fr'])
    def test_solutions_that_stand_alone(self, lab, data, tmp_pub_dir, lang):
        """Part 2 starts Apache before it reloads it; the blog served by nginx: a whole server block, and the
        socket of Debian's pool given to nginx (502 otherwise)."""
        grade, ns = _simulate(lab, data, tmp_pub_dir, instructor_mode=True)
        texts = [_text(q.description, lang) for q in grade.get_questions_ordered()]
        vhosts = next(t for t in texts if ns.sol_apache_a2().rstrip() in t)
        solution = vhosts[vhosts.rindex('**Solution.**'):]
        assert 0 < solution.index('systemctl enable --now apache2') < solution.index('systemctl reload apache2')
        blog = next(t for t in texts if ns.sol_apache_blog().rstrip() in t)
        solution = blog[blog.rindex(ns.sol_nginx_blog().rstrip()):]
        for value in (f'{lab.FPM_CONF}/pool.d/www.conf', 'listen.owner = nginx', 'listen.group = nginx',
                      f'systemctl restart {lab.FPM_UNIT} nginx'):
            assert value in solution, value
        config = ns.sol_nginx_blog()
        assert config.count('{') == config.count('}') and f'server_name {data.blog_host()};' in config
        assert f'fastcgi_pass unix:/run/php/{lab.FPM_UNIT}.sock;' in config

    def test_english_identifiers(self, lab):
        for name in [*lab.NetScheme._machine_specs, *lab.NetScheme._topology, *SOLVE_STATE.values(), 'final',
                     *lab.SITE_POOL, *lab.SITE_ROLES]:
            assert re.fullmatch(r'[a-z][a-z0-9_]*', name), name


# ---------------------------------------------------------------------------
# replay of two real evaluations (s12, 2026-11-29)
# ---------------------------------------------------------------------------


class TestReplay:
    """The outputs the grader read on s12 (tests/mock_data/web_hosting/<kind>.json, extracted from the
    evaluation archives: {"data": the project's data_json, "outputs": {"<machine> <step>": {"<command>":
    [stdout, exit code]}}, "answers", "total"}): an untouched project, and another one after `final`."""

    @staticmethod
    def _replay(lab, kind):
        captured = json.loads((MOCK / f'{kind}.json').read_text())
        stored = json.loads(captured['data'])
        stored['__type__'] = f"{lab.Data.__module__}.{lab.Data.__qualname__}"   # the lab ran as `srelab`
        data = lab.Data.from_json(json.dumps(stored))

        def output(machine, command, step):
            out, code = captured['outputs'][f"{machine} {step}"][command]
            return out, code

        return data, output, captured

    def test_untouched(self, lab, tmp_pub_dir):
        data, output, captured = self._replay(lab, 'untouched')
        grade, _ = _simulate(lab, data, tmp_pub_dir, answers=None, outputs=output)
        assert _totals(grade) == (0, 0) == tuple(captured['total'])

    def test_final(self, lab, tmp_pub_dir):
        data, output, captured = self._replay(lab, 'final')
        grade, _ = _simulate(lab, data, tmp_pub_dir, outputs=output)
        assert _lost(grade) == set() and _totals(grade) == (100, 8) == tuple(captured['total'])
