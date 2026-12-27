"""The single sign-on lab (lab/sre/_DRAFT_dummy/sso.py) without Docker.

The grading tests replay two evaluations of ONE real project (tests/mock_data/sso/: LemonLDAP::NG 2.21.2,
mod_auth_openidc 2.4.17 and mod_auth_mellon 0.19.1 in lab machines, web13 1.51, Kathara, 2026-12-27): untouched,
then after `final`.  Every command of the grader belongs to one part, so the tests mix the two part by part; the
mistakes of a student are the `final` evaluation changed the way the mistake changes what the grader reads.
"""
import configparser
import copy
import datetime
import importlib.util
import ipaddress
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from SRE import params
from SRE.hints import entry
from SRE.instructor_text import hint_levels, keep_fragments

_REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_REPO / 'lib'))

import oidc  # noqa: E402
import test_draft_misc_english_first as english_first  # noqa: E402

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_dummy' / 'sso.py'
MOCK = _REPO / 'tests' / 'mock_data' / 'sso'

ELEMENTS = {
    'part1': {'flow_confidential': 6, 'flow_public': 6, 'flow_badge': 3, 'flow_locker': 3},
    'part2': {'token_valid': 4, 'token_signature': 4, 'token_algorithm': 3, 'token_names': 3, 'token_dates': 2},
    'part3': {'provider_accounts': 4, 'provider_keys': 3, 'provider_flow': 5, 'provider_claims': 3,
              'provider_refusals': 3},
    'part4': {'site_page': 6, 'site_claims': 3, 'site_group': 4, 'site_public': 2, 'site_limits': 3},
    'part5': {'sites_one_password': 4, 'sites_goodbye': 4, 'sites_provider': 2, 'sites_other': 4},
    'part6': {f'ticket_{t}{s}': n for t in ('address', 'token', 'keys', 'access')
              for s, n in (('', 3), ('_protection', 1))},
    'bonus': {'saml_page': 3, 'saml_group': 2, 'saml_one_password': 1},
}
POINTS = {part: sum(elements.values()) for part, elements in ELEMENTS.items()}
TOTAL = sum(v for k, v in POINTS.items() if k != 'bonus')               # 100
BONUS = POINTS['bonus']                                                 # 6
STATES = {p: f'solve_{p}' for p in POINTS}
HASHES = {
    'Single sign-on: this session': '02f5b7d84229b4a3',
    'Two sign-ins without an application': '600a60c9e93f8f3d',
    'A program that trusts nobody': 'cd9e207d7d5a6e8f',
    'Setting up a provider': '1fc5bab8c93fa05f',
    'A site that knows its visitors': 'd6b64374c687f154',
    'Two sites, one session': '48ae0bd12f4436aa',
    'Four applications that refuse their users': 'b1ed03451753d609',
    'Bonus: a SAML application': 'ebc55b8b77f48668',
}
PART_HASHES = dict(zip(POINTS, list(HASHES.values())[1:]))
# the parts whose solution is a script, the machine where it is typed
SCRIPTS = {'part3': ('sso3', 'sol_part3'), 'part4': ('app4', 'sol_part4'), 'part5': ('app5', 'sol_part5'),
           'part6': ('app6', 'sol_part6'), 'bonus': ('app7', 'sol_bonus')}
PROBE_PARTS = {'provider': 'part3', 'site': 'part4', 'sites': 'part5', 'apps': 'part6', 'saml': 'bonus'}
LEVELS = (1, 2, 3)
LANGS = ('en', 'fr')
HINT_LABELS = {'en': 'Hint', 'fr': 'Indice'}


def _expected(part):
    return (0, POINTS[part]) if part == 'bonus' else (POINTS[part], 0)


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('sso_lab_under_test', _LAB_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope='module')
def data(lab):
    d = lab.Data.generate()
    d.compute_post_generate()
    return d


@pytest.fixture()
def quick(lab, data, monkeypatch):
    """Many draws without their RSA work: the keys of *data* serve again, the certificates are words, part 2 has no
    token."""
    pairs = [tuple(pair) for pair in data.keys.values()]
    counter = iter(range(10 ** 9))
    monkeypatch.setattr(lab, 'generate_signing_key', lambda: pairs[next(counter) % len(pairs)])
    monkeypatch.setattr(lab, 'token_set', lambda *_a: {})
    monkeypatch.setattr(lab, 'generate_ca_pem', lambda name: (f'CA {name}', 'CA-KEY'))
    monkeypatch.setattr(lab, 'generate_server_cert_pem', lambda _c, _k, name, **_kw: (f'CERT {name}', f'KEY {name}'))


def _running_name():
    return params.get_running_lab_name(lab_name=_LAB_PATH.name, instance_start_date=datetime.datetime(2000, 1, 1),
                                       username='check')


@pytest.fixture()
def ns(lab, data, tmp_pub_dir):
    return lab.NetScheme(data=data, running_lab_name=_running_name())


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


def _cmds(ops, machine=None):
    return [str(op) for (_s, m), op_list in ops.items() for op in op_list
            if (machine is None or m == machine) and isinstance(op, str)]


def _file_ops(ops, machine=None):
    return [op for (_s, m), op_list in ops.items() for op in op_list
            if (machine is None or m == machine) and hasattr(op, 'filename')]


def _files(ops, machine=None):
    return {op.filename: op.content.decode() for op in _file_ops(ops, machine)}


def _holders(ops, text):
    """The machines whose files or commands hold *text*."""
    return {m for (_s, m), op_list in ops.items() for op in op_list
            if text in (op.content.decode() if hasattr(op, 'content') else str(op))}


def _simulate(lab, data, outputs, answers=None, hints=()):
    """Multi-pass grade() like run_tests(); *outputs*: (machine, command, step) -> (stdout, code); *answers*:
    the state whose cheat answers fill the forms, or a dict of stored answers."""
    ns = lab.NetScheme(data=data, running_lab_name=_running_name())
    grade = lab.Grade(net_scheme=ns)
    grade._default_language = lab.default_language
    grade._hints = [dict(h) for h in hints]
    keys, step = None, 1
    while True:
        grade.reset_before_grade()
        grade.grade()
        current = {(m, s): set(cmds) for (m, s), cmds in grade.get_tests().items()}
        if keys is None:
            keys = current
            if isinstance(answers, dict):
                grade._answers = dict(answers)
            else:
                grade._answers = dict(grade.get_cheat_answers(answers) or {}) if answers else {}
        else:
            assert current == keys, "the registered tests changed between two passes"
        if step > grade.max_step:
            break
        for (m, s), cmds in grade.get_tests().items():
            if s == step:
                for key in list(cmds):
                    cmds[key] = outputs(m, key[0], s)
        step += 1
    return grade


def _grades(grade):
    return {str(e.title): (e.grade, e.max_grade) for e in grade.get_grade_list()}


def _parts(grade):
    parts = {}
    for e in grade.get_grade_list():
        parts.setdefault(str(e.grade_part), [0, 0])[1 if e.bonus else 0] += e.grade
    return {k: tuple(v) for k, v in parts.items()}


def _totals(grade):
    elements = grade.get_grade_list()
    return (sum(e.grade for e in elements if not e.bonus), sum(e.grade for e in elements if e.bonus))


def _lost(grade):
    return {title for title, (got, best) in _grades(grade).items() if got != best}


def _questions(lab, data, instructor=False):
    """The questions of one evaluation without any output; *instructor*: the texts of an instructor-mode project
    (the tmp_pub_dir of the test holds its marker)."""
    if instructor:
        marker = Path(params.instructor_mode_marker_filename(_running_name()))
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.touch()
    return _simulate(lab, data, lambda *_a: ('', 1)).get_questions_ordered()


def _texts(lab, data, lang='en', **kwargs):
    return {q.question_hash: _text(q.description, lang) for q in _questions(lab, data, **kwargs)}


def _text(value, lang='en'):
    return value.resolve(lang) if hasattr(value, 'resolve') else str(value)


def _stored(badge='', locker=''):
    """The answers of the form of part 1 as an answers file stores them."""
    return {PART_HASHES['part1']: json.dumps({'badge': badge, 'locker': locker})}


# ---------------------------------------------------------------------------
# the recorded evaluations
# ---------------------------------------------------------------------------


def _capture(name):
    return json.loads((MOCK / f'{name}.json').read_text())


def _data_of(lab, capture):
    stored = json.loads(capture['data'])
    stored['__type__'] = f"{lab.Data.__module__}.{lab.Data.__qualname__}"   # the lab ran as `srelab`
    return lab.Data.from_json(json.dumps(stored))


def _replay(lab, capture, answers=None, hints=()):
    table = {}
    for key, commands in capture['outputs'].items():
        machine, step = key.rsplit(' ', 1)
        for command, (out, code) in commands.items():
            table[(machine, command, int(step))] = (out, code)
    if answers is None:
        answers = {k: v for k, v in capture['answers'].items() if k in PART_HASHES.values()}
    met = set()

    def outputs(machine, command, step):
        met.add((machine, command, step))
        return table[(machine, command, step)]          # a command that is not in the recording: an error here
    grade = _simulate(lab, _data_of(lab, capture), outputs, answers=answers, hints=hints)
    assert met == set(table)
    return grade


def _part_of(machine, command):
    """The part a command of the grader belongs to: each command reads one part."""
    if machine == 'probe':
        return PROBE_PARTS[command.split()[2]]
    if machine == 'app4':
        return 'part4'
    assert machine == 'desk', machine
    return 'part1' if command.startswith('cat /root/flow/') else 'part2'


def _mixed(lab, done):
    """(capture, answers): the evaluation `pair-final` where only the parts of *done* are done, the rest being
    `pair-untouched`."""
    final, base = _capture('pair-final'), _capture('pair-untouched')
    assert final['data'] == base['data']
    for key, commands in final['outputs'].items():
        assert set(commands) == set(base['outputs'][key])
        for command in commands:
            if _part_of(key.rsplit(' ', 1)[0], command) not in done:
                commands[command] = base['outputs'][key][command]
    d = _data_of(lab, final)
    return final, _stored(d.badge, d.locker) if 'part1' in done else _stored()


def _change(capture, machine, select, change):
    """*capture* with the output of the one command of *machine* that *select* accepts given to *change*."""
    found = 0
    for key, commands in capture['outputs'].items():
        for command in commands:
            if key.rsplit(' ', 1)[0] == machine and select(command):
                commands[command] = [change(commands[command][0]), commands[command][1]]
                found += 1
    assert found == 1, found
    return capture


def _facts(part, change):
    """The final evaluation whose document of the browser for *part* went through *change*."""
    def edit(out):
        document = json.loads(out)
        before = copy.deepcopy(document)
        change(document)
        assert document != before
        return json.dumps(document, sort_keys=True) + "\n"
    return _change(_capture('pair-final'), 'probe', lambda command: command.split()[2] == part, edit)


def _set(*path, to):
    """A change of a document: the value at *path*."""
    def change(document):
        for key in path[:-1]:
            document = document[key]
        document[path[-1]] = to
    return change


def _lost_with(lab, capture, answers=None):
    return _lost(_replay(lab, capture, answers=answers))


# ---------------------------------------------------------------------------
# the data
# ---------------------------------------------------------------------------


class TestData:
    def test_round_trip(self, lab, data):
        again = lab.Data.from_json(data.to_json())
        assert again.to_json() == data.to_json()
        assert again.nets.lan == data.nets.lan and again.ips.idp == data.ips.idp
        assert again.person(again.member) == data.person(data.member)

    def test_draws(self, lab, quick):
        for _ in range(60):
            d = lab.Data.generate()
            # the two people: one in the group, the other in another one, both of the company
            assert d.member in d.groups[d.group] and d.other not in d.groups[d.group]
            assert d.other in d.groups[d.other_group] and d.member not in d.groups[d.other_group]
            assert {d.member, d.other} <= set(d.groups[lab.COMPANY])
            assert d.old_group not in d.groups and len({p[0] for p in d.people}) == 6
            # one name per service, and none that a machine or a given service has
            names = [name for group in d.names.values() for name in group]
            assert len(names) == len(set(names)) == 12 and all(n.endswith(f'.{d.domain}') for n in names)
            assert not {n.split('.')[0] for n in names} & {'ldap', 'probe', *lab.SYSTEMD}
            clients = [c.client_id for c in lab.idp_clients(d)] + [d.site5a, d.site5b, d.site7]
            assert len(clients) == len(set(clients)) == 10
            assert d.callback4 != d.callback5 and len({d.page4, d.page5, d.page7}) == 3
            assert d.group_page4 != d.group_page7
            # typed answers, secrets: plain characters, in shell commands without quotes and in form fields
            for word in (d.badge, d.locker):
                assert re.fullmatch(r'[a-z]+-[0-9a-f]{6}', word)
            assert d.badge != d.locker
            for secret in (d.confidential_secret, d.demo_secret, d.secret4, d.secret5a, d.secret5b, d.api_password,
                           d.directory_password, *d.app_secrets.values(), *(p[4] for p in d.people)):
                assert re.fullmatch(r'[A-Za-z0-9]{12,24}', secret)
            # the limits are not the defaults of the module (300 s, 8 h)
            assert d.idle_minutes * 60 != 300 and d.session_hours != 8
            assert set(d.faults) == set(lab.TICKETS) and all(d.faults[t] in lab.FAULTS[t] for t in lab.TICKETS)
            assert d.kids['idp'] != d.kids['retired']
            assert d.nets.lan.prefixlen == 24 and d.nets.lan.subnet_of(ipaddress.ip_network('172.16.0.0/12'))
            assert not d.nets.lan.subnet_of(ipaddress.ip_network('172.17.0.0/16'))
            assert all(ipaddress.ip_address(d.ip(m)) in d.nets.lan for m in lab.MACHINES)

    def test_every_fault_is_drawn(self, lab, quick):
        seen = {ticket: set() for ticket in lab.TICKETS}
        for _ in range(60):
            for ticket, fault in lab.Data.generate().faults.items():
                seen[ticket].add(fault)
        assert seen == {ticket: set(faults) for ticket, faults in lab.FAULTS.items()}

    def test_the_certificates(self, lab, data):
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import padding
        ca = x509.load_pem_x509_certificate(data.ca_cert.encode())
        assert set(data.certs) == set(data.names) - {'desk'}            # nothing listens on desk
        for machine, (cert_pem, _key) in data.certs.items():
            cert = x509.load_pem_x509_certificate(cert_pem.encode())
            ca.public_key().verify(cert.signature, cert.tbs_certificate_bytes, padding.PKCS1v15(),
                                   cert.signature_hash_algorithm)
            names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            assert set(names.get_values_for_type(x509.DNSName)) == set(data.names[machine]), machine

    def test_the_saml_keys_are_pairs(self, data):
        # a certificate and a key of two pairs: every assertion would be refused
        from cryptography import x509
        from cryptography.hazmat.primitives.serialization import load_pem_private_key
        for cert, key in ((data.saml_cert, data.saml_key), data.idp_saml):
            public = x509.load_pem_x509_certificate(cert.encode()).public_key().public_numbers()
            assert load_pem_private_key(key.encode(), None).public_key().public_numbers() == public

    def test_weights(self, lab):
        specs = lab.NetScheme._machine_specs
        assert {m: specs[m]['weight'] for m in lab.MACHINES} == lab.WEIGHTS and set(specs) == set(lab.MACHINES)


class TestTokens:
    """The tokens of part 2: each has exactly the defect its name says."""

    @pytest.fixture(scope='class', params=['samples', 'hidden'])
    def tokens(self, request, data):
        given = getattr(data, request.param)
        return given['config'], {name: (text, user) for name, (text, user) in given['tokens'].items()}

    def test_the_elements_share_the_tokens(self, lab, data):
        groups = [lab.VALID_TOKENS, lab.SIGNATURE_TOKENS, lab.ALGORITHM_TOKENS, lab.NAME_TOKENS, lab.DATE_TOKENS]
        names = [name for group in groups for name in group]
        assert len(names) == len(set(names)) and set(names) == set(data.hidden['tokens'])
        assert set(lab.SAMPLE_TOKENS) < set(names)
        for name, (_text, user) in data.hidden['tokens'].items():
            assert bool(user) is (name in lab.VALID_TOKENS), name

    def test_one_defect_each(self, lab, data, tokens):
        config, given = tokens
        public = {k['kid']: k for k in config['jwks']['keys']}
        pems = {kid: next(pair[1] for pair in data.keys.values() if oidc.jwk(pair[1], kid) == key)
                for kid, key in public.items()}
        for name, (text, user) in given.items():
            header, claims = oidc.read_token(text)
            defects = set()
            if header['alg'] != 'RS256':
                defects.add('algorithm')
            elif header['kid'] not in public or not oidc.token_signed_by(text, pems[header['kid']]):
                defects.add('signature')
            if claims['iss'] != config['issuer'] or config['client_id'] not in oidc.audiences(claims):
                defects.add('names')
            if claims.get('exp', 0) < lab.FUTURE or claims.get('nbf', 0) >= lab.FUTURE:
                defects.add('dates')
            family = {**{n: set() for n in lab.VALID_TOKENS}, **{n: {'signature'} for n in lab.SIGNATURE_TOKENS},
                      **{n: {'algorithm'} for n in lab.ALGORITHM_TOKENS}, **{n: {'names'} for n in lab.NAME_TOKENS},
                      **{n: {'dates'} for n in lab.DATE_TOKENS}}[name]
            assert defects == family, name
            assert (claims['sub'] == user) if user else True

    def test_the_two_sets_have_nothing_in_common(self, data):
        a, b = data.samples, data.hidden
        assert a['config']['issuer'] != b['config']['issuer'] and a['config']['client_id'] != b['config']['client_id']
        assert not {k['n'] for k in a['config']['jwks']['keys']} & {k['n'] for k in b['config']['jwks']['keys']}
        assert not {t for t, _ in a['tokens'].values()} & {t for t, _ in b['tokens'].values()}

    def test_the_solution_on_the_two_sets(self, lab, data, tmp_path):
        pytest.importorskip('jwcrypto', reason='jwcrypto is on the lab machines, not here')
        program = tmp_path / 'check-token'
        program.write_text(lab.CHECK_TOKEN_SOLUTION)
        for number, given in enumerate((data.samples, data.hidden)):
            config = tmp_path / f'config{number}.json'
            config.write_text(json.dumps(given['config']))
            for name, (text, user) in {**given['tokens'], 'junk': ('nothing', None), 'empty': ('', None)}.items():
                token = tmp_path / 'token'
                token.write_text(text + '\n')
                done = subprocess.run([sys.executable, str(program), str(config), str(token)], capture_output=True,
                                      text=True, timeout=30)
                assert (done.stdout, done.returncode) == ((f'{user}\n', 0) if user else ('', 1)), name
                assert 'Traceback' not in done.stderr, name


class TestTickets:
    @pytest.fixture()
    def repaired(self, lab):
        """The file of an application once the commands of the solution ran (`sed` for real, its result read)."""
        def repair(d, ticket):
            text = lab.given_app(d, ticket)
            *edits, restart = lab.ticket_fix(d, ticket)
            assert restart == f'systemctl restart lab-app@{d.apps[ticket]}'
            for line in edits:
                command, path = line.replace('sed -i ', 'sed ', 1).rsplit(' ', 1)
                assert path == f'{lab.APPS_DIR}/{d.apps[ticket]}.ini'
                text = subprocess.run(['sh', '-c', command], input=text, capture_output=True, text=True, timeout=20,
                                      check=True).stdout
            return text
        return repair

    def test_the_twelve_faults(self, lab, data, repaired):
        d = copy.copy(data)
        for ticket, faults in lab.FAULTS.items():
            right = oidc.app_config(lab.right_app(d, ticket))
            for fault in faults:
                d.faults = {**data.faults, ticket: fault}
                given = lab.given_app(d, ticket)
                changed = [(a, b) for a, b in zip(right.splitlines(), given.splitlines()) if a != b]
                assert len(changed) == 1 and len(right.splitlines()) == len(given.splitlines()), fault
                assert not changed[0][0].startswith('check_'), fault    # the hint says so
                assert repaired(d, ticket) == right, fault

    def test_the_files_are_read_by_the_application(self, lab, data):
        for text in [lab.demo_app(data)] + [lab.given_app(data, ticket) for ticket in lab.TICKETS]:
            config = configparser.ConfigParser(interpolation=None)
            config.read_string(text)
            assert config.sections() == ['application', 'provider', 'token', 'access']
            assert config['application']['address'].startswith('https://')

    def test_the_tokens_handed_to_an_application(self, lab, data):
        for ticket in lab.TICKETS:
            tokens = lab.app_tokens(data, ticket)
            assert tokens == lab.app_tokens(data, ticket)               # the same command on every pass
            assert oidc.token_signed_by(tokens['good'], data.keys['idp'][1])
            signed = {n for n, t in tokens.items() if oidc.token_signed_by(t, data.keys['idp'][1])}
            assert signed == {'good', 'other_issuer', 'other_client', 'expired'}
            claims = {name: oidc.read_token(token)[1] for name, token in tokens.items()}
            assert claims['good']['aud'] == data.apps[ticket] != claims['other_client']['aud']
            assert claims['other_issuer']['iss'] != data.portal and claims['expired']['exp'] == lab.PAST
            assert claims['altered']['sub'] == data.other


# ---------------------------------------------------------------------------
# the course and the questions
# ---------------------------------------------------------------------------


class TestCourse:
    @pytest.mark.parametrize('lang', LANGS)
    def test_course_is_generic(self, lab, tmp_pub_dir, quick, lang):
        a, b = (lab.NetScheme(data=lab.Data.generate(), running_lab_name=_running_name()) for _ in range(2))
        assert _text(a.informations, lang) == _text(b.informations, lang)

    @pytest.mark.parametrize('lang', LANGS)
    def test_course_examples_take_no_name_an_instance_draws(self, lab, ns, lang):
        course = _text(ns.informations, lang)
        for word in (*lab.WORDS, *(first for first, _ in lab.PEOPLE), *lab.GROUPS, *lab.APPLICATIONS):
            assert not re.search(rf'\b{word}\b', course), word
        for word in (*lab.SITES, *lab.PAGES, *lab.GROUP_PAGES):
            assert not re.search(rf'[/`]{word}\b', course), word
        for callback in lab.CALLBACKS:
            assert callback not in course

    @pytest.mark.parametrize('lang', LANGS)
    def test_sections(self, ns, lang):
        course = _text(ns.informations, lang)
        for tag in ('why', 'flow', 'pkce', 'token', 'discovery', 'claims', 'lemonldap', 'apache', 'logout', 'saml',
                    'diagnosis'):
            assert f':{tag}@@' in course, tag


class TestQuestions:
    def test_every_question_has_its_own_fixed_hash(self, lab, data, tmp_pub_dir):
        questions = _questions(lab, data)
        assert [q.question_hash for q in questions] == list(HASHES.values())
        for q, title in zip(questions, HASHES):
            assert _text(q.title).endswith(title), _text(q.title)

    @pytest.mark.parametrize('lang', LANGS)
    def test_the_session_sheet(self, lab, data, tmp_pub_dir, lang):
        text = _texts(lab, data, lang)[HASHES['Single sign-on: this session']]
        for machine in lab.MACHINES:
            assert (f"| `{machine}` | {data.ip(machine)} |" in text) is (machine != 'probe'), machine
        for login in (data.member, data.other):
            assert f"| `{login}` | `{data.person(login).password}` |" in text
        # the four other people are not told: nobody needs them
        assert not [p[0] for p in data.people if p[0] not in (data.member, data.other) and f"`{p[0]}`" in text]

    @pytest.mark.parametrize('lang', LANGS)
    def test_each_sheet_gives_its_values(self, lab, data, tmp_pub_dir, lang):
        texts = _texts(lab, data, lang)
        given = {
            'part1': [data.confidential, data.confidential_secret, data.nonce_confidential, data.public,
                      data.nonce_public, data.desk_callback],
            'part3': [data.portal3, data.demo_secret, data.service_dn, data.directory_password, data.group],
            'part4': [data.site4, data.secret4, f'/{data.page4}/', f'/{data.group_page4}/', data.group],
            'part5': [data.api, data.api_user, data.api_password, data.secret5a, data.secret5b, f'/{data.page5}/'],
            'part6': [*data.apps.values(), *data.app_secrets.values(), data.group],
            'bonus': [f'/{data.page7}/', f'/{data.group_page7}/', data.group],
        }
        for part, values in given.items():
            sheet = keep_fragments(texts[PART_HASHES[part]], instructor=False, hints=0)
            assert [v for v in values if f"`{v}`" not in sheet] == [], part
        sheet = keep_fragments(texts[PART_HASHES['part4']], instructor=False, hints=0)
        hours = {'en': 'hours', 'fr': 'heures'}[lang]
        assert f"**{data.idle_minutes} minutes**" in sheet and f"**{data.session_hours} {hours}**" in sheet

    @pytest.mark.parametrize('lang', LANGS)
    def test_the_typed_answers_are_in_no_text_of_a_student(self, lab, data, tmp_pub_dir, lang):
        for question_hash, text in _texts(lab, data, lang).items():
            assert data.badge not in text and data.locker not in text, question_hash

    def test_the_cheat_answers(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, lambda *_a: ('', 1))
        for state in ('final', 'solve_part1'):
            assert grade.get_cheat_answers(state) == _stored(data.badge, data.locker)
        for part in POINTS:
            assert part == 'part1' or not grade.get_cheat_answers(STATES[part])

    @pytest.mark.parametrize('lang', LANGS)
    def test_the_last_hint_and_the_solution_hold_the_script_of_the_part(self, lab, data, tmp_pub_dir, lang):
        student, instructor = _texts(lab, data, lang), _texts(lab, data, lang, instructor=True)
        on, colon = {'en': ('on', ':'), 'fr': ('sur', ' :')}[lang]
        for part, (machine, solution) in SCRIPTS.items():
            script = "\n".join(getattr(lab, solution)(data))
            assert student[PART_HASHES[part]].count(script) == 1, part          # the hint of level 3
            assert instructor[PART_HASHES[part]].count(script) == 2, part       # and the solution
            assert f"{on} `{machine}`{colon}" in student[PART_HASHES[part]].replace(on.capitalize(), on), part
        program = lab.CHECK_TOKEN_SOLUTION.rstrip()
        assert instructor[PART_HASHES['part2']].count(program) == 2
        for lines in (lab.token_confidential(data), lab.token_public(data), lab.PKCE_LINES):
            assert instructor[PART_HASHES['part1']].count("\n".join(lines)) == 2

    @pytest.mark.parametrize('lang', LANGS)
    def test_the_faults_are_told_to_the_instructor_alone(self, lab, data, tmp_pub_dir, lang):
        student, instructor = _texts(lab, data, lang), _texts(lab, data, lang, instructor=True)
        colon = {'en': ':', 'fr': ' :'}[lang]
        sheet = HASHES['Single sign-on: this session']
        for ticket in lab.TICKETS:
            [((section, setting), value)] = lab.fault_of(data, ticket).items()
            story = f"`[{section}]`, `{setting} = {value}`"
            told = f"`{data.apps[ticket]}`{colon} {story}"
            assert told in instructor[sheet] and told in instructor[PART_HASHES['part6']]
            assert not any(story in text for text in student.values()), ticket

    @pytest.mark.parametrize('lang', LANGS)
    def test_no_text_holds_a_placeholder(self, lab, data, tmp_pub_dir, lang):
        for instructor in (False, True):
            for title, text in _texts(lab, data, lang, instructor=instructor).items():
                text = re.sub(r'(?ms)^```.*?^```', '', text)
                text = re.sub(r'@@\{[^@]*\}@@', '', text)
                assert not re.findall(r'\{[a-z_][a-z0-9_.]*\}', text), title


class TestHints:
    """Three free levels on every question of a part, none on the session sheet."""

    @pytest.mark.parametrize('lang', LANGS)
    def test_three_levels_on_every_question_of_a_part(self, lab, data, tmp_pub_dir, lang):
        questions = _questions(lab, data)
        assert hint_levels(_text(questions[0].description, lang)) == []
        for q in questions[1:]:
            text = _text(q.description, lang)
            assert hint_levels(text) == list(LEVELS), _text(q.title)
            # part 1 has a second hint of level 1, beside its form
            first = 2 if q.question_hash == PART_HASHES['part1'] else 1
            assert [text.count(f"**{HINT_LABELS[lang]} {n}.**") for n in LEVELS] == [first, 1, 1], _text(q.title)

    @pytest.mark.parametrize('lang', LANGS)
    def test_a_student_is_shown_the_levels_taken_and_no_solution(self, lab, data, tmp_pub_dir, lang):
        label = HINT_LABELS[lang]
        for question_hash, text in list(_texts(lab, data, lang, instructor=True).items())[1:]:
            assert '**Solution.**' in text
            for taken in (0, *LEVELS):
                shown = keep_fragments(text, instructor=False, hints=taken)
                assert [f"**{label} {n}.**" in shown for n in LEVELS] == [n <= taken for n in LEVELS], question_hash
                assert '**Solution.**' not in shown

    @pytest.mark.parametrize('name', ['pair-untouched', 'pair-final'])
    def test_the_hints_are_free(self, lab, tmp_pub_dir, name):
        capture = _capture(name)
        taken = [entry(question_hash, n) for question_hash in PART_HASHES.values() for n in LEVELS]
        assert _grades(_replay(lab, capture, hints=taken)) == _grades(_replay(lab, capture))


class TestEnglishFirst:
    """The checks of the English-first labs of _DRAFT_misc, on this one, its French included."""

    @pytest.fixture(autouse=True)
    def _directory(self, monkeypatch):
        monkeypatch.setattr(english_first, '_DIR', _LAB_PATH.parent)

    def test_translations(self):
        english_first.test_french_entries(_LAB_PATH.name)

    def test_texts_render(self, tmp_pub_dir):
        english_first.test_texts_render(_LAB_PATH.name, tmp_pub_dir)

    def test_french(self, lab, tmp_pub_dir):
        assert lab.default_language == 'en' and set(lab._TRANSLATIONS) == {'fr'}
        assert _text(lab.title) == "Single sign-on: OAuth 2, OpenID Connect and SAML"
        assert _text(lab.title, 'fr') == "Authentification unique : OAuth 2, OpenID Connect et SAML"
        english_first.test_french_is_complete(_LAB_PATH.name)
        english_first.test_texts_read_in_french(_LAB_PATH.name, tmp_pub_dir)


# ---------------------------------------------------------------------------
# the states
# ---------------------------------------------------------------------------


class TestInitial:
    @pytest.fixture()
    def ops(self, ns):
        return _state_ops(ns, 'initial')

    def test_every_machine(self, lab, data, ops):
        hosts = _files(ops, 'desk')['/etc/hosts']
        for machine in lab.MACHINES:
            files = _files(ops, machine)
            assert files['/etc/hosts'] == hosts and files['/etc/resolv.conf'] == ''
            assert files[oidc.CA_FILE] == data.ca_cert
            for name in data.names.get(machine, []):
                assert re.search(rf'(?m)^{re.escape(data.ip(machine))} .*\b{re.escape(name)}\b', hosts)
        assert data.ip('probe') not in hosts                            # hidden

    def test_who_has_a_terminal(self, lab):
        specs = lab.NetScheme._machine_specs
        closed = {m for m in lab.MACHINES if specs[m].get('allow_connection', True) is False}
        assert closed == {*lab.NO_TERMINAL, 'probe'} and [m for m in specs if specs[m].get('hidden')] == ['probe']
        assert {m for m in specs if specs[m].get('privileged')} == set(lab.SYSTEMD)

    def test_who_holds_which_secret(self, lab, data, ops):
        # the typed answers and the hidden tokens are on no machine a student opens
        for value in (data.badge, data.locker):
            assert _holders(ops, value) == {'idp'}
        for name, (token, _user) in data.hidden['tokens'].items():
            assert _holders(ops, token) == set(), name
        assert _holders(ops, data.keys['idp'][0].splitlines()[1]) == set(lab.NO_TERMINAL) & _holders(ops, data.badge)
        assert _holders(ops, data.ca_key.splitlines()[1]) == set()
        # the clients to register, and the account of the directory, are typed by the student
        for value in (data.secret5a, data.secret5b, data.secret4, data.confidential_secret):
            assert _holders(ops, value) <= {'idp'}, value
        assert _holders(ops, data.demo_secret) == {'app3'}
        assert _holders(ops, data.directory_password) == {'idp'}        # hashed in the directory
        # each private key on its own machine
        for machine, (_cert, key) in data.certs.items():
            assert _holders(ops, key) == {machine}

    def test_a_student_reads_no_example_of_a_part(self, lab, data, ops):
        for machine in set(lab.MACHINES) - set(lab.NO_TERMINAL) - {'probe'}:
            for path, text in _files(ops, machine).items():
                if path == oidc.APP_PATH:
                    continue
                assert not re.search(r'(?m)^\s*(OIDC|Mellon)[A-Z]', text), (machine, path)
                assert 'jwcrypto' not in text and 'oidcRPMetaData' not in text, (machine, path)
            assert not [c for c in _cmds(ops, machine) if 'auth_openidc' in c or 'auth_mellon' in c]

    def test_the_configuration_of_the_provider(self, lab, data, ops):
        [config] = [op for op in _file_ops(ops, 'idp') if op.filename == lab.IDP_CONFIG]
        # read by the command line, which becomes www-data; removed once loaded
        assert (config.permissions, config.owner) == (0o600, 'www-data:www-data')
        assert json.loads(config.content) == lab.idp_config(data)
        [setup] = [c for c in _cmds(ops, 'idp') if f'merge {lab.IDP_CONFIG}' in c]
        assert setup.index('merge') < setup.index(f'rm -f {lab.IDP_CONFIG}')
        # the clients of part 5 and the site of the bonus: the first are the student's work, the second is given
        clients = lab.idp_config(data)['oidcRPMetaDataOptions']
        assert not {data.site5a, data.site5b} & set(clients) and len(clients) == 7
        assert list(lab.idp_config(data)['samlSPMetaDataXML']) == [data.site7]

    def test_sso3_starts_without_any_configuration(self, lab, data, ops):
        files = _files(ops, 'sso3')
        assert files[lab.LLNG].splitlines()[-1] == f'exec {oidc.CLI} -yes 1 "$@"'
        assert data.demo_secret not in json.dumps(files) and data.directory_password not in json.dumps(files)
        assert not any('merge' in c or 'llng' in c for c in _cmds(ops, 'sso3'))

    def test_the_applications(self, lab, data, ops):
        files = {op.filename: op for op in _file_ops(ops, 'app6')}
        for ticket, name in data.apps.items():
            assert files[f'{lab.APPS_DIR}/{name}.ini'].content.decode() == lab.given_app(data, ticket)
            assert f'lab-app@{name}' in " ".join(_cmds(ops, 'app6'))
        retired = json.dumps(oidc.jwks({data.kids['retired']: data.keys['retired'][1]}))
        expected = {'stale_file': {lab.stale_keys_file(data)}, 'pinned': set(),
                    'never_refreshed': {f"{lab.APPS_CACHE}/{data.apps['keys']}.json"}}[data.faults['keys']]
        assert {path for path, op in files.items() if op.content.decode().strip() == retired} == expected

    def test_the_sites_are_open(self, lab, data, ops):
        for machine, sites in (('app4', [data.site4]), ('app5', [data.site5a, data.site5b]), ('app7', [data.site7])):
            files = _files(ops, machine)
            for site in sites:
                text = files[f'{lab.APACHE_SITES}/{site}.conf']
                assert f'ServerName {site}.{data.domain}\n' in text and 'Require' not in text and '{' not in text
        assert f'/var/www/{data.site5b}{lab.GOODBYE}' in _files(ops, 'app5')
        pages = [text for path, text in _files(ops, 'app7').items() if path.endswith('index.php')]
        assert len(pages) == 2 and all('MELLON_mail' in p and 'OIDC_CLAIM' not in p for p in pages)

    def test_part2(self, lab, data, ops):
        files = {op.filename: op for op in _file_ops(ops, 'desk')}
        assert files[lab.CHECK_TOKEN].content.decode() == lab.CHECK_TOKEN_SKELETON
        assert files[lab.CHECK_TOKEN].permissions == files['/usr/local/bin/token-check'].permissions == 0o755
        assert json.loads(files[f'{lab.TOKEN_DIR}/config.json'].content) == data.samples['config']
        samples = {path.rsplit('/', 1)[1][:-4] for path in files if path.startswith(f'{lab.TOKEN_DIR}/samples/')}
        assert samples == set(lab.SAMPLE_TOKENS)
        for name in samples:
            user = data.samples['tokens'][name][1]
            assert files[f'{lab.TOKEN_DIR}/expected/{name}'].content.decode() == (f'{user}\n' if user else '')

    def test_the_skeleton_refuses_everything(self, lab, data, tmp_path):
        (tmp_path / 'c').write_text(json.dumps(data.samples['config']))
        (tmp_path / 't').write_text(data.samples['tokens']['good'][0])
        (tmp_path / 'p').write_text(lab.CHECK_TOKEN_SKELETON)
        done = subprocess.run([sys.executable, str(tmp_path / 'p'), str(tmp_path / 'c'), str(tmp_path / 't')],
                              capture_output=True, text=True, timeout=30)
        assert (done.stdout, done.returncode) == ('', 1) and 'to be written' in done.stderr


class TestStates:
    @pytest.mark.parametrize('part', sorted(SCRIPTS))
    def test_a_solve_state_runs_the_solution_of_its_part(self, lab, ns, data, part):
        ops = _state_ops(ns, STATES[part])
        machine, solution = SCRIPTS[part]
        assert {m for (_step, m) in ops} == {machine}
        [(path, script)] = _files(ops).items()
        assert path == f"{lab.SOLVE_DIR}/{part}.sh"
        assert script == "\n".join(getattr(lab, solution)(data)) + "\n"
        assert _cmds(ops)[0].startswith(f"bash {path} ") and _cmds(ops)[0].endswith(f"rm -f {path}")

    def test_part1_plays_the_browser_and_removes_it(self, lab, ns, data):
        ops = _state_ops(ns, 'solve_part1')
        assert {m for (_step, m) in ops} == {'desk'}
        script = _files(ops)[f'{lab.SOLVE_DIR}/part1.sh']
        for lines in (lab.token_confidential(data), lab.token_public(data), lab.PKCE_LINES):
            assert "\n".join(lines) in script
        assert script.rstrip().endswith(f'rm -rf {lab.SOLVE_DIR}/browser.py {lab.SOLVE_DIR}/__pycache__')
        # the challenge is a variable of the shell, computed before the address is opened
        assert script.index('challenge=$(') < script.index('code_challenge=$challenge')

    def test_part2(self, lab, ns):
        ops = _state_ops(ns, 'solve_part2')
        [op] = _file_ops(ops)
        assert (op.filename, op.permissions) == (lab.CHECK_TOKEN, 0o755)
        assert op.content.decode() == lab.CHECK_TOKEN_SOLUTION and not _cmds(ops)

    def test_final_is_every_part(self, ns):
        final = _files(_state_ops(ns, 'final'))
        together = {}
        for state in STATES.values():
            together.update(_files(_state_ops(ns, state)))
        assert final == together

    def test_no_state_for_a_student(self, lab):
        states = {name for name in dir(lab.NetScheme) if getattr(getattr(lab.NetScheme, name), '_is_sre_state', False)}
        assert {'initial', 'final', *STATES.values()} <= states
        assert not {name for name in states if getattr(lab.NetScheme, name)._sre_state_user_allowed}
        assert not getattr(lab, 'allow_user_states', False)


class TestSolutions:
    def test_the_scripts_are_plain_shell(self, lab, ns):
        for state in STATES.values():
            for path, script in _files(_state_ops(ns, state)).items():
                if path.endswith('.sh'):
                    done = subprocess.run(['bash', '-n'], input=script, capture_output=True, text=True, timeout=20)
                    assert done.returncode == 0 and done.stderr == '', (path, done.stderr)
                    assert '{d.' not in script and '{{' not in script

    def test_each_solution_stays_in_its_part(self, lab, data):
        names = {'part3': [data.demo_secret], 'part4': [data.host4, data.secret4],
                 'part5': [data.host5a, data.host5b, data.secret5a, data.api_password],
                 'part6': [f'{name}.ini' for name in data.apps.values()], 'bonus': [data.host7]}
        for part, (_machine, solution) in SCRIPTS.items():
            script = "\n".join(getattr(lab, solution)(data))
            for other, values in names.items():
                assert all((v in script) is (other == part) for v in values), (part, other)

    def test_the_registrations(self, lab, data):
        for site, host, secret in ((data.site5a, data.host5a, 'a'), (data.site5b, data.host5b, 'b')):
            document = lab.registration(data, site, host, secret)
            options = document['options']
            assert document['confKey'] == document['clientId'] == site
            assert document['redirectUris'] == [f'https://{host}{data.callback5}']
            assert options['logoutUrl'] == f'https://{host}{data.callback5}?logout=backchannel'
            assert options['postLogoutRedirectUris'] == [f'https://{host}/bye.html'] and options['logoutType'] == 'back'


# ---------------------------------------------------------------------------
# the grading
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _pub(tmp_pub_dir):
    """The projects of the tests are in a directory of their own."""


class TestReplays:
    def test_the_elements(self, lab):
        grade = _replay(lab, _capture('pair-untouched'))
        got = {}
        for e in grade.get_grade_list():
            got.setdefault(str(e.grade_part), {})[str(e.title)] = e.max_grade
            assert e.bonus is (str(e.grade_part) == 'bonus')
        assert got == ELEMENTS and (TOTAL, BONUS) == (100, 6)

    def test_untouched_is_zero(self, lab):
        grade = _replay(lab, _capture('pair-untouched'))
        assert _totals(grade) == (0, 0) and all(g == 0 for g, _ in _grades(grade).values())

    def test_final_is_the_maximum(self, lab):
        grade = _replay(lab, _capture('pair-final'))
        assert _lost(grade) == set() and _totals(grade) == (TOTAL, BONUS)

    def test_nothing_answers(self, lab):
        grade = _simulate(lab, _data_of(lab, _capture('pair-final')), lambda *_a: ('', 1), answers=_stored())
        assert _totals(grade) == (0, 0)

    @pytest.mark.parametrize('part', sorted(POINTS))
    def test_each_part_alone(self, lab, part):
        capture, answers = _mixed(lab, {part})
        parts = _parts(_replay(lab, capture, answers=answers))
        assert parts == {p: _expected(p) if p == part else (0, 0) for p in POINTS}

    @pytest.mark.parametrize('part', sorted(POINTS))
    def test_everything_but_one_part(self, lab, part):
        capture, answers = _mixed(lab, set(POINTS) - {part})
        assert _lost(_replay(lab, capture, answers=answers)) == set(ELEMENTS[part])


class TestPart1:
    def _saved(self, change, file='confidential'):
        return _change(_capture('pair-final'), 'desk', lambda c: c == f'cat /root/flow/{file}.json', change)

    def _with_token(self, lab, changes=None, key='idp', alg='RS256', file='confidential'):
        """The saved reply whose ID token has some claims changed, signed again."""
        d = _data_of(lab, _capture('pair-final'))

        def change(out):
            reply = json.loads(out)
            claims = {**oidc.read_token(reply['id_token'])[1], **(changes or {})}
            return json.dumps({**reply, 'id_token': oidc.sign_token(claims, d.keys[key][0], d.kids['idp'], alg)})
        return self._saved(change, file)

    def test_the_token_signed_again_is_accepted(self, lab):
        assert _lost_with(lab, self._with_token(lab)) == set()

    def test_a_reply_kept_with_its_headers_or_through_jq(self, lab):
        assert _lost_with(lab, self._saved(lambda out: 'HTTP/1.1 200 OK\nA: b\n\n' + out)) == set()
        assert _lost_with(lab, self._saved(lambda out: json.dumps(json.loads(out), indent=2))) == set()

    @pytest.mark.parametrize('changes', [{'nonce': 'x'}, {'sub': 'x'}, {'iss': 'https://x/'}, {'aud': ['x']},
                                         {'nonce': None}])
    def test_another_sign_in(self, lab, changes):
        assert _lost_with(lab, self._with_token(lab, changes)) == {'flow_confidential'}
        assert _lost_with(lab, self._with_token(lab, changes, file='public')) == {'flow_public'}

    def test_a_token_the_student_wrote(self, lab):
        assert _lost_with(lab, self._with_token(lab, key='stranger')) == {'flow_confidential'}
        assert _lost_with(lab, self._with_token(lab, alg='none')) == {'flow_confidential'}

    @pytest.mark.parametrize('text', ['', '{"error":"invalid_grant"}', '{"id_token": 3}', '[]',
                                      '{"id_token": "a.b.c"}'])
    def test_a_failed_exchange(self, lab, text):
        assert _lost_with(lab, self._saved(lambda _out: text)) == {'flow_confidential'}

    def test_the_two_files_exchanged(self, lab):
        capture = _capture('pair-final')
        commands = capture['outputs']['desk 1']
        a, b = 'cat /root/flow/confidential.json', 'cat /root/flow/public.json'
        commands[a], commands[b] = commands[b], commands[a]
        assert _lost_with(lab, capture) == {'flow_confidential', 'flow_public'}

    def test_the_typed_answers(self, lab):
        capture = _capture('pair-final')
        d = _data_of(lab, capture)
        assert _lost_with(lab, capture, _stored(d.badge, d.badge)) == {'flow_locker'}
        assert _lost_with(lab, capture, _stored(d.locker, d.locker)) == {'flow_badge'}
        assert _lost_with(lab, capture, _stored()) == {'flow_badge', 'flow_locker'}
        assert _lost_with(lab, capture, _stored(f' {d.badge} ', d.locker)) == set()


class TestPart2:
    def _judged(self, results):
        """The final evaluation where the program answered *results*: {token: (output, status)}."""
        def change(out):
            for name, (text, status) in results.items():
                out, n = re.subn(rf'(?ms)^===SRE-CMD {name}\n.*?^===SRE-CMD-RC {name} \d+$',
                                 f'===SRE-CMD {name}\n{text}===SRE-CMD-RC {name} {status}', out)
                assert n == 1, name
            return out
        return _change(_capture('pair-final'), 'desk', lambda c: 'sre-check' in c, change)

    ALL = set(ELEMENTS['part2'])

    def test_a_program_that_accepts_everything(self, lab):
        d = _data_of(lab, _capture('pair-final'))
        accepted = {name: (f"{oidc.read_token(token)[1]['sub']}\n", 0)
                    for name, (token, _user) in d.hidden['tokens'].items()}
        assert _lost_with(lab, self._judged(accepted)) == self.ALL

    @pytest.mark.parametrize('name', ['good', 'good-audiences', 'good-second-key'])
    def test_a_program_that_refuses_a_valid_token(self, lab, name):
        assert _lost_with(lab, self._judged({name: ('', 1)})) == self.ALL

    @pytest.mark.parametrize('element,name', [
        ('token_signature', 'altered'), ('token_signature', 'stranger-key'), ('token_signature', 'unknown-key'),
        ('token_algorithm', 'no-algorithm'), ('token_algorithm', 'shared-secret'), ('token_names', 'other-issuer'),
        ('token_names', 'issuer-prefix'), ('token_names', 'other-client'), ('token_names', 'other-clients'),
        ('token_dates', 'expired'), ('token_dates', 'without-expiry'), ('token_dates', 'not-yet')])
    def test_one_bad_token_accepted(self, lab, element, name):
        assert _lost_with(lab, self._judged({name: ('someone\n', 0)})) == {element}
        # the user of a refused token must not be printed, and the status must tell
        assert _lost_with(lab, self._judged({name: ('someone\n', 1)})) == {element}
        assert _lost_with(lab, self._judged({name: ('', 0)})) == {element}

    def test_a_program_that_only_reads_the_dates(self, lab):
        d = _data_of(lab, _capture('pair-final'))
        accepted = {name: ('x\n', 0) for name in d.hidden['tokens'] if name in (
            lab.SIGNATURE_TOKENS + lab.ALGORITHM_TOKENS + lab.NAME_TOKENS)}
        assert _lost_with(lab, self._judged(accepted)) == {'token_signature', 'token_algorithm', 'token_names'}


class TestPart3:
    @pytest.mark.parametrize('change,lost', [
        (_set('demo', 'session', to=True), {'provider_accounts'}),
        (_set('demo', 'refused', to=False), {'provider_accounts'}),
        (_set('member', 'session', to=False), {'provider_accounts'}),
        (_set('member', 'refused', to=True), {'provider_accounts'}),
        (_set('demo', to=None), {'provider_accounts'}),
        (_set('keys', 'keys', to=[]), {'provider_keys'}),
        (_set('keys', 'issuer', to='https://auth.delta.example'), {'provider_keys'}),
        (_set('keys', to=None), {'provider_keys'}),
        (_set('app_member', 'user', 'name', to=None), {'provider_claims'}),
        (_set('app_member', 'user', 'email', to=None), {'provider_claims'}),
        (_set('app_member', 'user', 'groups', to=[]), {'provider_claims'}),
        (_set('app_member', 'user', 'groups', to=None), {'provider_claims'}),
        (_set('app_member', 'user', 'login', to='x'), {'provider_flow', 'provider_claims', 'provider_refusals'}),
        (_set('app_member', 'me', to=401), {'provider_flow', 'provider_claims', 'provider_refusals'}),
        (_set('app_member', 'passwords', to=0), {'provider_flow', 'provider_claims', 'provider_refusals'}),
        (_set('app_other', 'me', to=200), {'provider_refusals'}),
        (_set('app_other', 'me', to=403), {'provider_refusals'}),       # the application refused, not the provider
        (_set('app_other', 'passwords', to=0), {'provider_refusals'}),
        (_set('elsewhere', 'sent', to=True), {'provider_refusals'}),
        (_set('elsewhere', to=None), {'provider_refusals'}),
    ])
    def test_mistakes(self, lab, change, lost):
        assert _lost_with(lab, _facts('provider', change)) == lost


class TestPart4:
    @pytest.mark.parametrize('change,lost', [
        (_set('member', 'login', to='lucie@sso.delta.example'), {'site_claims'}),       # OIDCRemoteUserClaim forgotten
        (_set('member', 'name', to='-'), {'site_claims'}),
        (_set('other', 'mail', to='-'), {'site_claims'}),
        (_set('forged', 'name', to='forged'), {'site_claims'}),
        (_set('group_other', 'status', to=200), {'site_group'}),
        (_set('group_other', 'status', to=404), {'site_group'}),
        (_set('group_other', 'passwords', to=0), {'site_group'}),
        (_set('group_member', 'status', to=401), {'site_group'}),
        (_set('public', 'asked', to=True), {'site_public'}),
        (_set('public', 'status', to=403), {'site_public'}),
        (_set('member', 'passwords', to=0), {'site_page', 'site_claims', 'site_public', 'site_limits'}),
        (_set('other', 'status', to=500), {'site_page', 'site_claims', 'site_public', 'site_limits'}),
        (_set('member', 'login', to='-'), {'site_page', 'site_claims', 'site_public', 'site_limits'}),
    ])
    def test_mistakes(self, lab, change, lost):
        assert _lost_with(lab, _facts('site', change)) == lost

    def test_a_group_refused_with_403(self, lab):
        assert _lost_with(lab, _facts('site', _set('group_other', 'status', to=403))) == set()

    @pytest.mark.parametrize('old,new', [
        ('OIDCSessionInactivityTimeout 900', 'OIDCSessionInactivityTimeout 15'),        # minutes
        ('OIDCSessionMaxDuration 10800', 'OIDCSessionMaxDuration 3'),
        ('OIDCSessionMaxDuration 10800\n', ''),
        ('OIDCSessionMaxDuration 10800\n', 'OIDCSessionMaxDuration 10800\nOIDCSessionMaxDuration 28800\n')])
    def test_the_limits(self, lab, old, new):
        def change(out):
            assert out.count(old) == 1
            return out.replace(old, new)
        assert _lost_with(lab, _change(_capture('pair-final'), 'app4', lambda c: True, change)) == {'site_limits'}

    def test_limits_written_another_way(self, lab):
        capture = _change(_capture('pair-final'), 'app4', lambda c: True, lambda out: out.replace(
            'OIDCSessionMaxDuration 10800', 'oidcsessionmaxduration "10800"'))
        assert _lost_with(lab, capture) == set()


class TestPart5:
    ALL = set(ELEMENTS['part5'])

    @pytest.mark.parametrize('change,lost', [
        (_set('second_after', to={'status': 200, 'elsewhere': False}), {'sites_other'}),        # no back-channel
        (_set('second_after', to=None), {'sites_other'}),
        (_set('first_after', to={'status': 200, 'elsewhere': False}), {'sites_goodbye'}),
        (_set('goodbye', 'url', to='https://sso.delta.example/oauth2/logout'), {'sites_goodbye'}),
        (_set('goodbye', 'url', to='https://projects.delta.example/bye.html'), {'sites_goodbye'}),
        (_set('goodbye', 'status', to=404), {'sites_goodbye'}),
        (_set('provider_after', 'asked', to=False), {'sites_provider'}),
        (_set('second', 'passwords', to=2), ALL),
        (_set('second', 'status', to=500), ALL),
        (_set('first', 'login', to='-'), ALL),
    ])
    def test_mistakes(self, lab, change, lost):
        assert _lost_with(lab, _facts('sites', change)) == lost

    @pytest.mark.parametrize('status', [401, 403])
    def test_a_closed_site_that_does_not_send_to_the_provider(self, lab, status):
        for page in ('first_after', 'second_after'):
            assert _lost_with(lab, _facts('sites', _set(page, to={'status': status, 'elsewhere': False}))) == set()

    def test_a_login_with_the_name_of_the_provider(self, lab):
        # the task of part 5 does not ask for the login alone
        assert _lost_with(lab, _facts('sites', _set('first', 'login', to='lucie@sso.delta.example'))) == set()


class TestPart6:
    @pytest.mark.parametrize('ticket', ['address', 'token', 'keys', 'access'])
    def test_mistakes(self, lab, ticket):
        service, protection = f'ticket_{ticket}', f'ticket_{ticket}_protection'
        for path, value, lost in (
                (('member', 'me'), 403, {service, protection}), (('member', 'user', 'login'), 'x', {service, protection}),
                (('member', 'user', 'email'), None, {service, protection}), (('other', 'me'), 200, {protection}),
                (('stolen', 'signed_in'), True, {protection}), (('stolen', 'code'), False, {protection}),
                (('tokens', 'good'), 401, {protection}), (('tokens', 'altered'), 200, {protection}),
                (('tokens', 'stranger'), 200, {protection}), (('tokens', 'no_algorithm'), 200, {protection}),
                (('tokens', 'other_issuer'), 200, {protection}), (('tokens', 'other_client'), 200, {protection}),
                (('tokens', 'expired'), 200, {protection}), (('tokens', 'expired'), 403, {protection})):
            assert _lost_with(lab, _facts('apps', _set(ticket, *path, to=value))) == lost, path


class TestBonus:
    @pytest.mark.parametrize('change,lost', [
        (_set('member', 'login', to='_a8f1'), {'saml_page'}),           # MellonUser forgotten: a random name
        (_set('member', 'login', to='lucie@delta.example'), {'saml_page'}),
        (_set('member', 'mail', to='-'), {'saml_page'}),
        (_set('member', 'passwords', to=0), {'saml_page', 'saml_one_password'}),
        (_set('group_other', 'status', to=200), {'saml_group'}),
        (_set('group_other', 'passwords', to=0), {'saml_group'}),
        (_set('group_member', 'status', to=403), {'saml_group'}),
        (_set('after_portal', 'passwords', to=2), {'saml_one_password'}),
        (_set('after_portal', 'status', to=500), {'saml_one_password'}),
    ])
    def test_mistakes(self, lab, change, lost):
        assert _lost_with(lab, _facts('saml', change)) == lost
