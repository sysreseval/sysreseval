"""Offline tests of lab/sre/_DRAFT_misc/tls.py, without Docker: its data, its states, its forms, and its grading
through the multi-pass grade() like run_tests() does. The real outputs of two evaluations (an untouched project, then
the same lab after `final`) are replayed from tests/mock_data/tls/{untouched,final}.json, as they are and edited: the
answers of nginx written as another configuration gives them. Then the last form of the lab, on the certificates that
step-ca issues, and what the texts say of the option `tls_insecure_skip_verify` of its reverse proxy.

The relay goes to `localhost:9000` and the certificate of step-ca is valid for `pki.tp`: that name is why the option is
needed, not the root, which the lab installs on the machine (seen in Caddy's log: "certificate is valid for pki.tp,
ca.tp, not localhost"; with `reverse_proxy pki.tp:9000` and `tls` the same request succeeds without the option)."""
import importlib.util
import json
import re
import sys
from datetime import datetime
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(_REPO / 'lib'), str(_REPO / 'src' / 'tools')]

from strip_instructor import strip_source  # noqa: E402

from SRE import params  # noqa: E402
from SRE.form_spec import form_fields  # noqa: E402
from SRE.instructor_text import keep_fragments  # noqa: E402

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'tls.py'
MOCK = _REPO / 'tests' / 'mock_data' / 'tls'

PARTS = {'partie1': 20, 'partie2': 12, 'partie3': 12, 'partie4': 10, 'partie5': 22}
FORMS = {'partie1': {'q_s_client', 'q_firefox_erreur'}, 'partie2': {'q_mtls'}, 'partie3': {'q_apache'},
         'partie4': {'q_crl'}, 'partie5': {'q_stepca'}}
# the parts that each state does: its own and those it needs
NEEDED = {1: {1}, 2: {1, 2}, 3: {1, 3}, 4: {1, 2, 4}, 5: {5}}
MACHINES = {1: {'ca', 'serveur1', 'm1'}, 2: {'ca', 'serveur1', 'm1'}, 3: {'ca', 'serveur2'}, 4: {'ca', 'serveur1'},
            5: {'ca', 'serveur3'}}
# the choices of these dropdowns are numbers or versions, in their own order
IN_ORDER = {'verify_nocafile', 'verify_cafile', 'tls_version'}
STEPCA_FORM = '6885ccf3a9af4417'
RIGHT = {'issuer': 'ca tp Intermediate CA', 'validity': '24 heures', 'challenge': 'http-01'}


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('tls_lab_under_test', _LAB_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope='module')
def data(lab):
    d = lab.Data.generate()
    d.compute_post_generate()
    return d


def _running_name():
    return params.get_running_lab_name(lab_name=_LAB_PATH.name, instance_start_date=datetime(2000, 1, 1),
                                       username='check')


@pytest.fixture()
def ns(lab, data, tmp_pub_dir):
    return lab.NetScheme(data=data, running_lab_name=_running_name())


def _described(op):
    return str(op) if isinstance(op, str) else tuple(str(getattr(op, slot)) for slot in op.__slots__ if slot != 'mtime')


def _state_ops(ns, name, *args):
    """[(step, machine, operation)] registered by the state method *name*, in order."""
    ns._ops, ns._host_ops = {}, {}
    getattr(ns, name)(*args)
    return [(step, machine, _described(op)) for step in sorted(ns._ops) for machine, ops in ns._ops[step].items()
            for op in ops]


def _own_ops(ns, part):
    """The operations of the part alone, without those of the parts it needs."""
    return _state_ops(ns, f'solve_part{part}', *([False] if len(NEEDED[part]) > 1 else []))


def _simulate(lab, data, output, answers):
    """Multi-pass grade() like run_tests(); *output*: (machine, command, step) → (stdout, code); *answers*: the state
    whose cheat answers fill the forms, or None. The files put on `h1` come from the first pass."""
    grade = lab.Grade(net_scheme=lab.NetScheme(data=data, running_lab_name=_running_name()))
    grade._default_language = lab.default_language
    grade.reset_before_grade()
    grade.grade()
    grade._answers = dict(grade.get_cheat_answers(answers) or {}) if answers else {}
    step = 1
    while True:
        grade.reset_before_grade()
        grade.grade()
        if step > grade.max_step:
            return grade
        for (machine, s), commands in grade.get_tests().items():
            if s <= step:
                for key in list(commands):
                    commands[key] = output(machine, key[0], s)
        step += 1


def _captured(kind):
    return json.loads((MOCK / f'{kind}.json').read_text())


def _replay(lab, kind, answers=None, edit=None):
    """The grade of a capture; *edit* (machine, command, stdout) → stdout stands for another configuration."""
    captured = _captured(kind)
    stored = json.loads(captured['data'])
    stored['__type__'] = f"{lab.Data.__module__}.{lab.Data.__qualname__}"   # the lab ran as `srelab`

    def output(machine, command, step):
        outputs = captured['outputs'].get(f'{machine} {step}', {})
        assert command in outputs, (machine, step, command)
        out, code = outputs[command]
        return (edit(machine, command, out) if edit else out), code

    return _simulate(lab, lab.Data.from_json(json.dumps(stored)), output, answers)


def _totals(grade):
    elements = grade.get_grade_list()
    return sum(e.grade for e in elements), sum(e.max_grade for e in elements)


def _lost(grade):
    return {str(e.title) for e in grade.get_grade_list() if e.grade != e.max_grade}


def _grade(lab, data, answers=None, instructor_mode=False):
    """One grade() pass, no test answered: the forms are all that counts."""
    name = _running_name()
    marker = Path(params.instructor_mode_marker_filename(name))
    if instructor_mode:
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.touch()
    grade = lab.Grade(net_scheme=lab.NetScheme(data=data, running_lab_name=name))
    grade._default_language = lab.default_language
    grade.reset_before_grade()
    grade._answers = answers or {}
    grade.grade()
    return grade


def _question(grade, question_hash=STEPCA_FORM):
    return next(q for q in grade.get_questions_ordered() if q.question_hash == question_hash)


def _options(grade, lang):
    """The stored values of the dropdown why_skip in *lang*."""
    text = keep_fragments(_question(grade).description.get(lang), instructor=False, hints=0)
    return next(f for f in form_fields(text) if f['name'] == 'why_skip')['choices']


def _points(grade, title='q_stepca'):
    return next(e.grade for e in grade.get_grade_list() if str(e.title) == title)


def test_only_the_name_is_the_right_reason(lab, data, tmp_pub_dir):
    options = _options(_grade(lab, data), 'fr')
    assert len(options) == 4
    points = {option: _points(_grade(lab, data, {STEPCA_FORM: json.dumps({**RIGHT, 'why_skip': option})}))
              for option in options}
    right = [option for option, got in points.items() if got == 2]
    assert len(right) == 1 and 'pki.tp' in right[0] and 'localhost' in right[0], points
    assert sorted(points.values()) == [1, 1, 1, 2]                    # the issuer and the validity stay right


def test_the_answer_of_the_final_state_is_an_option(lab, data, tmp_pub_dir):
    grade = _grade(lab, data)
    cheat = grade.get_cheat_answers('final')
    assert json.loads(cheat[STEPCA_FORM])['why_skip'] in _options(grade, 'fr')
    assert _points(_grade(lab, data, cheat)) == 2


def test_the_same_values_are_stored_in_english(lab, data, tmp_pub_dir):
    grade = _grade(lab, data)
    assert _options(grade, 'en') == _options(grade, 'fr')


@pytest.mark.parametrize('lang', ['fr', 'en'])
def test_the_solutions_name_localhost(lab, data, tmp_pub_dir, lang):
    grade = _grade(lab, data, instructor_mode=True)
    form = [q.question_hash for q in grade.get_questions_ordered()].index(STEPCA_FORM)
    for question in (grade.get_questions_ordered()[form - 1], _question(grade)):          # the relay, then the form
        solution = " ".join(keep_fragments(question.description.get(lang), instructor=True, hints=0).split())
        reason = re.search(r'(valable pour|valid for) `pki\.tp`.{0,40}(pas pour|not for) `localhost`', solution)
        assert reason, question.question_hash


@pytest.mark.parametrize('lang', ['fr', 'en'])
def test_what_a_refused_client_certificate_gets(lab, data, tmp_pub_dir, lang):
    """nginx answers 400 to a certificate it refuses, `ssl_verify_client optional` included: the `if` on
    $ssl_client_verify never sees FAILED, a header of the answer does."""
    course = " ".join(str(_grade(lab, data).net_scheme.informations.resolve(lang)).split())
    text = course[course.index('ssl_verify_client optional;'):]
    text = text[:text.index('$ssl_client_s_dn')]
    assert text.index('403') < text.index('400') < text.index('FAILED:') < text.index('add_header X-Verify')


# ---------------------------------------------------------------------------
# data, states, forms
# ---------------------------------------------------------------------------

class TestData:
    def test_round_trip(self, lab, data):
        assert lab.Data.from_json(data.to_json()).to_json() == data.to_json()

    def test_a_project_of_before_keeps_the_written_order(self, lab, data):
        stored = json.loads(data.to_json())
        del stored['data']['choice_seed']
        assert lab.Data.from_json(json.dumps(stored)).choice_seed == 0 != data.choice_seed


class TestStates:
    def test_final_is_the_five_parts_once_each(self, ns):
        parts = [op for part in range(1, 6) for op in _own_ops(ns, part)]
        assert sorted(_state_ops(ns, 'final'), key=str) == sorted(parts, key=str)

    @pytest.mark.parametrize('part', range(1, 6))
    def test_a_state_does_the_parts_it_needs(self, ns, part):
        needed = [op for p in sorted(NEEDED[part]) for op in _own_ops(ns, p)]
        assert sorted(_state_ops(ns, f'solve_part{part}'), key=str) == sorted(needed, key=str)

    @pytest.mark.parametrize('part', range(1, 6))
    def test_each_part_touches_its_machines(self, ns, part):
        assert {machine for _, machine, _ in _own_ops(ns, part)} == MACHINES[part]

    @pytest.mark.parametrize('state, directives', [
        ('solve_part1', []), ('solve_part2', ['ssl_client_certificate', 'ssl_verify_client']), ('solve_part3', []),
        ('solve_part4', ['ssl_client_certificate', 'ssl_verify_client', 'ssl_crl']),
        ('final', ['ssl_client_certificate', 'ssl_verify_client', 'ssl_crl'])])
    def test_the_last_nginx_file_has_the_directives_of_its_parts(self, ns, state, directives):
        *_, last = [op[1] for _, machine, op in _state_ops(ns, state)
                    if machine == 'serveur1' and op[0] == '/etc/nginx/conf.d/web.tp.conf']
        assert re.findall(r'\b(ssl_client_certificate|ssl_verify_client|ssl_crl)\b', last) == directives
        assert 'ssl_certificate_key /etc/nginx/ssl/web.tp.key;' in last

    def test_descriptions(self, lab):
        for name in [f'solve_part{part}' for part in range(1, 6)] + ['final']:
            description = getattr(lab.NetScheme, name)._sre_state_description
            assert set(description) == {'fr', 'en'} and description['fr'] != description['en']


class TestStripped:
    def test_no_solution_is_left(self):
        """The file given without its solutions: neither a state, nor its commands, nor an answer."""
        source = _LAB_PATH.read_bytes()
        stripped = strip_source(source, full=True).data.decode()
        for gone in ('instructor(tr(', 'cheat_answers', 'def final', 'def solve_part', 'with_needed_parts',
                     'runuser -u ca -- env STEPPATH={STEP_HOME} step ca init', '"after_revoke": "'):
            assert gone in source.decode() and gone not in stripped, gone


class TestForms:
    def _forms(self, lab, data, seed):
        data = lab.Data.from_json(data.to_json())
        data.choice_seed = seed
        return {(field['name'], lang): field['choices']
                for question in _grade(lab, data).get_questions_ordered() if getattr(question, 'fields', None)
                for lang in ('fr', 'en')
                for field in form_fields(keep_fragments(question.description.get(lang), instructor=False, hints=0))
                if field.get('choices')}

    def test_dropdowns_are_shuffled(self, lab, data, tmp_pub_dir):
        written = self._forms(lab, data, 0)
        assert len(written) == 2 * 17 and IN_ORDER < {name for name, _ in written}
        orders = [self._forms(lab, data, seed) for seed in range(1, 13)]
        for (name, lang), values in written.items():
            assert all(sorted(o[(name, lang)]) == sorted(values) for o in orders)
            assert all(o[(name, 'fr')] == o[(name, 'en')] for o in orders)          # one order for every language
            assert (len({tuple(o[(name, lang)]) for o in orders}) > 1) == (name not in IN_ORDER), name

    def test_the_answers_are_options(self, lab, data, tmp_pub_dir):
        values = self._forms(lab, data, 7)
        answers = {k: v for form in _grade(lab, data).get_cheat_answers('final').values()
                   for k, v in json.loads(form).items()}
        for (name, _), options in values.items():
            assert answers[name] in options


class TestTexts:
    @pytest.mark.parametrize('lang', ['fr', 'en'])
    def test_the_given_openssl_conf_is_the_one_of_the_solution(self, lab, data, tmp_pub_dir, lang):
        """The statement writes out what the state puts in the file; in English its comments are English."""
        texts = [keep_fragments(q.description.get(lang), instructor=False, hints=0)
                 for q in _grade(lab, data).get_questions_ordered()]
        [lines] = [[line.strip() for line in text.splitlines()] for text in texts if 'default_ca = ca.tp' in text]
        for line in lab.OPENSSL_CA_CONF.splitlines():
            if line.strip() and not line.startswith('#'):
                assert line.strip() in lines, line
        comment = {'fr': '# Chemins vers les fichiers de gestion', 'en': '# Paths of the management files'}
        assert [text in lines for text in comment.values()] == [lang == 'fr', lang == 'en']


# ---------------------------------------------------------------------------
# grading
# ---------------------------------------------------------------------------

class TestReplay:
    def test_untouched(self, lab, tmp_pub_dir):
        assert _totals(_replay(lab, 'untouched')) == (0, 76) and _captured('untouched')['total'] == [0, 0]

    def test_final(self, lab, tmp_pub_dir):
        grade = _replay(lab, 'final', answers='final')
        assert _lost(grade) == set() and _totals(grade) == (76, 76) and _captured('final')['total'] == [76, 0]

    def test_parts(self, lab, tmp_pub_dir):
        points = {}
        for e in _replay(lab, 'final').get_grade_list():
            points[e.grade_part] = points.get(e.grade_part, 0) + e.max_grade
        assert points == PARTS

    @pytest.mark.parametrize('part', range(1, 6))
    def test_the_answers_of_one_state(self, lab, tmp_pub_dir, part):
        """A state fills the forms of its part and of those it needs, the others are left empty."""
        grade = _replay(lab, 'final', answers=f'solve_part{part}')
        assert _lost(grade) == set().union(*(FORMS[f'partie{p}'] for p in set(range(1, 6)) - NEEDED[part]))

    def test_the_configuration_of_the_ca_is_not_read(self, lab, tmp_pub_dir):
        """An `openssl.conf` with sections or files of its own (`serial`, `newcerts`) is as good as another."""
        commands = [command for commands in _replay(lab, 'final').get_tests().values() for command, _ in commands]
        assert any('index.txt' in command for command in commands)
        assert not [c for c in commands if re.search(r'openssl\.conf|newcerts|/serial\b', c)]


class TestClientAuthentication:
    """Part 2: what nginx answers without a certificate (`web.tp` asked by the hidden host with the CA alone), with the
    valid certificate of the evaluation (probe) and with that of the student (client, revoked in part 4)."""

    @staticmethod
    def _nginx(verify, without, client=None):
        """An edit: `ssl_verify_client` is *verify* (None: none of the three directives), the request without a
        certificate gets *without* and that of the student *client* ('page' = what the probe gets)."""
        outputs = _captured('final')['outputs']['h1 3']
        [page] = [out for command, (out, _) in outputs.items() if '/probe.crt' in command]
        assert page.startswith('HTTP/1.1 200')

        def edit(machine, command, out):
            if machine == 'serveur1' and command.startswith('nginx -T'):
                if verify is None:
                    out, n = re.subn(r'^ *ssl_(client_certificate|verify_client|crl) .*\n', '', out, flags=re.M)
                    assert n == 3
                else:
                    assert 'ssl_verify_client on;' in out
                    out = out.replace('ssl_verify_client on;', f'ssl_verify_client {verify};')
            elif machine == 'h1' and command.endswith(' https://web.tp/ 2>&1') and '/probe.crt' not in command:
                answer = client if '/client.crt' in command else without
                out = page if answer == 'page' else answer or out
            return out
        return edit

    FORBIDDEN = ('HTTP/1.1 403 Forbidden\nServer: nginx/1.30.9\nContent-Type: text/html\nContent-Length: 153\n'
                 'Connection: keep-alive\n\n<html>\n<head><title>403 Forbidden</title></head>\n<body>\n'
                 '<center><h1>403 Forbidden</h1></center>\n<hr><center>nginx/1.30.9</center>\n</body>\n</html>\n'
                 '\n===SRE_CODE 403')

    def test_nginx_that_asks_for_no_certificate(self, lab, tmp_pub_dir):
        """The nginx of part 1 serves its page to the certificate of the evaluation too: it proves nothing."""
        grade = _replay(lab, 'final', 'final', self._nginx(None, 'page', 'page'))
        assert _lost(grade) == {'nginx_verify_client', 'mtls_sans_certificat_refuse', 'mtls_certificat_accepte',
                                'nginx_ssl_crl', 'crl_certificat_revoque_refuse'}
        assert _points(grade, 'mtls_certificat_accepte') == 0

    def test_optional_and_nothing_that_refuses(self, lab, tmp_pub_dir):
        assert _lost(_replay(lab, 'final', 'final', self._nginx('optional', 'page'))) == \
            {'nginx_verify_client', 'mtls_sans_certificat_refuse', 'mtls_certificat_accepte'}

    def test_optional_with_the_if_block(self, lab, tmp_pub_dir):
        """403 without a certificate, the page with one: the client authentication works."""
        assert _lost(_replay(lab, 'final', 'final', self._nginx('optional', self.FORBIDDEN))) == \
            {'nginx_verify_client', 'mtls_sans_certificat_refuse'}

    def test_a_server_that_does_not_answer(self, lab, tmp_pub_dir):
        """No answer is not a refusal."""
        silence = "curl: (7) Failed to connect to web.tp port 443: Couldn't connect to server\n\n===SRE_CODE 000"
        lost = _lost(_replay(lab, 'final', 'final', self._nginx('on', silence)))
        assert lost == {'mtls_sans_certificat_refuse', 'mtls_certificat_accepte'}
