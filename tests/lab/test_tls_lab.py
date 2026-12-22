"""Offline tests of lab/sre/_DRAFT_misc/tls.py, without Docker: the last form of the lab, on the certificates that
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
sys.path.insert(0, str(_REPO / 'lib'))

from SRE import params  # noqa: E402
from SRE.form_spec import form_fields  # noqa: E402
from SRE.instructor_text import keep_fragments  # noqa: E402

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'tls.py'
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


def _grade(lab, data, answers=None, instructor_mode=False):
    """One grade() pass, no test answered: the forms are all that counts."""
    name = params.get_running_lab_name(lab_name=_LAB_PATH.name, instance_start_date=datetime(2000, 1, 1),
                                       username='check')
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
