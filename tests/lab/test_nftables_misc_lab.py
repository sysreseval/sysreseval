"""Offline tests of the advanced-nftables lab (lab/sre/nftables-misc.py): the numbered course of the
Informations tab (sections, the hooks with ingress / egress, no iptables section, documentation addresses only,
the markdown the GUI converts), the references of the questions to the course, the translations and the
stripped lab file; the grading, from a model of the firewall of srv (one switch per question over the base:
nothing done 0, a bare policy 0, the words of a feature without the feature, each part alone and each part left
out, one mistake at a time, the reference 25), the solve states and the cheat answers of their forms, the
English identifiers, and the replay of the outputs of real evaluations (tests/mock_data/nftables-misc/,
recorded on x03 on 2026-12-06).  No Docker.
"""
import ast
import datetime
import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest

from SRE import form_spec, params
from SRE.informations import resolve_informations, resolve_text
from SRE.instructor_text import has_instructor, markdown_to_html

_REPO = Path(__file__).resolve().parents[2]          # tests/lab/<this file>
sys.path.insert(0, str(_REPO / 'lib'))
sys.path.insert(0, str(_REPO / 'src' / 'tools'))

import strip_instructor  # noqa: E402

_LAB_PATH = _REPO / 'lab' / 'sre' / 'nftables-misc.py'
MOCK = _REPO / 'tests' / 'mock_data' / 'nftables-misc'
_LEVEL_1 = ['intro', 'hooks', 'structure', 'conntrack', 'base', 'sets', 'reject-drop', 'limit', 'counters-log',
            'dynamic-sets', 'maps', 'more', 'testing', 'practices', 'cheatsheet']
#: points of each part, and those of its form
PART_POINTS = {1: 6, 2: 7, 3: 7, 4: 5}
FORM_POINTS = {1: 2, 2: 2, 3: 3, 4: 3}


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('nftables_misc_lab_under_test', _LAB_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope='module')
def data(lab):
    d = lab.Data.generate()
    d.compute_post_generate()
    return d


def _text(t, lang='fr'):
    return t.resolve(lang) if hasattr(t, 'resolve') else str(t)


def _running_name():
    return params.get_running_lab_name(lab_name=_LAB_PATH.name, instance_start_date=datetime.datetime(2000, 1, 1),
                                       username='check')


def _net_scheme(lab, data):
    return lab.NetScheme(data=data, running_lab_name=_running_name())


def _state_ops(ns, name):
    """{(step, machine): [ops]} registered by the state method *name*."""
    ns._ops, ns._host_ops = {}, {}
    getattr(ns, name)()
    ops = {}
    for step in sorted(ns._ops):
        for machine, op_list in ns._ops[step].items():
            ops.setdefault((step, machine), []).extend(op_list)
    return ops


def _cmds(ops, step, machine):
    return [str(op) for op in ops.get((step, machine), []) if isinstance(op, str)]


def _files(ops, step, machine):
    return {op.filename: (op.content.decode() if isinstance(op.content, bytes) else op.content)
            for op in ops.get((step, machine), []) if not isinstance(op, str) and hasattr(op, 'filename')}


# ---------------------------------------------------------------------------
# the course and the texts
# ---------------------------------------------------------------------------


def test_course_outline(lab, data):
    ns = _net_scheme(lab, data)
    info = _text(ns.informations)
    resolved, numbering = resolve_informations(ns.informations)
    course = _text(resolved)
    sections = numbering.sections('fr')
    assert [s.tag for s in sections if s.level == 1] == _LEVEL_1
    assert [s.number for s in sections if s.level == 1] == [str(i) for i in range(1, len(_LEVEL_1) + 1)]
    assert {s.level for s in sections} == {1, 2} and all(s.tag for s in sections)
    assert [s.tag for s in sections if s.number.startswith('2.')] == ['hooks-ip', 'families']
    for hook in ('prerouting', 'input', 'forward', 'output', 'postrouting', 'ingress', 'egress'):
        assert f'`{hook}`' in info, hook
    assert 'iptables' not in info
    assert '## <a id="base"></a>5. Le socle' in course and '- [6. Les ensembles (sets)](#sets)' in course
    assert '    - [6.2. Ensembles nommés](#named-sets)' in course
    assert '@@' not in course


def test_course_text(lab, data):
    ns = _net_scheme(lab, data)
    info = _text(ns.informations)
    # instance data belongs to the questions; the examples use the documentation ranges
    assert str(data.nets.net1) not in info and str(data.ips.srv.ip) not in info
    assert not re.search(r'\b(10\.\d+|192\.168|172\.(1[6-9]|2\d|3[01]))\.\d+\.\d+\b', info)
    assert '_h' not in info                                   # the hidden mirror stays hidden
    assert "{'" not in info and not re.search(r"\{[a-z_0-9]+\}", info)
    # the names the questions ask for (English identifiers since the review of 2026-12-06), and the facts the
    # reviews corrected
    for needle in ('@blacklist', '@admins', 'reject with tcp reset', 'limit rate 3/minute', 'nflog:0',
                   'flags dynamic,timeout', 'vmap', 'counter name "web"', 'nf_log_all_netns'):
        assert needle in info, needle
    assert 'liste_noire' not in info and 'reject with icmp type' not in info
    lines = info.splitlines()
    fences = [line for line in lines if line.lstrip().startswith('```')]
    assert len(fences) % 2 == 0 and all(line == '```' for line in fences)
    html = markdown_to_html(info)
    assert '```' not in html and html.count('<table>') >= 10 and html.count('<pre>') >= 20
    assert 'nc -vz -w 3 ADRESSE PORT</code>' in html


def test_questions_reference_the_course(lab, data, tmp_pub_dir):
    ns = _net_scheme(lab, data)
    _, numbering = resolve_informations(ns.informations)
    grade = lab.Grade(net_scheme=ns)
    grade.reset_before_grade()
    grade.grade()
    questions = list(grade.get_questions_ordered())
    assert len(questions) == 5
    first = _text(questions[0].description)
    assert first.count('@@ref:') == 3
    resolved = [_text(resolve_text(q.description, numbering)) for q in questions]
    assert all('@@ref' not in text and '@@sec' not in text for text in resolved)
    assert 'section 5 des Informations' in resolved[0] and 'section 13 des Informations' in resolved[0]
    assert 'section 5.1 des Informations' in resolved[0]          # the file method: the base firewall as a file
    # each guided question points to the base and to the sections of its subject
    for text, sections in zip(resolved[1:], (['5', '6.2', '6.6'], ['5', '6.6'], ['5', '7', '13.4'], ['5', '8', '9', '13.3'])):
        for number in sections:
            assert re.search(rf'sections?\s+(?:[0-9.]+\s+et\s+)?{re.escape(number)}\b', text), (number, text[:200])
    student_text = _text(ns.informations) + "".join(_text(q.description) for q in questions)
    assert not has_instructor(student_text) and "Pour l'enseignant" not in student_text
    for value in (data.nets.net1, data.ips.srv.ip, data.ips.admin.ip, data.ips.user.ip, data.ips.bad.ip):
        assert str(value) in first


def _instructor_literals():
    literals = []
    for node in ast.walk(ast.parse(_LAB_PATH.read_text())):
        if isinstance(node, ast.Call) and getattr(node.func, 'id', '') == 'instructor':
            for sub in ast.walk(node):
                if isinstance(sub, ast.Call) and getattr(sub.func, 'id', '') == 'tr' and sub.args \
                        and isinstance(sub.args[0], ast.Constant):
                    literals.append(sub.args[0].value)
    return literals


def test_translations(lab, data, tmp_pub_dir):
    """The texts are French with every one translated in _TRANSLATIONS['en'] (the markup kept: checked for
    every lab of the directory by test_draft_misc_translations.py)."""
    import check_sre_translations as cst
    from SRE import form_spec
    assert set(lab._TRANSLATIONS) == {'en'} and lab.default_language == 'fr'
    english = lab._TRANSLATIONS['en']
    assert set(english) == cst.get_tr_strings(ast.parse(_LAB_PATH.read_text())) and all(english.values())
    assert sum(v.lstrip().startswith(('**Solution.**', '**For the instructor.**')) for v in english.values()) == 5
    assert set(_instructor_literals()) <= set(english)
    assert lab.title.resolve('en') == "nftables: advanced features (sets, limit, reject) (misc)"
    ns = _net_scheme(lab, data)
    resolved, numbering = resolve_informations(ns.informations)
    assert [s.tag for s in numbering.sections('en')] == [s.tag for s in numbering.sections('fr')]
    course = _text(resolved, 'en')
    assert '## <a id="base"></a>5. The base of a host firewall' in course and '- [6. Sets](#sets)' in course
    assert '@@' not in course and "Pour l'enseignant" not in course
    # the forms of both languages have the same fields and the same choice values (the answers are stored once)
    grade = lab.Grade(net_scheme=ns)
    grade.reset_before_grade()
    grade.grade()
    with_fields = 0
    for q in grade.get_questions_ordered():
        fields = form_spec.form_fields(_text(q.description, 'fr'))
        assert fields == form_spec.form_fields(_text(q.description, 'en'))
        with_fields += bool(fields)
        assert _text(q.description, 'fr') != _text(q.description, 'en')
    assert with_fields == 4


def test_stripped_lab_file(lab, tmp_path):
    source = _LAB_PATH.read_bytes()
    result = strip_instructor.strip_source(source)
    stripped = result.data if hasattr(result, 'data') else result[0]
    assert b'instructor(' not in stripped
    compile(stripped, 'nftables_misc_stripped', 'exec')
    assert source.count(b'instructor(tr(') == 5
    path = tmp_path / 'nftables_misc_stripped.py'
    path.write_bytes(stripped)
    spec = importlib.util.spec_from_file_location('nftables_misc_lab_stripped', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    kept = module._TRANSLATIONS['en']
    literals = set(_instructor_literals())
    assert len(literals) == 5 and not set(kept) & literals
    assert len(kept) == len(lab._TRANSLATIONS['en']) - len(literals)       # the states stay without --full


# ---------------------------------------------------------------------------
# a model of the firewall of srv, answering the probes of the hidden copy
# ---------------------------------------------------------------------------


def _match(left, right, op="=="):
    return {"match": {"op": op, "left": left, "right": right}}


def _payload(proto, field):
    return {"payload": {"protocol": proto, "field": field}}


def _ct(*states):
    return _match({"ct": {"key": "state"}}, list(states) if len(states) > 1 else states[0], "in")


ACCEPT, DROP = {"accept": None}, {"drop": None}
COUNTER = {"counter": {"packets": 0, "bytes": 0}}

#: everything done as the reference solution does it, one switch per piece of work
DONE = {'base': True, 'blacklist': 'set', 'whitelist': 'set', 'ports': 'explicit', 'limits': True, 'words': False}
NOTHING = {'base': False, 'blacklist': None, 'whitelist': None, 'ports': None, 'limits': False, 'words': False}


def _parts_done(parts, base=True):
    """The switches of the questions *parts* done over the base, the others untouched."""
    return {'base': base, 'blacklist': 'set' if 1 in parts else None, 'whitelist': 'set' if 2 in parts else None,
            'ports': 'explicit' if 3 in parts else None, 'limits': 4 in parts, 'words': False}


class Model:
    """The ruleset of srv from the switches, as `nft -j list ruleset` lists it (nftables 1.1.3 shapes, taken from a
    live capture) and as the probes of the hidden copy see it.

    base: policy drop, stateful rule, invalid, lo; blacklist: 'set' (a named set holding bad, a drop rule on it, HTTP
    open), 'anonymous' (the same with bad's address in the rule), 'after_http' (the drop rule after the HTTP accept),
    None; whitelist: 'set' (a named set holding admin, SSH accepted for it), 'address' (admin's address in the rule),
    'open' (SSH for everybody), None; ports: 'explicit' (8080 reset, 9090 drop), 'policy' (8080 reset, 9090 left to
    the policy), 'icmp' (a plain reject on 8080), None; limits: an ICMP rule with limit and counter, and a log rule;
    words: a trace rule and a limit with a counter on port 1, no feature of the questions."""

    def __init__(self, lab, d, **switches):
        self.lab, self.d = lab, d
        self.s = {**NOTHING, **switches}
        self.bad, self.admin, self.user = (str(getattr(d.ips, m).ip) for m in ('bad', 'admin', 'user'))

    def nft_json(self):
        s, lab = self.s, self.lab
        objects = [{"metainfo": {"version": "1.1.3", "release_name": "Commodore Bullmoose #4", "json_schema_version": 1}}]
        rules, sets = [], []
        if s['base']:
            rules += [[_ct("established", "related"), ACCEPT], [_ct("invalid"), DROP],
                      [_match({"meta": {"key": "iif"}}, "lo"), ACCEPT]]
        # the counter and the log of question 4 sit on the rules of question 1 in the reference, as in `final`
        decorated = s['limits']
        http = [_match(_payload("tcp", "dport"), lab.HTTP_PORT)] + ([COUNTER] if decorated else []) + [ACCEPT]
        if s['blacklist']:
            if s['blacklist'] == 'anonymous':
                drop_bad = [_match(_payload("ip", "saddr"), self.bad), DROP]
            else:
                sets.append({"name": "blacklist", "type": "ipv4_addr", "elem": [self.bad]})
                drop_bad = ([_match(_payload("ip", "saddr"), "@blacklist")]
                            + ([{"log": {"prefix": "blacklist: ", "group": 0}}] if decorated else []) + [DROP])
            rules += [http, drop_bad] if s['blacklist'] == 'after_http' else [drop_bad, http]
        if s['limits']:
            rules.append([_match(_payload("ip", "protocol"), "icmp"), {"limit": {"rate": 1, "burst": 5, "per": "second"}},
                          COUNTER, ACCEPT])
            rules.append([{"log": {"prefix": "input drop: ", "group": 0}}])
        if s['whitelist']:
            ssh = [_match(_payload("tcp", "dport"), lab.SSH_PORT), ACCEPT]
            if s['whitelist'] == 'set':
                sets.append({"name": "admins", "type": "ipv4_addr", "elem": [self.admin]})
                ssh = [_match(_payload("ip", "saddr"), "@admins")] + ssh
            elif s['whitelist'] == 'address':
                ssh = [_match(_payload("ip", "saddr"), self.admin)] + ssh
            rules.append(ssh)
        if s['ports']:
            reject = {"reject": {"type": "tcp reset"}} if s['ports'] != 'icmp' else {"reject": None}
            rules.append([_match(_payload("tcp", "dport"), lab.REJECT_PORT), reject])
            if s['ports'] != 'policy':
                rules.append([_match(_payload("tcp", "dport"), lab.DROP_PORT), DROP])
        if s['words']:
            rules.append([{"mangle": {"key": {"meta": {"key": "nftrace"}}, "value": 1}}])
            rules.append([_match(_payload("tcp", "dport"), 1), {"limit": {"rate": 1, "burst": 5, "per": "second"}},
                          COUNTER, ACCEPT])
        if not (s['base'] or rules or sets):
            return ""
        objects.append({"table": {"family": "inet", "name": "filter", "handle": 1}})
        objects.append({"chain": {"family": "inet", "table": "filter", "name": "input", "handle": 1, "type": "filter",
                                  "hook": "input", "prio": 0, "policy": "drop" if s['base'] else "accept"}})
        for handle, obj in enumerate(sets, 2):
            objects.append({"set": {"family": "inet", "table": "filter", "handle": handle, **obj}})
        for handle, expr in enumerate(rules, 10):
            objects.append({"rule": {"family": "inet", "table": "filter", "chain": "input", "handle": handle, "expr": expr}})
        return json.dumps({"nftables": objects})

    def verdict(self, src, port):
        """'open', 'refused' or 'dropped' for a connection from the copy of *src* to port *port* of srv."""
        s, lab = self.s, self.lab
        if port == lab.HTTP_PORT:
            if src == 'bad' and s['blacklist'] in ('set', 'anonymous'):
                return 'dropped'
            if s['blacklist']:
                return 'open'
        if port == lab.SSH_PORT and s['whitelist'] and (src == 'admin' or s['whitelist'] == 'open'):
            return 'open'
        if port == lab.REJECT_PORT and s['ports']:
            return 'refused'
        if port == lab.DROP_PORT and s['ports']:
            return 'dropped'
        return 'dropped' if s['base'] else 'open'

    def __call__(self, machine, command):
        if command == 'nft -j list ruleset' and machine == 'srv':
            return self.nft_json(), 0
        m = re.search(r"/dev/tcp/([0-9.]+)/(\d+)", command)
        if m:
            verdict = self.verdict(machine[:-2] if machine.endswith("_h") else machine, int(m.group(2)))
            return {"open": "RC=0\n", "refused": "RC=1\n", "dropped": "RC=124\n"}[verdict], 0
        return "", 0


def _outputs(model):
    def outputs(lab, ns, machine, command, step):
        return model(machine, command)
    return outputs


def _simulate(lab, data, tmp_pub_dir, outputs, cheat=True, answers=None):
    """Multi-pass grade() like run_tests(): returns the grade.  The answers: *answers* when given, else the cheat
    answers of `final` (none with cheat=False)."""
    ns = _net_scheme(lab, data)
    grade = lab.Grade(net_scheme=ns)
    keys, step = None, 1
    while True:
        grade.reset_before_grade()
        grade.grade()
        current = {(m, s): set(cmds) for (m, s), cmds in grade.get_tests().items()}
        if keys is None:
            if answers is not None:
                grade._answers = dict(answers)
            elif cheat:
                grade._answers = dict(grade.get_cheat_answers('final') or {})
        else:
            for key, cmds in current.items():
                assert cmds >= keys.get(key, set()), "a registered test disappeared between two passes"
                assert key[1] >= step or cmds == keys.get(key, set()), "a test was registered for a step already run"
        keys = current
        if step > grade.max_step:
            break
        for (m, s), cmds in grade.get_tests().items():
            if s == step:
                for key in list(cmds):
                    cmds[key] = outputs(lab, ns, m, key[0], s)
        step += 1
    return grade


def _grades(grade):
    return {str(e.title): (e.grade, e.max_grade) for e in grade.get_grade_list()}


def _total(grade):
    return sum(e.grade for e in grade.get_grade_list())


def _part(grade, n):
    return sum(e.grade for e in grade.get_grade_list() if str(e.grade_part) == f'part{n}')


def _parts(grade):
    return {n: _part(grade, n) for n in PART_POINTS}


def _lost(grade):
    return {str(e.title): e.max_grade - e.grade for e in grade.get_grade_list() if e.grade != e.max_grade}


def _cheat(lab, data, tmp_pub_dir, states):
    grade = _simulate(lab, data, tmp_pub_dir, _outputs(Model(lab, data, **DONE)), cheat=False)
    answers = {}
    for state in states:
        answers.update(grade.get_cheat_answers(state) or {})
    return answers


# ---------------------------------------------------------------------------
# grading
# ---------------------------------------------------------------------------


def test_nothing_done_and_everything_done(lab, data, tmp_pub_dir):
    grade = _simulate(lab, data, tmp_pub_dir, _outputs(Model(lab, data, **NOTHING)), cheat=False)
    assert _total(grade) == 0, {k: v for k, v in _grades(grade).items() if v[0]}
    elements = grade.get_grade_list()
    assert sum(e.max_grade for e in elements) == 25 and not any(e.bonus for e in elements)
    assert [str(p.title) for p in grade.get_grade_parts()] == ['part1', 'part2', 'part3', 'part4']
    assert {n: sum(e.max_grade for e in elements if str(e.grade_part) == f'part{n}') for n in PART_POINTS} == PART_POINTS
    grade = _simulate(lab, data, tmp_pub_dir, _outputs(Model(lab, data, **DONE)))
    assert _lost(grade) == {} and _total(grade) == 25
    grade = _simulate(lab, data, tmp_pub_dir, _outputs(Model(lab, data, **DONE)), cheat=False)
    assert _parts(grade) == {n: PART_POINTS[n] - FORM_POINTS[n] for n in PART_POINTS}


def test_a_bare_policy_and_the_words_alone(lab, data, tmp_pub_dir):
    """A drop policy alone is worth nothing; the words of the questions without their features (a trace rule, a
    limit with a counter on an unused port, HTTP open) no longer give the named set nor the dropped port: live on
    x03 before the review they gave 6 / 14, among them ensembles_nommes and port_drop."""
    grade = _simulate(lab, data, tmp_pub_dir, _outputs(Model(lab, data, base=True)), cheat=False)
    assert _total(grade) == 0
    model = Model(lab, data, base=True, words=True)
    model.s['blacklist'] = None
    grade = _simulate(lab, data, tmp_pub_dir, _outputs(model), cheat=False)
    scoring = {k: v[0] for k, v in _grades(grade).items() if v[0]}
    assert scoring == {'rate_limit': 1, 'counter_or_log': 1}, scoring        # a real limit and a real counter


@pytest.mark.parametrize('n', [1, 2, 3, 4])
def test_parts_are_independent(lab, data, tmp_pub_dir, n):
    """A question done alone over the base gives all its points and nothing to the others; left out alone, it costs
    its points and no others.  The forms: those of the solve states of the questions done."""
    others = [m for m in PART_POINTS if m != n]
    grade = _simulate(lab, data, tmp_pub_dir, _outputs(Model(lab, data, **_parts_done([n]))),
                      answers=_cheat(lab, data, tmp_pub_dir, [f'solve_part{n}']))
    assert _parts(grade) == {m: (PART_POINTS[m] if m == n else 0) for m in PART_POINTS}, _grades(grade)
    grade = _simulate(lab, data, tmp_pub_dir, _outputs(Model(lab, data, **_parts_done(others))),
                      answers=_cheat(lab, data, tmp_pub_dir, [f'solve_part{m}' for m in others]))
    assert _parts(grade) == {m: (0 if m == n else PART_POINTS[m]) for m in PART_POINTS}, _grades(grade)


@pytest.mark.parametrize('change, lost', [
    ({'blacklist': 'anonymous'}, {'blacklist_set': 1}),                  # not a named set
    ({'blacklist': 'after_http'}, {'blacklist_bad_blocked': 2}),         # the HTTP of bad is accepted first
    ({'whitelist': 'address'}, {'whitelist_set': 1}),
    ({'whitelist': 'open'}, {'whitelist_user_ssh_blocked': 2, 'whitelist_set': 1}),
    ({'ports': 'policy'}, {}),                                           # the policy drops 9090 as well
    ({'ports': 'icmp'}, {}),                                             # a plain reject refuses at once too
    ({'limits': False}, {'rate_limit': 1, 'counter_or_log': 1}),         # neither a limit, nor a counter, nor a log
    ({'base': False}, {'blacklist_user_ok': 1, 'whitelist_admin_ssh': 2, 'whitelist_user_ssh_blocked': 2}),
])
def test_one_thing_wrong(lab, data, tmp_pub_dir, change, lost):
    grade = _simulate(lab, data, tmp_pub_dir, _outputs(Model(lab, data, **{**DONE, **change})))
    assert _lost(grade) == lost


def test_form_answers(lab, data, tmp_pub_dir):
    grade = _simulate(lab, data, tmp_pub_dir, _outputs(Model(lab, data, **DONE)))
    forms = [q for q in grade.get_questions_ordered() if getattr(q, 'fields', None)]
    assert [[f['name'] for f in q.fields] for q in forms] == [['bad_code', 'after_add'], ['user_nc', 'others'],
                                                             ['reject_code', 'drop_code', 'drop_capture'],
                                                             ['ping_flow', 'burst', 'log_reader']]
    cheat = grade.get_cheat_answers('final')
    for q in forms:
        answers = json.loads(cheat[q.question_hash]) if isinstance(cheat[q.question_hash], str) else cheat[q.question_hash]
        assert set(answers) == {f['name'] for f in q.fields}
        for f in q.fields:
            if 'choices' in f:
                assert answers[f['name']] in f['choices'] and f['choices'][0] != answers[f['name']], f['name']
            else:
                assert re.fullmatch(f['regex'], answers[f['name']]), f['name']
    # typed answers count in the self-evaluation, choices only in the final one
    choices = {'q_blacklist', 'q_whitelist', 'q_reject', 'q_log'}
    for e in grade.get_grade_list():
        assert e.scope == (params.EXO_EVAL_SCOPE if str(e.title) in choices else params.BOTH_EVAL_SCOPE), e.title
    # wrong answers lose their points, a typed number is read through its digits
    q1, q3 = forms[0], forms[2]
    grade._answers[q1.question_hash] = json.dumps({"bad_code": "code 28", "after_add": "after_reload"})
    grade._answers[q3.question_hash] = json.dumps({"reject_code": "28", "drop_code": "7", "drop_capture": "rst"})
    grade.reset_before_grade()
    grade.grade()
    grades = _grades(grade)
    assert grades['q_blacklist_typed'] == (1, 1) and grades['q_blacklist'] == (0, 1)
    assert grades['q_reject_typed'] == (0, 2) and grades['q_reject'] == (0, 1)


DROPDOWN_PLACEHOLDER = {'fr': "Veuillez choisir la bonne réponse", 'en': "Please choose the correct answer"}


def test_every_dropdown_starts_with_a_placeholder(lab, data, tmp_pub_dir):
    # a form saves every field as soon as one changes: an untouched dropdown is stored with its first
    # option, a placeholder of value '' that no answer matches, in both languages
    grade = _simulate(lab, data, tmp_pub_dir, _outputs(Model(lab, data, **DONE)))
    cheat = grade.get_cheat_answers('final')
    names = {lang: [] for lang in DROPDOWN_PLACEHOLDER}
    for q in grade.get_questions_ordered():
        if not getattr(q, 'fields', None):
            continue
        answers = cheat[q.question_hash]
        answers = json.loads(answers) if isinstance(answers, str) else answers
        for lang, placeholder in DROPDOWN_PLACEHOLDER.items():
            chunks = form_spec.parse_form_description(q.description.resolve(lang))
            for f in form_spec.field_chunks(chunks):
                if f.kind != 'select':
                    continue
                names[lang].append(f.name)
                assert f.options[0] == (placeholder, ''), (lang, f.name, f.options[0])
                assert all(value and label != placeholder for label, value in f.options[1:]), (lang, f.name)
                assert answers[f.name] in f.values[1:], (lang, f.name, answers[f.name])
    expected = ['after_add', 'user_nc', 'others', 'drop_capture', 'log_reader']
    assert names == {lang: expected for lang in DROPDOWN_PLACEHOLDER}

def test_each_solve_state_fills_the_form_of_its_part(lab, data, tmp_pub_dir):
    grade = _simulate(lab, data, tmp_pub_dir, _outputs(Model(lab, data, **DONE)))
    cheat = grade.get_cheat_answers('final')
    forms = [q for q in grade.get_questions_ordered() if getattr(q, 'fields', None)]
    for n, q in enumerate(forms, 1):
        assert grade.get_cheat_answers(f'solve_part{n}') == {q.question_hash: cheat[q.question_hash]}


def test_solve_state_ops(lab, data):
    """solve_partN loads the base and the rules of its question only; final the reference file; each state says
    what it applies, in both languages."""
    ns = _net_scheme(lab, data)
    for n in PART_POINTS:
        ops = _state_ops(ns, f'solve_part{n}')
        assert sorted(ops) == [(1, 'srv')]
        conf = _files(ops, 1, 'srv')[lab.CONF_FILE]
        assert conf.startswith("#!/usr/sbin/nft -f\nflush ruleset\n") and all(r in conf for r in ns.rules_base())
        assert _cmds(ops, 1, 'srv') == [f"nft -f {lab.CONF_FILE}"]
        assert ('set blacklist' in conf) == (n == 1) and ('set admins' in conf) == (n == 2)
        assert ('8080' in conf) == (n == 3) and ('limit rate' in conf) == (n == 4)
    final = _state_ops(ns, 'final')
    assert _files(final, 1, 'srv')[lab.CONF_FILE] == ns.reference_conf()
    for state, method in vars(lab.NetScheme).items():
        # the lifecycle states (initial, save, restore) are never listed in the States menu
        if getattr(method, '_is_sre_state', False) and state not in ('initial', 'save', 'restore'):
            description = method._sre_state_description
            assert _text(description, 'fr') and _text(description, 'fr') != _text(description, 'en'), state


def test_english_identifiers(lab, data, tmp_pub_dir):
    french = re.compile(r'(bloque|ensemble|nomme|limitation|debit|compteur|liste|noire|blanche|serveur|regle)', re.I)
    grade = _simulate(lab, data, tmp_pub_dir, _outputs(Model(lab, data, **DONE)))
    names = [str(e.title) for e in grade.get_grade_list()] + [str(p.title) for p in grade.get_grade_parts()]
    names += [f['name'] for q in grade.get_questions_ordered() for f in getattr(q, 'fields', [])]
    names += list(lab.NetScheme._machine_specs) + list(vars(data.ips))
    assert not [n for n in names if french.search(n)]
    assert 'liste_noire' not in _LAB_PATH.read_text()
    own_states = [n for n, v in vars(lab.NetScheme).items() if getattr(v, '_is_sre_state', False)]
    assert sorted(own_states) == ['final', 'initial', 'restore', 'save'] + [f'solve_part{n}' for n in PART_POINTS]


class TestReplay:
    """The outputs the grader read on x03 (2026-12-06, Kathara on Docker, base13 1.38, nftables 1.1.3), extracted
    from the evaluation archives by live_review.py: tests/mock_data/nftables-misc/<run>.json = {"data": the
    project's data_json, "outputs": {"<machine> <step>": {"<command>": [stdout, exit code]}}, "answers": by
    question hash, "total": [points, bonus]}."""

    @staticmethod
    def _replay(lab, run):
        captured = json.loads((MOCK / f'{run}.json').read_text())
        stored = json.loads(captured['data'])
        stored['__type__'] = f"{lab.Data.__module__}.{lab.Data.__qualname__}"   # the lab ran as `srelab`
        data = lab.Data.from_json(json.dumps(stored))

        def outputs(lab_, ns, machine, command, step):
            out, code = captured['outputs'][f"{machine} {step}"][command]
            return out, code

        answers = {k: v for k, v in captured['answers'].items() if k != 'auto_eval_count'}
        return data, outputs, answers, captured

    def test_untouched(self, lab, tmp_pub_dir):
        data, outputs, answers, captured = self._replay(lab, 'untouched')
        grade = _simulate(lab, data, tmp_pub_dir, outputs, answers=answers)
        assert _total(grade) == 0 and captured['total'] == [0, 0]

    def test_final(self, lab, tmp_pub_dir):
        data, outputs, answers, captured = self._replay(lab, 'final')
        grade = _simulate(lab, data, tmp_pub_dir, outputs, answers=answers)
        assert _lost(grade) == {} and _total(grade) == 25 and captured['total'] == [25, 0]

    def test_final_without_the_forms(self, lab, tmp_pub_dir):
        data, outputs, _, _ = self._replay(lab, 'final')
        grade = _simulate(lab, data, tmp_pub_dir, outputs, cheat=False)
        assert _parts(grade) == {n: PART_POINTS[n] - FORM_POINTS[n] for n in PART_POINTS}

    @pytest.mark.parametrize('n', [1, 2, 3, 4])
    def test_solve_states(self, lab, tmp_pub_dir, n):
        """Each solve state applied alone on a fresh project of x03: its own part full, the others at 0."""
        data, outputs, answers, captured = self._replay(lab, f'solve_part{n}')
        grade = _simulate(lab, data, tmp_pub_dir, outputs, answers=answers)
        assert _parts(grade) == {m: (PART_POINTS[m] if m == n else 0) for m in PART_POINTS}, _grades(grade)
        assert captured['total'] == [PART_POINTS[n], 0]


# ---------------------------------------------------------------------------
# save / restore
# ---------------------------------------------------------------------------

from state_helpers import restore_firewall_cmd, save_firewall_cmd  # noqa: E402

# the firewall (nftables and iptables), its record removed
_RESTORE_CMDS = [restore_firewall_cmd()]


def _shape(ops):
    return {key: (_cmds(ops, *key), _files(ops, *key)) for key in ops}


class TestSaveRestore:
    """A save keeps files only.  The work of the students is the ruleset in the kernel of srv (the
    grade reads it, never /etc/nftables.conf): without a record a restored project starts empty."""

    def test_allowed(self, lab):
        assert lab.allow_save_restore is True
        # no save_key: the Data holds addresses only and the lab does nothing on the host
        assert getattr(lab, 'save_key', None) is None
        assert getattr(lab, 'allow_local_save_restore', True) is True

    def test_save_records_the_ruleset_of_srv(self, lab, data):
        ops = _state_ops(lab.NetScheme(data=data, running_lab_name=_running_name()), 'save')
        assert set(ops) == {(1, 'srv')}                         # neither the clients nor the clones
        assert _cmds(ops, 1, 'srv') == [save_firewall_cmd()]
        # srv starts with an empty ruleset: it holds no nat table of Docker's DNS when saved
        initial = _state_ops(lab.NetScheme(data=data, running_lab_name=_running_name()), 'initial')
        assert 'nft flush ruleset' in _cmds(initial, 1, 'srv')

    def test_restore_is_the_start_then_the_record(self, lab, data):
        # two instances: the remount of /proc/sys is registered once per machine and instance
        initial = _state_ops(lab.NetScheme(data=data, running_lab_name=_running_name()), 'initial')
        restore = _state_ops(lab.NetScheme(data=data, running_lab_name=_running_name()), 'restore')
        assert _shape({k: v for k, v in restore.items() if k[0] == 1}) == _shape(initial)
        assert {k for k in restore if k[0] != 1} == {(2, 'srv')}
        assert _cmds(restore, 2, 'srv') == _RESTORE_CMDS and not _files(restore, 2, 'srv')
        assert not [k for k in restore if lab.CONF_FILE in _files(restore, *k)]
