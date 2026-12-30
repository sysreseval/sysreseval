"""Offline tests of the save / restore of the DHCP lab (lab/sre/dhcp.py): save() records the DHCP
daemons of the students' machines, restore() (multi_pass) puts the initial configuration back,
relaunches the recorded daemons (servers and relay at step 2, clients at step 3) and removes the
records at its last step.

No Docker: restore() is driven through iter_state_steps() like `sre restore` does, with synthetic
records in the format of state_helpers.record_daemons_cmd().

The hints of the questions (hint(), at the end of the file): three levels per part in the three
languages, a student shown the levels taken only, never a value the forms ask for, no form field
in a hint, the references to the course resolved.
"""
import datetime
import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest

from SRE import params
from SRE.form_spec import form_fields
from SRE.informations import resolve_informations, resolve_text
from SRE.instructor_text import HINT_CLASS, hint_levels, keep_fragments, markdown_to_html, strip_instructor
from SRE.lib_sre import _CmdOp
from SRE.utils import generate_default_data, lab_module_as_srelab, offline_net_scheme

_REPO = Path(__file__).resolve().parents[2]          # tests/lab/<this file>
sys.path.insert(0, str(_REPO / 'lib'))

import state_helpers  # noqa: E402

_LAB_PATH = _REPO / 'lab' / 'sre' / 'dhcp.py'
_READ = f"cat {state_helpers.SAVED_DAEMONS_FILE} 2>/dev/null; true"
_FORGET = f"rm -f {state_helpers.SAVED_DAEMONS_FILE}"

# Records as the save state writes them (TAB-separated, trailing TAB of /proc/PID/cmdline).
_SRV1_SERVICE = ("proc\tisc-dhcp-server.service\t/usr/sbin/dhcpd\t-4\t-q\t-cf\t/etc/dhcp/dhcpd.conf\t"
                 "-pf\t/run/dhcp-server/dhcpd.pid\teth0\t\n")
_SRV2_BY_HAND = "proc\t-\tdhcpd\t-4\t-cf\t/etc/dhcp/dhcpd.conf\teth0\t\n"
_M0_DHCLIENT = "proc\t-\tdhclient\t-v\teth0\t\n"
_M1_IFUP = ("ifup\teth0\nproc\t-\t/sbin/dhclient\t-4\t-v\t-i\t-pf\t/run/dhclient.eth0.pid\t-lf\t"
            "/var/lib/dhcp/dhclient.eth0.leases\t-I\t-df\t/var/lib/dhcp/dhclient6.eth0.leases\teth0\t\n")
RECORDS = {'srv1': _SRV1_SERVICE, 'srv2': _SRV2_BY_HAND, 'r1': '', 'm0': _M0_DHCLIENT, 'm1': _M1_IFUP,
           'm2': _M1_IFUP, 'm3': '', 'm4': _M1_IFUP}


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('dhcp_lab_under_test', _LAB_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope='module')
def data(lab):
    d = lab.Data.generate()
    d.compute_post_generate()
    return d


def _new_ns(lab, data):
    """A fresh NetScheme, as each sre command builds one (remount_proc_sys() registers its command
    once per instance)."""
    name = params.get_running_lab_name(lab_name=_LAB_PATH.name, instance_start_date=datetime.datetime(2000, 1, 1),
                                       username='check')
    return lab.NetScheme(data, running_lab_name=name)


@pytest.fixture
def ns(lab, data):
    return _new_ns(lab, data)


def _key(op):
    """Comparable form of an op (_FileOp has no __eq__)."""
    if isinstance(op, str):
        return ('cmd', str(op))
    return (type(op).__name__, op.filename, op.content, op.permissions, op.owner)


def _state_ops(ns, name):
    """{(step, machine): [op keys]} registered by one call of the state method *name*."""
    ns._ops, ns._host_ops = {}, {}
    ns.reset_state_results()
    getattr(ns, name)()
    return {(step, m): [_key(op) for op in ops] for step in ns._ops for m, ops in ns._ops[step].items()}


def _run_restore(ns, records):
    """Apply restore() as `sre restore` does: {step: {machine: [op keys]}}, the reads of the
    records answered from *records* and every other command with an empty output."""
    applied = {}
    for step, step_ops, _ in ns.iter_state_steps('restore'):
        applied[step] = {m: [_key(op) for op in ops] for m, ops in step_ops.items()}
        for m, ops in step_ops.items():
            for op in ops:
                if isinstance(op, _CmdOp):
                    out = records.get(m, '') if (step == 1 and str(op) == _READ) else ''
                    ns.record_cmd_result(m, step, str(op), op.timeout, out, 0)
    return applied


def _cmds(ops):
    return [c for kind, c, *_ in ops if kind == 'cmd']


def test_save_restore_allowed(lab):
    assert lab.allow_save_restore is True
    assert getattr(lab, 'save_key', None) is None
    assert lab.STUDENT_MACHINES == ['srv1', 'srv2', 'r1', 'm0', 'm1', 'm2', 'm3', 'm4']


def test_lifecycle_states(lab):
    assert lab.NetScheme.is_state_multi_pass('restore') is True
    assert lab.NetScheme.is_state_multi_pass('save') is False
    allowed = {name for name in ('initial', 'save', 'restore', 'final')
               if getattr(getattr(lab.NetScheme, name), '_sre_state_user_allowed', False)}
    assert allowed == set()


def test_save_records_the_student_machines_only(lab, ns):
    ops = _state_ops(ns, 'save')
    record = state_helpers.record_daemons_cmd(lab.SAVED_DAEMONS)
    assert ops == {(1, m): [('cmd', record)] for m in lab.STUDENT_MACHINES}
    assert "pgrep -x 'dhcpd|dhcrelay|dhclient'" in record


def test_initial_unchanged_by_the_refactoring(lab, ns):
    ops = _state_ops(ns, 'initial')
    assert {step for step, _ in ops} == {1}
    assert set(m for _, m in ops) == set(ns.get_machine_names())
    srv0 = _cmds(ops[(1, 'srv0')])
    assert any('unbound -c /etc/unbound/unbound.conf' in c for c in srv0)
    assert any('dhcpd -4 -q -cf /etc/dhcp/dhcpd.conf eth0' in c for c in srv0)
    assert 'mkdir -p /run/network' in _cmds(ops[(1, 'm0')])


def test_restore_step1_is_initial_plus_the_reads(lab, data, ns):
    initial = _state_ops(_new_ns(lab, data), 'initial')
    applied = _run_restore(ns, RECORDS)
    assert set(applied[1]) == {m for _, m in initial}
    for m in ns.get_machine_names():
        expected = initial[(1, m)] + ([('cmd', _READ)] if m in lab.STUDENT_MACHINES else [])
        assert applied[1][m] == expected, m


def test_restore_step2_servers_and_relay(lab, ns):
    applied = _run_restore(ns, RECORDS)
    assert set(applied[2]) == {'srv1', 'srv2', 'r1'}
    wait = state_helpers.WAIT_FOR_SYSTEMD_CMD
    assert _cmds(applied[2]['srv1']) == [wait, 'systemctl stop isc-dhcp-server; pkill -x dhcpd; systemctl reset-failed isc-dhcp-server 2>/dev/null; true',
                                         'systemctl start isc-dhcp-server.service']
    assert _cmds(applied[2]['srv2']) == [wait, 'systemctl stop isc-dhcp-server; pkill -x dhcpd; systemctl reset-failed isc-dhcp-server 2>/dev/null; true',
                                         'setsid -f dhcpd -4 -cf /etc/dhcp/dhcpd.conf eth0 '
                                         '</dev/null >/dev/null 2>&1']
    # not running at the time of the save: only what the boot started is stopped
    assert _cmds(applied[2]['r1']) == [wait, 'systemctl stop isc-dhcp-relay; pkill -x dhcrelay; systemctl reset-failed isc-dhcp-relay 2>/dev/null; true']


def test_restore_step3_clients(ns):
    applied = _run_restore(ns, RECORDS)
    ifup = 'mkdir -p /run/network; setsid -f ifup eth0 </dev/null >/dev/null 2>&1'
    assert _cmds(applied[3]['m0']) == ['setsid -f dhclient -v eth0 </dev/null >/dev/null 2>&1']
    for m in ('m1', 'm2', 'm4'):
        assert _cmds(applied[3][m]) == [ifup], m     # ifup relaunches its own dhclient
    assert 'm3' not in applied[3]
    assert not {'srv1', 'srv2', 'r1'} & set(applied[3])


def test_restore_last_step_removes_the_records(lab, ns):
    applied = _run_restore(ns, RECORDS)
    assert max(applied) == 4
    assert applied[4] == {m: [('cmd', _FORGET)] for m in lab.STUDENT_MACHINES}


def test_restore_without_records(lab, ns):
    """A machine without record (nothing running at the time of the save): nothing relaunched,
    the boot services stopped, the records removed at the last step all the same."""
    applied = _run_restore(ns, {})
    assert sorted(applied) == [1, 2, 3, 4]
    assert applied[3] == {}
    for m in ('srv1', 'srv2', 'r1'):
        assert len(_cmds(applied[2][m])) == 2, m
    assert applied[4] == {m: [('cmd', _FORGET)] for m in lab.STUDENT_MACHINES}


# ---------------------------------------------------------------------------------------------
# The hints of the questions (hint(), free): three levels per part, in every language, and
# never the value a form asks for.
# ---------------------------------------------------------------------------------------------

HINT_LABELS = {'fr': 'Indice', 'en': 'Hint', 'de': 'Hinweis'}
PART_QUESTIONS = 7          # the parts 1 to 7, after the presentation of the lab (no hint)


def _graded(lab):
    """The lab graded once offline on data drawn now, as sre check builds it: (grade, net_scheme)."""
    with lab_module_as_srelab(lab):
        net_scheme = offline_net_scheme(lab, generate_default_data(lab), 'dhcp')
        grade = lab.Grade(net_scheme=net_scheme)
        grade._default_language = lab.default_language
        grade.reset_before_grade()
        grade.grade()
    return grade, net_scheme


@pytest.fixture(scope='module')
def graded(lab):
    return _graded(lab)


@pytest.fixture(scope='module')
def questions(graded):
    grade, _ = graded
    return grade.get_questions_ordered()


def _parts(questions):
    assert len(questions) == PART_QUESTIONS + 1
    return questions[1:]


def _labels(text: str, lang: str, level: int) -> int:
    return text.count(f"**{HINT_LABELS[lang]} {level}.**")


def test_each_part_has_three_levels_in_every_language(questions):
    assert hint_levels(questions[0].description) == []
    for q in _parts(questions):
        for lang in HINT_LABELS:
            text = q.description[lang]
            assert hint_levels(text) == [1, 2, 3], (q.title['fr'], lang)
            # the same texts in every language, each with the label of its level
            for level in (1, 2, 3):
                assert _labels(text, lang, level) == _labels(q.description['fr'], 'fr', level), (q.title['fr'], lang)
            assert _labels(text, lang, 2) == _labels(text, lang, 3) == 1


def test_a_student_is_shown_the_levels_taken_only(questions):
    """What save_lab_info() writes in the info.json of a student's project: the levels taken,
    never an instructor text."""
    for q in _parts(questions):
        for lang in HINT_LABELS:
            text = q.description[lang]
            assert keep_fragments(text, instructor=False, hints=0) == strip_instructor(text)
            for taken in (0, 1, 2, 3):
                shown = keep_fragments(text, instructor=False, hints=taken)
                for level in (1, 2, 3):
                    expected = _labels(text, lang, level) if level <= taken else 0
                    assert _labels(shown, lang, level) == expected, (q.title['fr'], lang, taken, level)
                assert hint_levels(shown) == list(range(1, taken + 1))
                assert keep_fragments(shown, instructor=False, hints=None) == shown   # no instructor text


def _values(answers: dict) -> set:
    """The values a form asks for that a hint could give away: addresses, MAC addresses, the
    option 121, numbers from 100 (the short ones and the choices are words of the question)."""
    out = set()
    if isinstance(answers, str):           # the cheat answers of a form: a JSON object
        answers = json.loads(answers)
    for value in answers.values():
        value = str(value)
        if re.fullmatch(r'[0-9.]+|[0-9a-f:]+|[0-9, ]+', value) and len(value) >= 3:
            out.add(value)
    return out


def _occurs(value: str, text: str) -> bool:
    return re.search(rf'(?<![0-9a-f.:,]){re.escape(value)}(?![0-9a-f.:,])', text) is not None


def test_no_hint_gives_a_value_of_the_forms(lab, graded, questions):
    grade, net_scheme = graded
    cheat = grade.get_cheat_answers('final')
    d = net_scheme.data
    secrets = {lab._mac(d.macs.m2), lab._mac(d.macs.m4),
               lab.render_classless_routes(net_scheme._solution_routes())}
    checked = 0
    for q in _parts(questions):
        answers = cheat[q.question_hash]
        for lang in HINT_LABELS:
            base = strip_instructor(q.description[lang])
            with_hints = keep_fragments(q.description[lang], instructor=False, hints=None)
            for value in _values(answers) | secrets:
                # a value the question itself shows may be repeated by a hint
                if not _occurs(value, base):
                    assert not _occurs(value, with_hints), (q.title['fr'], lang, value)
                    checked += 1
    assert checked > 50


def test_a_hint_holds_no_field_of_the_form(questions):
    for q in _parts(questions):
        for lang in HINT_LABELS:
            text = q.description[lang]
            assert (form_fields(keep_fragments(text, instructor=False, hints=None))
                    == form_fields(strip_instructor(text))), (q.title['fr'], lang)


def test_the_hints_are_drawn_with_their_references_resolved(graded, questions):
    _, net_scheme = graded
    _, numbering = resolve_informations(net_scheme.informations)
    marks = (params.instructor_begin_mark, params.instructor_args_end_mark, params.instructor_end_mark)
    for q in _parts(questions):
        description = resolve_text(q.description, numbering)     # an unknown tag raises
        for lang in HINT_LABELS:
            html = markdown_to_html(description[lang], hints=None)
            assert '@@ref' not in html and not any(m in html for m in marks), (q.title['fr'], lang)
            assert html.count(f'class="{HINT_CLASS}"') >= sum(_labels(description[lang], lang, n) for n in (1, 2, 3))
            assert HINT_CLASS not in markdown_to_html(description[lang])     # no level taken


def test_every_question_keeps_its_hash_whatever_is_drawn(lab, questions):
    """The hints a student takes follow them to their other projects of the lab by the hash of
    the question.  The texts of the parts 2 to 7 hold values drawn for the project (networks,
    addresses): a hash computed from them would name another question in each project."""
    hashes = [q.question_hash for q in questions]
    assert len(set(hashes)) == len(hashes)
    assert all(re.fullmatch(r'[0-9a-f]{16}|[0-9a-f]{64}', h) for h in hashes)
    another_text = set()
    for _ in range(3):
        grade, _ = _graded(lab)
        others = grade.get_questions_ordered()
        assert [q.question_hash for q in others] == hashes
        assert all(q.legacy_hash is None for q in others)       # each a hash= of the lab, none from a text
        another_text |= {n for n, (q, other) in enumerate(zip(questions, others))
                         if q.description['fr'] != other.description['fr']}
    assert another_text >= set(range(2, PART_QUESTIONS + 1))    # the draws did differ, in each of those parts


def test_the_english_of_part_2_has_its_last_paragraph(questions):
    text = strip_instructor(questions[2].description['en'])
    assert 'Check the syntax (`dhcpd -t`)' in text and '`/var/lib/dhcp/dhcpd.leases`' in text


def test_the_table_of_the_networks_is_in_the_language_of_the_reader(questions, data):
    """The first question (Organisation du TP): the headings translated, the same rows for all."""
    headings = {'fr': '| réseau | préfixe | machines |', 'en': '| network | prefix | machines |',
                'de': '| Netz | Präfix | Maschinen |'}
    rows = {}
    for lang, heading in headings.items():
        table = [line for line in questions[0].description[lang].splitlines() if line.startswith('|')]
        assert table[0] == heading and set(table[1]) == {'|', '-'}, lang
        rows[lang] = table[2:]
        assert [row.split('|')[1].strip() for row in rows[lang]] == ['`lan0`', '`lan1`', '`lan2`', '`lan3`']
        assert '{' not in ''.join(table)
    assert rows['fr'] == rows['en'] == rows['de']
