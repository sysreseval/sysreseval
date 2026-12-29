"""The QUIC lab (lab/sre/_DRAFT_misc/quic.py) without a machine: what each project draws, the files and the scripts of its states,
what a student can read, and the real answers of projects replayed through grade() (tests/mock_data/quic/): `untouched`,
`final`, `other` (solved in other ways than the solutions) and `wrong` (the usual mistakes).

To record them again, when a command of the grader changes: `untouched` and `final` with live_review.py --mock-dir of the review
skill; the other two by hand on a project, from what their test says."""
import base64
import datetime
import importlib.util
import ipaddress
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography import x509

from SRE import params
from SRE.instructor_text import hint_levels, keep_fragments, set_instructor_context

_REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_REPO / 'lib'))

import uml  # noqa: E402

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'quic.py'
MOCK = _REPO / 'tests' / 'mock_data' / 'quic'

POINTS = {'part1': 14, 'part2': 18, 'part3': 8, 'part4': 14, 'part5': 16, 'part6': 10, 'part7': 16, 'part8': 12,
          'bonus_caddy': 5, 'bonus_versions': 3, 'bonus_buffers': 4}
BONUS_PARTS = {'bonus_caddy', 'bonus_versions', 'bonus_buffers'}
MAXIMUM = (108, 12)
# the machine each part works on
MACHINE_OF = {'part1': 'client', 'part2': 'web', 'part3': 'ns', 'part4': 'fw', 'part5': 'edge', 'part6': 'gate', 'part7': 'shop',
              'part8': 'desk', 'bonus_caddy': 'web', 'bonus_versions': 'client', 'bonus_buffers': 'edge'}
TYPED = {'sentence', 'streams', 'idle', 'version'}


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('quic_lab_under_test', _LAB_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope='module')
def drawn(lab):
    return [lab.Data.generate() for _ in range(12)]


@pytest.fixture(scope='module')
def data(drawn):
    return drawn[0]


def _with(lab, data, **changes):
    copy = lab.Data.from_json(data.to_json())
    for name, value in changes.items():
        setattr(copy, name, value)
    return copy


def _running_name():
    return params.get_running_lab_name(lab_name=_LAB_PATH.name, instance_start_date=datetime.datetime(2000, 1, 1),
                                       username='check')


@pytest.fixture()
def ns(lab, data, tmp_pub_dir):
    return lab.NetScheme(data=data, running_lab_name=_running_name())


def _state_ops(ns, name):
    """{(step, machine): [ops, in order]} registered by the state *name*."""
    ns._ops, ns._host_ops = {}, {}
    ns.reset_state_results()
    ns._pending = {}
    getattr(ns, name)()
    return {(step, machine): op_list for step in sorted(ns._ops) for machine, op_list in ns._ops[step].items()}


def _files(ops, machine):
    """{path: (content, permissions)} of the files a state writes on *machine*."""
    found = {}
    for (_, m), op_list in ops.items():
        for op in op_list:
            if m == machine and hasattr(op, 'filename'):
                found[op.filename] = (op.content.decode() if isinstance(op.content, bytes) else op.content, op.permissions)
    return found


def _commands(ops, machine):
    return [str(op) for (_, m), op_list in ops.items() if m == machine for op in op_list if isinstance(op, str)]


def _scripts(ops):
    """The bash scripts these operations run in the guest."""
    found = [re.match(r'echo ([A-Za-z0-9+/=]+) \| \S*sre-guest run ', command) for command in _commands(ops, 'edge')]
    return '\n'.join(base64.b64decode(m[1]).decode() for m in found if m)


def _simulate(lab, data, outputs, answers='final'):
    """grade() pass after pass like run_tests(); *outputs*: (machine, command, step) → (stdout, code)."""
    grade = lab.Grade(net_scheme=lab.NetScheme(data=data, running_lab_name=_running_name()))
    grade._default_language = lab.default_language
    keys, step = None, 1
    while True:
        grade.reset_before_grade()
        grade.grade()
        current = {(m, s): set(cmds) for (m, s), cmds in grade.get_tests().items()}
        if keys is None:
            keys = current
            grade._answers = dict(answers) if isinstance(answers, dict) else dict(grade.get_cheat_answers(answers) or {}) if answers else {}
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


def _totals(grade):
    elements = grade.get_grade_list()
    return sum(e.grade for e in elements if not e.bonus), sum(e.grade for e in elements if e.bonus)


def _lost(grade):
    return {str(e.title) for e in grade.get_grade_list() if e.grade != e.max_grade}


def _nothing(machine, command, step):
    return '', 1


# ---------------------------------------------------------------------------
# what a project draws
# ---------------------------------------------------------------------------


class TestData:
    def test_round_trip(self, lab, data):
        assert lab.Data.from_json(data.to_json()).to_json() == data.to_json()

    def test_addresses(self, lab, drawn):
        for d in drawn:
            assert d.nets.wan in lab.WAN_NETWORKS and d.nets.corp.is_private
            wan = [address for name, address in vars(d.ips).items() if name not in ('fw_corp', 'pc')]
            assert len(wan) == len({a.ip for a in wan}) == 12 and all(a.ip in d.nets.wan for a in wan)
            assert d.ips.fw_corp.ip in d.nets.corp and d.ips.pc.ip in d.nets.corp and d.ips.fw_corp != d.ips.pc
            assert len({d.site_ip(site) for site in d.sites}) == 3

    def test_ports(self, lab, drawn):
        """No two of a project are the same, none is one of the course or of a service."""
        for d in drawn:
            ports = [d.beta_port, d.other_port, d.app_port, d.wrong_port, d.tool_port, d.caddy_port, d.versions_port]
            assert len(set(ports)) == 7 and not set(ports) & {443, 4433, 8080, 8443, 8444}

    def test_a_default_is_never_the_answer(self, drawn):
        for d in drawn:
            assert not {d.ref_streams, d.web_streams} & {100, 128} and d.ref_streams != d.web_streams
            assert not {d.ref_idle, d.web_idle} & {60, 65, 75} and d.ref_idle != d.web_idle
            assert d.web_age != 86400 and d.workers >= 3 and d.changes >= 3

    def test_the_buffers_fit_in_the_limits(self, drawn):
        """Twice the size is what the kernel shows; it caps what is asked, not what it shows."""
        for d in drawn:
            assert 212992 < d.buffer * 2 ** 20 <= d.limit and d.limit != 7500000

    def test_the_four_versions(self, drawn):
        for d in drawn:
            assert len(d.versions) == len(set(d.versions)) == 4 and d.version in d.versions
            reserved = [v for v in d.versions if re.fullmatch(r'0x(?:[0-9a-f]a){4}', v)]
            assert len(reserved) == 1 and {'0x00000001', '0x6b3343cf'} == set(d.versions) - {d.version, *reserved}
            assert reserved != ['0x1a2a3a4a']               # what quic-client proposes

    def test_the_faults(self, lab, drawn):
        assert all(len(set(d.faults)) == len(set(d.sites)) == 3 and set(d.faults) <= set(lab.FAULTS) for d in drawn)

    def test_certificates(self, lab, data):
        ca = x509.load_pem_x509_certificate(data.ca_cert.encode())
        assert set(data.certs) == {lab.NEWS, *(data.host(n) for n in ('www', 'cdn', 'portal', 'shop', *data.sites))}
        for name, (pem, _key) in data.certs.items():
            cert = x509.load_pem_x509_certificate(pem.encode())
            names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
            assert cert.issuer == ca.subject and names == [name]


class TestTopology:
    def test_only_edge_has_a_kernel_of_its_own(self, lab):
        specs = lab.NetScheme._machine_specs
        guests = {m for m, spec in specs.items() if spec['image'].split(':')[0].endswith('storage13')}
        assert guests == {'edge'} and set(specs) == set(lab.TOPOLOGY['wan']) | {'pc'}

    def test_every_engine_runs_it(self, lab):
        assert not hasattr(lab, 'container_engines')

    def test_machines_students_do_not_open(self, lab):
        specs = lab.NetScheme._machine_specs
        assert {m for m, spec in specs.items() if spec.get('allow_connection') is False} == {'ref', 'probe'}
        assert specs['probe']['hidden'] and lab.export_kathara_project is False

    def test_the_names(self, lab, data):
        """Each name of the zone is in /etc/hosts, with the same address."""
        hosts = {name: line.split()[0] for line in lab.hosts(data).splitlines() for name in line.split()[1:]}
        zone = dict(re.findall(r'(?m)^(\S+)\s+IN\s+A\s+(\S+)', lab.zone_company(data)))
        assert {'www', 'beta', 'cdn', 'portal', 'shop', 'ns', *data.sites} == set(zone)
        assert all(hosts[data.host(name)] == address for name, address in zone.items())
        assert hosts[lab.NEWS] == str(data.ips.ref.ip)


# ---------------------------------------------------------------------------
# states
# ---------------------------------------------------------------------------


class TestStates:
    def test_nothing_of_a_solution_is_given(self, lab, data, ns):
        ops = _state_ops(ns, 'initial')
        assert lab._conf(data.host('www')) not in _files(ops, 'web') and not any('nginx' in c for c in _commands(ops, 'web'))
        assert 'HTTPS' not in _files(ops, 'ns')[lab.zone_file(data)][0] and 'HTTPS' in _files(ops, 'ns')['/etc/bind/db.news.tp'][0]
        ruleset = _files(ops, 'fw')[lab.NFT_CONF][0]
        assert 'reject' not in ruleset and 'udp dport 443' not in ruleset
        guest = _scripts(ops)
        assert f"worker_processes {data.workers};" in guest and 'quic_bpf' not in guest and 'rmem_max' not in guest
        assert 'quic_active_connection_id_limit' not in lab._server(data.host('cdn'))
        assert 'quic_retry' not in _files(ops, 'gate')[lab._conf(data.host('portal'))][0]
        assert 'early' not in _files(ops, 'shop')[lab._conf(data.host('shop'))][0].lower()

    def test_ref_has_the_drawn_limits(self, lab, data, ns):
        conf = _files(_state_ops(ns, 'initial'), 'ref')[lab._conf(lab.NEWS)][0]
        for line in (f"http3_max_concurrent_streams {data.ref_streams};", f"keepalive_timeout {data.ref_idle}s;",
                     f"listen {data.other_port} quic reuseport;", 'return 426'):
            assert line in conf, line

    def test_the_private_keys(self, ns):
        ops = _state_ops(ns, 'initial')
        keys = [(path, mode) for m in ('ref', 'web', 'gate', 'shop', 'desk') for path, (_, mode) in _files(ops, m).items() if path.endswith('.key')]
        assert len(keys) == 7 and all(mode == 0o600 for _, mode in keys)

    @pytest.mark.parametrize('part', sorted(MACHINE_OF))
    def test_a_solution_stays_on_the_machine_of_its_part(self, ns, part):
        assert {machine for _, machine in _state_ops(ns, f'solve_{part}')} == {MACHINE_OF[part]}

    def test_final_is_every_solution(self, ns):
        final = _state_ops(ns, 'final')
        for part, machine in MACHINE_OF.items():
            alone = _state_ops(ns, f'solve_{part}')
            assert set(_commands(alone, machine)) <= set(_commands(final, machine)), part
            assert _files(alone, machine).items() <= _files(final, machine).items(), part

    def test_what_students_may_apply(self, lab):
        assert lab.allow_user_states and set(lab.NetScheme.get_user_allowed_states()) == {'restart_edge'}

    def test_edge_starts_again_as_at_the_beginning(self, ns):
        again = _state_ops(ns, 'restart_edge')
        assert {m for _, m in again} == {'edge'} and _scripts(again) == _scripts(_state_ops(ns, 'initial'))
        assert f'{uml.TOOL_PATH} reset' in _commands(again, 'edge')

    def test_save_and_restore(self, ns):
        saved, restored = _state_ops(ns, 'save'), _state_ops(ns, 'restore')
        assert f'{uml.TOOL_PATH} pack' in _commands(saved, 'edge') and f'{uml.TOOL_PATH} unpack' in _commands(restored, 'edge')
        assert {m for _, m in saved} == {'edge', 'fw', 'desk'}
        for machine, service in (('ref', 'nginx'), ('web', 'caddy'), ('ns', 'named'), ('gate', 'nginx'), ('shop', 'shop'), ('desk', 'nginx')):
            assert any('systemctl restart' in c and service in c for c in _commands(restored, machine)), machine

    @pytest.mark.skipif(not Path('/bin/bash').exists(), reason='no bash')
    def test_the_solutions_of_edge_on_its_files(self, lab, data, tmp_path):
        """The two solutions, in both orders and twice, change their own lines and give the same files."""
        def applied(*solutions):
            main, site = tmp_path / 'nginx.conf', tmp_path / 'cdn.conf'
            main.write_text("user  nginx;\nworker_processes 4;\nevents {\n}\n")
            site.write_text(lab._server(data.host('cdn')))
            for solution in solutions:
                script = solution(data).replace('/etc/nginx/nginx.conf', str(main)).replace(lab._conf(data.host('cdn')), str(site))
                script = re.sub(r'(?m)^(nginx|systemctl|sysctl) .*$', '', script).replace('/etc/sysctl.d', str(tmp_path))
                script = re.sub(r'\bchown\b', 'true', script)                 # for root alone
                if sys.platform == 'darwin':
                    script = script.replace('sed -i ', "gsed -i ")
                done = subprocess.run(['bash', '-e'], input=script, capture_output=True, text=True)
                assert done.returncode == 0, done.stderr
            return main.read_text(), site.read_text()
        if sys.platform == 'darwin' and subprocess.run(['which', 'gsed'], capture_output=True).returncode:
            pytest.skip('no GNU sed')
        main, site = applied(lab.solve_migration, lab.solve_buffers)
        assert (main, site) == applied(lab.solve_buffers, lab.solve_migration, lab.solve_buffers, lab.solve_migration)
        assert main.startswith('quic_bpf on;\n') and main.count('quic_bpf') == 1
        assert f"    quic_active_connection_id_limit {data.changes + 1};\n" in site
        assert f"listen 443 quic reuseport rcvbuf={data.buffer}m sndbuf={data.buffer}m;" in site

    def test_every_script_is_read_by_bash(self, lab, data, tmp_pub_dir):
        for faults in (lab.FAULTS[:3], lab.FAULTS[2:]):
            net = lab.NetScheme(data=_with(lab, data, faults=list(faults)), running_lab_name=_running_name())
            for state in ('initial', 'final', 'save', 'restore', 'restart_edge'):
                ops = _state_ops(net, state)
                for script in [_scripts(ops), *(c for m in lab.NetScheme._machine_specs for c in _commands(ops, m))]:
                    done = subprocess.run(['bash', '-n'], input=script, capture_output=True, text=True)
                    assert done.returncode == 0, f"{state}: {done.stderr}"


class TestFaults:
    def test_a_repaired_site_is_the_same_whatever_its_fault_was(self, lab, data):
        site = data.sites[0]
        repaired = {lab.site_conf(_with(lab, data, faults=[fault, *[f for f in lab.FAULTS if f != fault][:2]]), site, solved=True)
                    for fault in lab.FAULTS}
        assert len(repaired) == 1

    @pytest.mark.parametrize('fault', ['port', 'filter', 'off', 'name', 'listen'])
    def test_one_fault_per_site(self, lab, data, fault):
        d = _with(lab, data, faults=[fault, *[f for f in lab.FAULTS if f != fault][:2]])
        site = d.sites[0]
        broken, good = (lab.site_conf(d, site, solved).splitlines() for solved in (False, True))
        changed = [line.split()[0] for line in good if line not in broken]
        assert changed == {'port': ['add_header'], 'filter': [], 'off': ['http3'], 'listen': ['listen'],
                           'name': ['ssl_certificate', 'ssl_certificate_key']}[fault]

    def test_the_other_sites_do_not_help(self, lab, data):
        """A site has only its own address in its file, and the firewall names one address."""
        d = _with(lab, data, faults=['filter', 'name', 'port'])
        for site in d.sites:
            assert set(re.findall(r'listen (\S+):443', lab.site_conf(d, site))) == {d.site_ip(site)}
        assert set(re.findall(r'daddr (\S+)', lab.desk_ruleset(d, d.sites[0]))) == {d.site_ip(d.sites[0])}


# ---------------------------------------------------------------------------
# questions and grading
# ---------------------------------------------------------------------------


class TestGrade:
    def test_parts_and_points(self, lab, data, tmp_pub_dir):
        grade = _simulate(lab, data, _nothing, answers=None)
        parts = {}
        for e in grade.get_grade_list():
            assert bool(e.bonus) == (str(e.grade_part) in BONUS_PARTS)
            parts[str(e.grade_part)] = parts.get(str(e.grade_part), 0) + e.max_grade
        assert parts == POINTS and _totals(grade) == (0, 0)

    def test_the_typed_answers_alone(self, lab, data, tmp_pub_dir):
        assert _totals(_simulate(lab, data, _nothing)) == (7, 3)

    def test_a_typed_answer_has_a_box(self, lab, data, tmp_pub_dir):
        """A marker without a colon is no field: the text shows it as it is, and nobody can answer."""
        questions = _simulate(lab, data, _nothing, answers=None).get_questions_ordered()
        assert {f['name'] for q in questions for f in getattr(q, 'fields', None) or []} == TYPED
        final = _simulate(lab, data, _nothing).get_cheat_answers('final')
        given = {name: value for answer in final.values() for name, value in (json.loads(answer) if isinstance(answer, str) else answer).items()}
        assert set(given) == TYPED
        for q in questions:
            for f in getattr(q, 'fields', None) or []:
                assert re.fullmatch(f['regex'], given[f['name']]), f

    def test_every_question_has_a_fixed_hash(self):
        text = _LAB_PATH.read_text()
        calls = re.findall(r'self\.question_(?:form|dummy|text)\(', text)
        hashes = re.findall(r'hash="([0-9a-f]{16})"', text)
        assert len(calls) == len(hashes) == len(set(hashes)) == 12

    @pytest.mark.parametrize('language', ['en', 'fr'])
    @pytest.mark.parametrize('faults', [('port', 'filter', 'off'), ('name', 'listen', 'filter')])
    def test_what_a_student_reads(self, lab, data, tmp_pub_dir, faults, language):
        """The solutions and the typed answers are for the instructor, a hint is shown once it is taken, and no placeholder is left
        in a text."""
        # (the seconds of question 2, shown to everybody, can be drawn equal to the milliseconds asked by question 1: 36000)
        d = _with(lab, data, faults=list(faults), web_age=10800)
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(params, 'instructor_mode_marker_filename', lambda name: __file__)     # a project in instructor mode
            grade = _simulate(lab, d, _nothing, answers=None)
        set_instructor_context(False)
        texts = {q.question_hash: q.description.resolve(language) for q in grade.get_questions_ordered()}
        assert [h for h, text in texts.items() if 'Solution.' not in text] == [next(iter(texts))]      # the first one presents the session
        secrets = (re.escape(d.sentence), re.escape(d.version), rf"\b{d.ref_idle * 1000}\b", re.escape(f"= **{d.ref_streams}**"))
        for secret in secrets:
            assert re.search(secret, ''.join(texts.values()))
        for question, text in texts.items():
            assert not re.search(r'(?<![@$%{])\{[a-z_]\w*\}(?!@@)', text), question
            for taken in range(4):
                shown = keep_fragments(text, instructor=False, hints=taken)
                assert 'Solution.' not in shown and not any(re.search(secret, shown) for secret in secrets)
                if 'Solution.' in text:
                    assert hint_levels(shown) == list(range(1, taken + 1)), question

    @pytest.mark.parametrize('language, telling', [('en', r'certificate|firewall|nft|http3 o|Alt-Svc|listen|port'),
                                                   ('fr', r'certificat|pare-feu|nft|http3 o|Alt-Svc|listen|écoute|\bport')])
    def test_the_tickets_tell_the_symptom_not_the_fault(self, lab, data, tmp_pub_dir, language, telling):
        for fault in lab.FAULTS:
            d = _with(lab, data, faults=[fault, *[f for f in lab.FAULTS if f != fault][:2]])
            question = _simulate(lab, d, _nothing, answers=None).get_questions_ordered()[8]
            shown = keep_fragments(question.description.resolve(language), instructor=False, hints=0)
            line, = [text for text in shown.splitlines() if text.startswith(f"- `{d.host(d.sites[0])}`")]
            assert not re.search(telling, line), line

    def test_the_sections_that_the_questions_quote_exist(self):
        text = _LAB_PATH.read_text()
        assert set(re.findall(r'@@ref:(\w+)@@', text)) <= set(re.findall(r'tag="(\w+)"', text))

    def test_the_course_holds_no_value_of_the_project(self, lab, drawn, tmp_pub_dir):
        courses = {lab.NetScheme(data=d, running_lab_name=_running_name()).informations.resolve('en') for d in drawn[:3]}
        assert len(courses) == 1
        course = courses.pop()
        for address in re.findall(r'\d+\.\d+\.\d+\.\d+', course):
            assert address == '127.0.0.1' or ipaddress.ip_address(address) in ipaddress.ip_network('192.0.2.0/24')
        assert not any(re.search(rf'\b{name}\b', course) for name in lab.DOMAINS)

    def test_english_first(self, lab):
        assert set(lab._TRANSLATIONS) == {'fr'} and lab.default_language == 'en'
        assert lab.title.resolve('fr') == "QUIC et HTTP/3 : poignée de main, chiffrement, migration, 0-RTT"

    @pytest.mark.parametrize('language, again, heading', [('en', 'Start edge again', 'When HTTP/3 does not work'),
                                                          ('fr', 'Recommencer avec edge', 'Quand HTTP/3 ne marche pas')])
    def test_what_the_questions_quote_has_the_same_name_where_it_is(self, lab, data, tmp_pub_dir, language, again, heading):
        questions = [' '.join(q.description.resolve(language).split()) for q in _simulate(lab, data, _nothing, answers=None).get_questions_ordered()]
        assert f'*{again}*' in questions[0]
        assert ' '.join(lab.NetScheme.restart_edge._sre_state_description.resolve(language).split()).startswith(again)
        assert heading in lab.NetScheme(data=data, running_lab_name=_running_name()).informations.resolve(language)

    @pytest.mark.parametrize('language, colon', [('en', ':'), ('fr', ' :')])
    def test_the_lines_of_the_tickets_have_the_colon_of_the_language(self, lab, data, tmp_pub_dir, language, colon):
        text = _simulate(lab, data, _nothing, answers=None).get_questions_ordered()[8].description.resolve(language)
        for site in data.sites:
            assert f"- `{data.host(site)}` ({data.site_ip(site)}){colon} " in text       # what the users say
            assert len(re.findall(rf"^- `{re.escape(data.host(site))}`{colon} \S", text, flags=re.M)) >= 2      # the clues, the repairs


# ---------------------------------------------------------------------------
# the answers of real projects
# ---------------------------------------------------------------------------


class TestReplay:
    """{"data": the project's data_json, "outputs": {"<machine> <step>": {"<command>": [stdout, exit code]}}, "answers", "total"}."""

    def _replay(self, lab, kind, change=None, answers=None):
        """*change*: (machine, words of its commands, function of the text and the exit code of their answers)."""
        captured = json.loads((MOCK / f'{kind}.json').read_text())
        stored = json.loads(captured['data'])
        stored['__type__'] = f"{lab.Data.__module__}.{lab.Data.__qualname__}"   # the lab ran as `srelab`
        touched = []

        def output(machine, command, step):
            out, code = captured['outputs'][f"{machine} {step}"][command]
            if change and machine == change[0] and all(word in command for word in change[1]):
                new = change[2](out, code)
                assert new != (out, code), "the change of the test changes nothing"
                touched.append(command)
                return new
            return out, code

        grade = _simulate(lab, lab.Data.from_json(json.dumps(stored)), output, answers=captured['answers'] if answers is None else answers)
        if change:
            assert touched, "no command of the grader has these words"
        elif answers is None:
            assert _totals(grade) == tuple(captured['total'])
        return grade

    def test_untouched(self, lab, tmp_pub_dir):
        assert _totals(self._replay(lab, 'untouched')) == (0, 0)

    def test_final(self, lab, tmp_pub_dir):
        grade = self._replay(lab, 'final')
        assert _lost(grade) == set() and _totals(grade) == MAXIMUM

    def test_other_right_ways(self, lab, tmp_pub_dir):
        """tcpdump, an ID with colons and in capitals; the limits for every site, IPv6 as well, `persist=1`; relative names and an
        address hint in the zone; one rule for UDP 53 and 443, everything else rejected with another ICMP code; one key of 100
        bytes named by a relative path; the headers for the whole server; Caddy without `auto_https off`."""
        grade = self._replay(lab, 'other')
        assert _lost(grade) == set() and _totals(grade) == MAXIMUM

    def test_typical_mistakes(self, lab, tmp_pub_dir):
        """The keys of another connection, the ID of the client; no HTTP/2, the lifetime of the course, nginx not enabled; no final dot,
        no target; every UDP let out by a rule typed by hand; a single worker; a key everybody reads; an application that is not told;
        the firewall removed; a service not enabled; a limit set by hand."""
        assert _lost(self._replay(lab, 'wrong')) == {
            'sentence', 'keys', 'server_id', 'streams', 'idle', 'http2', 'announcement', 'web_boot', 'service', 'alias', 'other_port',
            'refused', 'rules_kept', 'migration', 'trip', 'host_key', 'early_page', 'early_order', 'normal_order', 'ticket_2', 'ticket_3',
            'caddy', 'version', 'buffer_limits', 'buffers'}

    def test_the_answers_left_empty(self, lab, tmp_pub_dir):
        assert _lost(self._replay(lab, 'final', answers={})) == TYPED

    H3 = ('--http3-only',)
    REFUSED = "curl: (7) refused\n\n===SRE_META 0 0.006\n===SRE_CODE 000", 7
    TIMEOUT = "curl: (28) timed out\n\n===SRE_META 0 3.0\n===SRE_CODE 000", 28

    @pytest.mark.parametrize('machine, words, answer, lost', [
        # nothing passes the firewall: that UDP is refused, or that TCP passes, is worth nothing alone for the second
        ('pc', H3, TIMEOUT, {'quic_leaves', 'refused', 'tcp_kept'}),
        ('pc', H3, REFUSED, {'quic_leaves', 'tcp_kept'}),
        ('pc', ('--http2',), TIMEOUT, {'tcp_kept'}),
        ('probe', ('--http2',), REFUSED, {'http2', 'announcement', 'ticket_1', 'ticket_2', 'ticket_3'}),
        ('probe', H3, REFUSED, {'http3', 'web_boot', 'ticket_1', 'ticket_2', 'ticket_3', 'caddy'}),
        ('probe', ('dig ',), ('', 9), {'service', 'alias', 'other_port'}),
        ('probe', ('tshark',), ('', 0), {'capture', 'keys', 'server_id'}),
        ('probe', ('quic-client', 'migrate'), ('', -1), {'migration', 'trip'}),
        ('probe', ('quic-client', 'resume'), ('', -1), {'early_page', 'early_order', 'normal_order'}),
        ('probe', ('quic-client', ' get '), ('', -1), {'web_streams', 'web_idle', 'retry'}),
        ('edge', (), ('', 1), {'migration', 'trip', 'buffer_limits', 'buffers'}),
        ('web', (), ('', 1), {'web_boot', 'caddy'}),
    ])
    def test_one_machine_does_not_answer(self, lab, tmp_pub_dir, machine, words, answer, lost):
        assert _lost(self._replay(lab, 'final', (machine, words, lambda out, code: answer))) == lost

    @pytest.mark.parametrize('machine, words, old, new, lost', [
        # the page of another site; the page over another version of HTTP
        ('probe', H3, r'reference \w+', 'reference 0', {'http3', 'web_boot', 'ticket_1', 'ticket_2', 'ticket_3', 'caddy'}),
        ('probe', ('--http2',), r'SRE_META 2 ', 'SRE_META 1.1 ', {'http2', 'announcement', 'ticket_1', 'ticket_2', 'ticket_3'}),
        ('probe', ('--http2',), r'; ma=\d+', '; ma=60', {'announcement'}),
        ('probe', ('--http2',), r'h3=":443"', 'h3=":8443"', {'announcement', 'ticket_1', 'ticket_2', 'ticket_3'}),
        ('probe', (' HTTPS',), r'flags: qr aa', 'flags: qr', {'service', 'alias', 'other_port'}),
        ('probe', ('--parameters',), r'"initial_max_streams_bidi": \d+', '"initial_max_streams_bidi": 128', {'web_streams'}),
        ('probe', ('--parameters',), r'"max_idle_timeout": \d+', '"max_idle_timeout": 65000', {'web_idle'}),
        ('probe', ('--connections 5',), r'"migrated": 5', '"migrated": 4', {'migration'}),
        ('probe', ('--connections 2',), r'"migrated": 2', '"migrated": 1', {'trip'}),
        ('probe', ('resume',), r'early data: yes', 'early data: no', {'early_page', 'normal_order'}),
        ('probe', ('resume',), r'"early_data_accepted": true', '"early_data_accepted": false', {'early_page', 'early_order', 'normal_order'}),
        ('fw', ('cat ',), r'(?m)^.*reject.*\n', '', {'rules_kept'}),
        ('fw', ('cat ',), r'(?m)^(.*udp dport 443 accept)', r'#\1', {'rules_kept'}),
        ('edge', (), r'(?m)^quic_bpf on;', '', {'migration', 'trip'}),
        # a worker less
        ('edge', (), r'(?s)\A(.*?)\S+ +\d+ +\d+ +0\.0\.0\.0:443 .*?tb\d+,[^\n]*\n', r'\1', {'migration', 'trip'}),
        ('edge', (), r'rb\d+', 'rb425984', {'buffers'}),
        ('gate', ('nginx -T',), r'(?m)^\s*quic_host_key .*$', '', {'host_key'}),
        ('web', ('nginx',), r'(?m)^enabled$', 'disabled', {'web_boot'}),
        ('web', ('caddy',), r'(?m)^enabled$', 'disabled', {'caddy'}),
    ])
    def test_one_thing_wrong(self, lab, tmp_pub_dir, machine, words, old, new, lost):
        def change(out, code):
            return re.sub(old, new, out), code
        try:
            grade = self._replay(lab, 'final', (machine, words, change))
        except AssertionError as error:
            if 'changes nothing' not in str(error):
                raise
            # these words are in the answers of some of the commands only
            grade = self._replay_where_it_applies(lab, machine, words, old, new)
        assert _lost(grade) == lost

    def _replay_where_it_applies(self, lab, machine, words, old, new):
        captured = json.loads((MOCK / 'final.json').read_text())
        stored = json.loads(captured['data'])
        stored['__type__'] = f"{lab.Data.__module__}.{lab.Data.__qualname__}"
        changed = []

        def output(m, command, step):
            out, code = captured['outputs'][f"{m} {step}"][command]
            if m == machine and all(word in command for word in words) and re.search(old, out):
                changed.append(command)
                out = re.sub(old, new, out)
            return out, code
        grade = _simulate(lab, lab.Data.from_json(json.dumps(stored)), output, answers=captured['answers'])
        assert changed, "no answer holds these words"
        return grade
