"""Offline tests of the TCP lab (lab/sre/_DRAFT_misc/tcp.py): what its state sets for the count of the SYN, the
throughputs accepted by the grader and the commands of its texts. The parsers are tested in tests/test_tcp.py."""
import datetime
import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from SRE import params
from SRE.instructor_text import keep_fragments

_REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_REPO / 'lib'))

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'tcp.py'
NETEM_QUESTION = "837e301d47789133"
CWND_QUESTION = "93da7c7130ec29db"


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('tcp_lab_under_test', _LAB_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope='module')
def data(lab):
    d = lab.Data.generate()
    d.compute_post_generate()
    return d


def _net_scheme(lab, data):
    name = params.get_running_lab_name(lab_name=_LAB_PATH.name, username='check',
                                       instance_start_date=datetime.datetime(2000, 1, 1))
    return lab.NetScheme(data=data, running_lab_name=name)


def _commands(ns, state, machine):
    """The commands the state registers on the machine, in the order of the steps."""
    ns._ops, ns._host_ops = {}, {}
    ns.reset_state_results()
    getattr(ns, state)()
    return [op for step in sorted(ns._ops) for op in ns._ops[step].get(machine, []) if isinstance(op, str)]


def _grade(lab, data, answers=None):
    """grade() on machines that answer nothing: what the typed answers give alone."""
    grade = lab.Grade(net_scheme=_net_scheme(lab, data))
    grade.reset_before_grade()
    grade._answers = answers or {}
    grade.grade()
    return grade


def _points(grade, title):
    return next(e.grade for e in grade.get_grade_list() if str(e.title) == title)


def _code_blocks(text):
    return re.findall(r'^```\n(.*?)^```', text, re.M | re.S)


class TestSynCount:
    """The course and the grader count tcp_syn_retries + 1 SYN; a kernel with tcp_syn_linear_timeouts sends more."""

    @pytest.mark.parametrize("state", ["initial", "restore"])
    def test_no_linear_timeout_on_m1(self, lab, data, state):
        commands = _commands(_net_scheme(lab, data), state, 'm1')
        assert any("net.ipv4.tcp_syn_linear_timeouts=0" in c for c in commands)

    def test_a_kernel_without_the_parameter(self, lab, tmp_path):
        """The command is no error where sysctl refuses the name, and it says nothing."""
        fake = tmp_path / 'sysctl'
        fake.write_text("#!/bin/sh\necho \"sysctl: cannot stat $2\" >&2\nexit 1\n")
        fake.chmod(0o755)
        run = subprocess.run(['/bin/sh', '-c', lab.SYN_LINEAR_TIMEOUTS_CMD], capture_output=True, text=True,
                             env={'PATH': f"{tmp_path}:/usr/bin:/bin"})
        assert (run.returncode, run.stdout, run.stderr) == (0, '', '')


class TestThroughputs:
    @pytest.mark.parametrize("before, points", [
        ("300", 2), ("45", 2), ("484", 2), ("10", 2), ("261,5", 2), ("2400", 2),
        ("9", 1), ("0.3", 1), ("300000", 1), ("", 1),
    ])
    def test_undisturbed(self, lab, data, before, points):
        """A few tens to several hundreds of Mbit/s, as the host gives; a value left in kbit/s is refused."""
        grade = _grade(lab, data, {NETEM_QUESTION: json.dumps({"debit_avant": before, "debit_apres": "0.3"})})
        assert _points(grade, "debits") == points

    @pytest.mark.parametrize("after, points", [("0.3", 2), ("300", 1), ("", 1)])
    def test_disturbed(self, lab, data, after, points):
        grade = _grade(lab, data, {NETEM_QUESTION: json.dumps({"debit_avant": "300", "debit_apres": after})})
        assert _points(grade, "debits") == points

    def test_the_solution(self, lab, data):
        answers = json.loads(_grade(lab, data).get_cheat_answers('final')[NETEM_QUESTION])
        low, high = lab.DEBIT_AVANT_MBITS
        assert low <= float(answers["debit_avant"]) <= high


class TestTexts:
    @pytest.fixture(scope='class')
    def questions(self, lab, data):
        return {q.question_hash: q for q in _grade(lab, data).get_questions_ordered()}

    @pytest.mark.parametrize("language", ["fr", "en"])
    def test_no_field_that_tshark_does_not_have(self, lab, data, questions, language):
        """tshark 4.4 refuses the name of the option alone; its number is what the texts give."""
        texts = [q.description.resolve(language) for q in questions.values()]
        texts.append(_net_scheme(lab, data).informations.resolve(language))
        assert not [t for t in texts if re.search(r'tcp\.options\.mptcp\b(?!\.)', t)]
        assert sum("tcp.option_kind == 30" in t for t in texts) == 2

    @pytest.mark.parametrize("language", ["fr", "en"])
    def test_the_cwnd_script_reads_ssthresh(self, questions, language):
        """The pattern of the script given, tried on lines of ss: rcv_ssthresh is not ssthresh."""
        task = keep_fragments(questions[CWND_QUESTION].description.resolve(language), instructor=False, hints=0)
        script = next(b for b in _code_blocks(task) if 'awk' in b)
        patterns = [re.compile(p) for p in re.findall(r'match\(\$0, /(.*?)/, \w\)', script)]
        assert len(patterns) == 2
        cwnd, ssthresh = patterns
        before = "\t cubic rto:1000 mss:524 rcvmss:88 cwnd:10 segs_out:1 rcv_ssthresh:64240 rcv_wnd:64240"
        after = "\t cubic rto:224 mss:1388 cwnd:2251 ssthresh:2673 bytes_sent:21841121 rcv_ssthresh:64088"
        assert (cwnd.search(before)[1], ssthresh.search(before)) == ("10", None)
        assert (cwnd.search(after)[1], ssthresh.search(after)[1]) == ("2251", "2673")
