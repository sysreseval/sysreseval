"""Offline tests of the Wireshark lab (lab/sre/wireshark.py): its capture is kept for a re-evaluation."""
import fnmatch
import importlib.util
from pathlib import Path

import pytest

from SRE import params
from SRE.lib_sre import _CmdOp, _CpToHostOp
from SRE.utils import generate_default_data, lab_module_as_srelab, offline_net_scheme

LAB = Path(__file__).resolve().parents[2] / 'lab' / 'sre' / 'wireshark.py'


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('wireshark_lab', LAB)
    module = importlib.util.module_from_spec(spec)
    with lab_module_as_srelab(module):
        spec.loader.exec_module(module)
        yield module


def test_the_capture_graded_goes_into_the_archives(lab):
    """The grading reads capture1.pcap in the shared directory, which goes with the project: the
    initial state puts a copy where the files of the archives are taken, once it is complete."""
    net_scheme = offline_net_scheme(lab, generate_default_data(lab), 'wireshark')
    net_scheme.initial()
    pcap_file = net_scheme.data.pcap_file
    copies = [(step, machine, op) for step, machines in net_scheme._ops.items()
              for machine, ops in machines.items() for op in ops if isinstance(op, _CpToHostOp)]
    [(copied_at, machine, copy)] = copies
    assert (machine, copy.src_path) == ('h2', pcap_file)
    saved = Path(copy.dest_path)
    assert saved.parent == Path(params.files_dir(net_scheme.running_lab_name)).resolve()
    # the name the grading asks the archive for, accepted by the patterns of the lab
    assert saved.name == Path(pcap_file).name
    assert any(fnmatch.fnmatch(saved.name, pattern) for pattern in lab.files_to_save_in_archives)

    captured_at = [step for step, machines in net_scheme._ops.items() for op in machines.get('h2', [])
                   if isinstance(op, _CmdOp) and 'pcap_orchestrate' in op]
    assert captured_at and copied_at > max(captured_at)


def test_the_answers_are_found_once_the_project_is_closed(lab, monkeypatch):
    """Two forms show the path of the shared directory, which is not the same once the project is
    closed: their answers are found again at a re-evaluation because every hash is fixed."""
    def hashes(public_dir):
        net_scheme = offline_net_scheme(lab, generate_default_data(lab), 'wireshark')
        monkeypatch.setattr(net_scheme, 'get_user_public_dir', lambda: Path(public_dir))
        net_scheme.initial()
        grade = lab.Grade(net_scheme=net_scheme)
        grade._default_language = lab.default_language
        grade.reset_before_grade()
        grade.grade()
        questions = grade.get_questions_ordered()
        assert any(public_dir in q.description.resolve('fr') for q in questions)
        return [q.question_hash for q in questions]

    running = hashes('/home/sre/wireshark')
    assert running == hashes('/var/lib/sre/projects/gone/.private/user_public_dir')
    assert len(set(running)) == len(running)
