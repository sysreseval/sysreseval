"""The NFS lab (lab/sre/_DRAFT_misc/nfs.py) without Docker: the number of nfsd threads of its question 1.1.

A server of the image of the lab (nfs-utils 2.8.3) runs 16 threads once ``service nfs-kernel-server start`` is done
(``cat /proc/fs/nfsd/threads``); nfs-utils 2.6.2 started 8.
"""
import datetime
import importlib.util
import json
import sys
from pathlib import Path

import pytest

from SRE import params

_REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_REPO / 'lib'))

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'nfs.py'
QUESTION = '4ba7e3fdddd6a722'
ELEMENT = 'serveur_q_threads_anonuid'


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('nfs_lab_under_test', _LAB_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _grade(lab, answers=None):
    """One pass of grade() on a project where nothing was done, with the *answers* of the question."""
    data = lab.Data.generate()
    data.compute_post_generate()
    name = params.get_running_lab_name(lab_name=_LAB_PATH.name, username='check',
                                       instance_start_date=datetime.datetime(2000, 1, 1))
    grade = lab.Grade(net_scheme=lab.NetScheme(data=data, running_lab_name=name))
    grade._default_language = lab.default_language
    grade._answers = {QUESTION: json.dumps(answers)} if answers else {}
    grade.reset_before_grade()
    grade.grade()
    return grade


def _points(grade):
    return {str(e.title): e.grade for e in grade.get_grade_list()}[ELEMENT]


@pytest.mark.parametrize('threads, points', [('16', 1), ('8', 0), ('', 0)])
def test_the_number_of_threads(lab, tmp_pub_dir, threads, points):
    assert _points(_grade(lab, {'threads': threads, 'anonuid': '65534'})) == points


def test_both_values_are_needed(lab, tmp_pub_dir):
    assert _points(_grade(lab, {'threads': '16', 'anonuid': '1000'})) == 0


def test_the_answers_of_the_final_state(lab, tmp_pub_dir):
    grade = _grade(lab)
    assert _points(grade) == 0
    answers = json.loads(grade.get_cheat_answers('final')[QUESTION])
    assert answers['threads'] == '16'
    assert _points(_grade(lab, answers)) == 1
