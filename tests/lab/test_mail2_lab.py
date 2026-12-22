"""Tests of the second mail lab (lab/sre/_DRAFT_misc/mail2.py): the system user of the virtual mailboxes, whose uid
and gid are both 5000 in the task, in the states and in the texts."""
import datetime
import importlib.util
import re
import sys
from pathlib import Path

import pytest

from SRE import params

_REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_REPO / 'lib'))

_LAB_PATH = _REPO / 'lab' / 'sre' / '_DRAFT_misc' / 'mail2.py'


@pytest.fixture(scope='module')
def lab():
    spec = importlib.util.spec_from_file_location('mail2_lab_under_test', _LAB_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def net_scheme(lab, tmp_pub_dir):
    data = lab.Data.generate()
    data.compute_post_generate()
    name = params.get_running_lab_name(lab_name=_LAB_PATH.name, instance_start_date=datetime.datetime(2000, 1, 1),
                                       username='check')
    return lab.NetScheme(data=data, running_lab_name=name)


def _mail_commands(net_scheme, state):
    """The commands the state *state* runs on mail, in their order."""
    net_scheme._ops, net_scheme._host_ops = {}, {}
    net_scheme.reset_state_results()
    getattr(net_scheme, state)()
    return [str(op) for step in sorted(net_scheme._ops) for op in net_scheme._ops[step].get('mail', [])
            if isinstance(op, str)]


def _creates_group_then_user(text):
    """vmail created with its group first: `useradd -u 5000` alone gives the group another gid."""
    group, user = re.search(r"groupadd -g 5000 vmail", text), re.search(r"useradd [^;\n]*vmail", text)
    return bool(group and user and group.start() < user.start()
                and "-u 5000" in user.group() and "-g vmail" in user.group())


class TestVirtualMailboxUser:
    @pytest.mark.parametrize("state", ["part6", "final"])
    def test_the_states_give_uid_and_gid_5000(self, net_scheme, state):
        commands = [c for c in _mail_commands(net_scheme, state) if "useradd" in c and "vmail" in c]
        assert len(commands) == 1 and _creates_group_then_user(commands[0])

    def test_the_texts_create_the_group_first(self, lab):
        french = [t for t in lab._TRANSLATIONS['en'] if re.search(r"useradd -r [^\n]*vmail", t)]
        assert len(french) == 3                                       # the course, the last hint, the solution
        for text in french + [lab._TRANSLATIONS['en'][t] for t in french]:
            assert _creates_group_then_user(text.replace("{uid}", "5000")), text
