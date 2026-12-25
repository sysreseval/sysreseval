"""
`sre pre-start-exam` and the ownership check: in user mode with `params.check_project_owner` on,
the command acts on the projects the caller may use (their own, those of root and of the sre
user): **the project of another user is never stopped**, whatever its lab (a student who types
the command during the exam of the others ended their work: finding C5 of the security review of
2026-12-24), and is not taken as the caller's exam project either (the GUI only counts the
caller's own tabs): an exam lab is started unless the caller, or root, already runs one.  A
privileged caller and the check off keep the host-wide behaviour (every non-exam project stopped,
an exam lab started only when nobody runs it).  Nothing is deployed: the stop and the start are
recorded.
"""
import json
from pathlib import Path

import pytest

from SRE import params
from SRE.command import pre_start_exam

EXAM_LAB = 'sre/dhcp.py'
OTHER_LAB_NAME = 'sre@other.py'


@pytest.fixture
def exam(tmp_pub_dir, monkeypatch):
    pub = Path(params.sre_pub_dir)
    pub.mkdir(parents=True, exist_ok=True)
    (pub / params.exam_json_name).write_text(json.dumps({params.exam_labs: [[EXAM_LAB, None]]}))
    Path(params.sre_projects_dir).mkdir()
    calls = {'stopped': [], 'started': []}

    def fake_stop(running_lab_name, lab_hash=None, multi_project=False):
        calls['stopped'].append(running_lab_name)
        return []

    monkeypatch.setattr(pre_start_exam, 'stop_running_lab', fake_stop)
    monkeypatch.setattr(pre_start_exam, 'do_action_start',
                        lambda lab_cli_arg, **kwargs: calls['started'].append(lab_cli_arg))
    return calls


def _project(owner, lab_name=None, ts='20260101000000'):
    if lab_name is None:
        lab_name = params.get_lab_name_from_cli_arg(EXAM_LAB, is_path=False)
    name = f'{ts}@@@{lab_name}@@@{owner}'
    d = Path(params.sre_projects_dir) / name
    d.mkdir()
    (d / params.info_json_name).write_text(json.dumps({'lab_name': lab_name, 'lab_hash': 'h-' + owner}))
    return name


def _pre_start_dates():
    return json.loads((Path(params.sre_pub_dir) / params.exam_json_name).read_text())[params.exam_pre_start_date]


class TestPreStartExam:
    def test_privileged_caller_keeps_any_exam_project(self, exam, mock_sre_args):
        _project('alice')
        _project('bob', ts='20260101000001')
        extra = _project('carol', OTHER_LAB_NAME, ts='20260101000002')
        pre_start_exam.action_pre_start_exam()
        assert exam['stopped'] == [extra] and exam['started'] == []
        assert len(_pre_start_dates()) == 1

    def test_user_mode_leaves_the_projects_of_the_other_users_and_starts_the_lab(self, exam, mock_sre_args,
                                                                                monkeypatch):
        """Neither the exam project of another student nor their project of another lab is
        stopped; the caller, who has no project of the exam lab, gets one."""
        mock_sre_args.user = True
        monkeypatch.setattr(params.SRE, 'username', 'alice')
        _project('bob')
        _project('carol', OTHER_LAB_NAME, ts='20260101000001')
        pre_start_exam.action_pre_start_exam()
        assert exam['stopped'] == [] and exam['started'] == [EXAM_LAB]
        assert len(list(Path(params.sre_projects_dir).iterdir())) == 2 and len(_pre_start_dates()) == 1

    @pytest.mark.parametrize('owner', ['alice', 'root', params.sre_user])
    def test_user_mode_stops_what_the_caller_may_use_and_is_not_of_the_exam(self, exam, mock_sre_args, monkeypatch,
                                                                           owner):
        """The caller's own leftovers, and those root or the sre user started for everybody,
        are still cleaned by the caller's command; the same project of somebody else is not."""
        mock_sre_args.user = True
        monkeypatch.setattr(params.SRE, 'username', 'alice')
        mine = _project(owner, OTHER_LAB_NAME)
        _project('bob', OTHER_LAB_NAME, ts='20260101000001')
        _project('alice', ts='20260101000002')
        pre_start_exam.action_pre_start_exam()
        assert exam['stopped'] == [mine] and exam['started'] == []

    def test_the_projects_of_the_caller(self, exam, mock_sre_args, monkeypatch):
        """What `eval-exam` and `end-exam` evaluate: every project for a privileged caller, in
        user mode those the caller may use, and every project again with the check off."""
        mine = [_project('alice'), _project('root', OTHER_LAB_NAME, ts='20260101000001'),
                _project(params.sre_user, ts='20260101000002')]
        others = [_project('bob', ts='20260101000003'), _project('carol', OTHER_LAB_NAME, ts='20260101000004'),
                  _project('alice2', ts='20260101000005')]
        assert sorted(pre_start_exam.projects_of_the_caller()) == sorted(mine + others)
        mock_sre_args.user = True
        monkeypatch.setattr(params.SRE, 'username', 'alice')
        assert sorted(pre_start_exam.projects_of_the_caller()) == sorted(mine)
        monkeypatch.setattr(params, 'check_project_owner', False)
        assert sorted(pre_start_exam.projects_of_the_caller()) == sorted(mine + others)

    @pytest.mark.parametrize('owner', ['alice', 'root'])
    def test_user_mode_keeps_an_own_or_root_owned_exam_project(self, exam, mock_sre_args, monkeypatch, owner):
        mock_sre_args.user = True
        monkeypatch.setattr(params.SRE, 'username', 'alice')
        _project(owner)
        pre_start_exam.action_pre_start_exam()
        assert exam['stopped'] == [] and exam['started'] == []

    def test_check_off_keeps_the_host_wide_behaviour(self, exam, mock_sre_args, monkeypatch):
        mock_sre_args.user = True
        monkeypatch.setattr(params.SRE, 'username', 'alice')
        monkeypatch.setattr(params, 'check_project_owner', False)
        _project('bob')
        extra = _project('carol', OTHER_LAB_NAME, ts='20260101000001')
        pre_start_exam.action_pre_start_exam()
        assert exam['stopped'] == [extra] and exam['started'] == []

    def test_stop_errors_are_reported_at_the_end(self, exam, mock_sre_args, monkeypatch, capsys):
        monkeypatch.setattr(pre_start_exam, 'stop_running_lab',
                            lambda running_lab_name, lab_hash=None, multi_project=False: [f'{running_lab_name}: busy'])
        extra = _project('carol', OTHER_LAB_NAME)
        with pytest.raises(SystemExit) as e:
            pre_start_exam.action_pre_start_exam()
        assert e.value.code == 1 and f'{extra}: busy' in capsys.readouterr().err
        assert exam['started'] == [EXAM_LAB] and len(_pre_start_dates()) == 1
