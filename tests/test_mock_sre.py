"""Tests of ``tests/mock_sre.py``, the mock of the ``sre`` CLI used by the offline tests of the web
agent: every subcommand is run as a subprocess (``<python> tests/mock_sre.py --user ...``) with a
temporary ``SRE_PUB_DIR``, the way the agent spawns ``sre``.  ``connect`` on a machine is driven
through a pty.  No Docker, no Kathara, no root."""
import datetime
import fcntl
import importlib.util
import json
import os
import pty
import re
import select
import stat
import subprocess
import sys
import tarfile
import termios
import time
import zipfile
from base64 import b64decode
from io import BytesIO
from pathlib import Path

import pytest

from SRE import params
from SRE.archive_summary import read_archive
from SRE.common import InfoLab, QuestionType

MOCK = Path(__file__).resolve().parent / 'mock_sre.py'
STUDENT = 'dupont'
INSTRUCTOR = 'instructor'
USER_ENV = {'LOGNAME': 'root', 'SUDO_USER': STUDENT, 'USER_USERNAME': STUDENT}
PRIVILEGED_ENV = {'LOGNAME': INSTRUCTOR}
# the student path (--user) on a project started with PRIVILEGED_ENV, i.e. by its owner: another
# user's project is refused in user mode (params.check_project_owner)
AS_OWNER = {'SUDO_USER': INSTRUCTOR, 'USER_USERNAME': INSTRUCTOR}
FIRST_LAB = 'sre/dhcp.py'
PATH_LAB = '/labs/x/dhcp.py'     # --debug-project makes the lab argument a path (like start.py)

EXPECTED_START_EVENTS = [('pull', 'start'), ('pull', 'downloading'), ('pull', 'end'), ('deploy', 'start'),
                         ('deploy', 'progress'), ('deploy', 'progress'), ('deploy', 'progress'),
                         ('deploy', 'end'), ('project', 'created')]


def _env(pub, user, extra=None):
    env = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'HOME': str(pub), 'TERM': 'xterm',
           'SRE_PUB_DIR': str(pub)}
    env.update(USER_ENV if user else PRIVILEGED_ENV)
    if extra:
        env.update(extra)
    return env


def _argv(*args, user=True):
    return [sys.executable, '-W', 'ignore', str(MOCK)] + (['--user'] if user else []) + list(args)


def run_mock(pub, *args, user=True, extra_env=None, input=None, stdin=None, timeout=60):
    feed = {'input': input} if input is not None else {'stdin': stdin if stdin is not None else subprocess.DEVNULL}
    return subprocess.run(_argv(*args, user=user), capture_output=True, timeout=timeout,
                          env=_env(pub, user, extra_env), **feed)


def events(completed) -> list:
    """The JSON events of stderr, in order (the other lines are left out)."""
    result = []
    for line in completed.stderr.decode().splitlines():
        try:
            result.append(json.loads(line))
        except ValueError:
            pass
    return result


def phases(completed) -> list:
    return [(e.get('phase'), e.get('status')) for e in events(completed)]


def start_project(pub, *args, user=True, extra_env=None) -> str:
    completed = run_mock(pub, 'start', *args, user=user, extra_env=extra_env)
    assert completed.returncode == 0, completed.stderr.decode()
    created = [e for e in events(completed) if e.get('phase') == 'project']
    assert len(created) == 1
    return created[0]['running_lab_name']


def project_dir(pub, running_lab_name) -> Path:
    return pub / 'projects' / running_lab_name


def info_of(pub, running_lab_name) -> dict:
    return json.loads((project_dir(pub, running_lab_name) / params.info_json_name).read_text())


def question_hashes(pub, running_lab_name) -> dict:
    """``{question_type: hash}`` of the questions of a project."""
    return {q['question_type']: q['question_hash'] for q in info_of(pub, running_lab_name)['questions']}


@pytest.fixture
def pub(tmp_path):
    d = tmp_path / 'pub'
    d.mkdir()
    return d


@pytest.fixture
def project(pub):
    return start_project(pub, FIRST_LAB)


# ---------------------------------------------------------------------------------------------
# entry checks
# ---------------------------------------------------------------------------------------------

class TestEntry:
    def test_unknown_subcommand_exits_2_like_argparse(self, pub):
        completed = run_mock(pub, 'bogus')
        assert completed.returncode == 2
        assert b'invalid choice' in completed.stderr

    def test_no_subcommand_prints_the_help_and_exits_1(self, pub):
        completed = run_mock(pub)
        assert completed.returncode == 1
        assert b'usage:' in completed.stdout

    def test_version(self, pub):
        completed = run_mock(pub, '--version')
        assert completed.returncode == 0
        assert completed.stdout.decode().strip() == params.sre_version

    def test_user_and_debug_are_mutually_exclusive(self, pub):
        completed = subprocess.run(_argv('--debug', 'list'), capture_output=True, env=_env(pub, True))
        assert completed.returncode == 1
        assert completed.stderr.decode().strip() == 'sre: --user and --debug are mutually exclusive'

    def test_username_comes_from_sudo_user_in_user_mode(self, pub):
        env = _env(pub, True)
        del env['SUDO_USER']   # USER_USERNAME alone is not enough (params.use_sudo_user_for_username)
        completed = subprocess.run(_argv('list'), capture_output=True, env=env)
        assert completed.returncode == 1
        assert completed.stderr.decode().strip() == "sre: invalid username: ''"

    def test_username_comes_from_logname_in_privileged_mode(self, pub):
        env = _env(pub, False)
        env['LOGNAME'] = 'not valid!'
        completed = subprocess.run(_argv('list', user=False), capture_output=True, env=env)
        assert completed.returncode == 1
        assert b"invalid username: 'not valid!'" in completed.stderr

    def test_sre_pub_dir_is_required(self, pub):
        env = _env(pub, True)
        del env['SRE_PUB_DIR']
        completed = subprocess.run(_argv('list'), capture_output=True, env=env)
        assert completed.returncode == 1
        assert b'SRE_PUB_DIR' in completed.stderr

    def test_mock_fail_makes_one_subcommand_fail(self, pub, project):
        completed = run_mock(pub, 'stop', project, extra_env={'MOCK_FAIL': 'stop'})
        assert completed.returncode == 1
        assert completed.stderr.decode().strip() == 'sre: mock failure'
        assert project_dir(pub, project).is_dir()
        assert run_mock(pub, 'list', extra_env={'MOCK_FAIL': 'stop'}).returncode == 0

    def test_exam_mode_refuses_user_mode_commands(self, pub):
        (pub / params.exam_json_name).write_text('{}')
        completed = run_mock(pub, 'list')
        assert completed.returncode == 1
        assert b'exam mode' in completed.stderr
        assert run_mock(pub, 'list', user=False).returncode == 0

    def test_invocation_log(self, pub):
        log = pub / 'calls.log'
        run_mock(pub, 'list', '--with-titles', extra_env={'MOCK_SRE_LOG': str(log)})
        run_mock(pub, 'bogus', extra_env={'MOCK_SRE_LOG': str(log), 'SRE_IN_RECORDER': '1'})
        lines = [json.loads(line) for line in log.read_text().splitlines()]
        assert [entry['argv'] for entry in lines] == [['--user', 'list', '--with-titles'], ['--user', 'bogus']]
        assert lines[0]['env'] == {'SUDO_USER': STUDENT, 'USER_USERNAME': STUDENT, 'LOGNAME': 'root',
                                   'TERM': 'xterm'}
        assert 'SUDO_COMMAND' not in lines[0]['env']
        assert lines[1]['env']['SRE_IN_RECORDER'] == '1'
        assert (lines[0]['username'], lines[0]['user_mode']) == (STUDENT, True)
        run_mock(pub, 'list', user=False, extra_env={'MOCK_SRE_LOG': str(log)})
        last = json.loads(log.read_text().splitlines()[-1])
        assert (last['username'], last['user_mode']) == (last['env']['LOGNAME'], False)

    def test_main_function_in_process(self, pub, capsys):
        spec = importlib.util.spec_from_file_location('mock_sre_module', MOCK)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        before = params.sre_pub_dir, params.sre_projects_dir
        env = {'SRE_PUB_DIR': str(pub), 'LOGNAME': 'root'}
        assert module.main(['list'], env) == 0
        assert json.loads(capsys.readouterr().out) == module.DEFAULT_LAB_LIST[:2]   # the exam-only lab left out
        assert module.main(['bogus'], env) == 2
        assert module.main(['--user', 'list'], env) == 1   # no SUDO_USER
        assert 'invalid username' in capsys.readouterr().err
        assert (params.sre_pub_dir, params.sre_projects_dir) == before   # the patched paths are restored


# ---------------------------------------------------------------------------------------------
# list
# ---------------------------------------------------------------------------------------------

class TestList:
    def test_default_labs(self, pub):
        completed = run_mock(pub, 'list')
        assert completed.returncode == 0
        assert json.loads(completed.stdout) == ['sre/dhcp.py', 's4/tp_ssh']
        assert completed.stderr == b''

    def test_with_titles(self, pub):
        """The tree in display order like the real CLI: a directory entry before its content."""
        completed = run_mock(pub, 'list', '--with-titles')
        assert json.loads(completed.stdout) == [
            {'name': 's4', 'title': None, 'kind': 'dir', 'sort': 'name'},
            {'name': 's4/tp_ssh', 'title': None, 'kind': 'lab', 'sort': 'name'},
            {'name': 'sre', 'title': None, 'kind': 'dir', 'sort': 'name'},
            {'name': 'sre/dhcp.py', 'title': {'en': 'DHCP lab', 'fr': 'TP DHCP'}, 'kind': 'lab',
             'sort': 'name'},
        ]

    def test_mock_lab_list(self, pub):
        labs = ['a/b.py', 'c', 'd/e']
        completed = run_mock(pub, 'list', '--with-titles', extra_env={'MOCK_LAB_LIST': json.dumps(labs)})
        data = json.loads(completed.stdout)
        assert [entry['name'] for entry in data] == ['a', 'a/b.py', 'd', 'd/e', 'c']
        assert [entry['kind'] for entry in data] == ['dir', 'lab', 'dir', 'lab', 'lab']
        titles = {entry['name']: entry['title'] for entry in data}
        assert titles == {'a': None, 'a/b.py': {'en': 'DHCP lab', 'fr': 'TP DHCP'}, 'd': None,
                          'd/e': None, 'c': None}

    def test_readmes(self, pub):
        """`--with-readmes`: the texts of MOCK_LAB_READMES on the directory entries, the top
        directory as a first entry of its own, like the real CLI; nothing without the flag, nor
        by default, and the flag needs `--with-titles`."""
        readmes = {'': {'': '# Welcome'}, 'sre': {'': '# Shipped labs', 'fr': '# TP fournis'},
                   'gone': {'': 'not in the list'}, 'sre/dhcp.py': {'': 'a lab, not a directory'}}
        env = {'MOCK_LAB_READMES': json.dumps(readmes)}
        plain = json.loads(run_mock(pub, 'list', '--with-titles').stdout)
        assert json.loads(run_mock(pub, 'list', '--with-titles', extra_env=env).stdout) == plain
        assert json.loads(run_mock(pub, 'list', '--with-titles', '--with-readmes').stdout) == plain
        data = json.loads(run_mock(pub, 'list', '--with-titles', '--with-readmes', extra_env=env).stdout)
        assert data[0] == {'name': '', 'title': None, 'kind': 'dir', 'sort': 'name', 'readme': {'': '# Welcome'}}
        assert [entry['name'] for entry in data[1:]] == [entry['name'] for entry in plain]
        assert {entry['name']: entry['readme'] for entry in data[1:] if 'readme' in entry} == {
            'sre': {'': '# Shipped labs', 'fr': '# TP fournis'}}
        completed = run_mock(pub, 'list', '--with-readmes', extra_env=env)
        assert completed.returncode == 1 and b'--with-titles' in completed.stderr

    def test_weights(self, pub):
        """MOCK_LAB_WEIGHTS: the "weight" `list --with-titles` gives the labs whose titles.json
        stores one (`sre make-titles`), like the real CLI; none by default, never on a
        directory, and the plain list is the names alone."""
        env = {'MOCK_LAB_WEIGHTS': json.dumps({'sre/dhcp.py': 15, 's4/tp_ssh': 2.5, 'sre': 9, 'gone.py': 4})}
        plain = json.loads(run_mock(pub, 'list', '--with-titles').stdout)
        assert all('weight' not in entry for entry in plain)
        data = json.loads(run_mock(pub, 'list', '--with-titles', extra_env=env).stdout)
        assert {entry['name']: entry.get('weight') for entry in data} == {
            's4': None, 's4/tp_ssh': 2.5, 'sre': None, 'sre/dhcp.py': 15}
        assert [{k: v for k, v in entry.items() if k != 'weight'} for entry in data] == plain
        assert json.loads(run_mock(pub, 'list', extra_env=env).stdout) == ['sre/dhcp.py', 's4/tp_ssh']

    def test_languages(self, pub):
        """MOCK_LAB_LANGUAGES: the "languages" `list --with-titles` gives the labs whose
        titles.json tells them (`sre make-titles`), like the real CLI; none by default, never
        on a directory, and the plain list is the names alone."""
        env = {'MOCK_LAB_LANGUAGES': json.dumps({'sre/dhcp.py': ['fr', 'de', 'en'], 's4/tp_ssh': ['en'],
                                                 'sre': ['fr'], 'gone.py': ['fr']})}
        plain = json.loads(run_mock(pub, 'list', '--with-titles').stdout)
        assert all('languages' not in entry for entry in plain)
        data = json.loads(run_mock(pub, 'list', '--with-titles', extra_env=env).stdout)
        assert {entry['name']: entry.get('languages') for entry in data} == {
            's4': None, 's4/tp_ssh': ['en'], 'sre': None, 'sre/dhcp.py': ['fr', 'de', 'en']}
        assert [{k: v for k, v in entry.items() if k != 'languages'} for entry in data] == plain
        assert json.loads(run_mock(pub, 'list', extra_env=env).stdout) == ['sre/dhcp.py', 's4/tp_ssh']

    def test_save_restore(self, pub):
        """MOCK_LAB_SAVE_RESTORE: "save_restore": true of `list --with-titles` on the labs whose
        titles.json says their projects may be saved and restored (`sre make-titles`), like the
        real CLI; on no lab by default, never on a directory nor on the other labs, and the
        plain list is the names alone."""
        env = {'MOCK_LAB_SAVE_RESTORE': json.dumps(['sre/dhcp.py', 'sre', 'gone.py'])}
        plain = json.loads(run_mock(pub, 'list', '--with-titles').stdout)
        assert all('save_restore' not in entry for entry in plain)
        data = json.loads(run_mock(pub, 'list', '--with-titles', extra_env=env).stdout)
        assert {entry['name']: entry.get('save_restore') for entry in data} == {
            's4': None, 's4/tp_ssh': None, 'sre': None, 'sre/dhcp.py': True}
        assert [{k: v for k, v in entry.items() if k != 'save_restore'} for entry in data] == plain
        assert json.loads(run_mock(pub, 'list', extra_env=env).stdout) == ['sre/dhcp.py', 's4/tp_ssh']

    def test_disable_local_run(self, pub):
        """MOCK_LAB_DISABLE_LOCAL_RUN: the labs students start from the web site only, like the
        real CLI: for a student at the host (user mode, not run by the web agent) their entry of
        `list --with-titles` has "disable_local_run": true and `start` / `restore` refuse them;
        nothing changes for the web agent nor for a privileged caller."""
        refusal = b"sre: this lab can only be started from the web site"
        env = {'MOCK_LAB_DISABLE_LOCAL_RUN': json.dumps(['sre/dhcp.py', 'sre', 'gone.py'])}
        web = {**env, 'SRE_ORIGIN': 'web'}
        plain = json.loads(run_mock(pub, 'list', '--with-titles').stdout)
        assert all('disable_local_run' not in entry for entry in plain)
        # a student at the host
        data = json.loads(run_mock(pub, 'list', '--with-titles', extra_env=env).stdout)
        assert {entry['name']: entry.get('disable_local_run') for entry in data} == {
            's4': None, 's4/tp_ssh': None, 'sre': None, 'sre/dhcp.py': True}
        assert [{k: v for k, v in entry.items() if k != 'disable_local_run'} for entry in data] == plain
        assert json.loads(run_mock(pub, 'list', extra_env=env).stdout) == ['sre/dhcp.py', 's4/tp_ssh']
        completed = run_mock(pub, 'start', FIRST_LAB, extra_env=env)
        assert completed.returncode == 1 and completed.stderr.strip() == refusal and events(completed) == []
        start_project(pub, 's4/tp_ssh', extra_env=env)          # a lab that is not named starts
        # the web agent for a browser user, and a privileged caller
        assert json.loads(run_mock(pub, 'list', '--with-titles', extra_env=web).stdout) == plain
        assert json.loads(run_mock(pub, 'list', '--with-titles', user=False, extra_env=env).stdout) == plain
        running_lab_name = start_project(pub, FIRST_LAB, extra_env=web)
        start_project(pub, FIRST_LAB, user=False, extra_env=env)
        # a save of such a project: restored by the web agent, not by a student at the host
        saved = run_mock(pub, 'save', running_lab_name, extra_env=web).stdout
        assert saved.startswith(params.save_file_magic)
        completed = run_mock(pub, 'restore', params.save_stdio_arg, input=saved, extra_env=env)
        assert completed.returncode == 1 and completed.stderr.strip() == refusal and events(completed) == []
        assert run_mock(pub, 'restore', params.save_stdio_arg, input=saved, extra_env=web).returncode == 0
        # sudo ran the command: what the environment says of the origin is the student's
        claimed = {**web, 'SUDO_COMMAND': f'{params.sre_exe} --user start {FIRST_LAB}'}
        completed = run_mock(pub, 'start', FIRST_LAB, extra_env=claimed)
        assert completed.returncode == 1 and completed.stderr.strip() == refusal

    def test_subtitles(self, pub):
        """MOCK_LAB_SUBTITLES: the "subtitle" `list --with-titles` gives the first entry of a
        group of a titles.json in the manual mode, like the real CLI: the entry named has it,
        and the entries of its directory are in the "manual" mode; none by default."""
        routing = {'en': 'Routing', 'fr': 'Routage'}
        env = {'MOCK_LAB_SUBTITLES': json.dumps({'sre': 'Shipped', 'sre/dhcp.py': routing, 'gone/x.py': 'Gone'})}
        plain = json.loads(run_mock(pub, 'list', '--with-titles').stdout)
        assert all('subtitle' not in entry and entry['sort'] == 'name' for entry in plain)
        data = json.loads(run_mock(pub, 'list', '--with-titles', extra_env=env).stdout)
        assert [entry['name'] for entry in data] == [entry['name'] for entry in plain]      # the same order
        assert {entry['name']: (entry['sort'], entry.get('subtitle')) for entry in data} == {
            's4': ('manual', None), 's4/tp_ssh': ('name', None),
            'sre': ('manual', 'Shipped'), 'sre/dhcp.py': ('manual', routing)}
        assert json.loads(run_mock(pub, 'list', extra_env=env).stdout) == ['sre/dhcp.py', 's4/tp_ssh']

    def test_exam_only_labs_need_the_flag(self, pub):
        """The exam-only labs (a component holding one of params.exam_only_affix) are listed with
        --include-exam-only only, which user mode refuses, like the real CLI."""
        completed = run_mock(pub, 'list', '--include-exam-only', user=False)
        assert completed.returncode == 0
        assert json.loads(completed.stdout) == ['sre/dhcp.py', 's4/tp_ssh', 'sre/_EXAM_/exam1.py']
        completed = run_mock(pub, 'list', '--with-titles', '--include-exam-only', user=False)
        names = [entry['name'] for entry in json.loads(completed.stdout)]
        assert names == ['s4', 's4/tp_ssh', 'sre', 'sre/_EXAM_', 'sre/_EXAM_/exam1.py', 'sre/dhcp.py']
        completed = run_mock(pub, 'list', '--include-exam-only')
        assert completed.returncode == 1
        assert completed.stderr.decode().strip() == "sre: you're not allowed to run this command"
        labs = ['x/_DRAFT_/a.py', 'y_OLD_.py', 'z/b.py']
        completed = run_mock(pub, 'list', extra_env={'MOCK_LAB_LIST': json.dumps(labs)})
        assert json.loads(completed.stdout) == ['z/b.py']


# ---------------------------------------------------------------------------------------------
# start
# ---------------------------------------------------------------------------------------------

class TestStart:
    def test_events_stdout_and_exit_code(self, pub):
        completed = run_mock(pub, 'start', FIRST_LAB)
        assert completed.returncode == 0
        assert completed.stdout == b''
        assert phases(completed) == EXPECTED_START_EVENTS
        evs = events(completed)
        assert evs[1]['overall_percent'] == 50
        assert evs[3]['total'] == 3
        assert [e['current'] for e in evs[4:7]] == [1, 2, 3]
        assert all('machine' not in e for e in evs[4:7])   # user mode: no machine names
        assert re.fullmatch(params.running_lab_name_match_pattern, evs[-1]['running_lab_name'])

    def test_privileged_start_names_the_machines(self, pub):
        completed = run_mock(pub, 'start', FIRST_LAB, user=False)
        assert completed.returncode == 0
        assert [e['machine'] for e in events(completed) if e.get('status') == 'progress'] == ['m1', 'm2', 'probe']
        assert params.get_username_from_running_lab_name(events(completed)[-1]['running_lab_name']) == INSTRUCTOR

    def test_project_layout(self, pub, project):
        assert params.get_lab_name_from_running_lab_name(project) == 'sre@dhcp.py'
        assert params.get_username_from_running_lab_name(project) == STUDENT
        d = project_dir(pub, project)
        assert (d / params.info_json_name).is_file()
        assert stat.S_IMODE((d / params.answer_dir_name).stat().st_mode) == 0o777
        assert stat.S_IMODE((d / params.private_dir_name).stat().st_mode) == 0o700
        assert (d / params.private_dir_name / params.files_dir_name).is_dir()
        assert not (d / params.private_dir_name / params.debug_project_marker_name).exists()
        assert not (d / params.private_dir_name / params.instructor_mode_marker_name).exists()
        assert not (d / params.private_dir_name / 'flavor.json').exists()
        link = d / params.private_dir_name / params.user_public_dir_name
        assert link.is_symlink() and link.resolve() == (pub / 'home' / 'dhcp').resolve()

    def test_concurrent_starts_of_one_lab_take_distinct_home_dirs(self, pub, capsys, monkeypatch):
        """The ``home/<lab>_N`` directory is taken with an atomic mkdir: when another user's start
        of the same lab wins the race for ``home/dhcp_1`` (simulated here), this one takes ``_2``
        instead of crashing (a stress test starts the same lab for many users at once)."""
        spec = importlib.util.spec_from_file_location('mock_sre_module_race', MOCK)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        (pub / 'home' / 'dhcp').mkdir(parents=True)
        real_mkdir, raced = os.mkdir, []

        def mkdir(path, *args, **kwargs):
            if str(path).endswith('/home/dhcp_1') and not raced:
                raced.append(path)             # the other start created it between our attempts
                real_mkdir(path, *args, **kwargs)
                raise FileExistsError(path)
            return real_mkdir(path, *args, **kwargs)
        monkeypatch.setattr(os, 'mkdir', mkdir)
        env = {'SRE_PUB_DIR': str(pub), 'LOGNAME': 'root', 'SUDO_USER': 'bob', 'USER_USERNAME': 'bob'}
        assert module.main(['--user', 'start', FIRST_LAB], env) == 0
        capsys.readouterr()
        assert raced
        projects = [p for p in (pub / 'projects').iterdir() if p.is_dir()]
        assert len(projects) == 1 and params.get_username_from_running_lab_name(projects[0].name) == 'bob'
        link = projects[0] / params.private_dir_name / params.user_public_dir_name
        assert link.resolve() == (pub / 'home' / 'dhcp_2').resolve()
        assert sorted(p.name for p in (pub / 'home').iterdir()) == ['dhcp', 'dhcp_1', 'dhcp_2']

    def test_two_users_start_the_same_lab_at_once(self, pub):
        procs = [subprocess.Popen(_argv('start', FIRST_LAB, user=True), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  stdin=subprocess.DEVNULL,
                                  env=_env(pub, True, {'SUDO_USER': user, 'USER_USERNAME': user}))
                 for user in ('alice', 'bob')]
        for p in procs:
            p.communicate(timeout=60)
            assert p.returncode == 0
        assert sorted(p.name for p in (pub / 'home').iterdir()) == ['dhcp', 'dhcp_1']
        assert len([p for p in (pub / 'projects').iterdir() if (p / params.info_json_name).is_file()]) == 2

    def test_info_json_is_a_complete_info_lab(self, pub, project):
        text = (project_dir(pub, project) / params.info_json_name).read_text()
        info = InfoLab.from_json(text)   # every key of a real info.json, the real classes read it back
        raw = json.loads(text)
        assert set(raw) >= {'lab_name', 'lab_hash', 'title', 'informations', 'export_kathara_project',
                            'allow_self_grade', 'machines', 'questions', 'delay_between_self_grade',
                            'eval_interval_without_exam_mode', 'eval_before_exit', 'user_allowed_states',
                            'debug_project', 'instructor_mode', 'allow_save_restore', 'export_schema_pdf', 'admin_only_states',
                            'default_language', 'network_colors', 'network_shapes', 'show_nat_network',
                            'nat_network_name', 'nat_network_color', 'host_network_exploded',
                            'host_network_edge_relative_length', 'schema_splines', 'schema_overlap', 'switches'}
        assert info.lab_name == 'sre@dhcp.py'
        assert info.title == {'en': 'DHCP lab', 'fr': 'TP DHCP'}
        assert set(info.informations) == {'en', 'fr'}
        assert [(m.name, m.hidden, m.allow_connection) for m in info.machines] == [('m1', False, True),
                                                                                   ('m2', False, False)]
        # InfoLab.from_json keeps the interfaces as dicts
        assert [(i['network'], i['interface_name']) for i in info.machines[0].interfaces] == [('lan', 'eth0'), ('dmz', 'eth1')]
        assert [(s.name, s.mode, s.allow_connection) for s in info.switches] == [
            ('lan', params.network_mode_managed, True), ('dmz', params.network_mode_switch, True)]
        assert [q.question_type for q in info.questions] == [QuestionType.TEXT.value, QuestionType.FORM.value]
        assert [q.order for q in info.questions] == [100, 200]
        form = info.questions[1]
        assert '@@{ip:[0-9.]+}@@' in form.description['en'] and '@@{ok:?}@@' in form.description['fr']
        assert form.fields == [{'name': 'ip', 'regex': '[0-9.]+'}, {'name': 'ok', 'checkbox': False}]
        assert info.user_allowed_states == {'final': {'en': 'Solution', 'fr': 'Solution'}}
        assert info.admin_only_states == []
        assert (info.allow_self_grade, info.eval_interval_without_exam_mode, info.eval_before_exit,
                info.delay_between_self_grade, info.allow_save_restore, info.export_kathara_project) == (
                   True, 0, False, 5, True, True)
        assert (info.debug_project, info.instructor_mode) == (False, False)
        assert info.default_language == 'en'

    def test_title_of_the_other_labs_is_the_lab_name(self, pub):
        running_lab_name = start_project(pub, 's4/tp_ssh')
        assert info_of(pub, running_lab_name)['title'] == {'en': 's4@tp_ssh'}

    def test_unknown_lab(self, pub):
        completed = run_mock(pub, 'start', 'nowhere/lab.py')
        assert completed.returncode == 1
        assert completed.stderr.decode().strip() == "sre: lab 'nowhere/lab.py' does not exist"
        assert not (pub / 'projects').exists()

    @pytest.mark.parametrize('args, message', [
        (['-p', PATH_LAB], '--user and --path options are mutually exclusive'),
        (['--debug-project', FIRST_LAB], '--debug-project is not available in user mode'),
        (['--debug-web-project', FIRST_LAB], '--debug-web-project is not available in user mode'),
        (['--instructor-mode', FIRST_LAB], '--instructor-mode is not available in user mode'),
        (['--set-flavor-name', 'hard', FIRST_LAB], '--set-flavor-name is not available in user mode'),
        (['--xauth-file', '/tmp/x', FIRST_LAB], '--xauth-file is only available to privileged users'),
        ([FIRST_LAB, '2'], 'data_version argument is only available to privileged users'),
        (['-d', '/tmp/x', FIRST_LAB], '--data is only available to privileged users'),
    ])
    def test_privileged_options_refused_in_user_mode(self, pub, args, message):
        completed = run_mock(pub, 'start', *args)
        assert completed.returncode == 1
        assert completed.stderr.decode().strip() == f'sre: {message}'
        assert events(completed) == []

    def test_debug_project_in_privileged_mode(self, pub):
        running_lab_name = start_project(pub, '--debug-project', PATH_LAB, user=False)
        assert params.get_lab_name_from_running_lab_name(running_lab_name) == '@labs@x@dhcp.py'
        d = project_dir(pub, running_lab_name) / params.private_dir_name
        assert (d / params.debug_project_marker_name).is_file()
        assert not (d / params.instructor_mode_marker_name).exists()
        info = info_of(pub, running_lab_name)
        assert info['debug_project'] is True and info['instructor_mode'] is False
        assert [(m['name'], m['hidden']) for m in info['machines']] == [('m1', False), ('m2', False), ('probe', True)]

    def test_every_project_has_its_data_file(self, pub):
        """``.private/data.json``, as the real `sre start` writes it for every project: the Data
        of the lab in the envelope of ``Data0.to_json()``, readable by its owner alone (what the
        web agent shows an instructor in the Data tab of a debug project)."""
        from mock_sre import STUB_DATA, STUB_DATA_TYPE, STUB_DATA_SECRET
        for args, user in (([FIRST_LAB], True), (['--debug-web-project', FIRST_LAB], False)):
            running_lab_name = start_project(pub, *args, user=user)
            path = Path(params.private_dir_name) / params.data_json_name
            data_file = project_dir(pub, running_lab_name) / path
            assert stat.S_IMODE(data_file.stat().st_mode) == 0o600
            assert stat.S_IMODE(data_file.parent.stat().st_mode) == 0o700
            assert json.loads(data_file.read_text()) == {params.data_json_type_key: STUB_DATA_TYPE,
                                                         params.data_json_data_key: STUB_DATA}
            assert STUB_DATA['secret'] == STUB_DATA_SECRET
            # the public description of the project holds nothing of it
            assert STUB_DATA_SECRET not in (project_dir(pub, running_lab_name) / params.info_json_name).read_text()

    def test_debug_web_project_in_privileged_mode(self, pub):
        """--debug-web-project (what the web agent runs): the same debug project, the lab given by
        its name: the lab name of the catalog, not a path; the exam-only labs accepted."""
        running_lab_name = start_project(pub, '--debug-web-project', FIRST_LAB, user=False)
        assert params.get_lab_name_from_running_lab_name(running_lab_name) == FIRST_LAB.replace('/', '@')
        d = project_dir(pub, running_lab_name) / params.private_dir_name
        assert (d / params.debug_project_marker_name).is_file()
        assert not (d / params.instructor_mode_marker_name).exists()
        info = info_of(pub, running_lab_name)
        assert info['debug_project'] is True and info['instructor_mode'] is False
        assert [(m['name'], m['hidden']) for m in info['machines']] == [('m1', False), ('m2', False), ('probe', True)]
        # an exam-only lab, with the instructor mode on top
        both = start_project(pub, '--debug-web-project', '--instructor-mode', 'sre/_EXAM_/exam1.py', user=False)
        assert params.get_lab_name_from_running_lab_name(both) == 'sre@_EXAM_@exam1.py'
        assert info_of(pub, both)['debug_project'] is True and info_of(pub, both)['instructor_mode'] is True
        # a path or --debug-project with it is refused; the argument is a lab name
        for args in (['--debug-web-project', '-p', PATH_LAB], ['--debug-web-project', '--debug-project', PATH_LAB]):
            completed = run_mock(pub, 'start', *args, user=False)
            assert completed.returncode == 1 and events(completed) == []
            assert completed.stderr.decode().strip() == \
                'sre: --debug-web-project and --path/--debug-project are mutually exclusive'
        completed = run_mock(pub, 'start', '--debug-web-project', PATH_LAB, user=False)
        assert completed.returncode == 1
        assert completed.stderr.decode().strip() == f"sre: lab '{PATH_LAB}' does not exist"

    def test_instructor_mode_in_privileged_mode(self, pub):
        running_lab_name = start_project(pub, '--instructor-mode', FIRST_LAB, user=False)
        d = project_dir(pub, running_lab_name) / params.private_dir_name
        assert (d / params.instructor_mode_marker_name).is_file()
        assert not (d / params.debug_project_marker_name).exists()
        info = info_of(pub, running_lab_name)
        assert info['instructor_mode'] is True and info['debug_project'] is False
        assert [m['name'] for m in info['machines']] == ['m1', 'm2']   # hidden machines stay hidden

    def test_a_hidden_lab_does_not_exist_for_a_student_at_the_host(self, pub):
        """Like the real CLI: `start` and `restore` take a hidden lab (an exam-only one) from
        everybody but a student at the host (user mode, not run by the web agent), who reads the
        line of a name that names nothing; the web agent, which checks the lab itself, and a
        privileged caller start it."""
        hidden, web = 'sre/_EXAM_/exam1.py', {'SRE_ORIGIN': 'web'}

        def said(completed):
            return completed.returncode, completed.stderr.decode(), events(completed)

        assert said(run_mock(pub, 'start', hidden)) == (1, f"sre: lab '{hidden}' does not exist\n", [])
        # ... which is what a name that names nothing gives, to that student and to anybody else
        for user in (True, False):
            assert said(run_mock(pub, 'start', 'sre/_EXAM_/none.py', user=user)) == (
                1, "sre: lab 'sre/_EXAM_/none.py' does not exist\n", [])
        # sudo ran the command: what the environment says of the origin is the student's
        claimed = {**web, 'SUDO_COMMAND': f'{params.sre_exe} --user start {hidden}'}
        assert said(run_mock(pub, 'start', hidden, extra_env=claimed)) == (
            1, f"sre: lab '{hidden}' does not exist\n", [])
        assert not (pub / 'projects').exists()
        # the web agent for a browser user, and a privileged caller
        running_lab_name = start_project(pub, hidden, extra_env=web)
        assert params.get_lab_name_from_running_lab_name(running_lab_name) == 'sre@_EXAM_@exam1.py'
        start_project(pub, hidden, user=False)
        # a save of such a project: restored by the web agent and by a privileged caller, not by
        # a student at the host
        saved = run_mock(pub, 'save', running_lab_name, extra_env=web).stdout
        assert saved.startswith(params.save_file_magic)
        assert said(run_mock(pub, 'restore', params.save_stdio_arg, input=saved)) == (
            1, f"sre: lab '{hidden}' does not exist\n", [])
        assert said(run_mock(pub, 'restore', params.save_stdio_arg, input=saved, extra_env=claimed))[0] == 1
        assert len(list((pub / 'projects').iterdir())) == 2
        assert run_mock(pub, 'restore', params.save_stdio_arg, input=saved, extra_env=web).returncode == 0
        assert run_mock(pub, 'restore', params.save_stdio_arg, input=saved, user=False).returncode == 0
        assert len(list((pub / 'projects').iterdir())) == 4

    def test_set_flavor_name_in_privileged_mode(self, pub):
        running_lab_name = start_project(pub, '--set-flavor-name', 'hard', FIRST_LAB, user=False,
                                         extra_env={'MOCK_FLAVOR_FORM': 'x'})
        flavor_file = project_dir(pub, running_lab_name) / params.private_dir_name / 'flavor.json'
        assert json.loads(flavor_file.read_text()) == {'@preset': 'hard'}
        completed = run_mock(pub, 'start', '--set-flavor-name', 'nope', FIRST_LAB, user=False,
                             extra_env={'MOCK_FLAVOR_PRESETS': '["easy", "hard"]'})
        assert completed.returncode == 1
        assert completed.stderr.decode().strip() == "sre: Flavor has no preset named 'nope'"
        assert events(completed) == []

    def test_flavor_form_needed(self, pub):
        form = 'Clients: @@{nb:[0-9]+}@@'
        completed = run_mock(pub, 'start', FIRST_LAB, extra_env={'MOCK_FLAVOR_FORM': form})
        assert completed.returncode == params.exit_code_flavor_form_needed
        assert events(completed) == [{'phase': 'flavor_form', 'status': 'needed', 'form': form,
                                      'form_size': [640, 480]}]
        assert not (pub / 'projects').exists()

    def test_flavor_form_is_never_asked_in_privileged_mode(self, pub):
        completed = run_mock(pub, 'start', FIRST_LAB, user=False, extra_env={'MOCK_FLAVOR_FORM': 'x'})
        assert completed.returncode == 0
        assert phases(completed) == EXPECTED_START_EVENTS

    def test_flavor_refused(self, pub):
        completed = run_mock(pub, 'start', '--flavor-json', '{"nb": 9}', FIRST_LAB,
                             extra_env={'MOCK_FLAVOR_REFUSE': 'Max 5', 'MOCK_FLAVOR_FORM': 'x'})
        assert completed.returncode == params.exit_code_flavor_not_allowed
        assert events(completed) == [{'phase': 'flavor_error', 'message': 'Max 5'}]
        assert not (pub / 'projects').exists()

    def test_flavor_json_is_stored_and_skips_the_form(self, pub):
        running_lab_name = start_project(pub, '--flavor-json', '{"nb": 2, "mode": "easy"}', FIRST_LAB,
                                         extra_env={'MOCK_FLAVOR_FORM': 'x'})
        flavor_file = project_dir(pub, running_lab_name) / params.private_dir_name / 'flavor.json'
        assert json.loads(flavor_file.read_text()) == {'nb': 2, 'mode': 'easy'}

    def test_flavor_key_values(self, pub):
        # --flavor takes every following word (nargs='+', like the real parser): the lab comes first
        running_lab_name = start_project(pub, FIRST_LAB, '--flavor', 'nb:2', 'mode:easy')
        flavor_file = project_dir(pub, running_lab_name) / params.private_dir_name / 'flavor.json'
        assert json.loads(flavor_file.read_text()) == {'nb': '2', 'mode': 'easy'}

    def test_invalid_flavor_json(self, pub):
        completed = run_mock(pub, 'start', '--flavor-json', '{nb', FIRST_LAB)
        assert completed.returncode == 1
        assert b'--flavor-json' in completed.stderr

    def test_start_delay(self, pub):
        t0 = time.monotonic()
        completed = run_mock(pub, 'start', FIRST_LAB, extra_env={'MOCK_START_DELAY': '0.05'})
        assert completed.returncode == 0
        assert time.monotonic() - t0 >= 7 * 0.05
        assert phases(completed) == EXPECTED_START_EVENTS

    def test_two_instances_of_the_same_lab(self, pub):
        first = start_project(pub, FIRST_LAB)
        second = start_project(pub, FIRST_LAB)
        assert first != second
        assert project_dir(pub, first).is_dir() and project_dir(pub, second).is_dir()
        assert sorted(p.name for p in (pub / 'home').iterdir()) == ['dhcp', 'dhcp_1']


# ---------------------------------------------------------------------------------------------
# eval
# ---------------------------------------------------------------------------------------------

class TestEval:
    def test_unknown_running_lab(self, pub, project):
        for name in ('20200101000000@@@sre@dhcp.py@@@nobody', project[4:], 'dhcp'):   # no substring resolution
            completed = run_mock(pub, 'eval', '--auto-eval', name)
            assert completed.returncode == 1
            assert completed.stderr.decode().startswith('sre: unknown running lab')
        assert not (pub / 'archives').exists()

    def test_auto_eval_prints_the_grades_and_archives(self, pub, project):
        completed = run_mock(pub, 'eval', '--auto-eval', project)
        assert completed.returncode == 0
        result = json.loads(completed.stdout)
        assert result[params.running_lab_name_keyword] == project
        assert result[params.login_keyword] == STUDENT
        assert result[params.hostname_keyword]
        assert result[params.eval_date_keyword]
        grades = result['grades']
        assert [(g['title'], g['grade'], g['max_grade'], g['grade_part'], g['bonus']) for g in grades] == [
            ('Default route of m1', 2, 2, 'Routing', False),
            ('Address of m2', 1.5, 3, 'Routing', False),
            ('IPv6 route of m1', 1, 1, None, True)]
        assert set(grades[0]) == {'title', 'max_grade', 'grade', 'grade_letter', 'description', 'scope',
                                  'grade_part', 'bonus'}
        assert [p['title'] for p in result['grade_parts']] == ['Routing']
        assert result['mark'] == 18.0 and result['maximum_mark'] == params.default_maximum_mark
        assert result['delay_before_self_grade'] == 0
        archives = list((pub / 'archives').iterdir())
        assert len(archives) == 1
        assert re.fullmatch(params.archive_name_match_pattern, archives[0].name).group(2) == project
        # a real archive (zstandard + msgpack), with the keys of Grade0.save_tests_on_file
        raw = read_archive(str(archives[0]))
        assert raw[params.running_lab_name_keyword] == project
        assert raw[params.eval_date_keyword] == result[params.eval_date_keyword]
        assert raw['answers'][params.login_keyword] == STUDENT
        assert raw['answers'][params.auto_eval_count_keyword] == 1
        assert [g['title'] for g in raw['grade_list']] == [g['title'] for g in grades]
        assert (raw['total_grade_exo_eval'], raw['total_max_exo_eval'], raw['mark_exo_eval']) == (4.5, 5, 18.0)
        assert raw['errors'] == () and raw['maximum_mark'] == params.default_maximum_mark
        # the tests keyed by (machine, step) / (command, timeout) tuples, as Grade0 keeps them
        assert raw['tests'][('m1', 1)][('cat /etc/hostname', 10)] == ('m1\n', 0)
        assert not (project_dir(pub, project) / params.private_dir_name / params.eval_in_progress_name).exists()
        assert not (pub / 'last_self_grades').exists()   # no cooldown without MOCK_COOLDOWN
        # the self-evaluation counted like sre does: one line of .private/auto_eval.log
        log = project_dir(pub, project) / params.private_dir_name / params.auto_eval_log_name
        assert log.read_text().splitlines() == [result[params.eval_date_keyword]]

    def test_archive_errors_from_the_environment(self, pub, project):
        completed = run_mock(pub, 'eval', project, extra_env={'MOCK_EVAL_ERRORS': '[["ERROR", "m1 down"], ["WARNING", "slow"]]'})
        assert completed.returncode == 0
        raw = read_archive(str(next((pub / 'archives').iterdir())))
        assert raw['errors'] == (('ERROR', 'm1 down'), ('WARNING', 'slow'))

    def test_eval_without_auto_eval_prints_nothing_but_archives(self, pub, project):
        completed = run_mock(pub, 'eval', project)
        assert completed.returncode == 0
        assert completed.stdout == b''
        assert len(list((pub / 'archives').iterdir())) == 1
        assert not (project_dir(pub, project) / params.private_dir_name / params.auto_eval_log_name).exists()

    def test_privileged_eval_prints_the_grades(self, pub, project):
        completed = run_mock(pub, 'eval', project, user=False)
        assert completed.returncode == 0
        assert json.loads(completed.stdout)['grades']
        assert not (project_dir(pub, project) / params.private_dir_name / params.auto_eval_log_name).exists()

    def test_save_records(self, pub, project):
        """``--save-records`` as the real one: the web agent alone in user mode, the last file
        kept, nothing while the last save is recent (``if-due``)."""
        def saved():
            return sorted(p for p in (pub / 'archives').glob('*__records.tar.gz'))

        records = project_dir(pub, project) / params.private_dir_name / 'records'
        records.mkdir()
        (records / 'm1_20261217090000.cast').write_text('{"version": 2}\n')
        web = {params.sre_origin_env_variable: params.origin_web}
        refused = run_mock(pub, 'eval', '--save-records', 'now', project)
        assert refused.returncode == 1 and b'--save-records is not allowed in user mode' in refused.stderr
        assert run_mock(pub, 'eval', project, extra_env=web).returncode == 0 and saved() == []
        assert run_mock(pub, 'eval', '--save-records', 'if-due', project, extra_env=web).returncode == 0
        first, = saved()
        with tarfile.open(first) as tar:
            assert any(name.endswith('m1_20261217090000.cast') for name in tar.getnames())
        # the date of the last save is the one of its name
        old = first.with_name('20200101000000' + first.name[14:])
        first.rename(old)
        assert run_mock(pub, 'eval', '--save-records', 'if-due', project, extra_env=web).returncode == 0
        recent, = saved()
        assert recent != old
        earlier = recent.with_name(params.datetime_to_string(datetime.datetime.now() - datetime.timedelta(seconds=30))
                                   + recent.name[14:])
        recent.rename(earlier)
        assert run_mock(pub, 'eval', '--save-records', 'if-due', project, extra_env=web).returncode == 0
        assert saved() == [earlier]
        assert run_mock(pub, 'eval', '--save-records', 'now', project, extra_env=web).returncode == 0
        last, = saved()
        assert last != earlier

    def test_archives_by_day(self, pub, project):
        """MOCK_ARCHIVES_BY_DAY: the archive directory has one subdirectory per day, as an entry
        of archive_dirs ending with `@@@day` gives the real one; the recordings go there too."""
        env = {'MOCK_ARCHIVES_BY_DAY': '1', params.sre_origin_env_variable: params.origin_web}
        days = {params.archive_day(datetime.datetime.now())}
        assert run_mock(pub, 'eval', '--auto-eval', project, extra_env=env).returncode == 0
        days.add(params.archive_day(datetime.datetime.now()))      # a run across midnight
        day, = (p for p in (pub / 'archives').iterdir())
        assert day.is_dir() and day.name in days
        first, = day.iterdir()
        assert params.archive_day_of_name(first.name) == day.name
        assert read_archive(str(first))['answers'][params.auto_eval_count_keyword] == 1
        # the archives of before are counted in the day directories too
        earlier = day.with_name('2020-01-01')
        earlier.mkdir()
        first.rename(earlier / ('20200101000000' + first.name[14:]))
        assert run_mock(pub, 'eval', '--auto-eval', project, extra_env=env).returncode == 0
        second, = day.iterdir()
        assert read_archive(str(second))['answers'][params.auto_eval_count_keyword] == 2
        records = project_dir(pub, project) / params.private_dir_name / 'records'
        records.mkdir()
        (records / 'm1_20261217090000.cast').write_text('{"version": 2}\n')
        assert run_mock(pub, 'eval', '--save-records', 'now', project, extra_env=env).returncode == 0
        assert not list((pub / 'archives').glob('*__records.tar.gz'))
        assert len(list((pub / 'archives').glob('*/*__records.tar.gz'))) == 1
        # without the variable: the directory itself, as before
        assert run_mock(pub, 'eval', project).returncode == 0
        assert len([p for p in (pub / 'archives').iterdir() if p.is_file()]) == 1
    @pytest.mark.parametrize('suffix', ['@@@day', '@@@daystart', '@@@start', '@@@day@@@start', '@@@daystart@@@start'])
    def test_archives_with_suffixes(self, pub, project, suffix):
        """MOCK_ARCHIVES_SUFFIX: the archive directory has the subdirectories an entry of
        archive_dirs with these suffixes gives the real one (the day of the evaluation or of the
        start of the project, the project, both); the recordings go there too, the evaluations
        of before are counted wherever they are, and the day above the directory of a project
        gets the time of each archive, as Grade0.save_tests() gives it.  It wins over
        MOCK_ARCHIVES_BY_DAY."""
        env = {'MOCK_ARCHIVES_SUFFIX': suffix, 'MOCK_ARCHIVES_BY_DAY': '1',
               params.sre_origin_env_variable: params.origin_web}
        base = pub / 'archives'
        entry = str(base) + suffix

        def where(path) -> tuple:
            """The subdirectories the real sre gives the file *path* (its name says when)."""
            return tuple(params.archive_write_levels(entry, params.string_to_datetime(path.name[:14]), project)[1])

        from mock_sre import archives_suffix
        assert archives_suffix(env) == suffix and archives_suffix({'MOCK_ARCHIVES_BY_DAY': '1'}) == '@@@day'
        assert archives_suffix({}) == '' and archives_suffix({'MOCK_ARCHIVES_SUFFIX': ''}) == ''
        assert run_mock(pub, 'eval', '--auto-eval', project, extra_env=env).returncode == 0
        first, = base.rglob('*.zst')
        assert first.parent.relative_to(base).parts == where(first) != ()
        assert read_archive(str(first))['answers'][params.auto_eval_count_keyword] == 1
        # an evaluation of before left directly in the directory (the entry had no suffix then) is counted
        earlier = base / ('20200101000000' + first.name[14:])
        first.rename(earlier)
        levels = where(first)
        if len(levels) == 2:
            os.utime(base / levels[0], (1e9, 1e9))                  # the day, as if nothing was written since
        assert run_mock(pub, 'eval', '--auto-eval', project, extra_env=env).returncode == 0
        second, = (p for p in base.rglob('*.zst') if p != earlier)
        assert second.parent.relative_to(base).parts == where(second)
        assert read_archive(str(second))['answers'][params.auto_eval_count_keyword] == 2
        if len(levels) == 2 and where(second) == levels:
            assert (base / levels[0]).stat().st_mtime > 1e9 + 1     # written in the project: the day is told
        records = project_dir(pub, project) / params.private_dir_name / 'records'
        records.mkdir()
        (records / 'm1_20261217090000.cast').write_text('{"version": 2}\n')
        assert run_mock(pub, 'eval', '--save-records', 'now', project, extra_env=env).returncode == 0
        saved, = base.rglob('*__records.tar.gz')
        assert saved.parent.relative_to(base).parts == where(saved)
        assert sorted(p.name for p in base.iterdir() if p.is_file()) == [earlier.name]


    def test_no_mark_prints_letters_in_user_mode(self, pub, project):
        """MOCK_NO_MARK (the lab's no_mark_on_self_grade): letters and no mark for
        `--user eval --auto-eval`, numbers for a privileged eval and in every archive."""
        env = {'MOCK_NO_MARK': '1'}
        result = json.loads(run_mock(pub, 'eval', '--auto-eval', project, extra_env=env).stdout)
        assert [(g['grade_letter'], g['grade'], g['max_grade'], g['bonus']) for g in result['grades']] == \
            [('OK', None, None, False), ('MEH', None, None, False), ('OK', None, None, True)]
        assert result['mark'] is None and result['maximum_mark'] is None
        privileged = json.loads(run_mock(pub, 'eval', project, user=False, extra_env=env).stdout)
        assert [g['grade_letter'] for g in privileged['grades']] == [None] * 3 and privileged['mark'] == 18.0
        archives = list((pub / 'archives').iterdir())   # one or two: a name per second
        assert archives
        for archive in archives:
            assert [g['grade'] for g in read_archive(str(archive))['grade_list']] == [2, 1.5, 1]

    def test_lock_file_while_evaluating(self, pub, project):
        lock = project_dir(pub, project) / params.private_dir_name / params.eval_in_progress_name
        proc = subprocess.Popen(_argv('eval', '--auto-eval', project), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                stdin=subprocess.DEVNULL, env=_env(pub, True, {'MOCK_EVAL_DELAY': '2'}))
        try:
            deadline = time.monotonic() + 10
            while not lock.exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            assert lock.exists(), 'the lock file was never created'
            assert int(lock.read_text()) == proc.pid
            assert proc.poll() is None   # still evaluating
            out, _ = proc.communicate(timeout=30)
        finally:
            proc.kill()
        assert proc.returncode == 0
        assert json.loads(out)['grades']
        assert not lock.exists()

    def test_cooldown(self, pub, project):
        env = {'MOCK_COOLDOWN': '60'}
        first = run_mock(pub, 'eval', '--auto-eval', project, extra_env=env)
        assert first.returncode == 0
        assert json.loads(first.stdout)['delay_before_self_grade'] == 60
        ts_file = pub / 'last_self_grades' / f'sre@dhcp.py@@@{STUDENT}'
        assert ts_file.is_file()
        second = run_mock(pub, 'eval', '--auto-eval', project, extra_env=env)
        assert second.returncode == 0
        answer = json.loads(second.stdout)
        assert answer['grades'] is None
        assert 0 < answer['delay_before_self_grade'] <= 60
        assert len(list((pub / 'archives').iterdir())) == 1   # the second call did not evaluate
        log = project_dir(pub, project) / params.private_dir_name / params.auto_eval_log_name
        assert len(log.read_text().splitlines()) == 1        # nor counted
        # an older timestamp lets the next evaluation through
        os.utime(ts_file, (time.time() - 120, time.time() - 120))
        third = run_mock(pub, 'eval', '--auto-eval', project, extra_env=env)
        result = json.loads(third.stdout)
        assert result['grades']
        assert len(log.read_text().splitlines()) == 2
        # the archive of this evaluation (same name as the first one's when both ran in the same second)
        archives = list((pub / 'archives').iterdir())
        assert result[params.eval_date_keyword] in {read_archive(str(a))[params.eval_date_keyword] for a in archives}

    def test_cooldown_is_per_lab_and_owner(self, pub, project):
        env = {'MOCK_COOLDOWN': '60'}
        run_mock(pub, 'eval', '--auto-eval', project, extra_env=env)
        other = start_project(pub, FIRST_LAB, extra_env={'SUDO_USER': 'durand', 'USER_USERNAME': 'durand'})
        completed = run_mock(pub, 'eval', '--auto-eval', other,
                             extra_env={**env, 'SUDO_USER': 'durand', 'USER_USERNAME': 'durand'})
        assert json.loads(completed.stdout)['grades']
        assert sorted(p.name for p in (pub / 'last_self_grades').iterdir()) == [
            f'sre@dhcp.py@@@{STUDENT}', 'sre@dhcp.py@@@durand']

    def test_no_cooldown_without_auto_eval_nor_in_privileged_mode(self, pub, project):
        env = {'MOCK_COOLDOWN': '60'}
        assert run_mock(pub, 'eval', project, extra_env=env).returncode == 0
        assert run_mock(pub, 'eval', '--auto-eval', project, user=False, extra_env=env).returncode == 0
        assert not (pub / 'last_self_grades').exists()

    def test_a_privileged_evaluation_prints_the_delay_of_the_lab(self, pub, project):
        """As sre: the delay of the lab is in the result whoever runs the evaluation, while the wait
        is for the self-evaluations alone; who reads a result must not take that number for a wait."""
        env = {'MOCK_COOLDOWN': '60'}
        for _ in range(2):          # the second one at once: nothing to wait for
            completed = run_mock(pub, 'eval', project, user=False, extra_env=env)
            result = json.loads(completed.stdout)
            assert completed.returncode == 0 and result['grades']
            assert result['delay_before_self_grade'] == 60
        assert not (pub / 'last_self_grades').exists()
        assert json.loads(run_mock(pub, 'eval', project, user=False).stdout)['delay_before_self_grade'] == 0


# ---------------------------------------------------------------------------------------------
# state
# ---------------------------------------------------------------------------------------------

class TestState:
    def test_final_writes_the_cheat_answers(self, pub, project):
        completed = run_mock(pub, 'state', project, 'final')
        assert completed.returncode == 0
        assert completed.stdout == b'' and completed.stderr == b''
        cheat_file = project_dir(pub, project) / params.answer_dir_name / params.cheat_file_name
        cheat = json.loads(cheat_file.read_text())
        hashes = question_hashes(pub, project)
        assert cheat == {hashes[QuestionType.TEXT.value]: '42',
                         hashes[QuestionType.FORM.value]: json.dumps({'ip': '10.0.0.1', 'ok': True})}
        umask = os.umask(0)
        os.umask(umask)
        assert stat.S_IMODE(cheat_file.stat().st_mode) == 0o666 & ~umask

    def test_question_hashes_are_those_of_the_real_classes(self, pub, project):
        hashes = question_hashes(pub, project)
        assert hashes[QuestionType.TEXT.value] == 'f7fd58354131624a690845418e983a8dbd470b2140ae8565a094ae322bf11b45'
        assert hashes[QuestionType.FORM.value] == '55b1262912b314011ea8ac3a19be3c22cc35f03de72fe53790ceed8a1c36d775'

    def test_initial_removes_the_cheat_answers(self, pub, project):
        run_mock(pub, 'state', project, 'final')
        completed = run_mock(pub, 'state', project, params.initial_state_name)
        assert completed.returncode == 0
        assert not (project_dir(pub, project) / params.answer_dir_name / params.cheat_file_name).exists()

    def test_unknown_state(self, pub, project):
        completed = run_mock(pub, 'state', project, 'bogus')
        assert completed.returncode == 1
        assert completed.stderr.decode().strip() == "sre: unknown state 'bogus'"
        assert run_mock(pub, 'state', '20200101000000@@@x@@@y', 'final').returncode == 1

    def test_operations_log_of_a_debug_project(self, pub):
        running_lab_name = start_project(pub, '--debug-project', PATH_LAB, user=False)
        log = project_dir(pub, running_lab_name) / params.operations_log_name
        assert not log.exists()
        # user mode (the owner), debug project
        assert run_mock(pub, 'state', running_lab_name, 'final', extra_env=AS_OWNER).returncode == 0
        text = log.read_text()
        assert re.match(r'=== \d{4}-\d\d-\d\d \d\d:\d\d:\d\d  state final\n', text)
        assert 'step1 - on m1 : hostname\n    m1\n    exit code 0\n' in text
        run_mock(pub, 'eval', '--auto-eval', running_lab_name, extra_env=AS_OWNER)
        text = log.read_text()
        assert '\n\n=== ' in text and '  evaluation\n' in text
        assert 'grade - [Routing] Default route of m1 : 2 / 2\n' in text

    def test_operations_log_of_an_instructor_mode_project_holds_states_only(self, pub):
        running_lab_name = start_project(pub, '--instructor-mode', FIRST_LAB, user=False)
        log = project_dir(pub, running_lab_name) / params.operations_log_name
        run_mock(pub, 'eval', '--auto-eval', running_lab_name, extra_env=AS_OWNER)
        assert not log.exists()
        run_mock(pub, 'state', running_lab_name, 'final', extra_env=AS_OWNER)
        assert '  state final\n' in log.read_text()

    def test_no_operations_log_for_a_plain_project(self, pub, project):
        run_mock(pub, 'state', project, 'final')
        run_mock(pub, 'eval', '--auto-eval', project)
        assert not (project_dir(pub, project) / params.operations_log_name).exists()


# ---------------------------------------------------------------------------------------------
# connect
# ---------------------------------------------------------------------------------------------

class TestConnect:
    def test_machine_needs_a_tty(self, pub, project):
        completed = run_mock(pub, 'connect', project, 'm1')   # stdin is /dev/null
        assert completed.returncode == 1
        assert completed.stderr.decode().strip() == 'sre: Machine not running'

    def test_closed_machine_is_not_refused_by_sre(self, pub, project):
        # allow_connection is enforced by the GUI / the agent, not by sre
        completed = run_mock(pub, 'connect', project, 'm2')
        assert completed.stderr.decode().strip() == 'sre: Machine not running'

    @pytest.mark.parametrize('device, message', [
        ('m9', 'device m9 is unknown'),
        ('probe', 'device probe is unknown'),           # hidden machine, user mode
        ('dmz', 'device dmz is a switch: it has no console'),
    ])
    def test_unknown_devices(self, pub, project, device, message):
        completed = run_mock(pub, 'connect', project, device)
        assert completed.returncode == 1
        assert completed.stderr.decode().strip() == f'sre: {message}'

    def test_hidden_machine_is_known_in_a_debug_project(self, pub):
        running_lab_name = start_project(pub, '--debug-project', PATH_LAB, user=False)
        completed = run_mock(pub, 'connect', running_lab_name, 'probe', extra_env=AS_OWNER)
        assert completed.stderr.decode().strip() == 'sre: Machine not running'

    def test_unknown_running_lab(self, pub, project):
        completed = run_mock(pub, 'connect', 'dhcp', 'm1')
        assert completed.returncode == 1
        assert completed.stderr.decode().startswith('sre: unknown running lab')

    def test_privileged_options_refused_in_user_mode(self, pub, project):
        for args in (['--shell', '/bin/bash', project, 'm1'], ['--no-records', project, 'm1'],
                     [project, 'm1', '--exec', 'ls'], [project, 'lan', '--exec', 'help']):
            completed = run_mock(pub, 'connect', *args)
            assert completed.returncode == 1
            assert b'not allowed in user mode' in completed.stderr

    def test_privileged_exec_runs_the_command(self, pub, project):
        completed = run_mock(pub, 'connect', project, 'm1', '--exec', 'echo', 'hello', user=False)
        assert completed.returncode == 0
        assert completed.stdout == b'hello\n'

    def test_switch_console_over_pipes(self, pub, project):
        completed = run_mock(pub, 'connect', project, 'lan', input=b'help\n\nvlan/print 10\necho hi\nexit\nhelp\n')
        assert completed.returncode == 0
        out = completed.stdout.decode()
        assert out.startswith('Switch lan: management console')
        assert out.count('switch> ') == 5          # help, empty line, vlan/print, echo, exit
        assert out.count('\nok\n') + out.count(' ok\n') == 2   # help and vlan/print; echo is refused
        assert "error: command 'echo' is not allowed" in completed.stderr.decode()

    def test_switch_console_ends_at_the_end_of_input(self, pub, project):
        completed = run_mock(pub, 'connect', project, 'lan', input=b'help\n')
        assert completed.returncode == 0
        assert completed.stdout.decode().count('ok') == 1

    def test_switch_console_accepts_any_command_in_privileged_mode(self, pub, project):
        completed = run_mock(pub, 'connect', project, 'lan', user=False, input=b'port/create 7\nquit\n')
        assert completed.returncode == 0
        assert 'ok' in completed.stdout.decode()
        assert completed.stderr == b''

    @pytest.mark.skipif(not os.path.exists('/bin/sh'), reason='no /bin/sh')
    def test_machine_shell_on_a_pty(self, pub, project):
        master, slave = pty.openpty()

        def controlling_tty():
            try:
                fcntl.ioctl(0, termios.TIOCSCTTY, 0)
            except OSError:
                pass

        proc = subprocess.Popen(_argv('connect', project, 'm1'), stdin=slave, stdout=slave, stderr=slave,
                                start_new_session=True, preexec_fn=controlling_tty, env=_env(pub, True))
        os.close(slave)
        output = b''
        try:
            os.write(master, b'echo hi\n')
            os.write(master, b'exit\n')
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                readable, _, _ = select.select([master], [], [], 0.2)
                if readable:
                    try:
                        chunk = os.read(master, 4096)
                    except OSError:   # EIO: the slave side is closed (Linux)
                        break
                    if not chunk:
                        break
                    output += chunk
                elif proc.poll() is not None:
                    break
            proc.wait(timeout=10)
        finally:
            if proc.poll() is None:
                proc.kill()
            os.close(master)
        assert proc.returncode == 0, output
        # bash: "hi" on its own line; dash (Debian's /bin/sh): after the prompt, "mock$ hi"
        assert re.search(rb'(?:^|\$ )hi\r?$', output, re.M), output


# ---------------------------------------------------------------------------------------------
# stop, wipe
# ---------------------------------------------------------------------------------------------

class TestStop:
    def test_stop_removes_the_project_and_its_home_dir(self, pub, project):
        other = start_project(pub, FIRST_LAB)
        assert (pub / 'home' / 'dhcp').is_dir() and (pub / 'home' / 'dhcp_1').is_dir()
        completed = run_mock(pub, 'stop', project)
        assert completed.returncode == 0
        assert completed.stdout == b'' and completed.stderr == b''
        assert not project_dir(pub, project).exists()
        assert not (pub / 'home' / 'dhcp').exists()
        assert project_dir(pub, other).is_dir() and (pub / 'home' / 'dhcp_1').is_dir()

    def test_stop_unknown_running_lab(self, pub, project):
        completed = run_mock(pub, 'stop', 'dhcp')
        assert completed.returncode == 1
        assert completed.stderr.decode().startswith('sre: unknown running lab')
        assert project_dir(pub, project).is_dir()

    def test_wipe_removes_every_project(self, pub, project):
        start_project(pub, 's4/tp_ssh')
        assert run_mock(pub, 'wipe', user=False).returncode == 0
        assert list((pub / 'projects').iterdir()) == []
        assert list((pub / 'home').iterdir()) == []

    def test_wipe_is_refused_in_user_mode(self, pub, project):
        completed = run_mock(pub, 'wipe')
        assert completed.returncode == 1 and b'not allowed to run this command' in completed.stderr
        assert project_dir(pub, project).is_dir()

    def test_stop_of_another_users_project_is_refused(self, pub, project):
        """The ownership check of the real resolver (user mode; a privileged caller is not checked)."""
        completed = run_mock(pub, 'stop', project, extra_env={'SUDO_USER': 'durand', 'USER_USERNAME': 'durand'})
        assert completed.returncode == 1 and b'not allowed to access project' in completed.stderr
        assert project_dir(pub, project).is_dir()
        assert run_mock(pub, 'stop', project, user=False).returncode == 0
        assert not project_dir(pub, project).exists()

    def test_stop_all_removes_the_callers_projects(self, pub, project):
        other = start_project(pub, FIRST_LAB, extra_env={'SUDO_USER': 'durand', 'USER_USERNAME': 'durand'})
        assert run_mock(pub, 'stop-all').returncode == 0
        assert not project_dir(pub, project).exists() and project_dir(pub, other).is_dir()
        assert run_mock(pub, 'stop-all', user=False).returncode == 0
        assert list((pub / 'projects').iterdir()) == []

    def test_end_exam_stamps_the_end_and_evaluates_every_project(self, pub, project):
        """``sre end-exam``: ``ended_at`` written into exam.json in place, the other keys kept,
        and one archive per running project; refused without the file."""
        completed = run_mock(pub, 'end-exam', user=False)
        assert completed.returncode == 1 and b'exam.json not found' in completed.stderr
        exam_file = pub / params.exam_json_name
        exam_file.write_text(json.dumps({params.exam_duration: 90, params.exam_started_at: '2026-11-16T09:00:00'}))
        inode = exam_file.stat().st_ino
        assert run_mock(pub, 'end-exam', user=False).returncode == 0
        exam = json.loads(exam_file.read_text())
        assert exam[params.exam_duration] == 90 and exam[params.exam_started_at] == '2026-11-16T09:00:00'
        assert datetime.datetime.fromisoformat(exam[params.exam_ended_at])
        assert exam_file.stat().st_ino == inode
        archives = [p.name for p in (pub / 'archives').iterdir()]
        assert len(archives) == 1 and archives[0].endswith(f"_{project}.zst")


# ---------------------------------------------------------------------------------------------
# save, restore
# ---------------------------------------------------------------------------------------------

def _save(pub, running_lab_name, user=True) -> bytes:
    completed = run_mock(pub, 'save', running_lab_name, user=user)
    assert completed.returncode == 0, completed.stderr
    return completed.stdout


class TestSaveRestore:
    def test_save_writes_the_save_stream_to_stdout(self, pub, project):
        data = _save(pub, project)
        assert data.startswith(params.save_file_magic)
        header_line, payload = data[len(params.save_file_magic):].split(b'\n', 1)
        header = json.loads(header_line)
        assert header[params.save_meta_running_lab_name] == project
        assert header[params.save_meta_lab_name] == 'sre@dhcp.py'
        assert header[params.save_meta_username] == STUDENT
        assert header[params.save_meta_debug_project] is False
        assert header[params.save_meta_format_version] == params.save_format_version
        assert len(payload) == 1024

    def test_save_options_are_privileged(self, pub, project, tmp_path):
        assert run_mock(pub, 'save', '-o', str(tmp_path / 'x.sre'), project).returncode == 1
        assert run_mock(pub, 'save', '--full-images', project).returncode == 1
        out = tmp_path / 'p.sre'
        completed = run_mock(pub, 'save', '-o', str(out), '--full-images', project, user=False)
        assert completed.returncode == 0 and completed.stdout == b''
        assert out.read_bytes().startswith(params.save_file_magic)

    def test_save_unknown_running_lab(self, pub, project):
        assert run_mock(pub, 'save', 'dhcp').returncode == 1

    def test_restore_from_stdin_creates_a_new_project(self, pub, project):
        data = _save(pub, project)
        completed = run_mock(pub, 'restore', params.save_stdio_arg, input=data)
        assert completed.returncode == 0
        assert completed.stdout == b''   # user mode: nothing on stdout
        assert phases(completed) == EXPECTED_START_EVENTS
        new = events(completed)[-1]['running_lab_name']
        assert new != project
        assert params.get_lab_name_from_running_lab_name(new) == 'sre@dhcp.py'
        assert params.get_username_from_running_lab_name(new) == STUDENT
        assert project_dir(pub, project).is_dir() and project_dir(pub, new).is_dir()
        assert info_of(pub, new)['lab_name'] == 'sre@dhcp.py'

    def test_restore_by_another_user(self, pub, project):
        data = _save(pub, project)
        completed = run_mock(pub, 'restore', '-', input=data, extra_env={'SUDO_USER': 'durand', 'USER_USERNAME': 'durand'})
        assert completed.returncode == 0
        assert params.get_username_from_running_lab_name(events(completed)[-1]['running_lab_name']) == 'durand'

    def test_privileged_restore_prints_the_new_name(self, pub, project, tmp_path):
        save_file = tmp_path / 'p.sre'
        save_file.write_bytes(_save(pub, project))
        completed = run_mock(pub, 'restore', str(save_file), user=False)
        assert completed.returncode == 0
        new = completed.stdout.decode().strip()
        assert new == events(completed)[-1]['running_lab_name']
        assert params.get_username_from_running_lab_name(new) == INSTRUCTOR

    def test_restore_refusals_in_user_mode(self, pub, project, tmp_path):
        save_file = tmp_path / 'p.sre'
        save_file.write_bytes(_save(pub, project))
        completed = run_mock(pub, 'restore', str(save_file))
        assert completed.returncode == 1
        assert b"read from stdin (use '-')" in completed.stderr
        completed = run_mock(pub, 'restore', '--instructor-mode', '-', stdin=open(save_file, 'rb'))
        assert completed.returncode == 1
        assert b'--instructor-mode is not available in user mode' in completed.stderr
        assert len(list((pub / 'projects').iterdir())) == 1

    def test_restore_of_a_path_lab_needs_privileges(self, pub):
        debug = start_project(pub, '--debug-project', PATH_LAB, user=False)
        data = _save(pub, debug, user=False)
        assert json.loads(data[len(params.save_file_magic):].split(b'\n', 1)[0])[params.save_meta_debug_project] is True
        completed = run_mock(pub, 'restore', '-', input=data)
        assert completed.returncode == 1
        assert b'requires privileges' in completed.stderr
        completed = run_mock(pub, 'restore', '-', input=data, user=False)
        assert completed.returncode == 0
        new = completed.stdout.decode().strip()
        assert info_of(pub, new)['debug_project'] is True   # the debug flag of the save file, privileged only

    def test_restore_instructor_mode_privileged(self, pub, project):
        completed = run_mock(pub, 'restore', '--instructor-mode', '-', input=_save(pub, project), user=False)
        assert completed.returncode == 0
        new = completed.stdout.decode().strip()
        assert info_of(pub, new)['instructor_mode'] is True
        assert (project_dir(pub, new) / params.private_dir_name / params.instructor_mode_marker_name).is_file()

    def test_restore_rejects_what_is_not_a_save_file(self, pub):
        completed = run_mock(pub, 'restore', '-', input=b'garbage\n' * 10)
        assert completed.returncode == 1
        assert completed.stderr.decode().strip() == 'sre: not an SRE save file'
        truncated = run_mock(pub, 'restore', '-', input=params.save_file_magic + b'{"x": 1')
        assert truncated.returncode == 1
        assert b'truncated save file header' in truncated.stderr
        assert not (pub / 'projects').exists()

    def test_restore_of_an_unknown_lab(self, pub, project):
        data = _save(pub, project)
        completed = run_mock(pub, 'restore', '-', input=data, extra_env={'MOCK_LAB_LIST': '["other.py"]'})
        assert completed.returncode == 1
        assert b"lab 'sre/dhcp.py' does not exist" in completed.stderr


# ---------------------------------------------------------------------------------------------
# export
# ---------------------------------------------------------------------------------------------

class TestExport:
    def test_export_prints_a_base64_zip_with_lab_conf(self, pub, project):
        completed = run_mock(pub, 'export', project, '--curved', '--sep', '4', '--shapes', '--reverse',
                             '--random-seed', '7')
        assert completed.returncode == 0
        assert completed.stderr == b''
        with zipfile.ZipFile(BytesIO(b64decode(completed.stdout))) as zf:
            assert zf.namelist() == ['dhcp/lab.conf']
            lab_conf = zf.read('dhcp/lab.conf').decode()
        assert 'm1[0]="lan"' in lab_conf and 'm1[1]="dmz"' in lab_conf
        assert f'CD_MODE[lan]="{params.network_mode_managed}"' in lab_conf
        assert f'CD_MODE[dmz]="{params.network_mode_switch}"' in lab_conf

    def test_export_unknown_running_lab(self, pub, project):
        assert run_mock(pub, 'export', 'dhcp').returncode == 1


class TestX11Flag:
    def test_mock_x11_marks_the_open_machine(self, pub):
        rln = start_project(pub, FIRST_LAB, extra_env={'MOCK_X11': '1'})
        machines = {m['name']: m for m in info_of(pub, rln)['machines']}
        assert machines['m1']['x11_host'] is True and machines['m2']['x11_host'] is False
        plain = start_project(pub, FIRST_LAB)
        assert all(m['x11_host'] is False for m in info_of(pub, plain)['machines'])

    def test_x11_variables_logged(self, pub):
        log = pub / 'calls.log'
        start_project(pub, FIRST_LAB, extra_env={'MOCK_SRE_LOG': str(log), 'SRE_XAUTH_COOKIE': 'ab' * 16,
                                                 'SRE_X11_DISPLAY': '12'})
        entry = json.loads(log.read_text().splitlines()[0])
        assert entry['env']['SRE_XAUTH_COOKIE'] == 'ab' * 16 and entry['env']['SRE_X11_DISPLAY'] == '12'


class TestPreloadImages:
    """``preload-images``: what the agent runs when the portal lets its host preload."""

    def test_privileged_only(self, pub):
        completed = run_mock(pub, 'preload-images', str(pub))
        assert completed.returncode == 1
        assert completed.stderr.decode().strip() == "sre: you're not allowed to run this command"

    def test_default_output_has_no_event(self, pub):
        completed = run_mock(pub, 'preload-images', str(pub), user=False)
        assert completed.returncode == 0 and events(completed) == []
        out = completed.stdout.decode()
        assert "Found 1 image(s) across 1 file(s):" in out and f"  pulling {params.default_docker_image} …" in out
        assert "All 1 image(s) preloaded successfully." in out

    def test_the_options_of_the_real_command_are_accepted(self, pub):
        """The engines served and the other stores first: the fake has one store and pulls."""
        completed = run_mock(pub, 'preload-images', '--progress', '--engine', 'kathara', '--engine', 'podman',
                             '--from-other-stores', str(pub), user=False)
        assert completed.returncode == 0 and [event['status'] for event in events(completed)] == ['start', 'pull']
        assert run_mock(pub, 'preload-images', '--engine', 'lxc', str(pub), user=False).returncode == 2

    def test_progress_events(self, pub):
        images = ['debian:12', 'sysreseval/routing-frr:1.0', 'alpine:3']
        completed = run_mock(pub, 'preload-images', '--progress', str(pub), user=False,
                             extra_env={'MOCK_PRELOAD_IMAGES': json.dumps(images)})
        assert completed.returncode == 0
        assert events(completed) == [{'phase': 'preload', 'status': 'start', 'total': 3}] + [
            {'phase': 'preload', 'status': 'pull', 'image': image, 'current': i, 'total': 3}
            for i, image in enumerate(images, 1)]
        assert "All 3 image(s) preloaded successfully." in completed.stdout.decode()

    def test_a_failing_image(self, pub):
        completed = run_mock(pub, 'preload-images', '--progress', str(pub), user=False,
                             extra_env={'MOCK_PRELOAD_IMAGES': json.dumps(['a:1', '!gone:2', 'c:3'])})
        assert completed.returncode == 1
        assert phases(completed) == [('preload', 'start'), ('preload', 'pull'), ('preload', 'pull'),
                                     ('preload', 'error'), ('preload', 'pull')]
        assert [e['image'] for e in events(completed) if e['status'] == 'error'] == ['gone:2']
        assert completed.stderr.decode().strip().splitlines()[-1] == "sre: 1 image(s) failed to pull"

    def test_an_image_not_loaded_for_lack_of_space(self, pub):
        """The events of the real command: the image that fails says why, the others are loaded."""
        completed = run_mock(pub, 'preload-images', '--progress', f'--min-free-space={10 << 30}', str(pub), user=False,
                             extra_env={'MOCK_PRELOAD_IMAGES': json.dumps(['a:1', '~big:2'])})
        assert completed.returncode == 1
        assert [e for e in events(completed) if e['status'] == 'error'] == [
            {'phase': 'preload', 'status': 'error', 'image': 'big:2', 'reason': 'space'}]

    def test_a_prune_after_the_pulls(self, pub):
        """`--prune`: the events and the lines of the real command, after those of the pulls."""
        completed = run_mock(pub, 'preload-images', '--progress', '--prune', f'--keep-labs={pub}', str(pub), user=False,
                             extra_env={'MOCK_PRUNE_IMAGES': json.dumps(['old:1', '+used:2', '!held:3', 'older:4'])})
        assert completed.returncode == 0
        assert events(completed)[2:] == [
            {'phase': 'preload', 'status': 'prune', 'image': 'old:1'},
            {'phase': 'preload', 'status': 'prune', 'image': 'held:3'},
            {'phase': 'preload', 'status': 'prune', 'image': 'older:4'},
            {'phase': 'preload', 'status': 'pruned', 'removed': 2, 'in_use': 1, 'kept': 0, 'not_removed': 1,
             'freed': 2 << 30}]
        out = completed.stdout.decode()
        assert ("Removing the images no lab uses …\n  removed: old:1\n  kept (in use): used:2\n"
                "  not removed: held:3: image is in use by a container\n  removed: older:4\n"
                "  2 image(s) removed, 2 GiB freed, 1 not removed, 1 in use\n") in out
        assert out.index("pulling") < out.index("Removing") < out.index("All 1 image(s) preloaded successfully.")

    def test_a_prune_alone_pulls_nothing(self, pub):
        completed = run_mock(pub, 'preload-images', '--progress', '--prune-only', '--engine', 'kathara', str(pub),
                             user=False, extra_env={'MOCK_PRUNE_IMAGES': json.dumps(['old:1'])})
        assert completed.returncode == 0
        assert [event['status'] for event in events(completed)] == ['prune', 'pruned']
        out = completed.stdout.decode()
        assert "pulling" not in out and "preloaded" not in out and "  1 image(s) removed, 1 GiB freed\n" in out
        # nothing to remove unless the test names images
        completed = run_mock(pub, 'preload-images', '--progress', '--prune-only', str(pub), user=False)
        assert completed.returncode == 0 and events(completed) == [
            {'phase': 'preload', 'status': 'pruned', 'removed': 0, 'in_use': 0, 'kept': 0, 'not_removed': 0, 'freed': 0}]

    def test_a_dry_run_of_a_prune(self, pub):
        """`--dry-run` with either option: the images that would go are told, nothing is pulled."""
        for option in ('--prune', '--prune-only'):
            completed = run_mock(pub, 'preload-images', '--progress', option, '-n', str(pub), user=False,
                                 extra_env={'MOCK_PRUNE_IMAGES': json.dumps(['old:1', '+used:2', '!held:3'])})
            assert completed.returncode == 0
            assert events(completed) == [
                {'phase': 'preload', 'status': 'would_prune', 'image': 'old:1'},
                {'phase': 'preload', 'status': 'would_prune', 'image': 'held:3'},
                {'phase': 'preload', 'status': 'pruned', 'dry_run': True, 'would_remove': 2, 'removed': 0,
                 'in_use': 1, 'kept': 0, 'not_removed': 0, 'freed': 0}]
            assert completed.stdout.decode() == (
                "The images no lab uses, dry run: none is removed …\n  would be removed: old:1\n"
                "  kept (in use): used:2\n  would be removed: held:3\n  2 image(s) would be removed, 1 in use\n")

    def test_a_store_that_cannot_be_listed(self, pub):
        env = {'MOCK_PRUNE_IMAGES': json.dumps('the store is locked')}
        for option in ('--prune', '--prune-only'):
            completed = run_mock(pub, 'preload-images', '--progress', option, str(pub), user=False, extra_env=env)
            assert completed.returncode == 1
            assert events(completed)[-1] == {
                'phase': 'preload', 'status': 'prune_error',
                'text': 'the images of the store cannot be listed, none is removed: the store is locked'}
            assert completed.stderr.decode().strip().splitlines()[-1] == "sre: the images of 1 store(s) could not be listed"

    def test_a_prune_names_paths_that_exist(self, pub):
        completed = run_mock(pub, 'preload-images', '--prune-only', f'--keep-labs={pub / "nowhere"}', str(pub),
                             user=False, extra_env={'MOCK_PRUNE_IMAGES': json.dumps(['old:1'])})
        assert completed.returncode == 1 and "removed" not in completed.stdout.decode()
        assert completed.stderr.decode().strip() == f"sre: '{pub / 'nowhere'}' does not exist"

    def test_each_removal_takes_the_delay(self, pub):
        started = time.monotonic()
        completed = run_mock(pub, 'preload-images', '--prune-only', str(pub), user=False,
                             extra_env={'MOCK_PRUNE_IMAGES': json.dumps(['a:1', 'b:2', '+c:3']), 'MOCK_PRUNE_DELAY': '0.3'})
        assert completed.returncode == 0 and time.monotonic() - started >= 0.6

    def test_no_removal_ends_while_the_hold_file_is_there(self, pub, tmp_path):
        """``MOCK_PRUNE_HOLD``: the removal that began waits for the file to go, however long."""
        hold = tmp_path / 'hold'
        hold.touch()
        env = _env(pub, False, {'MOCK_PRUNE_IMAGES': json.dumps(['a:1', 'b:2']), 'MOCK_PRUNE_HOLD': str(hold)})
        proc = subprocess.Popen(_argv('preload-images', '--progress', '--prune-only', str(pub), user=False),
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        try:
            seen = []
            while {'phase': 'preload', 'status': 'prune', 'image': 'a:1'} not in seen:
                line = proc.stderr.readline()
                assert line, seen                                   # it ended: nothing held it
                if line.startswith(b'{'):
                    seen.append(json.loads(line))
            with pytest.raises(subprocess.TimeoutExpired):          # the first removal began: it waits
                proc.wait(timeout=0.5)
            hold.unlink()
            out, err = proc.communicate(timeout=60)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.communicate()
        assert proc.returncode == 0, err
        assert out.decode().splitlines()[1:] == ['  removed: a:1', '  removed: b:2',
                                                 '  2 image(s) removed, 2 GiB freed']

    def test_each_pull_takes_the_delay(self, pub):
        started = time.monotonic()
        completed = run_mock(pub, 'preload-images', str(pub), user=False,
                             extra_env={'MOCK_PRELOAD_IMAGES': json.dumps(['a:1', 'b:2']), 'MOCK_PRELOAD_DELAY': '0.3'})
        assert completed.returncode == 0 and time.monotonic() - started >= 0.6

    def test_missing_path_and_mock_failure(self, pub):
        completed = run_mock(pub, 'preload-images', '--progress', str(pub / 'nowhere'), user=False)
        assert completed.returncode == 1 and events(completed) == []
        assert completed.stderr.decode().strip() == f"sre: '{pub / 'nowhere'}' does not exist"
        completed = run_mock(pub, 'preload-images', str(pub), user=False, extra_env={'MOCK_FAIL': 'preload-images'})
        assert completed.returncode == 1 and completed.stderr.decode().strip() == 'sre: mock failure'


BOTH_ENGINES = {'MOCK_ENGINES': '["podman", "kathara"]'}


def recorded_engine(pub, running_lab_name):
    record = project_dir(pub, running_lab_name) / params.private_dir_name / params.origin_json_name
    return json.loads(record.read_text()).get(params.origin_engine_keyword)


class TestAHostWithoutRoom:
    """`MOCK_HOST_FULL`: the fake host holds that many projects; one more start ends as the real
    command does when its engine has no room (status 5, one line, nothing created)."""

    def test_one_more_start_is_refused(self, pub):
        full = {'MOCK_HOST_FULL': '1'}
        start_project(pub, FIRST_LAB, extra_env=full)
        done = run_mock(pub, 'start', FIRST_LAB, extra_env=full)
        assert done.returncode == params.exit_code_host_full == 5
        assert done.stderr.decode().splitlines()[-1] == ("sre: this host has no room for this lab at the moment: "
                                                         "close a project, or try again later")
        assert len(list((pub / 'projects').iterdir())) == 1

    def test_a_host_that_holds_none(self, pub):
        done = run_mock(pub, 'start', FIRST_LAB, extra_env={'MOCK_HOST_FULL': '0'})
        assert done.returncode == 5 and not (pub / 'projects').exists()

    def test_a_restore_is_refused_as_a_start(self, pub, project):
        data = _save(pub, project)
        done = run_mock(pub, 'restore', '-', input=data, extra_env={'MOCK_HOST_FULL': '1'})
        assert done.returncode == 5
        assert done.stderr.decode().splitlines()[-1].startswith('sre: this host has no room for this lab')
        assert len(list((pub / 'projects').iterdir())) == 1
        assert run_mock(pub, 'restore', '-', input=data, extra_env={'MOCK_HOST_FULL': '2'}).returncode == 0


class TestEngines:
    """The fake chooses and records the engine of a project as the real CLI does."""

    def test_kathara_alone_by_default(self, pub):
        assert recorded_engine(pub, start_project(pub, FIRST_LAB)) == 'kathara'

    def test_the_default_engine_of_the_host(self, pub):
        assert recorded_engine(pub, start_project(pub, FIRST_LAB, extra_env=BOTH_ENGINES)) == 'podman'

    def test_the_engine_asked_for(self, pub):
        project = start_project(pub, '--engine', 'kathara', FIRST_LAB, user=False, extra_env=BOTH_ENGINES)
        assert recorded_engine(pub, project) == 'kathara'

    def test_the_option_is_for_privileged_callers(self, pub):
        completed = run_mock(pub, 'start', '--engine', 'kathara', FIRST_LAB, extra_env=BOTH_ENGINES)
        assert completed.returncode == 1 and b"--engine is not available in user mode" in completed.stderr

    def test_an_engine_the_host_does_not_allow(self, pub):
        completed = run_mock(pub, 'start', '--engine', 'podman', FIRST_LAB, user=False)
        assert completed.returncode == 1
        assert b"this host does not allow the engine podman (it allows: kathara)" in completed.stderr
        assert not (pub / 'projects').exists() or not list((pub / 'projects').iterdir())

    def test_a_lab_that_restricts_its_engines(self, pub):
        env = {**BOTH_ENGINES, 'MOCK_LAB_ENGINES': json.dumps({FIRST_LAB: ['kathara']})}
        assert recorded_engine(pub, start_project(pub, FIRST_LAB, extra_env=env)) == 'kathara'
        refused = run_mock(pub, 'start', '--engine', 'podman', FIRST_LAB, user=False, extra_env=env)
        assert refused.returncode == 1
        assert b"this lab does not accept the engine podman (it accepts: kathara)" in refused.stderr

    def test_a_student_is_only_told_that_the_lab_cannot_start(self, pub):
        env = {'MOCK_ENGINES': '["podman"]', 'MOCK_LAB_ENGINES': json.dumps({FIRST_LAB: ['kathara']})}
        as_student = run_mock(pub, 'start', FIRST_LAB, extra_env=env)
        assert as_student.returncode == 1 and b"this lab cannot be started on this host" in as_student.stderr
        assert b"kathara" not in as_student.stderr and b"podman" not in as_student.stderr
        privileged = run_mock(pub, 'start', FIRST_LAB, user=False, extra_env=env)
        assert b"this lab accepts only kathara; this host allows only podman" in privileged.stderr

    def test_the_lab_list_says_the_engines_of_a_lab(self, pub):
        env = {'MOCK_LAB_ENGINES': json.dumps({FIRST_LAB: ['kathara'], 'not/a/lab.py': ['podman']})}
        completed = run_mock(pub, 'list', '--with-titles', extra_env=env)
        entries = {entry['name']: entry for entry in json.loads(completed.stdout)}
        assert entries[FIRST_LAB]['engines'] == ['kathara']
        assert [name for name, entry in entries.items() if 'engines' in entry] == [FIRST_LAB]

    def test_info_json_tells_the_engine_of_a_debug_project_only(self, pub):
        plain = start_project(pub, FIRST_LAB, extra_env=BOTH_ENGINES)
        instructor = start_project(pub, '--instructor-mode', '--engine', 'kathara', FIRST_LAB, user=False,
                                   extra_env=BOTH_ENGINES)
        debug = start_project(pub, '--debug-web-project', FIRST_LAB, user=False, extra_env=BOTH_ENGINES)
        assert [info_of(pub, project)['container_engine'] for project in (plain, instructor, debug)] == ['', '', 'podman']


# ---------------------------------------------------------------------------------------------
# hints (MOCK_HINTS, MOCK_HINTS_TEXT)
# ---------------------------------------------------------------------------------------------

HINTS = {'MOCK_HINTS': '1'}
HINTS_AND_TEXT = {'MOCK_HINTS': '1', 'MOCK_HINTS_TEXT': '1'}
TEXT_QUESTION = 'f7fd58354131624a690845418e983a8dbd470b2140ae8565a094ae322bf11b45'
FORM_QUESTION = '55b1262912b314011ea8ac3a19be3c22cc35f03de72fe53790ceed8a1c36d775'
HINT_SECRET = 'the-second-hint-nobody-reads-before-taking-it'


def hint(pub, running_lab_name, question, level, user=True, env=HINTS):
    return run_mock(pub, 'hint', running_lab_name, question, str(level), user=user, extra_env=env)


def hint_counts(pub, running_lab_name) -> dict:
    return {q['question_hash']: (q.get(params.info_hints_keyword), q.get(params.info_hints_used_keyword))
            for q in info_of(pub, running_lab_name)['questions']}


class TestHints:
    """The stub lab with hints: what the real ``sre`` does, since the fake runs the real
    ``take_hint()`` and writes info.json by the same rule (the text of a level only once taken)."""

    def test_no_hint_without_the_variable(self, pub, project):
        info = info_of(pub, project)
        assert params.info_hints_text_keyword not in info
        assert hint_counts(pub, project) == {TEXT_QUESTION: (None, None), FORM_QUESTION: (None, None)}
        completed = hint(pub, project, TEXT_QUESTION, 1, env=None)
        assert completed.returncode == 1 and b'this question has no hint' in completed.stderr
        assert not (project_dir(pub, project) / params.private_dir_name / params.hints_log_name).exists()

    def test_the_questions_keep_their_hashes(self, pub):
        with_hints = start_project(pub, FIRST_LAB, extra_env=HINTS)
        assert sorted(question_hashes(pub, with_hints).values()) == sorted([TEXT_QUESTION, FORM_QUESTION])
        assert question_hashes(pub, with_hints) == question_hashes(pub, start_project(pub, FIRST_LAB))

    def test_the_text_of_a_level_is_written_once_it_is_taken(self, pub):
        project = start_project(pub, FIRST_LAB, extra_env=HINTS)
        info_file = project_dir(pub, project) / params.info_json_name
        assert hint_counts(pub, project) == {TEXT_QUESTION: (2, 0), FORM_QUESTION: (1, 0)}
        assert 'routing table' not in info_file.read_text() and HINT_SECRET not in info_file.read_text()
        first = hint(pub, project, TEXT_QUESTION, 1)
        assert first.returncode == 0, first.stderr
        assert json.loads(first.stdout) == {'question': TEXT_QUESTION, 'level': 1, 'levels': 2, 'revealed': True}
        assert 'routing table' in info_file.read_text() and HINT_SECRET not in info_file.read_text()
        assert hint_counts(pub, project) == {TEXT_QUESTION: (2, 1), FORM_QUESTION: (1, 0)}
        second = hint(pub, project, TEXT_QUESTION, 2)
        assert json.loads(second.stdout)['revealed'] is True and HINT_SECRET in info_file.read_text()
        assert hint_counts(pub, project) == {TEXT_QUESTION: (2, 2), FORM_QUESTION: (1, 0)}
        assert stat.S_IMODE(info_file.stat().st_mode) == 0o644

    def test_the_rules_of_the_real_command(self, pub):
        project = start_project(pub, FIRST_LAB, extra_env=HINTS)
        log = project_dir(pub, project) / params.private_dir_name / params.hints_log_name
        out_of_order = hint(pub, project, TEXT_QUESTION, 2)
        assert out_of_order.returncode == 1
        assert b'take the level 1 of the hints of this question first' in out_of_order.stderr
        assert not log.exists() or log.read_text() == ''
        assert hint(pub, project, TEXT_QUESTION, 1).returncode == 0
        again = hint(pub, project, TEXT_QUESTION, 1)
        assert again.returncode == 0 and json.loads(again.stdout)['revealed'] is False
        too_far = hint(pub, project, FORM_QUESTION, 2)
        assert too_far.returncode == 1 and b'this question has 1 level(s) of hints' in too_far.stderr
        unknown = hint(pub, project, 'nosuch', 1)
        assert unknown.returncode == 1 and b"no question 'nosuch' in this project" in unknown.stderr
        lines = [json.loads(line) for line in log.read_text().splitlines()]
        assert [(e['question'], e['level']) for e in lines] == [(TEXT_QUESTION, 1)]
        assert stat.S_IMODE(log.stat().st_mode) == 0o600

    def test_the_text_of_the_lab_about_its_hints(self, pub):
        project = start_project(pub, FIRST_LAB, extra_env=HINTS_AND_TEXT)
        assert '**0**' in info_of(pub, project)[params.info_hints_text_keyword]['en']
        assert hint(pub, project, FORM_QUESTION, 1, env=HINTS_AND_TEXT).returncode == 0
        text = info_of(pub, project)[params.info_hints_text_keyword]
        assert '**1**' in text['en'] and '**1**' in text['fr']
        # the lab says nothing without the second variable
        assert params.info_hints_text_keyword not in info_of(pub, start_project(pub, FIRST_LAB, extra_env=HINTS))

    @pytest.mark.parametrize('option', ['--debug-web-project', '--instructor-mode'])
    def test_a_project_for_instructors_holds_every_level(self, pub, option):
        """As the real ``save_lab_info()``: where the instructor texts are kept, so are the
        levels nobody took; the counts are still those of the project."""
        project = start_project(pub, option, FIRST_LAB, user=False, extra_env=HINTS)
        info_file = project_dir(pub, project) / params.info_json_name
        assert HINT_SECRET in info_file.read_text()
        assert hint_counts(pub, project) == {TEXT_QUESTION: (2, 0), FORM_QUESTION: (1, 0)}
        taken = run_mock(pub, 'hint', project, TEXT_QUESTION, '1', user=False, extra_env=HINTS)
        assert taken.returncode == 0, taken.stderr
        assert HINT_SECRET in info_file.read_text()
        assert hint_counts(pub, project) == {TEXT_QUESTION: (2, 1), FORM_QUESTION: (1, 0)}

    def test_the_archive_lists_the_hints_taken(self, pub):
        project = start_project(pub, FIRST_LAB, extra_env=HINTS)
        assert run_mock(pub, 'eval', '--auto-eval', project, extra_env=HINTS).returncode == 0
        archive = next((pub / 'archives').iterdir())
        # a lab with hints, none taken (an archive is read with tuples for its lists, as sre cat does)
        assert list(read_archive(str(archive))[params.archive_hints_keyword]) == []
        archive.unlink()
        assert hint(pub, project, TEXT_QUESTION, 1).returncode == 0
        assert hint(pub, project, FORM_QUESTION, 1).returncode == 0
        assert run_mock(pub, 'eval', project, user=False, extra_env=HINTS).returncode == 0
        taken = read_archive(str(next((pub / 'archives').iterdir())))[params.archive_hints_keyword]
        assert [(e['question'], e['level'], e['levels']) for e in taken] == [(TEXT_QUESTION, 1, 2), (FORM_QUESTION, 1, 1)]
        assert all(e['at'] and e['title'] for e in taken)

    def test_no_key_in_the_archive_of_a_lab_without_hints(self, pub, project):
        assert run_mock(pub, 'eval', '--auto-eval', project).returncode == 0
        assert params.archive_hints_keyword not in read_archive(str(next((pub / 'archives').iterdir())))

    def test_the_command_may_be_told_to_fail(self, pub):
        project = start_project(pub, FIRST_LAB, extra_env=HINTS)
        completed = hint(pub, project, TEXT_QUESTION, 1, env={**HINTS, 'MOCK_FAIL': 'hint'})
        assert completed.returncode == 1 and b'mock failure' in completed.stderr
        assert hint_counts(pub, project)[TEXT_QUESTION] == (2, 0)


# ---------------------------------------------------------------------------------------------
# hints that cost points (MOCK_HINT_PENALTIES)
# ---------------------------------------------------------------------------------------------

COSTLY = {'MOCK_HINTS': '1', 'MOCK_HINT_PENALTIES': '1'}
ELSEWHERE = '20260101120000@@@sre@dhcp.py@@@testuser'       # another project of the student, on another host


def given_hints(*hints, taken=None) -> bytes:
    """The standard input of ``transfer-hints``: ``(question, level)`` pairs taken now (or at *taken*)."""
    at = time.time() if taken is None else taken
    return json.dumps({params.transfer_hints_keyword: [
        {params.hint_question_keyword: question, params.hint_level_keyword: level, params.hint_taken_keyword: at,
         params.hint_from_keyword: ELSEWHERE} for question, level in hints]}).encode()


def transfer(pub, running_lab_name, given: bytes, user=False, env=COSTLY):
    return run_mock(pub, 'transfer-hints', running_lab_name, user=user, extra_env=env, input=given)


def transferred(pub, running_lab_name) -> dict:
    return {q['question_hash']: q.get(params.info_hints_transferred_keyword)
            for q in info_of(pub, running_lab_name)['questions']}


class TestHintTransfer:
    """``transfer-hints`` of the fake: the real ``transfer()`` of ``sre`` on the stub lab, hence
    the same lines in the log and the same counts in info.json.  The stub lab is the one whose
    hints cost points (``COSTLY``): where they are free a project takes none, as with ``sre``."""

    def test_the_hints_given_are_taken_shown_and_counted(self, pub):
        project = start_project(pub, FIRST_LAB, extra_env=COSTLY)
        info_file = project_dir(pub, project) / params.info_json_name
        assert HINT_SECRET not in info_file.read_text()
        completed = transfer(pub, project, given_hints((TEXT_QUESTION, 2)))
        assert completed.returncode == 0, completed.stderr
        assert json.loads(completed.stdout) == {params.transfer_hints_added_keyword: 2}
        assert hint_counts(pub, project) == {TEXT_QUESTION: (2, 2), FORM_QUESTION: (1, 0)}
        assert transferred(pub, project) == {TEXT_QUESTION: 2, FORM_QUESTION: None}
        assert HINT_SECRET in info_file.read_text()
        log = project_dir(pub, project) / params.private_dir_name / params.hints_log_name
        assert [(e[params.hint_question_keyword], e[params.hint_level_keyword], e[params.hint_from_keyword])
                for e in map(json.loads, log.read_text().splitlines())] == [(TEXT_QUESTION, 1, ELSEWHERE),
                                                                           (TEXT_QUESTION, 2, ELSEWHERE)]
        # again: nothing more
        again = transfer(pub, project, given_hints((TEXT_QUESTION, 2)))
        assert json.loads(again.stdout) == {params.transfer_hints_added_keyword: 0}
        assert len(log.read_text().splitlines()) == 2

    def test_a_level_the_student_took_here_is_not_one_given(self, pub):
        project = start_project(pub, FIRST_LAB, extra_env=COSTLY)
        assert hint(pub, project, TEXT_QUESTION, 1, env=COSTLY).returncode == 0
        completed = transfer(pub, project, given_hints((TEXT_QUESTION, 2), (FORM_QUESTION, 1)))
        assert json.loads(completed.stdout) == {params.transfer_hints_added_keyword: 2}
        assert hint_counts(pub, project) == {TEXT_QUESTION: (2, 2), FORM_QUESTION: (1, 1)}
        assert transferred(pub, project) == {TEXT_QUESTION: 1, FORM_QUESTION: 1}

    def test_refused_to_a_student(self, pub):
        project = start_project(pub, FIRST_LAB, extra_env=COSTLY)
        completed = transfer(pub, project, given_hints((TEXT_QUESTION, 1)), user=True)
        assert completed.returncode == 1 and b"you're not allowed to run this command" in completed.stderr
        assert hint_counts(pub, project) == {TEXT_QUESTION: (2, 0), FORM_QUESTION: (1, 0)}

    @pytest.mark.parametrize('period, age, added', [
        (None, 3 * 3600, 1), (None, 5 * 3600, 0),           # four hours when the lab says nothing
        ('30m', 20 * 60, 1), ('30m', 40 * 60, 0),
        ('infinity', 400 * 86400, 1), ('0', 0, 0),
    ])
    def test_the_period_of_the_lab(self, pub, period, age, added):
        env = dict(COSTLY) if period is None else {**COSTLY, 'MOCK_HINT_TRANSFER_PERIOD': period}
        project = start_project(pub, FIRST_LAB, extra_env=env)
        completed = transfer(pub, project, given_hints((FORM_QUESTION, 1), taken=time.time() - age), env=env)
        assert completed.returncode == 0, completed.stderr
        assert json.loads(completed.stdout) == {params.transfer_hints_added_keyword: added}

    @pytest.mark.parametrize('period', [None, 'infinity'])
    def test_a_lab_whose_hints_are_free_takes_none(self, pub, period):
        """Without MOCK_HINT_PENALTIES no hint costs anything: the project is given the hints
        and keeps none, whatever the period, and its student starts at the first level."""
        env = dict(HINTS) if period is None else {**HINTS, 'MOCK_HINT_TRANSFER_PERIOD': period}
        project = start_project(pub, FIRST_LAB, extra_env=env)
        info_file = project_dir(pub, project) / params.info_json_name
        before = info_file.stat().st_ino, info_file.read_bytes()
        completed = transfer(pub, project, given_hints((TEXT_QUESTION, 2), (FORM_QUESTION, 1)), env=env)
        assert completed.returncode == 0, completed.stderr
        assert json.loads(completed.stdout) == {params.transfer_hints_added_keyword: 0}
        assert not (project_dir(pub, project) / params.private_dir_name / params.hints_log_name).exists()
        assert (info_file.stat().st_ino, info_file.read_bytes()) == before      # not written again
        assert hint_counts(pub, project) == {TEXT_QUESTION: (2, 0), FORM_QUESTION: (1, 0)}
        assert transferred(pub, project) == {TEXT_QUESTION: None, FORM_QUESTION: None}
        assert HINT_SECRET not in info_file.read_text()
        # like a new project: the first level is the next one
        taken = hint(pub, project, TEXT_QUESTION, 1, env=env)
        assert taken.returncode == 0 and json.loads(taken.stdout)['revealed'] is True
        assert hint_counts(pub, project)[TEXT_QUESTION] == (2, 1)
        assert transferred(pub, project) == {TEXT_QUESTION: None, FORM_QUESTION: None}

    def test_the_hints_of_a_project_cost_points_or_not_at_each_run(self, pub):
        """The rule is asked at each run, like the period: the same project takes nothing while
        its hints are free and takes them once they cost."""
        project = start_project(pub, FIRST_LAB, extra_env=HINTS)
        given = given_hints((TEXT_QUESTION, 1))
        assert json.loads(transfer(pub, project, given, env=HINTS).stdout) == {params.transfer_hints_added_keyword: 0}
        assert json.loads(transfer(pub, project, given, env=COSTLY).stdout) == {params.transfer_hints_added_keyword: 1}
        # what was taken stays, also once the hints are free again
        assert json.loads(transfer(pub, project, given, env=HINTS).stdout) == {params.transfer_hints_added_keyword: 0}
        assert transferred(pub, project) == {TEXT_QUESTION: 1, FORM_QUESTION: None}

    def test_a_lab_without_hints_takes_none(self, pub, project):
        completed = transfer(pub, project, given_hints((TEXT_QUESTION, 1)), env=None)
        assert completed.returncode == 0, completed.stderr
        assert json.loads(completed.stdout) == {params.transfer_hints_added_keyword: 0}
        assert not (project_dir(pub, project) / params.private_dir_name / params.hints_log_name).exists()

    @pytest.mark.parametrize('given', [b'', b'not json', b'[]', b'{}', b'{"hints": 7}'])
    def test_an_input_that_is_none(self, pub, given):
        project = start_project(pub, FIRST_LAB, extra_env=COSTLY)
        completed = transfer(pub, project, given)
        assert completed.returncode == 1 and b'standard input' in completed.stderr
        assert hint_counts(pub, project) == {TEXT_QUESTION: (2, 0), FORM_QUESTION: (1, 0)}

    def test_an_unknown_project(self, pub):
        completed = transfer(pub, '20260101000000@@@sre@dhcp.py@@@nobody', given_hints((TEXT_QUESTION, 1)))
        assert completed.returncode == 1


ELEMENT_KEYS = {'title', 'max_grade', 'grade', 'grade_letter', 'description', 'scope', 'grade_part', 'bonus'}


def penalty(kind: str, value: float, removed: float) -> dict:
    return {params.hint_penalty_kind_keyword: kind, params.hint_penalty_value_keyword: value,
            params.hint_penalty_points_keyword: removed}


def evaluation(pub, project, *args, user=True, env=COSTLY) -> dict:
    completed = run_mock(pub, 'eval', *args, project, user=user, extra_env=env)
    assert completed.returncode == 0, completed.stderr
    return json.loads(completed.stdout)


def penalties_of(elements) -> list:
    return [element.get(params.hint_penalty_keyword) for element in elements]


class TestHintPenalties:
    """The stub lab whose hints cost points: the keys and the figures of a real lab that sets
    `hint_penalties` (the fake computes them with the real `SRE.hint_penalties`); the numbers
    below are counted by hand."""

    PERCENT, POINTS = params.hint_penalty_percent, params.hint_penalty_points_keyword

    def test_the_cost_of_each_question_in_info_json(self, pub):
        project = start_project(pub, FIRST_LAB, extra_env=COSTLY)
        costs = {q['question_hash']: q.get(params.info_hint_costs_keyword) for q in info_of(pub, project)['questions']}
        assert costs == {
            TEXT_QUESTION: {'self': [[[self.PERCENT, 10, 1]], [[self.PERCENT, 20, 1]]],
                            'exo': [[[self.PERCENT, 20, 1]], [[self.PERCENT, 50, 1]]]},
            FORM_QUESTION: {'self': [[[self.POINTS, 0.5, 1]]], 'exo': [[[self.POINTS, 0.5, 1]]]}}
        # still there once a hint is taken (info.json is written again)
        assert hint(pub, project, TEXT_QUESTION, 1, env=COSTLY).returncode == 0
        assert {q['question_hash']: q.get(params.info_hint_costs_keyword)
                for q in info_of(pub, project)['questions']} == costs

    @pytest.mark.parametrize('env', [None, HINTS, {'MOCK_HINT_PENALTIES': '1'}])
    def test_nothing_without_both_variables(self, pub, env):
        """Free hints, or no hint at all: no cost in info.json, the grade elements of before."""
        project = start_project(pub, FIRST_LAB, extra_env=env)
        assert all(params.info_hint_costs_keyword not in q for q in info_of(pub, project)['questions'])
        result = evaluation(pub, project, '--auto-eval', env=env)
        assert all(set(element) == ELEMENT_KEYS for element in result['grades'])
        assert result['mark'] == 18.0
        raw = read_archive(str(next((pub / 'archives').iterdir())))
        assert all(set(element) == ELEMENT_KEYS for element in raw['grade_list'])
        # ... and the archive tells no total without hints
        assert self.told(raw) == {}

    def test_no_hint_taken(self, pub):
        """The two elements that name a question have a rule, which removes nothing yet."""
        project = start_project(pub, FIRST_LAB, extra_env=COSTLY)
        result = evaluation(pub, project, '--auto-eval')
        assert penalties_of(result['grades']) == [
            {'self': penalty(self.PERCENT, 0, 0), 'exo': penalty(self.PERCENT, 0, 0)},
            {'self': penalty(self.POINTS, 0, 0), 'exo': penalty(self.POINTS, 0, 0)},
            None]
        assert [set(element) - ELEMENT_KEYS for element in result['grades']] == [
            {params.hint_penalty_keyword}, {params.hint_penalty_keyword}, set()]
        assert [element['grade'] for element in result['grades']] == [2, 1.5, 1]
        assert result['mark'] == 18.0

    def test_the_penalties_of_the_hints_taken(self, pub):
        project = start_project(pub, FIRST_LAB, extra_env=COSTLY)
        assert hint(pub, project, TEXT_QUESTION, 1, env=COSTLY).returncode == 0
        assert hint(pub, project, FORM_QUESTION, 1, env=COSTLY).returncode == 0
        own = evaluation(pub, project, '--auto-eval')
        expected = [
            {'self': penalty(self.PERCENT, 10, 0.2), 'exo': penalty(self.PERCENT, 20, 0.4)},
            {'self': penalty(self.POINTS, 0.5, 0.5), 'exo': penalty(self.POINTS, 0.5, 0.5)},
            None]
        assert penalties_of(own['grades']) == expected
        # the grades are those obtained; the mark counts what the hints removed
        assert [element['grade'] for element in own['grades']] == [2, 1.5, 1]
        assert own['mark'] == pytest.approx(20 * (1.8 + 1 + 1) / 5)                # 15.2
        (archive,) = (pub / 'archives').iterdir()
        raw = read_archive(str(archive))
        assert penalties_of(raw['grade_list']) == expected
        assert (raw['total_grade_self_eval'], raw['total_max_self_eval']) == (3.8, 5)
        assert (raw['total_grade_exo_eval'], raw['total_max_exo_eval']) == (3.6, 5)
        archive.unlink()
        # the instructor's evaluation: the same elements, the mark of its own penalties
        theirs = evaluation(pub, project, user=False)
        assert penalties_of(theirs['grades']) == expected
        assert theirs['mark'] == pytest.approx(20 * (1.6 + 1 + 1) / 5)             # 14.4

    def test_the_second_level_is_the_whole_penalty(self, pub):
        project = start_project(pub, FIRST_LAB, extra_env=COSTLY)
        for level in (1, 2):
            assert hint(pub, project, TEXT_QUESTION, level, env=COSTLY).returncode == 0
        result = evaluation(pub, project, user=False)
        assert penalties_of(result['grades'])[0] == {'self': penalty(self.PERCENT, 20, 0.4),
                                                     'exo': penalty(self.PERCENT, 50, 1)}
        assert result['mark'] == pytest.approx(20 * (1 + 1.5 + 1) / 5)             # 14.0

    def test_letters_carry_no_penalty(self, pub):
        """`no_mark_on_self_grade`: what the student reads has neither grade nor penalty; the
        archive keeps both."""
        env = {**COSTLY, 'MOCK_NO_MARK': '1'}
        project = start_project(pub, FIRST_LAB, extra_env=env)
        assert hint(pub, project, TEXT_QUESTION, 1, env=env).returncode == 0
        result = evaluation(pub, project, '--auto-eval', env=env)
        assert all(set(element) == ELEMENT_KEYS and element['grade'] is None for element in result['grades'])
        assert result['mark'] is None
        raw = read_archive(str(next((pub / 'archives').iterdir())))
        assert penalties_of(raw['grade_list'])[0] == {
            'self': penalty(self.PERCENT, 10, 0.2), 'exo': penalty(self.PERCENT, 20, 0.4)}

    # -- what the evaluation would have given without any hint ---------------------------------

    #: the four keys of the archive of the stub lab whose hints cost points: 4.5 of 5 obtained
    TOLD = {'total_grade_without_hints_self_eval': 4.5, 'mark_without_hints_self_eval': 18.0,
            'total_grade_without_hints_exo_eval': 4.5, 'mark_without_hints_exo_eval': 18.0}

    @staticmethod
    def told(raw) -> dict:
        return {key: value for key, value in raw.items() if 'without_hints' in key}

    @staticmethod
    def keys_of(value) -> set:
        """Every key of a JSON value, at any depth."""
        if isinstance(value, dict):
            return set(value).union(*(TestHintPenalties.keys_of(v) for v in value.values()))
        if isinstance(value, list):
            return set().union(*(TestHintPenalties.keys_of(v) for v in value))
        return set()

    def test_the_archive_tells_the_evaluation_with_no_hint(self, pub):
        """Both scopes of the stub lab have a rule: the archive tells, for each, the sum of the
        grades obtained and its mark, whatever was taken; what `eval` prints tells nothing."""
        project = start_project(pub, FIRST_LAB, extra_env=COSTLY)
        printed = evaluation(pub, project, '--auto-eval')
        (archive,) = (pub / 'archives').iterdir()
        raw = read_archive(str(archive))
        assert self.told(raw) == self.TOLD
        assert (raw['total_grade_self_eval'], raw['mark_self_eval']) == (4.5, 18.0)    # no hint taken: the same
        assert not any('without' in key for key in self.keys_of(printed))
        archive.unlink()
        for level in (1, 2):
            assert hint(pub, project, TEXT_QUESTION, level, env=COSTLY).returncode == 0
        assert hint(pub, project, FORM_QUESTION, 1, env=COSTLY).returncode == 0
        printed = evaluation(pub, project, user=False)
        (archive,) = (pub / 'archives').iterdir()
        raw = read_archive(str(archive))
        assert self.told(raw) == self.TOLD
        assert (raw['total_grade_self_eval'], raw['total_grade_exo_eval']) == (3.6, 3.0)
        assert (raw['mark_self_eval'], raw['mark_exo_eval']) == (14.4, 12.0)
        assert not any('without' in key for key in self.keys_of(printed))

    def test_the_names_of_the_keys_are_those_of_sre(self):
        assert tuple(self.TOLD) == (
            params.archive_total_without_hints_self_keyword, params.archive_mark_without_hints_self_keyword,
            params.archive_total_without_hints_exo_keyword, params.archive_mark_without_hints_exo_keyword)

    def test_the_keys_are_those_of_a_real_evaluation(self, pub, tmp_path, monkeypatch):
        """The three elements of the stub lab, with its rules and the same hints taken, graded
        by the real ``Grade0``: the keys it gives an archive are the ones the fake wrote, and
        so are the totals after the hints."""
        from types import SimpleNamespace
        import mock_sre
        from SRE import hints as hints_log, utils
        from SRE.instructor_text import hint as hint_text
        from SRE.lib_sre import Grade0
        project = start_project(pub, FIRST_LAB, extra_env=COSTLY)
        taken = ((TEXT_QUESTION, 1), (TEXT_QUESTION, 2), (FORM_QUESTION, 1))
        for question, level in taken:
            assert hint(pub, project, question, level, env=COSTLY).returncode == 0
        evaluation(pub, project, user=False)
        (archive,) = (pub / 'archives').iterdir()
        raw = read_archive(str(archive))

        class Lab(Grade0):
            def grade(self):
                super().grade()
                self.question_text(title="Gateway of m1", hash=TEXT_QUESTION,
                                   description="Which?" + hint_text(" a") + hint_text(" b", 2))
                self.add_grade_element(title=mock_sre.ELEMENT_OF_TEXT, max_grade=2, grade=2, hints=TEXT_QUESTION)
                self.question_text(title="Addressing plan", hash=FORM_QUESTION, description="Where?" + hint_text(" c"))
                self.add_grade_element(title=mock_sre.ELEMENT_OF_FORM, max_grade=3, grade=1.5, hints=FORM_QUESTION,
                                       hint_penalties=mock_sre.HINT_PENALTY_OF_FORM)
                self.add_grade_element(title="IPv6 route of m1", max_grade=1, grade=1, bonus=True)

        running_lab_name = '20261220100000@@@lab@@@alice'
        monkeypatch.setattr(params, 'sre_projects_dir', str(tmp_path / 'real'))
        os.makedirs(params.private_lab_dir(running_lab_name))
        Path(params.hints_log_filename(running_lab_name)).write_text(
            ''.join(json.dumps(hints_log.entry(question, level, 'T')) + '\n' for question, level in taken))
        grade = Lab(net_scheme=SimpleNamespace(running_lab_name=running_lab_name, instructor_texts=False))
        utils.set_hint_settings(grade, SimpleNamespace(no_hints=False, hint_penalties_by_order=False,
                                                       hint_penalties=mock_sre.HINT_PENALTIES))
        grade.load_hints()
        grade.reset_before_grade()
        grade.grade()
        grade.compute_total()
        real = grade._without_hints_for_archive()
        assert real == self.TOLD == self.told(raw)
        assert [type(real[key]) for key in real] == [type(raw[key]) for key in real]
        assert (grade._total_grade_self_eval, grade._total_grade_exo_eval) == (
            raw['total_grade_self_eval'], raw['total_grade_exo_eval']) == (3.6, 3.0)
        assert [g.to_dict().get(params.hint_penalty_keyword) for g in grade.get_grade_list()] == \
            penalties_of(raw['grade_list'])

    @pytest.mark.parametrize('names, expected', [
        (('self', 'exo'), ((4.5, 18.0), (4.5, 18.0))),
        (('self',), ((4.5, 18.0), None)),
        (('exo',), (None, (4.5, 18.0))),
        ((), (None, None)),
    ])
    def test_the_fake_tells_a_scope_whose_hints_cost_alone(self, names, expected):
        """``stub_without_hints()``: the rule of ``Grade0.compute_total()``, a total for the
        scope in which an element has a penalty rule and for no other."""
        import mock_sre
        _, elements, _ = mock_sre.stub_grades()
        elements[0].hint_penalty = {name: penalty(self.PERCENT, 20, 0.4) for name in names} or None
        assert (mock_sre.stub_without_hints(elements, params.SELF_EVAL_SCOPE),
                mock_sre.stub_without_hints(elements, params.EXO_EVAL_SCOPE)) == expected


# ---------------------------------------------------------------------------------------------
# a lab that wrote the text shown beside the button of its hints (MOCK_HINT_MESSAGES)
# ---------------------------------------------------------------------------------------------

WORDED = {**COSTLY, 'MOCK_HINT_MESSAGES': '1'}
FREE_AND_WORDED = {**HINTS, 'MOCK_HINT_MESSAGES': '1'}


def messages_of(pub, project) -> dict:
    return {q['question_hash']: q.get(params.info_hint_messages_keyword) for q in info_of(pub, project)['questions']}


class TestHintMessages:
    """The stub lab that wrote its messages: the key of a real lab that sets `hint_messages`
    (the fake chooses them with the real `SRE.hint_messages`)."""

    def test_the_messages_of_each_question_in_info_json(self, pub):
        import mock_sre
        project = start_project(pub, FIRST_LAB, extra_env=WORDED)
        first, then = mock_sre.HINT_MESSAGES
        expected = {TEXT_QUESTION: [first, then], FORM_QUESTION: [mock_sre.HINT_MESSAGE_OF_FORM]}
        assert messages_of(pub, project) == expected
        # still there once a hint is taken (info.json is written again)
        assert hint(pub, project, TEXT_QUESTION, 1, env=WORDED).returncode == 0
        assert messages_of(pub, project) == expected

    def test_hints_that_are_free(self, pub):
        """The messages of the lab are for the levels that cost; the one of a question is its own."""
        import mock_sre
        project = start_project(pub, FIRST_LAB, extra_env=FREE_AND_WORDED)
        assert messages_of(pub, project) == {TEXT_QUESTION: None, FORM_QUESTION: [mock_sre.HINT_MESSAGE_OF_FORM]}
        assert all(params.info_hint_costs_keyword not in q for q in info_of(pub, project)['questions'])

    @pytest.mark.parametrize('env', [None, HINTS, COSTLY, {'MOCK_HINT_MESSAGES': '1'},
                                     {'MOCK_HINT_PENALTIES': '1', 'MOCK_HINT_MESSAGES': '1'}])
    def test_nothing_without_both_variables(self, pub, env):
        project = start_project(pub, FIRST_LAB, extra_env=env)
        info_file = project_dir(pub, project) / params.info_json_name
        assert params.info_hint_messages_keyword not in info_file.read_text()

    def test_what_a_student_reads(self, pub):
        from SRE import hint_messages
        from SRE.common import TranslatedText
        project = start_project(pub, FIRST_LAB, extra_env=WORDED)

        def read(question_hash, language='en'):
            q = next(q for q in info_of(pub, project)['questions'] if q['question_hash'] == question_hash)
            return hint_messages.text(q, q['hints'], q['hints_used'],
                                      lambda message: TranslatedText(message).resolve_priority([language]),
                                      lambda fixed: fixed)
        assert read(TEXT_QUESTION) == (
            "Before you take this hint: -10% of the points of this question in a self-evaluation, "
            "-20% of the points of this question in an evaluation by the instructor.")
        assert read(FORM_QUESTION) == "Penalty of this hint, in points: 0.5."
        assert read(FORM_QUESTION, 'fr') == "Pénalité de cet indice, en points : 0.5."
        assert hint(pub, project, TEXT_QUESTION, 1, env=WORDED).returncode == 0
        assert read(TEXT_QUESTION) == (
            "Hint 2 of 2: -20% of the points of this question in a self-evaluation, -50% of the points of this "
            "question in an evaluation by the instructor. Until now: -10% of the points of this question in a "
            "self-evaluation, -20% of the points of this question in an evaluation by the instructor.")

    def test_the_messages_are_those_of_a_real_lab(self, pub):
        """The questions of the stub lab with its rules and its messages, registered by the real
        ``Grade0``: what it would write in info.json is what the fake wrote."""
        from types import SimpleNamespace
        import mock_sre
        from SRE import utils
        from SRE.instructor_text import hint as hint_text
        from SRE.lib_sre import Grade0

        class Lab(Grade0):
            def grade(self):
                super().grade()
                self.question_text(title="Gateway of m1", hash=TEXT_QUESTION,
                                   description="Which?" + hint_text(" a") + hint_text(" b", 2))
                self.add_grade_element(title=mock_sre.ELEMENT_OF_TEXT, max_grade=2, grade=2, hints=TEXT_QUESTION)
                self.question_text(title="Addressing plan", hash=FORM_QUESTION, description="Where?" + hint_text(" c"),
                                   hint_messages=mock_sre.HINT_MESSAGE_OF_FORM)
                self.add_grade_element(title=mock_sre.ELEMENT_OF_FORM, max_grade=3, grade=1.5, hints=FORM_QUESTION,
                                       hint_penalties=mock_sre.HINT_PENALTY_OF_FORM)

        def real(penalties):
            grade = Lab(net_scheme=SimpleNamespace(running_lab_name='x', instructor_texts=False))
            module = SimpleNamespace(no_hints=False, hint_penalties_by_order=False,
                                     hint_messages=mock_sre.HINT_MESSAGES)
            if penalties:
                module.hint_penalties = mock_sre.HINT_PENALTIES
            utils.set_hint_settings(grade, module)
            grade.reset_before_grade()
            grade.grade()
            costs = grade._hint_costs()
            return {q.question_hash: grade._hint_messages_for(q, costs.get(q.question_hash))
                    for q in grade.get_questions_ordered()}
        assert real(True) == messages_of(pub, start_project(pub, FIRST_LAB, extra_env=WORDED))
        assert real(False) == messages_of(pub, start_project(pub, 's4/tp_ssh', extra_env=FREE_AND_WORDED))

    def test_the_evaluation_is_the_one_of_the_lab_without_messages(self, pub):
        worded, plain = (start_project(pub, lab, extra_env=env)
                         for lab, env in ((FIRST_LAB, WORDED), ('s4/tp_ssh', COSTLY)))
        results = []
        for project, env in ((worded, WORDED), (plain, COSTLY)):
            assert hint(pub, project, TEXT_QUESTION, 1, env=env).returncode == 0
            results.append(evaluation(pub, project, '--auto-eval', env=env))
        assert results[0]['grades'] == results[1]['grades'] and results[0]['mark'] == results[1]['mark']
        archives = [read_archive(str(archive)) for archive in (pub / 'archives').iterdir()]
        assert len(archives) == 2 and sorted(archives[0]) == sorted(archives[1])
        for raw in archives:
            assert params.info_hint_messages_keyword not in repr(raw['grade_list']) + repr(raw.get('hints'))
            assert 'Before you take this hint' not in repr(raw)


# ---------------------------------------------------------------------------------------------
# a script that adjusts the parameters of each project (MOCK_ADJUSTED_PARAMETERS)
# ---------------------------------------------------------------------------------------------

ADJUSTING = {'MOCK_ADJUSTED_PARAMETERS': '1'}


def keys_at_any_depth(value) -> set:
    if isinstance(value, dict):
        return set(value) | {key for item in value.values() for key in keys_at_any_depth(item)}
    if isinstance(value, (list, tuple)):
        return {key for item in value for key in keys_at_any_depth(item)}
    return set()


def texts_at_any_depth(value) -> list:
    if isinstance(value, dict):
        return [text for item in value.values() for text in texts_at_any_depth(item)]
    if isinstance(value, (list, tuple)):
        return [text for item in value for text in texts_at_any_depth(item)]
    return [value] if isinstance(value, str) else []


class TestAdjustedParameters:
    """The stub lab with a script that adjusts every project: what the real `sre` keeps of the
    answer of such a script, in the project and in its archives, and in nothing a student reads."""

    def record_file(self, pub, project) -> Path:
        return project_dir(pub, project) / params.private_dir_name / params.adjusted_parameters_name

    def test_the_record_of_a_new_project(self, pub):
        import mock_sre
        from SRE import adjust_parameters
        project = start_project(pub, FIRST_LAB, extra_env=ADJUSTING)
        path = self.record_file(pub, project)
        assert str(path) == str(pub / 'projects' / project / '.private' / 'adjusted_parameters.json')
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        # a record the real reader takes whole
        assert adjust_parameters.read(str(path)) == mock_sre.STUB_ADJUSTED == json.loads(path.read_text())
        assert adjust_parameters.clean(mock_sre.STUB_ADJUSTED) == mock_sre.STUB_ADJUSTED
        assert mock_sre.STUB_ADJUSTED == {
            'attributes': {'max_hint_level': 1, 'no_mark_on_self_grade': False},
            'flavor': mock_sre.STUB_ADJUSTED_SECRET, 'script': mock_sre.STUB_ADJUSTED_SCRIPT}

    def test_the_archives_of_the_project_have_it(self, pub):
        import mock_sre
        from SRE import archive_summary
        project = start_project(pub, FIRST_LAB, extra_env=ADJUSTING)
        completed = run_mock(pub, 'eval', '--auto-eval', project, extra_env=ADJUSTING)
        assert completed.returncode == 0, completed.stderr
        (path,) = (pub / 'archives').iterdir()
        raw = read_archive(str(path))
        assert raw[params.archive_adjusted_parameters_keyword] == mock_sre.STUB_ADJUSTED
        assert archive_summary.summarize(raw, str(path)).adjusted_parameters == mock_sre.STUB_ADJUSTED
        # the variable is read when the project starts: an evaluation run without it tells it too
        time.sleep(1.1)                                     # another second: another archive name
        assert run_mock(pub, 'eval', project, user=False).returncode == 0
        assert all(read_archive(str(p))[params.archive_adjusted_parameters_keyword] == mock_sre.STUB_ADJUSTED
                   for p in (pub / 'archives').iterdir())
        assert len(list((pub / 'archives').iterdir())) == 2

    def test_nothing_of_it_where_a_student_reads(self, pub):
        """info.json, and what `start` and `eval` print."""
        import mock_sre
        started = run_mock(pub, 'start', FIRST_LAB, extra_env=ADJUSTING)
        assert started.returncode == 0, started.stderr
        project = next(e for e in events(started) if e.get('phase') == 'project')['running_lab_name']
        evaluated = run_mock(pub, 'eval', '--auto-eval', project, extra_env=ADJUSTING)
        assert evaluated.returncode == 0
        info = info_of(pub, project)
        result = json.loads(evaluated.stdout)
        for told in (info, result, events(started)):
            assert not {key for key in keys_at_any_depth(told) if 'adjust' in key}
            assert not [text for text in texts_at_any_depth(told)
                        if mock_sre.STUB_ADJUSTED_SECRET in text or mock_sre.STUB_ADJUSTED_SCRIPT in text]
        printed = started.stdout + started.stderr + evaluated.stdout + evaluated.stderr
        assert mock_sre.STUB_ADJUSTED_SECRET.encode() not in printed
        assert mock_sre.STUB_ADJUSTED_SCRIPT.encode() not in printed
        # the project is the one of the stub lab without a script, the record apart
        assert info == {**info_of(pub, start_project(pub, FIRST_LAB)), **{
            key: info[key] for key in (params.running_lab_name_keyword, 'lab_hash', 'public_dir') if key in info}}

    def test_a_restored_project_has_it_again(self, pub):
        """The script of a lab runs when a save is restored: the new project has its record,
        whether the saved one had one or not."""
        import mock_sre
        plain = start_project(pub, FIRST_LAB)
        assert not self.record_file(pub, plain).exists()
        completed = run_mock(pub, 'restore', params.save_stdio_arg, input=_save(pub, plain), extra_env=ADJUSTING)
        assert completed.returncode == 0, completed.stderr
        restored = next(e for e in events(completed) if e.get('phase') == 'project')['running_lab_name']
        assert restored != plain
        assert json.loads(self.record_file(pub, restored).read_text()) == mock_sre.STUB_ADJUSTED

    def test_without_the_variable_nothing_is_kept_nor_told(self, pub, project):
        assert not self.record_file(pub, project).exists()
        assert run_mock(pub, 'eval', '--auto-eval', project).returncode == 0
        (path,) = (pub / 'archives').iterdir()
        assert params.archive_adjusted_parameters_keyword not in read_archive(str(path))
