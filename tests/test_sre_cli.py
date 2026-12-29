"""
src/sre.py is a script: user check, argument parsing, privilege drop, then dispatch to the
action_*() of the command modules.  These tests run it in-process (runpy) for the instructor-mode
commands and options: what the parser accepts, which action is called, that the two commands on
a running project keep root available for privileged labs (the "temporary drop" list), and that
the refusals (admins, user mode) hold from the real entry point.

The effective uid, the privilege drops and the actions are replaced by recorders; nothing is
started.
"""
import importlib
import json
import os
import re
import runpy
import sys
import time
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from SRE import access, params, save_store, utils, utils_privileges
from SRE.engine import docker_store

SRE_PY = Path(__file__).parent.parent / 'src' / 'sre.py'
_ACTION_IMPORT_RE = re.compile(r'^from (SRE\.command\.\w+) import (.+)$', re.MULTILINE)

SET, REMOVE = 'set-instructor-mode', 'remove-instructor-mode'
UPDATE = 'update'


@pytest.fixture
def sre_cli(monkeypatch):
    """``run(argv, uid=0, real=())`` executes src/sre.py and returns what happened: ``events`` (the
    privilege drops and the actions, in order), ``args`` (the parsed namespace seen by the
    action), ``kwargs`` (the keyword arguments of the last action called) and ``code`` (exit
    status).  The actions named in *real* are not replaced."""
    monkeypatch.setattr(params.SRE, 'username', None, raising=False)
    for name in ('SUDO_COMMAND', 'SUDO_USER', 'USER_USERNAME'):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv('LOGNAME', 'root')
    monkeypatch.setenv('LANGUAGE', 'en')
    # loaded by sre.py when it runs as root
    monkeypatch.setitem(sys.modules, 'Kathara.auth', MagicMock())
    monkeypatch.setitem(sys.modules, 'Kathara.auth.PrivilegeHandler', MagicMock())

    def run(argv, uid=0, real=()):
        result = SimpleNamespace(events=[], args=None, kwargs=None, code=0, resets=[])
        with monkeypatch.context() as patches:
            # the umask and the limits of a student path are those of this process: asked, not taken
            # (`resets`: what was asked, with the arguments as they were then)
            patches.setattr(access, 'use_host_file_modes',
                            lambda: result.resets.append(('file modes', params.SRE.args)))
            patches.setattr(access, 'use_host_limits', lambda: result.resets.append(('limits', params.SRE.args)))
            patches.setattr(utils_privileges, 'drop_privileges_temporarily',
                            lambda: result.events.append('temporary drop'))
            patches.setattr(utils_privileges, 'drop_privileges_permanently',
                            lambda: result.events.append('permanent drop'))
            for module_name, names in _ACTION_IMPORT_RE.findall(SRE_PY.read_text()):
                module = importlib.import_module(module_name)
                for name in (n.strip() for n in names.split(',')):
                    if name in real:
                        continue

                    def recorder(*args, _name=name, **kwargs):
                        result.events.append(_name)
                        result.args = params.SRE.args
                        result.kwargs = kwargs
                    patches.setattr(module, name, recorder)
            patches.setattr(os, 'geteuid', lambda: uid)
            patches.setattr(os, 'getegid', lambda: uid)
            patches.setattr(os, 'getgroups', lambda: [uid])
            patches.setattr(sys, 'argv', ['sre', *argv])
            try:
                runpy.run_path(str(SRE_PY), run_name='__main__')
            except SystemExit as e:
                result.code = e.code
        return result

    return run


class TestParsing:
    def test_start_option(self, sre_cli):
        result = sre_cli(['start', '--instructor-mode', 'mylab'])
        assert result.code == 0 and result.events[-1] == 'action_start'
        assert result.args.instructor_mode is True and result.args.lab == 'mylab'

    def test_start_without_the_option(self, sre_cli):
        result = sre_cli(['start', 'mylab'])
        assert result.args.instructor_mode is False and result.args.debug_web_project is False

    @pytest.mark.parametrize('command, value', [(['start', 'mylab'], 'podman'), (['restore', '-'], 'podman'),
                                                (['preload-images', 'labs'], ['podman'])])
    def test_the_engine_option(self, sre_cli, command, value):
        result = sre_cli([command[0], '--engine', 'podman', *command[1:]])
        assert result.code == 0 and result.args.engine == value
        assert sre_cli(command).args.engine is None

    def test_the_engines_and_the_other_stores_of_a_preload(self, sre_cli):
        """`--engine` once per engine whose store gets the images; the stores of the other
        engines of the host are only looked at when asked."""
        result = sre_cli(['preload-images', '--engine', 'kathara', '--engine', 'podman', '--from-other-stores', 'labs'])
        assert result.code == 0 and result.events[-1] == 'action_preload_images'
        assert result.args.engine == ['kathara', 'podman'] and result.args.from_other_stores is True
        assert sre_cli(['preload-images', 'labs']).args.from_other_stores is False
        assert sre_cli(['preload-images', '--engine', 'lxc', 'labs']).code == 2

    def test_the_uid_ranges_of_a_preload(self, sre_cli):
        """`--uid-ranges N`: how many uid ranges each image is made ready for; none by default."""
        result = sre_cli(['preload-images', '--uid-ranges', '4', 'labs'])
        assert result.code == 0 and result.events[-1] == 'action_preload_images' and result.args.uid_ranges == 4
        assert sre_cli(['preload-images', '--uid-ranges=0', 'labs']).args.uid_ranges == 0
        assert sre_cli(['preload-images', 'labs']).args.uid_ranges == 0
        for wrong in ('-1', 'many', '2.5', ''):
            assert sre_cli(['preload-images', f'--uid-ranges={wrong}', 'labs']).code == 2

    def test_the_free_space_a_preload_needs(self, sre_cli):
        """`--min-free-space SIZE`, read as bytes; no check by default."""
        result = sre_cli(['preload-images', '--min-free-space', '10G', 'labs'])
        assert result.code == 0 and result.args.min_free_space == 10 << 30
        assert sre_cli(['preload-images', f'--min-free-space={10 << 30}', 'labs']).args.min_free_space == 10 << 30
        assert sre_cli(['preload-images', '--min-free-space=0', 'labs']).args.min_free_space == 0
        assert sre_cli(['preload-images', 'labs']).args.min_free_space == 0
        for wrong in ('-1', 'much', '10GB', ''):
            assert sre_cli(['preload-images', f'--min-free-space={wrong}', 'labs']).code == 2

    def test_the_prune_of_a_preload(self, sre_cli):
        """`--prune` after the downloads, `--prune-only` in their place, `--keep-labs` for the
        lab files whose images are kept without being downloaded; none by default."""
        result = sre_cli(['preload-images', 'labs'])
        assert (result.args.prune, result.args.prune_only, result.args.keep_labs) == (False, False, None)
        result = sre_cli(['preload-images', '--prune', '--min-free-space', '10G', '--uid-ranges', '2',
                          '--from-other-stores', '--keep-labs', 'old', '--keep-labs=other/lab.py', 'labs'])
        assert result.code == 0 and result.events[-1] == 'action_preload_images'
        assert (result.args.prune, result.args.prune_only) == (True, False)
        assert result.args.keep_labs == ['old', 'other/lab.py'] and result.args.paths == ['labs']
        result = sre_cli(['preload-images', '--prune-only', '--progress', '--engine', 'podman', '--keep-labs', 'old',
                          'labs', 'more'])
        assert result.code == 0 and result.events == ['permanent drop', 'action_preload_images']
        assert (result.args.prune, result.args.prune_only) == (False, True) and result.args.paths == ['labs', 'more']

    def test_the_dry_run_of_a_prune(self, sre_cli):
        """`-n` / `--dry-run` with either option of the prune, and with the options of the run
        it shows; not by default."""
        assert sre_cli(['preload-images', '--prune', 'labs']).args.dry_run is False
        for options in (['--prune-only', '--dry-run'], ['-n', '--prune-only', '--keep-labs', 'old'],
                        ['--prune', '-n', '--min-free-space', '10G', '--uid-ranges', '2', '--from-other-stores']):
            result = sre_cli(['preload-images', *options, 'labs'])
            assert result.code == 0 and result.events[-1] == 'action_preload_images'
            assert result.args.dry_run is True and result.args.paths == ['labs']

    @pytest.mark.parametrize('options, said', [
        (['--prune', '--prune-only'], "--prune and --prune-only are mutually exclusive"),
        (['--prune-only', '--from-other-stores'], "--prune-only downloads nothing: it cannot be used with --from-other-stores"),
        (['--prune-only', '--uid-ranges', '2'], "--prune-only downloads nothing: it cannot be used with --uid-ranges"),
        (['--prune-only', '--min-free-space=1G'], "--prune-only downloads nothing: it cannot be used with --min-free-space"),
        (['--keep-labs', 'old'], "--keep-labs is only used with --prune or --prune-only"),
        (['--dry-run'], "--dry-run is only used with --prune or --prune-only"),
        (['-n', '--from-other-stores'], "--dry-run is only used with --prune or --prune-only"),
        (['--prune', '--dry-run=yes'], None),
        (['--keep-labs'], None), (['--prune=yes'], None),
    ])
    def test_the_options_of_a_prune_that_do_not_go_together(self, sre_cli, capsys, options, said):
        """Refused before anything is done: a prune removes images."""
        result = sre_cli(['preload-images', *options, 'labs'])
        assert result.code == 2 and result.events == []
        if said:
            assert said in capsys.readouterr().err

    def test_an_engine_option_that_names_no_engine(self, sre_cli, capsys):
        result = sre_cli(['start', '--engine', 'lxc', 'mylab'])
        assert result.code == 2 and result.events == []
        assert "invalid choice: 'lxc'" in capsys.readouterr().err

    def test_the_recordings_saved_with_an_evaluation(self, sre_cli):
        assert sre_cli(['eval', 'mylab']).args.save_records is None
        for when in ('if-due', 'now'):
            result = sre_cli(['eval', '--save-records', when, '--', 'mylab'])
            assert result.code == 0 and result.events[-1] == 'action_eval'
            assert result.args.save_records == when and result.args.running_lab == 'mylab'
        assert sre_cli(['eval', '--save-records', 'later', 'mylab']).code == 2

    def test_start_option_does_not_imply_a_path(self, sre_cli):
        """Unlike --debug-project, the lab argument stays a lab name."""
        result = sre_cli(['start', '--instructor-mode', 'mylab'])
        assert result.args.path is False and result.args.debug_project is False

    def test_debug_web_project_option(self, sre_cli):
        """The debug project by lab name (what the web agent runs): neither --path nor
        --debug-project is implied."""
        result = sre_cli(['start', '--debug-web-project', 'mylab'])
        assert result.code == 0 and result.events[-1] == 'action_start'
        assert result.args.debug_web_project is True and result.args.lab == 'mylab'
        assert result.args.path is False and result.args.debug_project is False

    def test_restore_option(self, sre_cli):
        result = sre_cli(['restore', '--instructor-mode', '-'])
        assert result.code == 0 and result.events[-1] == 'action_restore'
        assert result.args.instructor_mode is True and result.args.save_file == '-'

    def test_restore_without_the_option(self, sre_cli):
        assert sre_cli(['restore', 'p.sre']).args.instructor_mode is False

    def test_restore_of_a_file_that_holds_whole_images(self, sre_cli):
        result = sre_cli(['restore', '--full-images', 'p.sre'])
        assert result.code == 0 and result.events[-1] == 'action_restore'
        assert result.args.full_images is True and result.args.save_file == 'p.sre'
        for argv in (['restore', 'p.sre'], ['restore', '-'], ['restore', '--store', 'an-id']):
            assert sre_cli(argv).args.full_images is False

    def test_the_saved_projects_of_the_web_site(self, sre_cli):
        """`sre save --store`, `sre restore --store ID`, `sre saves list | delete ID`."""
        result = sre_cli(['save', '--store', '--comment', 'before exercise 3', 'p'])
        assert result.code == 0 and result.events[-1] == 'action_save'
        assert (result.args.store, result.args.comment, result.args.owner, result.args.running_lab) == (
            True, 'before exercise 3', None, 'p')
        result = sre_cli(['save', 'p'])
        assert (result.args.store, result.args.comment, result.args.owner) == (False, None, None)
        # as the graphical interface gives it: one argument, whatever the comment starts with
        result = sre_cli(['save', '--store', '--comment=-o x', '--', 'p'])
        assert result.code == 0 and (result.args.comment, result.args.running_lab) == ('-o x', 'p')
        result = sre_cli(['restore', '--store', '20261201101500-0a1b2c3d', '--owner', 'bob'])
        assert result.code == 0 and result.events[-1] == 'action_restore'
        assert (result.args.store, result.args.owner, result.args.save_file) == ('20261201101500-0a1b2c3d', 'bob', None)
        result = sre_cli(['restore', '-'])
        assert (result.args.store, result.args.owner, result.args.save_file) == (None, None, '-')
        result = sre_cli(['saves', 'list', '--json'])
        assert result.code == 0 and result.events[-1] == 'action_saves'
        assert (result.args.saves_action, result.args.json, result.args.save_id, result.args.owner) == (
            'list', True, None, None)
        result = sre_cli(['saves', 'delete', '20261201101500-0a1b2c3d', '--owner', 'bob'])
        assert (result.args.saves_action, result.args.json, result.args.save_id, result.args.owner) == (
            'delete', False, '20261201101500-0a1b2c3d', 'bob')

    def test_saves_lists_or_deletes(self, sre_cli, capsys):
        assert sre_cli(['saves', 'purge']).code == 2
        assert sre_cli(['saves']).code == 2
        capsys.readouterr()

    @pytest.mark.parametrize('argv', [['save', 'p'], ['save', '--store', 'p'], ['restore', '-'],
                                      ['restore', '--store', 'x'], ['saves', 'list']])
    def test_the_saved_projects_of_the_host_are_read_while_the_command_is_root(self, sre_cli, monkeypatch, argv):
        """The configuration of the web agent is readable by root alone: read before any
        drop, then never again (a command that stops there has dropped nothing yet)."""
        def stop_here(apart=False):
            raise SystemExit(77)
        monkeypatch.setattr(save_store, 'load', stop_here)
        result = sre_cli(argv)
        assert result.code == 77 and result.events == []

    def test_no_other_command_reads_them_nor_a_caller_that_is_not_root(self, sre_cli, monkeypatch):
        read = []
        monkeypatch.setattr(save_store, 'load', lambda apart=False: read.append(apart))
        for argv in (['stop', 'p'], ['start', 'lab'], ['list']):
            assert sre_cli(argv).code == 0
        assert sre_cli(['saves', 'list'], uid=params.sre_uid).events[-1] == 'action_saves'
        assert read == []
        assert sre_cli(['saves', 'list']).events[-1] == 'action_saves' and read == [False]

    @pytest.mark.parametrize('argv', [['save', 'p'], ['restore', '-'], ['saves', 'list']])
    def test_where_root_is_given_up_before_a_lab_they_are_read_by_another_process(self, sre_cli, monkeypatch, argv):
        """The files that configuration imports hold the secrets of the agent, and the part of
        a save or a restore that runs the lab is a child of the command there, which starts with
        a copy of its memory: nothing of those files is ever read into it."""
        read = []
        monkeypatch.setattr(save_store, 'load', lambda apart=False: read.append(apart))
        monkeypatch.setattr(utils_privileges, 'root_only_at_entry', lambda: True)
        monkeypatch.setattr(os, 'setgroups', lambda groups: None)
        assert sre_cli(argv).code == 0 and read == [True]

    def test_where_root_is_given_up_before_a_lab_the_groups_of_root_go_at_entry(self, sre_cli, monkeypatch):
        """With the effective uid lowered, the groups of root (group 0 under sudo) could no
        longer be dropped: they would stay for the command and for what its engine runs."""
        events = []
        monkeypatch.setattr(os, 'setgroups', lambda groups: events.append(('groups', list(groups))))
        monkeypatch.setattr(utils_privileges, 'root_only_at_entry', lambda: True)
        for argv in (['start', 'lab'], ['stop', 'p'], ['wipe'], ['saves', 'list'], ['list']):
            del events[:]
            result = sre_cli(argv)
            assert result.code == 0
            assert events == [('groups', [])], argv
            assert result.events[0] in ('temporary drop', 'permanent drop')     # (dropped before, not after)
        del events[:]
        assert sre_cli(['list'], uid=params.sre_uid).code == 0      # not root: nothing to drop
        monkeypatch.setattr(utils_privileges, 'root_only_at_entry', lambda: False)
        assert sre_cli(['start', 'lab']).code == 0                  # a host that keeps root: as before
        assert events == []

    def test_groups_that_cannot_be_dropped_end_the_command(self, sre_cli, monkeypatch, capsys):
        def refused(groups):
            raise PermissionError(1, "Operation not permitted")
        monkeypatch.setattr(os, 'setgroups', refused)
        monkeypatch.setattr(utils_privileges, 'root_only_at_entry', lambda: True)
        result = sre_cli(['start', 'lab'])
        assert result.code == 1 and result.events == []
        assert "cannot drop the supplementary groups" in capsys.readouterr().err

    @pytest.mark.parametrize('argv, asked', [
        (['start', 'lab'], ('start', False)), (['restore', '-'], ('restore', False)),
        (['pre-start-exam'], ('pre-start-exam', False)), (['start-exam'], ('start-exam', False)),
        (['preload-images', '--from-other-stores', 'labs'], ('preload-images', True)),
        (['preload-images', 'labs'], ('preload-images', False)), (['stop', 'p'], ('stop', False))])
    def test_the_reader_of_the_docker_store_is_started_while_the_command_is_root(self, sre_cli, monkeypatch,
                                                                                 argv, asked):
        """On a host where root is given up before the code of a lab, nothing that runs as the
        account reaches the Docker daemon: a command that may copy images out of its store
        starts the process that reads it while it is root, before it lowers or drops anything
        (a command that stops there has dropped nothing yet)."""
        asks = []

        def stop_here():
            raise SystemExit(77)
        monkeypatch.setattr(docker_store, 'needed',
                            lambda action, from_other_stores=False: asks.append((action, from_other_stores)) or True)
        monkeypatch.setattr(docker_store, 'start', stop_here)
        result = sre_cli(argv)
        assert result.code == 77 and result.events == [] and asks == [asked]

    def test_no_reader_where_none_is_needed_nor_for_a_caller_that_is_not_root(self, sre_cli, monkeypatch):
        started = []
        monkeypatch.setattr(docker_store, 'start', lambda: started.append(True))
        # the host of the tests allows the Kathara engine: the account reaches Docker there
        monkeypatch.setattr(params, 'images_from_other_stores', True)
        assert sre_cli(['start', 'lab']).events == ['temporary drop', 'action_start'] and started == []
        assert sre_cli(['preload-images', '--from-other-stores', 'labs']).code == 0 and started == []
        monkeypatch.setattr(docker_store, 'needed', lambda action, from_other_stores=False: True)
        assert sre_cli(['start', 'lab'], uid=params.sre_uid).events[-1] == 'action_start' and started == []
        assert sre_cli(['start', 'lab']).events[-1] == 'action_start' and started == [True]

    def test_saves_keeps_root_for_the_account_of_the_store(self, sre_cli, monkeypatch):
        """The helper of the store runs as its account: root is kept where the commands that
        save and restore keep it, and given up for good where they do."""
        monkeypatch.setattr(save_store, 'load', lambda apart=False: None)
        monkeypatch.setattr(params, 'allow_privileged_machines', True)
        assert sre_cli(['saves', 'list']).events == ['temporary drop', 'action_saves']
        monkeypatch.setattr(params, 'allow_privileged_machines', False)
        assert sre_cli(['saves', 'list']).events == ['permanent drop', 'action_saves']

    @pytest.mark.parametrize('command', [SET, REMOVE])
    def test_running_lab_argument(self, sre_cli, command):
        result = sre_cli([command, 'PROJECT'])
        assert result.code == 0
        assert result.args.action == command and result.args.running_lab == 'PROJECT'

    @pytest.mark.parametrize('command', [SET, REMOVE])
    def test_running_lab_is_required(self, sre_cli, capsys, command):
        result = sre_cli([command])
        assert result.code == 2 and result.events == []
        assert 'running_lab' in capsys.readouterr().err

    def test_stop_all_takes_no_argument(self, sre_cli, capsys):
        result = sre_cli(['stop-all'])
        assert result.code == 0 and result.events == ['temporary drop', 'action_stop_all']
        result = sre_cli(['stop-all', 'PROJECT'])
        assert result.code == 2 and result.events == []
        assert 'unrecognized arguments' in capsys.readouterr().err

    def test_wipe_and_its_engines(self, sre_cli, capsys):
        """`--engine` may be given several times, an engine name only; none: every engine."""
        result = sre_cli(['wipe'])
        assert result.code == 0 and result.events == ['temporary drop', 'action_wipe']
        assert result.args.engine is None
        result = sre_cli(['wipe', '--engine', 'podman', '--engine', 'kathara-kvm'])
        assert result.code == 0 and result.events == ['temporary drop', 'action_wipe']
        assert result.args.engine == ['podman', 'kathara-kvm']
        result = sre_cli(['wipe', '--engine', 'lxc'])
        assert result.code == 2 and result.events == []
        assert "invalid choice: 'lxc'" in capsys.readouterr().err
        result = sre_cli(['wipe', 'PROJECT'])
        assert result.code == 2 and result.events == []

    def test_wipe_local_takes_no_argument(self, sre_cli, capsys):
        result = sre_cli(['wipe-local'])
        assert result.code == 0 and result.events == ['temporary drop', 'action_wipe_local']
        result = sre_cli(['wipe-local', 'PROJECT'])
        assert result.code == 2 and result.events == []
        assert 'unrecognized arguments' in capsys.readouterr().err

    def test_status_takes_no_argument(self, sre_cli, capsys):
        """Read-only.  Root is lowered and not given up: the command asks the kernel, as root,
        whether the account opens the socket of the Docker daemon, then gives root up itself
        (the origin files are the sre user's)."""
        result = sre_cli(['status'])
        assert result.code == 0 and result.events == ['temporary drop', 'action_status']
        result = sre_cli(['status', 'PROJECT'])
        assert result.code == 2 and result.events == []
        assert 'unrecognized arguments' in capsys.readouterr().err

    def test_status_json_option(self, sre_cli):
        """--json (one JSON document for scripts) is off unless asked, and reaches the action."""
        result = sre_cli(['status'])
        assert result.args.json is False and result.kwargs == {'as_json': False}
        result = sre_cli(['status', '--json'])
        assert result.code == 0 and result.events == ['temporary drop', 'action_status']
        assert result.args.json is True and result.kwargs == {'as_json': True}

    def test_preload_images_progress_option(self, sre_cli):
        """--progress (the JSON steps on stderr the web agent reads) is off unless asked."""
        result = sre_cli(['preload-images', '/opt/sre/lab'])
        assert result.code == 0 and result.events == ['permanent drop', 'action_preload_images']
        assert result.args.progress is False and result.args.paths == ['/opt/sre/lab']
        result = sre_cli(['preload-images', '--progress', '--random-delay', '5', 'a.py', 'b'])
        assert result.args.progress is True and result.args.random_delay == 5
        assert result.args.paths == ['a.py', 'b']

    @pytest.mark.parametrize('argv', [['stop', '--instructor-mode', 'PROJECT'],
                                      ['state', '--instructor-mode', 'PROJECT', 'final'],
                                      [SET, '--instructor-mode', 'PROJECT']])
    def test_option_exists_on_start_and_restore_only(self, sre_cli, capsys, argv):
        result = sre_cli(argv)
        assert result.code == 2 and result.events == []
        assert '--instructor-mode' in capsys.readouterr().err

    def test_help_lists_the_commands(self, sre_cli, capsys):
        assert sre_cli(['--help']).code == 0
        text = ' '.join(capsys.readouterr().out.split())
        assert 'Put a running project in instructor mode (privileged only)' in text
        assert 'Take a running project out of instructor mode (privileged only)' in text
        assert 'Stop every running project the caller may access' in text
        assert 'Stop every project of every container engine and remove all their files (privileged only)' in text
        assert 'Show the version, the state of sre-agent and the running projects (privileged only)' in text

    @pytest.mark.parametrize('command', ['start', 'restore'])
    def test_help_of_the_option(self, sre_cli, capsys, command):
        assert sre_cli([command, '--help']).code == 0
        text = ' '.join(capsys.readouterr().out.split())
        assert '--instructor-mode' in text and 'in instructor mode (privileged only)' in text

    def test_french_help(self, sre_cli, capsys, monkeypatch):
        monkeypatch.setenv('LANGUAGE', 'fr')
        assert sre_cli(['--help']).code == 0
        text = ' '.join(capsys.readouterr().out.split())
        assert 'Passer un projet en cours en mode enseignant' in text
        assert 'Sortir un projet en cours du mode enseignant' in text
        assert 'Arrêter tous les projets en cours accessibles' in text
        assert "Afficher la version, l'état de sre-agent et les projets en cours" in text
        assert sre_cli(['start', '--help']).code == 0
        assert 'en mode enseignant' in ' '.join(capsys.readouterr().out.split())

    def test_german_help(self, sre_cli, capsys, monkeypatch):
        """The German catalog (locale/de/LC_MESSAGES/sre.mo) chosen by LANGUAGE like the French one."""
        monkeypatch.setenv('LANGUAGE', 'de')
        assert sre_cli(['--help']).code == 0
        text = ' '.join(capsys.readouterr().out.split())
        assert 'Ein laufendes Projekt in den Lehrkraftmodus versetzen' in text
        assert 'Alle laufenden Projekte stoppen, auf die der Aufrufer zugreifen darf' in text
        assert 'Die Installation von GitHub aktualisieren' in text
        assert 'Version, Zustand von sre-agent und laufende Projekte anzeigen' in text
        assert sre_cli(['start', '--help']).code == 0
        assert 'im Lehrkraftmodus starten' in ' '.join(capsys.readouterr().out.split())

    def test_update_options(self, sre_cli):
        result = sre_cli([UPDATE])
        assert result.code == 0 and result.events[-1] == 'action_update'
        args = result.args
        assert (args.main, args.ref, args.check, args.force, args.yes, args.venv) == (False, None, False, False,
                                                                                     False, False)
        result = sre_cli([UPDATE, '--main', '--force', '-y', '--venv'])
        assert (result.args.main, result.args.force, result.args.yes, result.args.venv) == (True, True, True, True)
        assert sre_cli([UPDATE, '--ref', '0.10.0', '--check', '--yes']).args.ref == '0.10.0'
        assert sre_cli([UPDATE, '--ref', '0.10.0', '--check']).args.check is True

    @pytest.mark.parametrize('argv', [[UPDATE, '--main', '--ref', 'x'], [UPDATE, '--check', '--force'],
                                      [UPDATE, 'extra']])
    def test_update_exclusive_options(self, sre_cli, capsys, argv):
        result = sre_cli(argv)
        assert result.code == 2 and result.events == []

    def test_update_help(self, sre_cli, capsys, monkeypatch):
        assert sre_cli(['--help']).code == 0
        assert 'Update the installation from GitHub (privileged only' in ' '.join(capsys.readouterr().out.split())
        assert sre_cli([UPDATE, '--help']).code == 0
        text = ' '.join(capsys.readouterr().out.split())
        assert '--main' in text and '--ref' in text and '--check' in text and '--venv' in text
        monkeypatch.setenv('LANGUAGE', 'fr')
        assert sre_cli(['--help']).code == 0
        assert 'Mettre à jour l\'installation depuis GitHub' in ' '.join(capsys.readouterr().out.split())
        assert sre_cli([UPDATE, '--help']).code == 0
        assert 'dernière version publiée' in ' '.join(capsys.readouterr().out.split())

    def test_report_manifest_option(self, sre_cli, capsys, monkeypatch):
        """`sre report --manifest` (the zip of the PDF reports telling whose each one is, for the
        Moodle dialog of the web site): off unless asked, a flag of that command alone."""
        result = sre_cli(['report', 'outline'])
        assert result.code == 0 and result.events[-1] == 'action_report'
        assert result.args.manifest is False and result.args.kind == 'outline'
        result = sre_cli(['report', '--lang', 'fr', '--manifest', '--', 'outline'])      # as the web agent writes it
        assert result.code == 0 and result.args.manifest is True and result.args.lang == 'fr'
        assert sre_cli(['sheet', '--manifest', '-o', 'x.ods', 'a.zst']).code == 2
        capsys.readouterr()
        assert sre_cli(['report', '--help']).code == 0
        text = ' '.join(capsys.readouterr().out.split())
        assert '--manifest' in text and 'add manifest.json to the zip' in text
        for language, words in (('fr', 'ajouter manifest.json au zip'), ('de', 'manifest.json in das Zip aufnehmen')):
            monkeypatch.setenv('LANGUAGE', language)
            assert sre_cli(['report', '--help']).code == 0
            assert words in ' '.join(capsys.readouterr().out.split()), language

    def test_re_eval_update_web_option(self, sre_cli, capsys, monkeypatch):
        """`sre re-eval --update-web`: a flag of that command alone; run by root it writes as the
        sre user (the permanent drop comes before the action: the queue for the web portal
        belongs to sre)."""
        base = ['re-eval', '-s', 'lab.py', '-p', 'corrected']
        result = sre_cli([*base, '--update-web', 'a.zst', 'b.zst'])
        assert result.code == 0 and result.events == ['permanent drop', 'action_re_eval']
        assert result.args.update_web is True and result.args.files == ['a.zst', 'b.zst']
        assert sre_cli([*base, 'a.zst']).args.update_web is False
        assert sre_cli(['check-eval', '--update-web', 'a.zst']).code == 2
        capsys.readouterr()
        assert sre_cli(['re-eval', '--help']).code == 0
        text = ' '.join(capsys.readouterr().out.split())
        assert '--update-web' in text and 'also queue the new results for the web portal' in text
        monkeypatch.setenv('LANGUAGE', 'fr')
        assert sre_cli(['re-eval', '--help']).code == 0
        assert 'en attente pour le portail web' in ' '.join(capsys.readouterr().out.split())

    def test_re_eval_update_web_from_the_command_line(self, sre_cli, capsys, tmp_path, tmp_pub_dir, monkeypatch):
        """The real action behind the real parser: an archive re-graded and its new results
        queued for the portal under its own name."""
        import test_re_eval as T
        from SRE import web_updates
        monkeypatch.setattr(params, 'agent_config_file', str(tmp_path / 'no-agent.toml'))
        # root (the euid the fixture gives) has dropped to the sre user, who owns what is written:
        # here the user running the tests
        monkeypatch.setattr(params, 'sre_uid', os.getuid())
        srelab = tmp_path / 'srelab.py'
        srelab.write_text(T._AUTO_EVAL_COUNT_SRELAB)
        module, _ = T._load_srelab(str(srelab))
        archive = tmp_path / f'{T._ARCHIVE_STEM}.zst'
        T._make_archive(archive, module, archived_count=4, stored_grade=0, current_srelab_file=str(srelab))
        out_dir = tmp_path / 'out'
        out_dir.mkdir()
        result = sre_cli(['re-eval', '-s', str(srelab), '-p', 'corrected', '-d', str(out_dir), '--update-web',
                          str(archive)], real=('action_re_eval',))
        assert result.code == 0 and (out_dir / f'corrected{T._ARCHIVE_STEM}.zst').exists()
        [entry] = web_updates.pending(params.web_updates_dir)[0]
        assert entry['record'][params.archive_keyword] == archive.name and entry['record']['grade'] == 4.0
        assert "queued for the web portal: 1 evaluation(s)" in capsys.readouterr().out

    def test_make_titles_directories_option(self, sre_cli, capsys, monkeypatch):
        """`sre make-titles -d` / `--directories`: off unless asked, with -r, -o or neither."""
        result = sre_cli(['make-titles', '-r', '/opt/sre/lab'])
        assert result.code == 0 and result.events[-1] == 'action_make_titles'
        assert result.args.directories is False and result.args.recursive is True
        result = sre_cli(['make-titles', '-r', '-d', '/opt/sre/lab'])
        assert result.args.directories is True and result.args.recursive is True
        result = sre_cli(['make-titles', '--directories', '-o', 'out.json', 'lab'])
        assert result.args.directories is True and result.args.output_file == 'out.json'
        assert sre_cli(['make-titles', '-d', 'lab']).args.directories is True
        assert sre_cli(['make-titles', '-d', '-r', '-o', 'out.json', 'lab']).code == 2
        capsys.readouterr()
        assert sre_cli(['make-titles', '--help']).code == 0
        text = ' '.join(capsys.readouterr().out.split())
        assert '--directories' in text and 'also list the sub-directories of each directory' in text
        monkeypatch.setenv('LANGUAGE', 'fr')
        assert sre_cli(['make-titles', '--help']).code == 0
        assert 'lister aussi les sous-répertoires de chaque répertoire' in ' '.join(capsys.readouterr().out.split())

    def test_make_titles_keep_titles_option(self, sre_cli, capsys, monkeypatch):
        """`sre make-titles -k` / `--keep-titles`: off unless asked, with -r, -o, -d or alone,
        and handed to the action."""
        result = sre_cli(['make-titles', '-r', '/opt/sre/lab'])
        assert result.args.keep_titles is False and result.kwargs == {'keep_titles': False}
        result = sre_cli(['make-titles', '-k', '-r', '/opt/sre/lab'])
        assert result.code == 0 and result.events[-1] == 'action_make_titles'
        assert result.args.recursive is True and result.kwargs == {'keep_titles': True}
        result = sre_cli(['make-titles', '--keep-titles', '-d', '-o', 'out.json', 'lab'])
        assert result.args.keep_titles is True and result.args.directories is True
        assert result.args.output_file == 'out.json'
        assert sre_cli(['make-titles', '-k', 'lab']).kwargs == {'keep_titles': True}
        capsys.readouterr()
        assert sre_cli(['make-titles', '--help']).code == 0
        text = ' '.join(capsys.readouterr().out.split())
        assert '--keep-titles' in text and 'keep the titles already written in titles.json' in text
        monkeypatch.setenv('LANGUAGE', 'fr')
        assert sre_cli(['make-titles', '--help']).code == 0
        assert 'garder les titres déjà écrits dans titles.json' in ' '.join(capsys.readouterr().out.split())

    def test_check_for_user_option(self, sre_cli, capsys, monkeypatch):
        """`sre check --for-user <login>`: none unless asked, once per login, before or after the
        lab and its state; privileged only."""
        result = sre_cli(['check', 'lab/x.py'])
        assert result.code == 0 and result.events[-1] == 'action_check'
        assert result.args.for_user is None and result.args.state is None
        result = sre_cli(['check', '--for-user', 'alice', 'lab/x.py'])
        assert result.args.for_user == ['alice'] and result.args.path == 'lab/x.py'
        result = sre_cli(['check', 'lab/x.py', 'final', '--for-user', 'alice', '--for-user', 'bob'])
        assert result.args.for_user == ['alice', 'bob'] and result.args.state == 'final'
        assert sre_cli(['check', '--for-user']).code == 2
        capsys.readouterr()
        assert sre_cli(['check', '--help']).code == 0
        text = ' '.join(capsys.readouterr().out.split())
        assert '--for-user login' in text
        assert ('also tell what the script of the lab (adjust_parameters) gives a project this student starts '
                '(may be repeated)') in text
        monkeypatch.setenv('LANGUAGE', 'fr')
        assert sre_cli(['check', '--help']).code == 0
        assert ('indiquer aussi ce que le script du lab (adjust_parameters) donne à un projet démarré par cet '
                'étudiant') in ' '.join(capsys.readouterr().out.split())
        monkeypatch.setenv('LANGUAGE', 'de')
        assert sre_cli(['check', '--help']).code == 0
        assert ('auch angeben, was das Skript des Labors (adjust_parameters) einem Projekt gibt, das dieser '
                'Studierende startet') in ' '.join(capsys.readouterr().out.split())

    def test_check_for_user_from_the_command_line(self, sre_cli, tmp_path, capsys, monkeypatch):
        """The real action behind the real parser, on a lab that names a script."""
        from pathlib import Path
        monkeypatch.setattr(params, 'authorized_src_dir', [str(tmp_path)])
        monkeypatch.setattr(params, 'lab_dir', str(tmp_path))
        lab = Path(__file__).parent / 'labs' / 'hints_test_lab.py'
        (tmp_path / 'h.py').write_text(lab.read_text() + "\nadjust_parameters = 'adjust.py'\n")
        (tmp_path / 'adjust.py').write_text(
            "def adjust_parameters(context):\n"
            "    return {'max_hint_level': 1} if context.user == 'alice' and not context.privileged else None\n")
        capsys.readouterr()
        result = sre_cli(['check', '--for-user', 'alice', '--for-user', 'bob', str(tmp_path / 'h.py')],
                         real=('action_check',))
        out = capsys.readouterr().out
        assert result.code == 0 and "All checks passed." in out
        assert "  ok  adjust_parameters, for the caller: nothing adjusted\n" in out
        assert "  ok  adjust_parameters, for the student 'alice': max_hint_level=1\n" in out
        assert "  ok  adjust_parameters, for the student 'bob': nothing adjusted\n" in out

    def test_make_titles_keep_titles_from_the_command_line(self, sre_cli, tmp_path):
        """The real action behind the real parser: a title written by hand stays with -k only."""
        import json
        (tmp_path / 'a.py').write_text('title = "A lab"\n')
        (tmp_path / 'titles.json').write_text(json.dumps({"a.py": "My own title"}))
        assert sre_cli(['make-titles', '-k', str(tmp_path)], real=('action_make_titles',)).code == 0
        assert json.loads((tmp_path / 'titles.json').read_text()) == {"a.py": "My own title"}
        assert sre_cli(['make-titles', str(tmp_path)], real=('action_make_titles',)).code == 0
        assert json.loads((tmp_path / 'titles.json').read_text()) == {"a.py": "A lab"}

    def test_make_titles_directories_from_the_command_line(self, sre_cli, tmp_path):
        """The real action behind the real parser: the sub-directories are listed with -d only."""
        import json
        for name in ('s4/x.py', 'sre/y.py'):
            (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
            (tmp_path / name).write_text('title = "A lab"\n')
        result = sre_cli(['make-titles', '-r', str(tmp_path)], real=('action_make_titles',))
        assert result.code == 0 and not (tmp_path / 'titles.json').exists()
        assert json.loads((tmp_path / 's4' / 'titles.json').read_text()) == {"x.py": "A lab"}
        result = sre_cli(['make-titles', '-r', '-d', str(tmp_path)], real=('action_make_titles',))
        assert result.code == 0
        assert json.loads((tmp_path / 'titles.json').read_text()) == {"s4": None, "sre": None}


class TestDispatch:
    def test_set(self, sre_cli):
        assert sre_cli([SET, 'PROJECT']).events[-1:] == ['action_set_instructor_mode']

    def test_remove(self, sre_cli):
        assert sre_cli([REMOVE, 'PROJECT']).events[-1:] == ['action_remove_instructor_mode']

    @pytest.mark.parametrize('argv', [[SET, 'PROJECT'], [REMOVE, 'PROJECT'],
                                      ['start', '--instructor-mode', 'mylab'],
                                      ['restore', '--instructor-mode', '-']])
    def test_exactly_one_action_after_the_privilege_drop(self, sre_cli, argv):
        events = sre_cli(argv).events
        assert len(events) == 2 and events[0].endswith('drop') and events[1].startswith('action_')

    def test_sre_user_may_run_them(self, sre_cli):
        """The sre user (not root) is the other privileged caller."""
        result = sre_cli([SET, 'PROJECT'], uid=params.sre_uid)
        assert result.code == 0 and result.events[-1] == 'action_set_instructor_mode'

    def test_update(self, sre_cli):
        assert sre_cli([UPDATE, '--check']).events == ['temporary drop', 'action_update']


class TestPrivilegeList:
    """`sre.py` only drops root for good when the action never needs it again.  Writing
    info.json again queries Kathara, which needs root for the labs with privileged machines:
    the two commands are in the list of the temporary drop, like `eval` and `state`."""

    @pytest.mark.parametrize('argv', [[SET, 'PROJECT'], [REMOVE, 'PROJECT'],
                                      ['start', '--instructor-mode', 'mylab'],
                                      ['restore', '--instructor-mode', '-'],
                                      ['eval', 'PROJECT'], ['state', 'PROJECT', 'final'], ['stop-all'],
                                      ['wipe-local'], ['hint', 'PROJECT', 'HASH', '1'],
                                      ['transfer-hints', 'PROJECT']])
    def test_temporary_drop(self, sre_cli, argv):
        assert sre_cli(argv).events[0] == 'temporary drop'

    def test_transfer_hints(self, sre_cli, capsys, monkeypatch):
        """`sre transfer-hints <project>`: one project, nothing else; it writes info.json again
        (hence the temporary drop, as `hint`), and without privileged machines root goes for good."""
        result = sre_cli(['transfer-hints', 'PROJECT'])
        assert result.code == 0 and result.events == ['temporary drop', 'action_transfer_hints']
        assert result.args.running_lab == 'PROJECT'
        for argv in (['transfer-hints'], ['transfer-hints', 'PROJECT', 'MORE'], ['transfer-hints', '--from', 'X', 'P']):
            result = sre_cli(argv)
            assert result.code == 2 and 'action_transfer_hints' not in result.events
        capsys.readouterr()
        monkeypatch.setattr(params, 'allow_privileged_machines', False)
        assert sre_cli(['transfer-hints', 'PROJECT']).events == ['permanent drop', 'action_transfer_hints']

    def test_hint(self, sre_cli, capsys, monkeypatch):
        """`sre hint <project> <question> <level>`: the level is a number; a student runs it too
        (`sre --user hint`, through sre-wrapper or the web agent)."""
        monkeypatch.setenv('SUDO_USER', 'etudiant')
        monkeypatch.setenv('USER_USERNAME', 'etudiant')
        for argv in (['hint', 'PROJECT', 'HASH', '2'], ['--user', 'hint', 'PROJECT', 'HASH', '2']):
            result = sre_cli(argv)
            assert result.code == 0 and result.events == ['temporary drop', 'action_hint']
            assert (result.args.running_lab, result.args.question, result.args.level) == ('PROJECT', 'HASH', 2)
        for argv in (['hint', 'PROJECT', 'HASH'], ['hint', 'PROJECT', 'HASH', 'two'], ['hint', 'PROJECT']):
            result = sre_cli(argv)
            assert result.code == 2 and 'action_hint' not in result.events
        capsys.readouterr()

    def test_cat_and_its_hints(self, sre_cli):
        assert sre_cli(['cat', 'a.zst']).args.hints is False
        assert sre_cli(['cat', '--hints', 'a.zst']).args.hints is True

    def test_stop_all_drops_for_good_without_privileged_machines(self, sre_cli, monkeypatch):
        monkeypatch.setattr(params, 'allow_privileged_machines', False)
        assert sre_cli(['stop-all']).events == ['permanent drop', 'action_stop_all']

    def test_wipe_local_drops_for_good_without_privileged_machines(self, sre_cli, monkeypatch):
        monkeypatch.setattr(params, 'allow_privileged_machines', False)
        assert sre_cli(['wipe-local']).events == ['permanent drop', 'action_wipe_local']

    @pytest.mark.parametrize('argv', [['list'], ['export', 'PROJECT'], ['remove-drain']])
    def test_other_actions_drop_for_good(self, sre_cli, argv):
        assert sre_cli(argv).events[0] == 'permanent drop'

    def test_status_keeps_root_for_its_question_whatever_the_machines(self, sre_cli, monkeypatch):
        monkeypatch.setattr(params, 'allow_privileged_machines', False)
        assert sre_cli(['status']).events == ['temporary drop', 'action_status']

    def test_the_drain_of_the_host(self, sre_cli, monkeypatch):
        """`remove-drain` removes a file of the public directory, the sre user's: after the drop.
        `set-drain` leaves its request as root (the agent of a host where root is given up before
        the code of a lab takes no other): root is lowered and not given up, whatever
        allow_privileged_machines says, and the command gives it up itself after the write."""
        result = sre_cli(['remove-drain'])
        assert result.code == 0 and result.events == ['permanent drop', 'action_remove_drain']
        result = sre_cli(['set-drain'])
        assert result.code == 0 and result.events == ['temporary drop', 'action_set_drain']
        for command in ('set-drain', 'remove-drain'):
            assert sre_cli([command, 'now']).code == 2          # no argument
        monkeypatch.setattr(params, 'allow_privileged_machines', False)
        assert sre_cli(['set-drain']).events == ['temporary drop', 'action_set_drain']
        assert sre_cli(['remove-drain']).events == ['permanent drop', 'action_remove_drain']

    @pytest.mark.parametrize('command', [SET, REMOVE])
    def test_permanent_drop_without_privileged_machines(self, sre_cli, monkeypatch, command):
        monkeypatch.setattr(params, 'allow_privileged_machines', False)
        assert sre_cli([command, 'PROJECT']).events == [
            'permanent drop', f"action_{command.replace('-', '_')}"]

    def test_update_keeps_root_whatever_the_setting(self, sre_cli, monkeypatch):
        """`update` writes the root-owned tree: the temporary drop even without privileged machines."""
        assert sre_cli([UPDATE]).events[0] == 'temporary drop'
        monkeypatch.setattr(params, 'allow_privileged_machines', False)
        assert sre_cli([UPDATE]).events == ['temporary drop', 'action_update']


class TestRefusals:
    @pytest.mark.parametrize('command', [SET, REMOVE, UPDATE, 'wipe-local', 'transfer-hints'])
    def test_admin_users_are_refused(self, sre_cli, capsys, monkeypatch, command):
        """Admins only run the read-only archive tools (access.ADMIN_ACTIONS)."""
        monkeypatch.setattr(params, 'admin_uids', [4242])
        assert sre_cli(['cat', 'x.zst'], uid=4242).events == ['permanent drop', 'action_cat']
        result = sre_cli([command] + ([] if command in (UPDATE, 'wipe-local') else ['PROJECT']), uid=4242)
        assert result.code == 1 and result.events == []
        assert 'illegal userid' in capsys.readouterr().err

    def test_other_users_are_refused(self, sre_cli, capsys, monkeypatch):
        monkeypatch.setattr(params, 'admin_uids', [])
        monkeypatch.setattr(params, 'admin_gids', [])
        result = sre_cli([SET, 'PROJECT'], uid=5555)
        assert result.code == 1 and result.events == []
        assert 'illegal userid' in capsys.readouterr().err

    @pytest.mark.parametrize('argv, action, message', [
        ([SET, 'PROJECT'], 'action_set_instructor_mode', "you're not allowed to run this command"),
        ([REMOVE, 'PROJECT'], 'action_remove_instructor_mode', "you're not allowed to run this command"),
        (['start', '--instructor-mode', 'mylab'], 'action_start',
         '--instructor-mode is not available in user mode'),
        (['restore', '--instructor-mode', '-'], 'action_restore',
         '--instructor-mode is not available in user mode'),
        ([UPDATE], 'action_update', "you're not allowed to run this command"),
        (['wipe'], 'action_wipe', "you're not allowed to run this command"),
        (['wipe-local'], 'action_wipe_local', "you're not allowed to run this command"),
        (['transfer-hints', 'PROJECT'], 'action_transfer_hints', "you're not allowed to run this command"),
    ])
    def test_user_mode_is_refused_by_the_action(self, sre_cli, capsys, monkeypatch, tmp_pub_dir,
                                                argv, action, message):
        """The student path (`sre --user ...` through sre-wrapper), with the real action."""
        monkeypatch.setenv('SUDO_USER', 'etudiant')
        monkeypatch.setenv('USER_USERNAME', 'etudiant')
        result = sre_cli(['--user', *argv], real=(action,))
        assert result.code == 1 and result.events == ['temporary drop']
        assert result.args is None
        assert message in capsys.readouterr().err
        assert not Path(params.sre_projects_dir).exists()

    def test_status_is_refused_in_user_mode(self, sre_cli, capsys, monkeypatch, tmp_pub_dir):
        """`sre --user status` through sre-wrapper, with the real action: nothing is printed."""
        monkeypatch.setenv('SUDO_USER', 'etudiant')
        monkeypatch.setenv('USER_USERNAME', 'etudiant')
        result = sre_cli(['--user', 'status'], real=('action_status',))
        assert result.code == 1 and result.events == ['temporary drop']
        captured = capsys.readouterr()
        assert "you're not allowed to run this command" in captured.err and captured.out == ''

    @pytest.mark.parametrize('command', ['set-drain', 'remove-drain'])
    def test_the_drain_of_the_host_is_refused_in_user_mode(self, sre_cli, capsys, monkeypatch, tmp_pub_dir, command):
        """A student never drains the workstation through sre-wrapper: nothing is written."""
        Path(params.sre_pub_dir).mkdir(parents=True, exist_ok=True)
        monkeypatch.setenv('SUDO_USER', 'etudiant')
        monkeypatch.setenv('USER_USERNAME', 'etudiant')
        result = sre_cli(['--user', command], real=(f"action_{command.replace('-', '_')}",))
        # (set-drain keeps root for its write, which a refused command never reaches)
        assert result.code == 1 and result.events == ['temporary drop' if command == 'set-drain' else 'permanent drop']
        captured = capsys.readouterr()
        assert "you're not allowed to run this command" in captured.err and captured.out == ''
        assert list(Path(params.sre_pub_dir).iterdir()) == []

    def test_stop_all_is_refused_in_exam_mode(self, sre_cli, capsys, monkeypatch, tmp_pub_dir):
        """`stop-all` (the GUI's Close All Projects) follows `stop`: not during an exam."""
        Path(params.sre_pub_dir).mkdir(parents=True, exist_ok=True)
        (Path(params.sre_pub_dir) / params.exam_json_name).write_text('{}')
        monkeypatch.setenv('SUDO_USER', 'etudiant')
        monkeypatch.setenv('USER_USERNAME', 'etudiant')
        result = sre_cli(['--user', 'stop-all'], real=('action_stop_all',))
        assert result.code == 1 and result.events == ['temporary drop']
        assert 'not allowed to run this command in exam mode' in capsys.readouterr().err


class _Zones:
    """The time zone of this process during a test: the one of the host (no ``TZ``), then the
    one a student would give it; the zone of before is put back by the fixture."""

    def __init__(self):
        self.before = os.environ.get('TZ')
        os.environ.pop('TZ', None)
        time.tzset()                            # what `sre` takes on the student path
        self.host_offset = time.localtime().tm_gmtoff

    def student(self, hours: int) -> str:
        """A ``TZ`` whose clock is *hours* ahead of the host's, written as an offset (what sudo
        lets through); set in the environment and taken by the process."""
        east = self.host_offset + hours * 3600
        sign = '-' if east >= 0 else '+'        # POSIX counts west of Greenwich
        zone = f'AAA{sign}{abs(east) // 3600}:{abs(east) % 3600 // 60:02d}'
        os.environ['TZ'] = zone
        time.tzset()
        return zone

    def back(self):
        if self.before is None:
            os.environ.pop('TZ', None)
        else:
            os.environ['TZ'] = self.before
        time.tzset()


@pytest.fixture
def zones():
    z = _Zones()
    yield z
    z.back()


@pytest.fixture
def by_sudo(monkeypatch):
    """The environment sudo gives `sre` when sre-wrapper runs it for the student etudiant."""
    monkeypatch.setenv('SUDO_USER', 'etudiant')
    monkeypatch.setenv('USER_USERNAME', 'etudiant')
    monkeypatch.setenv('SUDO_COMMAND', f'{params.sre_exe} --user stop-all')
    monkeypatch.setattr(access, 'launched_from_wrapper', lambda wrapper, ppid, **kwargs: True)


#: who runs `sre` without being a student at the host: the environment, the arguments
NOT_A_STUDENT_AT_THE_HOST = [
    ({}, ['stop-all']),                                                           # root at the host
    ({'SUDO_USER': 'admin', 'SUDO_COMMAND': '/bin/bash'}, ['stop-all']),          # in a `sudo -i` shell
    ({'SUDO_USER': 'etudiant', 'USER_USERNAME': 'etudiant', 'SRE_ORIGIN': 'web'},
     ['--user', 'stop-all']),                                                     # the web agent
]


class TestTheUmaskAndTheLimitsOfAStudent:
    """sudo keeps the umask and the resource limits of the caller.  On the student path the
    entry takes those of the host before anything is made or written (the archive directory of
    a day left closed by ``umask 777``, ``exam.json`` cut by ``ulimit -f 0``: findings C6 and C7
    of the security review of 2026-12-24); root's own call and the web agent's keep theirs."""

    def test_they_are_dropped_first(self, sre_cli, by_sudo, mock_sre_args):
        result = sre_cli(['--user', 'stop-all'])
        assert result.code == 0 and result.events == ['temporary drop', 'action_stop_all']
        # (asked while the arguments were not read yet)
        assert result.resets == [('file modes', mock_sre_args), ('limits', mock_sre_args)]

    @pytest.mark.parametrize('environment, argv', NOT_A_STUDENT_AT_THE_HOST)
    def test_not_for_a_caller_that_is_no_student_at_the_host(self, sre_cli, monkeypatch, environment, argv):
        for name, value in environment.items():
            monkeypatch.setenv(name, value)
        result = sre_cli(argv)
        assert result.code == 0 and result.events[-1] == 'action_stop_all'
        assert result.resets == []

    def test_before_the_command_is_looked_at(self, sre_cli, by_sudo, mock_sre_args):
        """Also for a call that is refused, or that only asks for help."""
        result = sre_cli(['--user', 'no-such-command'])
        assert result.code == 2 and result.resets == [('file modes', mock_sre_args), ('limits', mock_sre_args)]

    def test_the_entry_calls_the_two_functions_of_the_access_rules(self):
        """(What the tests above replace, so that this process keeps its own.)"""
        source = SRE_PY.read_text()
        sudo_path = source[source.index('if access.launched_by_sudo(os.environ, params.sre_exe):'):]
        block = sudo_path[:sudo_path.index('\n\n')]
        assert 'access.use_host_time_zone(os.environ)' in block
        assert 'access.use_host_file_modes()' in block and 'access.use_host_limits()' in block


class TestTheClockOfAStudent:
    """sudo keeps the ``TZ`` of the caller.  On the student path (sudo ran sre itself, through
    sre-wrapper) the entry takes the zone of the host before anything reads a time; root's own
    call and the web agent's keep their environment."""

    @pytest.fixture
    def asked(self, monkeypatch, mock_sre_args):
        """The calls of ``access.use_host_time_zone`` (which still does its work): whether the
        zone of the caller was there, whether the arguments were read already."""
        calls = []
        real = access.use_host_time_zone

        def spy(env, *args, **kwargs):
            calls.append({'environment': env is os.environ, 'zone': env.get('TZ'),
                          'before the arguments': params.SRE.args is mock_sre_args})
            real(env, *args, **kwargs)
        monkeypatch.setattr(access, 'use_host_time_zone', spy)
        return calls

    def test_the_zone_of_the_caller_is_dropped_first(self, sre_cli, by_sudo, asked, zones):
        zone = zones.student(5)
        result = sre_cli(['--user', 'stop-all'])
        assert result.code == 0 and result.events == ['temporary drop', 'action_stop_all']
        assert asked == [{'environment': True, 'zone': zone, 'before the arguments': True}]
        assert 'TZ' not in os.environ and time.localtime().tm_gmtoff == zones.host_offset

    @pytest.mark.parametrize('environment, argv', NOT_A_STUDENT_AT_THE_HOST)
    def test_not_for_a_caller_that_is_no_student_at_the_host(self, sre_cli, monkeypatch, asked, zones,
                                                             environment, argv):
        for name, value in environment.items():
            monkeypatch.setenv(name, value)
        zone = zones.student(5)
        result = sre_cli(argv)
        assert result.code == 0 and result.events[-1] == 'action_stop_all'
        assert asked == [] and os.environ['TZ'] == zone
        assert time.localtime().tm_gmtoff == zones.host_offset + 5 * 3600

    @pytest.fixture
    def exam_in_three_hours(self, tmp_pub_dir, monkeypatch, zones):
        """An exam that starts in three hours on the clock of the host, and a student whose
        zone is five hours ahead: on their clock the exam began two hours ago.  Returns what the
        real `pre-start-exam` started."""
        from SRE.command import pre_start_exam
        start_after = datetime.now() + timedelta(hours=3)
        path = Path(params.sre_pub_dir) / params.exam_json_name
        path.write_text(json.dumps({params.exam_labs: [['sre/dhcp.py', None]],
                                    params.exam_start_after: start_after.isoformat(timespec='seconds')}))
        zones.student(5)
        assert datetime.now() > start_after + timedelta(hours=1)
        started = []
        monkeypatch.setattr(pre_start_exam, 'do_action_start', lambda lab_cli_arg, **kwargs: started.append(lab_cli_arg))
        monkeypatch.setattr(pre_start_exam, 'stop_running_lab', lambda *args, **kwargs: [])
        return started

    @pytest.mark.parametrize('command', ['pre-start-exam', 'start-exam'])
    def test_a_zone_of_their_own_does_not_start_the_exam(self, sre_cli, by_sudo, exam_in_three_hours, capsys,
                                                         command):
        """Finding C2 with the caller's clock (C4): the exam commands of a student are refused
        before the time of the host, whatever their ``TZ`` says."""
        path = Path(params.sre_pub_dir) / params.exam_json_name
        before = path.read_bytes()
        result = sre_cli(['--user', command], real=('action_pre_start_exam', 'action_start_exam'))
        assert result.code == 1 and result.events == ['temporary drop']
        assert capsys.readouterr().err == f'sre: {utils.EXAM_NOT_OPEN}\n'
        assert exam_in_three_hours == [] and path.read_bytes() == before

    def test_it_would_with_the_zone_of_the_caller(self, sre_cli, by_sudo, exam_in_three_hours, monkeypatch):
        """The same call when the entry keeps the zone it was given: the labs of the exam start.
        What the test above shows is the zone taken at the entry, not a refusal of another kind."""
        monkeypatch.setattr(access, 'use_host_time_zone', lambda env, *args, **kwargs: None)
        result = sre_cli(['--user', 'pre-start-exam'], real=('action_pre_start_exam',))
        assert result.code == 0 and exam_in_three_hours == ['sre/dhcp.py']

    @pytest.fixture
    def exam_half_way(self, tmp_pub_dir, zones):
        """An exam of an hour that started thirty minutes ago on the clock of the host, and a
        student whose zone is five hours ahead: on their clock it ended long ago."""
        path = Path(params.sre_pub_dir) / params.exam_json_name
        path.write_text(json.dumps({
            params.exam_labs: [['sre/dhcp.py', None]], params.exam_duration: 60,
            params.exam_started_at: (datetime.now() - timedelta(minutes=30)).isoformat(timespec='seconds')}))
        Path(params.sre_projects_dir).mkdir(parents=True, exist_ok=True)
        zones.student(5)
        return path

    def test_a_zone_of_their_own_does_not_end_the_exam(self, sre_cli, by_sudo, exam_half_way, capsys):
        """The rest of finding C2 with the caller's clock: `end-exam` of a student is refused
        before the end on the clock of the host."""
        before = exam_half_way.read_bytes()
        result = sre_cli(['--user', 'end-exam'], real=('action_end_exam',))
        assert result.code == 1 and capsys.readouterr().err == f'sre: {utils.EXAM_NOT_OVER}\n'
        assert exam_half_way.read_bytes() == before

    def test_it_would_end_it_with_the_zone_of_the_caller(self, sre_cli, by_sudo, exam_half_way, monkeypatch):
        monkeypatch.setattr(access, 'use_host_time_zone', lambda env, *args, **kwargs: None)
        result = sre_cli(['--user', 'end-exam'], real=('action_end_exam',))
        assert result.code == 0 and params.exam_ended_at in json.loads(exam_half_way.read_text())


class TestEngineErrors:
    """What the container engine cannot do ends a command with one line, like the other errors
    of the CLI, not with a traceback."""

    def test_an_engine_error_raised_by_an_action(self, sre_cli, capsys, monkeypatch):
        from SRE.command import stop
        from SRE.engine import EngineError

        def action_stop():
            raise EngineError("save / restore is not available with the Podman engine yet")

        monkeypatch.setattr(stop, 'action_stop', action_stop)
        result = sre_cli(['stop', 'some-project'], real=('action_stop',))
        assert result.code == 1
        assert capsys.readouterr().err == "sre: save / restore is not available with the Podman engine yet\n"

    def test_an_engine_without_room(self, sre_cli, capsys, monkeypatch):
        """A status of its own (nothing was started, the same command may succeed later), one
        line, and what says which thing is full only to a privileged caller: a student is
        not told how a project is run."""
        from SRE.command import stop
        from SRE.engine import EngineFull

        def action_stop():
            raise EngineFull("this host has no room for this lab at the moment", "the virtual machine has 5 MiB left")

        monkeypatch.setattr(stop, 'action_stop', action_stop)
        result = sre_cli(['stop', 'some-project'], real=('action_stop',))
        assert result.code == params.exit_code_host_full == 5
        assert capsys.readouterr().err == ("sre: this host has no room for this lab at the moment "
                                           "(the virtual machine has 5 MiB left)\n")
        monkeypatch.setenv('SUDO_USER', 'etudiant')
        monkeypatch.setenv('USER_USERNAME', 'etudiant')
        result = sre_cli(['--user', 'stop', 'some-project'], real=('action_stop',))
        assert result.code == 5
        assert capsys.readouterr().err == "sre: this host has no room for this lab at the moment\n"

    def test_any_other_exception_still_goes_up(self, sre_cli, monkeypatch):
        from SRE.command import stop

        def action_stop():
            raise RuntimeError("a bug")

        monkeypatch.setattr(stop, 'action_stop', action_stop)
        with pytest.raises(RuntimeError, match="a bug"):
            sre_cli(['stop', 'some-project'], real=('action_stop',))

    def test_an_engine_that_does_not_exist(self, sre_cli, capsys, monkeypatch):
        import SRE.engine as engine_package

        monkeypatch.setattr(engine_package, '_engines', {})
        monkeypatch.setattr(params, 'container_engine', 'lxc')
        result = sre_cli(['list'])
        assert result.code == 1 and result.events == []
        assert capsys.readouterr().err == ("sre: container_engine = 'lxc' in params.py: not a container engine "
                                           "(kathara, podman, kathara-kvm)\n")

    def test_a_function_of_the_site_that_gives_no_engine(self, sre_cli, capsys, monkeypatch):
        """The function of params.py that gives a host its default engine, written again by the
        site: what it returns is checked as the parameters are, and the message names the call."""
        import SRE.engine as engine_package

        monkeypatch.setattr(engine_package, '_engines', {})
        monkeypatch.setattr(params.socket, 'gethostname', lambda: 's17.example.org')
        monkeypatch.setattr(params, 'container_engine_of_host', lambda hostname: 'lxc')
        result = sre_cli(['list'])
        assert result.code == 1 and result.events == []
        assert capsys.readouterr().err == ("sre: container_engine_of_host('s17.example.org') = 'lxc' in params.py: "
                                           "not a container engine (kathara, podman, kathara-kvm)\n")
        monkeypatch.setattr(params, 'container_engine_of_host', lambda hostname: {}[hostname])
        result = sre_cli(['list'])
        assert result.code == 1 and result.events == []
        assert capsys.readouterr().err == ("sre: container_engine_of_host('s17.example.org') in params.py: "
                                           "KeyError: 's17.example.org'\n")


class TestEveryEngineSeesRootAtEntry:
    """An engine notes that the process is root before the effective uid is lowered (Kathara
    could never raise it again otherwise): every engine the command may ask does, those the
    host allows and those the projects still there record."""

    @pytest.fixture
    def noted(self, monkeypatch):
        import SRE.engine as engine_package
        seen = []
        monkeypatch.setattr(engine_package, '_engines', {
            name: SimpleNamespace(capture_root_privileges=lambda name=name: seen.append(name))
            for name in params.container_engines})
        return seen

    def test_the_default_engine_of_the_host(self, sre_cli, noted):
        assert sre_cli(['list']).code == 0 and noted == ['kathara']

    def test_every_engine_the_host_allows(self, sre_cli, noted, monkeypatch):
        monkeypatch.setattr(params, 'container_engine', 'podman')
        monkeypatch.setattr(params, 'container_engines_allowed', ('kathara', 'podman'))
        assert sre_cli(['list']).code == 0 and noted == ['podman', 'kathara']

    def test_the_engine_of_a_project_the_host_no_longer_allows(self, sre_cli, noted, tmp_pub_dir):
        from SRE import origin
        project = '20261118091203@@@sre@dhcp.py@@@alice'
        (tmp_pub_dir / 'projects' / project / params.private_dir_name).mkdir(parents=True)
        origin.write_origin(params.origin_filename(project), params.origin_local, 'alice', engine='podman')
        assert sre_cli(['list']).code == 0 and noted == ['kathara', 'podman']

    def test_not_for_a_caller_that_is_not_root(self, sre_cli, noted):
        sre_cli(['list'], uid=params.sre_uid)
        assert noted == []

    def test_allowed_engines_that_leave_the_default_out(self, sre_cli, noted, monkeypatch, capsys):
        monkeypatch.setattr(params, 'container_engines_allowed', ('podman',))
        result = sre_cli(['list'])
        assert result.code == 1 and result.events == [] and noted == []
        assert capsys.readouterr().err == ("sre: container_engines_allowed = ('podman',) in params.py: the default "
                                           "engine of this host, 'kathara', is not among them\n")
