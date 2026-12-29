#!/usr/bin/python3
import argparse
import gettext
import os
import sys
import logging
from pathlib import Path

from SRE import access, params, save_store
from SRE.engine import EngineError, EngineFull, docker_store, engine_names_in_use, get_engine
from SRE.sizes import parse_size
from SRE.utils import error_quit
from SRE.utils_privileges import drop_privileges_temporarily, drop_privileges_permanently, root_only_at_entry


def _count(text: str) -> int:
    """An argument that counts something: an integer, 0 or more."""
    try:
        value = int(text)
    except ValueError:
        value = -1
    if value < 0:
        raise argparse.ArgumentTypeError(f"{text!r}: an integer, 0 or more, is expected")
    return value


def _size(text: str) -> int:
    """An argument that is a size: ``10G``, ``500M``, a number of bytes."""
    try:
        return parse_size(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{text!r}: a size is expected (10G, 500M, or a number of bytes)") from None


# i18n — the catalog of the language of LANGUAGE / LC_ALL / LC_MESSAGES / LANG (fr, de), English without one.
# Searches params.locale_dirs: <repo>/locale/ then <main_sre_dir>/locale/ on a checkout,
# /usr/share/locale for the Debian package.
def _setup_i18n():
    for _d in params.locale_dirs:
        try:
            return gettext.translation('sre', localedir=str(_d)).gettext
        except FileNotFoundError:
            pass
    return lambda s: s


_ = _setup_i18n()
from SRE.command.connect import action_connect
from SRE.command.exec_ import action_exec
from SRE.command.links import action_links
from SRE.command.state import action_state
from SRE.command.hint import action_hint
from SRE.command.transfer_hints import action_transfer_hints
from SRE.command.eval import action_eval
from SRE.command.list import action_list
from SRE.command.make_titles import action_make_titles
from SRE.command.start import action_start
from SRE.command.wipe import action_wipe
from SRE.command.wipe_local import action_wipe_local
from SRE.command.status import action_status
from SRE.command.drain import action_set_drain, action_remove_drain
from SRE.command.stop import action_stop
from SRE.command.stop_all import action_stop_all
from SRE.command.save import action_save
from SRE.command.restore import action_restore
from SRE.command.saves import action_saves
from SRE.command.set_exam import action_set_exam
from SRE.command.del_exam import action_del_exam
from SRE.command.pre_start_exam import action_pre_start_exam
from SRE.command.start_exam import action_start_exam
from SRE.command.eval_exam import action_eval_exam
from SRE.command.cat import action_cat
from SRE.command.sheet import action_sheet
from SRE.command.re_eval import action_re_eval
from SRE.command.check_eval import action_check_eval
from SRE.command.check import action_check
from SRE.command.export import action_export
from SRE.command.eval_all import action_eval_all
from SRE.command.watch import action_watch
from SRE.command.end_exam import action_end_exam
from SRE.command.outline import action_outline
from SRE.command.report import action_report
from SRE.command.save_records import action_save_records
from SRE.command.preload_images import action_preload_images
from SRE.command.instructor_mode import action_set_instructor_mode, action_remove_instructor_mode
from SRE.command.update import action_update
from SRE.params import SRE

_CATEGORY_HEADERS = {
    'start': _('Dual commands, used both by sysreseval for administration:'),
    'exec': _('Admin-only commands:'),
    'set-exam': _('Admin-only commands for exam management:'),
    'cat': _('Admin-only commands for post-exam management:'),
    'list': _('Internal (only used by sysreseval GUI):'),
}


class _HelpFormatter(argparse.RawDescriptionHelpFormatter):
    def _format_action(self, action):
        result = super()._format_action(action)
        if not action.option_strings and action.dest in _CATEGORY_HEADERS:
            header = _CATEGORY_HEADERS[action.dest]
            result = '\n' + header + '\n' + result
        return result


def _preload_options_refused(a) -> str | None:
    """Why the options of `sre preload-images` cannot go together, None when they can."""
    if a.prune and a.prune_only:
        return _("--prune and --prune-only are mutually exclusive")
    if a.prune_only:
        # nothing is downloaded, copied nor prepared: an option of those steps is a mistake
        for option, given in (('--from-other-stores', a.from_other_stores), ('--uid-ranges', a.uid_ranges),
                              ('--min-free-space', a.min_free_space)):
            if given:
                return _("--prune-only downloads nothing: it cannot be used with {}").format(option)
    if a.keep_labs and not (a.prune or a.prune_only):
        return _("--keep-labs is only used with --prune or --prune-only")
    if a.dry_run and not (a.prune or a.prune_only):
        return _("--dry-run is only used with --prune or --prune-only")
    return None


def parse_args():
    parser = argparse.ArgumentParser(
        prog='SRE',
        description='SRE',
        formatter_class=_HelpFormatter,
        add_help=False,
    )
    parser.add_argument('-h', '--help', action='help', default=argparse.SUPPRESS,
                        help=_('show this help message and exit'))

    parser.add_argument('--user', action='store_true', help=_('started from SRE-wrapper'))
    parser.add_argument('--debug', action='store_true', help=_('print debug messages on stderr'))
    parser.add_argument('--version', action='version', version=params.sre_version,
                        help=_('display version and exit'))

    #    parser.add_argument("-l", metavar='lab', help=_("lab directory"))

    subparsers = parser.add_subparsers(title=_('Actions'), dest='action')

    # --- lab lifecycle ---
    parser_start = subparsers.add_parser('start', help=_('Start a lab'))
    parser_start.add_argument('-d', '--data', metavar='src_data_file',
                              help=_('use the data of this file, the data.json of a project or an evaluation archive, '
                                     'rather than draw new ones (privileged only)'))
    parser_start.add_argument('-p', '--path', action='store_true',
                              help=_('the lab argument is a path to the lab directory'))
    parser_start.add_argument('lab', metavar='lab', help=_('lab name or path to the lab directory'))
    parser_start.add_argument('data_version', metavar='data_version', nargs='?', default=None,
                              help=_(
                                  'optional version/seed passed to Data.generate() (privileged only; incompatible with --data)'))
    flavor_group = parser_start.add_mutually_exclusive_group()
    flavor_group.add_argument('--flavor', metavar='key:value', nargs='+',
                              help=_('flavor field values, e.g. --flavor a:1 b:foo'))
    flavor_group.add_argument('--flavor-json', metavar='flavor_json',
                              help=_('flavor as JSON dict (used internally by the GUI)'))
    flavor_group.add_argument('--set-flavor-name', metavar='flavor_name',
                              help=_(
                                  'use a named Flavor preset defined as a class variable on the Flavor class (privileged only)'))
    parser_start.add_argument('--debug-project', dest='debug_project', action='store_true',
                              help=_('start the project in debug mode (privileged only): exposes all grade scopes, '
                                     'lifts user-mode restrictions, surfaces every machine'))
    parser_start.add_argument('--debug-web-project', dest='debug_web_project', action='store_true',
                              help=_('start the project in debug mode like --debug-project, the lab given by its '
                                     'name as for a normal start (privileged only; what the web agent runs)'))
    parser_start.add_argument('--instructor-mode', dest='instructor_mode', action='store_true',
                              help=_('start the project in instructor mode (privileged only): keeps the '
                                     'instructor() texts of the lab and logs what the states execute'))
    parser_start.add_argument('--xauth-file', metavar='x-authority-file', dest='xauth_file',
                              default=None,
                              help=_('read the X11 magic cookie from this X authority file instead of '
                                     '$SRE_XAUTH_COOKIE (privileged only)'))
    parser_start.add_argument('--engine', metavar='engine', dest='engine', default=None,
                              choices=params.container_engines,
                              help=_('container engine of the project, among those this host allows and the lab '
                                     'accepts (privileged only; by default the first engine of the host that the '
                                     'lab accepts)'))

    parser_stop = subparsers.add_parser('stop', help=_('Stop a running project'))
    parser_stop.add_argument('running_lab', metavar='running_lab', help=_('running lab name'))

    subparsers.add_parser('stop-all', help=_('Stop every running project the caller may access'))

    parser_save = subparsers.add_parser('save',
                                        help=_('Save a running project (device filesystems and project files) '
                                               'into a save file (written to stdout, or to -o FILE)'))
    parser_save.add_argument('running_lab', metavar='running_lab', help=_('running lab name'))
    parser_save.add_argument('-o', '--output', metavar='save_file', default=None,
                             help=_('write the save file here instead of stdout (privileged only)'))
    parser_save.add_argument('--full-images', dest='full_images', action='store_true',
                             help=_('save full device images instead of filesystem diffs (privileged only)'))
    parser_save.add_argument('--store', dest='store', action='store_true',
                             help=_('save into the saved projects of the web site instead of a file '
                                    '(prints the new saved project as JSON)'))
    parser_save.add_argument('--comment', metavar='text', dest='comment', default=None,
                             help=_('with --store: a comment kept with the saved project'))
    parser_save.add_argument('--owner', metavar='login', dest='owner', default=None,
                             help=_('with --store: whose saved project it is (privileged only)'))

    parser_restore = subparsers.add_parser('restore', help=_('Restore a saved project as a new running project'))
    parser_restore.add_argument('--instructor-mode', dest='instructor_mode', action='store_true',
                                help=_('restore the project in instructor mode (privileged only)'))
    parser_restore.add_argument('--engine', metavar='engine', dest='engine', default=None,
                                choices=params.container_engines,
                                help=_('container engine of the new project, whatever engine made the save file '
                                       '(privileged only; by default the first engine of the host that the lab '
                                       'accepts)'))
    parser_restore.add_argument('--full-images', dest='full_images', action='store_true',
                                help=_('accept a save file that holds whole images, which are put in the image '
                                       'store of this host under the names the file gives them (privileged only)'))
    parser_restore.add_argument('--store', metavar='id', dest='store', default=None,
                                help=_('restore this saved project of the web site instead of a save file '
                                       "(an id of 'sre saves list')"))
    parser_restore.add_argument('--owner', metavar='login', dest='owner', default=None,
                                help=_('with --store: whose saved project it is (privileged only)'))
    parser_restore.add_argument('save_file', metavar='save_file', nargs='?', default=None,
                                help=_("save file created by 'sre save' ('-' reads it from stdin; "
                                       "user mode accepts only '-')"))

    parser_saves = subparsers.add_parser('saves',
                                         help=_('The saved projects of the web site on this host: list them, '
                                                'or delete one'))
    parser_saves.add_argument('saves_action', metavar='list|delete', choices=('list', 'delete'),
                              help=_('list the saved projects, or delete the one named'))
    parser_saves.add_argument('save_id', metavar='id', nargs='?', default=None,
                              help=_('the saved project to delete'))
    parser_saves.add_argument('--json', dest='json', action='store_true',
                              help=_('print JSON (what the graphical interface reads)'))
    parser_saves.add_argument('--owner', metavar='login', dest='owner', default=None,
                              help=_('whose saved projects (privileged only; everybody by default)'))

    parser_connect = subparsers.add_parser('connect', help=_('Connect to a device (with the predefined command)'))
    parser_connect.add_argument('--shell', metavar='shell', default=None,
                                help=_('shell to launch instead of the machine default (privileged only)'))
    parser_connect.add_argument('--exec', metavar='argument', dest='exec_cmd', nargs=argparse.REMAINDER,
                                help=_('execute a command via the shell and return'))
    parser_connect.add_argument('--no-records', action='store_true', dest='no_records',
                                help=_('do not record the session (privileged only)'))
    parser_connect.add_argument('running_lab', metavar='running_lab', help=_('running lab name'))
    parser_connect.add_argument('device', help=_('target device'))

    parser_links = subparsers.add_parser('links',
                                         help=_('The state of the link of each machine: up, no carrier (the other '
                                                'end is down), down'))
    parser_links.add_argument('--follow', action='store_true',
                              help=_('print the states again at each change, until the project is closed or the '
                                     'standard input is'))
    parser_links.add_argument('--json', dest='json', action='store_true',
                              help=_('print JSON (what the graphical interface reads)'))
    parser_links.add_argument('running_lab', metavar='running_lab', help=_('running lab name'))

    parser_eval = subparsers.add_parser('eval', help=_('Evaluate the project'))
    parser_eval.add_argument('-p', '--path', metavar='path', help=_('path to the lab directory'))
    parser_eval.add_argument('--auto-eval', dest='auto_eval', action='store_true',
                             help=_('user-triggered self-evaluation: enable cooldown, log timestamp, return result'))
    parser_eval.add_argument('--save-records', dest='save_records',
                             choices=[params.save_records_if_due, params.save_records_now],
                             help=_('then save the recordings of the terminals in the archive directories, as the '
                                    'evaluations of an exam do: when the last save is old enough, or now'))
    parser_eval.add_argument('running_lab', metavar='running_lab',
                             help=_('running lab name or path to the lab directory'))

    parser_state = subparsers.add_parser('state', help=_('Apply a state'))
    parser_state.add_argument('running_lab', metavar='running_lab', help=_('running lab name'))
    parser_state.add_argument('state', help=_('name of the state to apply'))

    parser_hint = subparsers.add_parser('hint', help=_('Take one more level of the hints of a question'))
    parser_hint.add_argument('running_lab', metavar='running_lab', help=_('running lab name'))
    parser_hint.add_argument('question', help=_('hash of the question'))
    parser_hint.add_argument('level', type=int, help=_('level to take: the next one of the question (1 first)'))

    parser_transfer_hints = subparsers.add_parser(
        'transfer-hints',
        help=_('Give a running project the hints its student took in another project of the same lab, '
               'read as JSON on the standard input (privileged only)'))
    parser_transfer_hints.add_argument('running_lab', metavar='running_lab', help=_('running lab name'))

    parser_exec = subparsers.add_parser('exec', help=_('Execute a command in a device (privileged only)'))
    parser_exec.add_argument('--shell', metavar='shell', default=None,
                             help=_('shell to use instead of the default'))
    parser_exec.add_argument('running_lab', metavar='running_lab', help=_('running lab name'))
    parser_exec.add_argument('device', help=_('target device'))
    parser_exec.add_argument('command', nargs=argparse.REMAINDER, help=_('command to execute'))

    parser_wipe = subparsers.add_parser('wipe', help=_('Stop every project of every container engine and remove '
                                                      'all their files (privileged only)'))
    parser_wipe.add_argument('--engine', metavar='engine', dest='engine', default=None, action='append',
                             choices=params.container_engines,
                             help=_('wipe only the projects and the machines of this container engine; the option '
                                    'may be given several times (by default every engine of the host)'))
    subparsers.add_parser('wipe-local', help=_('Stop every local project, the web projects are left running '
                                               '(privileged only)'))

    parser_status = subparsers.add_parser('status', help=_('Show the version, the state of sre-agent and the '
                                                           'running projects (privileged only)'))
    parser_status.add_argument('--json', action='store_true', help=_('output as a JSON dict (for scripts)'))

    subparsers.add_parser('set-drain', help=_('Ask for the drain of this pool host: no new web project, powered off '
                                              'once it is empty (privileged only)'))
    subparsers.add_parser('remove-drain', help=_('Remove the drain asked on this host by set-drain (privileged only)'))

    parser_set_instructor = subparsers.add_parser(
        'set-instructor-mode', help=_('Put a running project in instructor mode (privileged only)'))
    parser_set_instructor.add_argument('running_lab', metavar='running_lab', help=_('running lab name'))

    parser_remove_instructor = subparsers.add_parser(
        'remove-instructor-mode', help=_('Take a running project out of instructor mode (privileged only)'))
    parser_remove_instructor.add_argument('running_lab', metavar='running_lab', help=_('running lab name'))

    parser_eval_all = subparsers.add_parser('eval-all', help=_('Evaluate all running projects concurrently'))
    parser_eval_all.add_argument('--display-grades', action=argparse.BooleanOptionalAction,
                                 default=True, help=_('print grades to stdout (default: true)'))

    parser_check = subparsers.add_parser('check', help=_('Check a lab module for errors'))
    parser_check.add_argument('path', metavar='path', help=_('path to the lab file or directory'))
    parser_check.add_argument('state', metavar='state', nargs='?', default=None,
                              help=_('also check this state method of NetScheme'))
    parser_check.add_argument('--for-user', dest='for_user', metavar='login', action='append', default=None,
                              help=_('also tell what the script of the lab (adjust_parameters) gives a project '
                                     'this student starts (may be repeated)'))

    parser_watch = subparsers.add_parser('watch', help=_('Monitor exam archive directories in real time'))
    parser_watch.add_argument('dirs', nargs='+', metavar='dir', help=_('directories to scan for .zst archives'))
    parser_watch.add_argument('--timeout', type=int, default=params.default_inactivity_threshold_in_watch_command,
                              metavar='seconds', help=_('inactivity alert threshold (default: 90)'))
    parser_watch.add_argument('--interval', type=int,
                              default=params.default_dashboard_refresh_interval_in_watch_command,
                              metavar='seconds',
                              help=_('dashboard refresh interval (default: %(default)s)'))
    parser_watch.add_argument('-H', '--hostname-filter', metavar='regexp', default='',
                              help=_('show only hostnames matching this regexp (same as the R key in the dashboard)'))
    parser_watch.add_argument('-S', '--starting-time', metavar='time', default='',
                              help=_('only consider projects with an archive received after this time '
                                     '(15:01 or 2026-09-10 15:01; same as the S key in the dashboard)'))
    parser_watch.add_argument('-L', '--only-last-instances', action='store_true',
                              help=_('show only the most recently started instance of each lab on each host '
                                     '(same as the L key in the dashboard)'))
    parser_watch.add_argument('--bonus-in-prefix', action='store_true',
                              help=_('write "Bonus" before the label of the bonus elements instead of next to their maximum'))

    parser_preload = subparsers.add_parser('preload-images',
                                           help=_('Pre-pull Docker images referenced by lab files'))
    parser_preload.add_argument('--random-delay', type=int, default=0, metavar='seconds',
                                help=_('wait a random delay of 0 to N seconds before pulling'))
    parser_preload.add_argument('--progress', action='store_true',
                                help=_('also report the progress as JSON lines on stderr (for the web agent)'))
    parser_preload.add_argument('--engine', metavar='engine', dest='engine', default=None, action='append',
                                choices=params.container_engines,
                                help=_('pull the images for this container engine only; the option may be given '
                                       'several times (by default for every engine this host allows)'))
    parser_preload.add_argument('--from-other-stores', action='store_true', dest='from_other_stores',
                                help=_('pull an image only when no engine of this host has it: an image the '
                                       'store of an engine lacks is copied from the store of another engine, '
                                       'and an image it has is left as it is'))
    parser_preload.add_argument('--uid-ranges', dest='uid_ranges', type=_count, default=0, metavar='N',
                                help=_('with the Podman engine, also prepare each image for the first N uid '
                                       'ranges of this host, so that the first project of a range does not '
                                       'wait for the copy Podman makes of the image for that range '
                                       '(default: 0, none)'))
    parser_preload.add_argument('--min-free-space', dest='min_free_space', type=_size, default=0, metavar='size',
                                help=_('neither download nor copy an image into a store whose file system has '
                                       'less than this free (10G, 500M; default: 0, no check)'))
    parser_preload.add_argument('--prune', action='store_true',
                                help=_('after the downloads, remove from the image store of each engine served '
                                       'the images that no container was made from and that none of the lab '
                                       'files names (the old versions of the images); the images matching '
                                       'images_kept_by_prune of params.py are kept'))
    parser_preload.add_argument('--prune-only', action='store_true', dest='prune_only',
                                help=_('remove those images and download nothing'))
    parser_preload.add_argument('--keep-labs', dest='keep_labs', metavar='file_or_dir', default=None, action='append',
                                help=_('with --prune or --prune-only, lab .py file(s) or director(ies) whose '
                                       'images are kept too, without being downloaded; the option may be given '
                                       'several times'))
    parser_preload.add_argument('-n', '--dry-run', action='store_true', dest='dry_run',
                                help=_('with --prune or --prune-only, only list the images that would be '
                                       'removed: nothing is downloaded and nothing is removed'))
    parser_preload.add_argument('paths', nargs='+', metavar='file_or_dir',
                                help=_('lab .py file(s) or director(ies) to scan recursively'))

    parser_make_titles = subparsers.add_parser(
        'make-titles',
        help=_('Generate titles.json file(s) for a lab directory'))
    parser_make_titles.add_argument('directory', help=_('directory to scan'))
    _mt_group = parser_make_titles.add_mutually_exclusive_group()
    _mt_group.add_argument('-o', '--output-file', metavar='FILE',
                           help=_('write all titles to FILE instead of <directory>/titles.json'))
    _mt_group.add_argument('-r', '--recursive', action='store_true',
                           help=_('recursively scan subdirectories, writing one titles.json per directory'))
    parser_make_titles.add_argument('-d', '--directories', action='store_true',
                                    help=_('also list the sub-directories of each directory, with a null title '
                                           'to be written by hand'))
    parser_make_titles.add_argument('-k', '--keep-titles', action='store_true',
                                    help=_('keep the titles already written in titles.json, filling in only '
                                           'the missing ones'))

    parser_update = subparsers.add_parser(
        'update', help=_('Update the installation from GitHub (privileged only; stops every running project first)'))
    _upd_source = parser_update.add_mutually_exclusive_group()
    _upd_source.add_argument('--main', action='store_true',
                             help=_('follow the head of the main branch instead of the latest release'))
    _upd_source.add_argument('--ref', metavar='tag|branch|commit', default=None,
                             help=_('install this tag, branch or commit (e.g. a previous release to go back to)'))
    _upd_mode = parser_update.add_mutually_exclusive_group()
    _upd_mode.add_argument('--check', action='store_true',
                           help=_('only report whether a newer version is available'))
    _upd_mode.add_argument('--force', action='store_true',
                           help=_('install again even when the requested commit is already installed'))
    parser_update.add_argument('-y', '--yes', action='store_true',
                               help=_('no question: keep every customised parameter of params.py, no confirmation'))
    parser_update.add_argument('--venv', action='store_true',
                               help=_('rebuild the Python virtual environment (make venv) as the last step'))

    # --- exam management ---
    parser_set_exam = subparsers.add_parser('set-exam', help=_('Create or update the exam configuration'))
    parser_set_exam.add_argument('--labs', nargs='+', metavar='lab[:flavor]',
                                 help=_('lab names, optionally with a flavor preset (e.g. lab1:hard lab2)'))
    parser_set_exam.add_argument('--start-after', metavar='datetime',
                                 help=_('exam opens after this datetime (ISO format, e.g. 2026-06-01T09:00)'))
    parser_set_exam.add_argument('--end-before', metavar='datetime',
                                 help=_('exam closes before this datetime (ISO format)'))
    parser_set_exam.add_argument('--duration', metavar='minutes',
                                 help=_('maximum exam duration in minutes; prefix with + or - to adjust the existing duration (e.g. +30, -15)'))
    parser_set_exam.add_argument('--eval-interval', type=int, metavar='seconds',
                                 help=_('duration between two evaluations'))
    parser_set_exam.add_argument('--record-sessions', type=lambda x: x.lower() not in ('false', '0', 'no'),
                                 default=None, metavar='bool', help=_('record terminal sessions (default: true)'))

    subparsers.add_parser('del-exam', help=_('Remove exam configuration and wipe all projects'))

    parser_save_records = subparsers.add_parser('save-records',
                                                help=_('Archive session records of running projects into a directory'))
    parser_save_records.add_argument('directory', metavar='directory',
                                     help=_('destination directory for the record archives'))
    parser_save_records.add_argument('--only-last-record', action='store_true', default=False,
                                     help=_(
                                         'delete previous record archives for the same running project after saving'))

    # --- archive inspection ---
    parser_cat = subparsers.add_parser('cat', help=_('Print the content of evaluation archive files'))
    parser_cat.add_argument('--data', action='store_true', help=_('show the data field'))
    parser_cat.add_argument('--tests', action='store_true', help=_('show the tests field'))
    parser_cat.add_argument('--errors', action='store_true', help=_('show the errors field'))
    parser_cat.add_argument('--answers', action='store_true', help=_('show the answers field'))
    parser_cat.add_argument('--grades', action='store_true', help=_('show grades (grade_list, total_grade, total_max)'))
    parser_cat.add_argument('--hints', action='store_true',
                            help=_('show the hints the student had taken (question, level, time)'))
    parser_cat.add_argument('--files', dest='show_files', action='store_true', help=_('show files saved in archive'))
    parser_cat.add_argument('--extract-files', dest='extract_files', action='store_true',
                            help=_('extract files saved in archive to current directory'))
    parser_cat.add_argument('--json', action='store_true', help=_('output as a single JSON-encoded dict per file'))
    parser_cat.add_argument('files', nargs='+', metavar='file', help=_('archive file(s) to read'))

    parser_check_eval = subparsers.add_parser('check-eval',
                                              help=_('Compare re-graded results with stored grades in archives'))
    parser_check_eval.add_argument('--srelab', '-s', metavar='srelab',
                                   help=_('path to srelab.py or directory (default: taken from archive)'))
    parser_check_eval.add_argument('files', nargs='+', metavar='file',
                                   help=_('archive file(s) to check'))

    parser_re_eval = subparsers.add_parser('re-eval',
                                           help=_('Re-grade evaluation archives with a (possibly updated) srelab.py'))
    parser_re_eval.add_argument('--srelab', '-s', required=True, metavar='srelab',
                                help=_('path to srelab.py or to a directory containing it'))
    parser_re_eval.add_argument('--prefix', '-p', required=True, metavar='prefix',
                                help=_('prefix prepended to each output filename'))
    parser_re_eval.add_argument('--output-dir', '-d', metavar='dir',
                                help=_('output directory (default: current directory)'))
    parser_re_eval.add_argument('-r', '--recursive', action='store_true',
                                help=_('recurse into subdirectories when searching for .zst archives'))
    parser_re_eval.add_argument('--update-web', action='store_true',
                                help=_('also queue the new results for the web portal, which replaces the '
                                       'evaluations it holds under the same archive names (run as root on a '
                                       'pool host: the web agent of the host hands them over)'))
    parser_re_eval.add_argument('files', nargs='+', metavar='file_or_dir',
                                help=_('archive file(s) or director(ies) of .zst archives to re-evaluate'))

    parser_sheet = subparsers.add_parser('sheet', help=_('Export evaluation archives to a LibreOffice ODS spreadsheet'))
    parser_sheet.add_argument('-o', '--output', metavar='file', required=True, help=_('output .ods file'))
    parser_sheet.add_argument('-r', '--recursive', action='store_true',
                              help=_('recurse into subdirectories when searching for .zst archives'))
    parser_sheet.add_argument('-S', '--start', metavar='time', default=None,
                              help=_('only consider archives created at or after this time (15:01 for today, or 2026-09-10 15:01; a bare date means midnight)'))
    parser_sheet.add_argument('-F', '--finish', metavar='time', default=None,
                              help=_('only consider archives created at or before this time (15:01 for today, or 2026-09-10 15:01; a bare date means midnight)'))
    parser_sheet.add_argument('--separate-instances', action='store_true',
                              help=_('one Sessions row per running instance of a lab instead of one per student'))
    parser_sheet.add_argument('--bonus-in-prefix', action='store_true',
                              help=_('write "Bonus" before the label of the bonus elements instead of next to their maximum'))
    parser_sheet.add_argument('files', nargs='+', metavar='file_or_dir',
                              help=_('archive file(s) or director(ies) of .zst archives'))

    parser_outline = subparsers.add_parser('outline',
                                           help=_('Generate per-student PDF reports and a summary ODS spreadsheet'))
    parser_outline.add_argument('-o', '--output-file', metavar='file',
                                help=_('output .ods summary file (omit to skip ODS generation)'))
    parser_outline.add_argument('-d', '--pdf-directory', metavar='pdf_dir',
                                help=_('output directory for PDF reports (omit to skip PDF generation)'))
    parser_outline.add_argument('--lang', metavar='lang', default=None,
                                help=_('force language for PDF output (e.g. en, fr)'))
    parser_outline.add_argument('-r', '--recursive', action='store_true',
                                help=_('recurse into subdirectories when searching for .zst archives'))
    parser_outline.add_argument('-S', '--start', metavar='time', default=None,
                                help=_('only consider archives created at or after this time (15:01 for today, or 2026-09-10 15:01; a bare date means midnight)'))
    parser_outline.add_argument('-F', '--finish', metavar='time', default=None,
                                help=_('only consider archives created at or before this time (15:01 for today, or 2026-09-10 15:01; a bare date means midnight)'))
    parser_outline.add_argument('--no-timeline', action='store_true',
                                help=_('omit the evaluation history table from PDF reports'))
    parser_outline.add_argument('--remaining-time', action='store_true',
                                help=_('include the time remaining column in the evaluation history table'))
    parser_outline.add_argument('--no-parts', action='store_true',
                                help=_('do not group PDF grade rows by GradePart (flat list, no subtotals)'))
    parser_outline.add_argument('--separate-instances', action='store_true',
                                help=_('one PDF report and one ODS row per running instance of a lab instead of one per student'))
    parser_outline.add_argument('--bonus-in-prefix', action='store_true',
                                help=_('write "Bonus" before the label of the bonus elements instead of next to their maximum'))
    parser_outline.add_argument('--users-file', metavar='users_file', default=None,
                                help=_(
                                    'user list file with columns: LOGIN NAME EMAIL (adds Name/Email to PDFs and ODS)'))
    parser_outline.add_argument('files', nargs='+', metavar='file_or_dir',
                                help=_('archive file(s) or director(ies) of .zst archives'))

    # --- plumbing / internal ---
    parser_list = subparsers.add_parser('list', help=_('List all available projects'))
    parser_list.add_argument('--with-titles', action='store_true',
                             help=_('emit a list of {name, title} objects, '
                                    'reading translated titles from per-directory titles.json'))
    parser_list.add_argument('--include-exam-only', dest='include_exam_only', action='store_true',
                             help=_('also list the exam-only labs (a name holding _EXAM_, _OLD_, _DRAFT_, '
                                    '_TESTS_ or _HIDDEN_; privileged only)'))
    parser_list.add_argument('--with-readmes', dest='with_readmes', action='store_true',
                             help=_('with --with-titles: also give the README.md / README.<lang>.md texts of '
                                    'the directories listed'))

    parser_report = subparsers.add_parser('report',
                                          help=_('Internal (web front-end): the spreadsheet of sheet, the PDF '
                                                 'reports of outline or its summary spreadsheet alone, built from '
                                                 'JSON archive records read on stdin and written on stdout'))
    parser_report.add_argument('kind', choices=['sheet', 'outline', 'summary'],
                               help=_('sheet: an ODS spreadsheet; outline: a zip of the PDF reports and the summary '
                                      'ODS; summary: the summary ODS alone (what outline -o gives)'))
    parser_report.add_argument('--lang', metavar='lang', default=None,
                               help=_('force language for PDF output (e.g. en, fr)'))
    parser_report.add_argument('--separate-instances', action='store_true',
                               help=_('one PDF report and one ODS row per running instance of a lab instead of one per student'))
    parser_report.add_argument('--bonus-in-prefix', action='store_true',
                               help=_('write "Bonus" before the label of the bonus elements instead of next to their maximum'))
    parser_report.add_argument('--no-timeline', action='store_true',
                               help=_('omit the evaluation history table from PDF reports'))
    parser_report.add_argument('--remaining-time', action='store_true',
                               help=_('include the time remaining column in the evaluation history table'))
    parser_report.add_argument('--no-parts', action='store_true',
                               help=_('do not group PDF grade rows by GradePart (flat list, no subtotals)'))
    parser_report.add_argument('--manifest', action='store_true',
                               help=_('outline: add manifest.json to the zip (for each PDF, its student and the '
                                      'result of the best evaluation) and store its members without compression'))
    parser_report.add_argument('-o', '--output', metavar='file', default='-',
                               help=_('output file (default: stdout)'))

    parser_export = subparsers.add_parser('export',
                                          help=_(
                                              'Export a running project as a Kathara zip archive (base64 on stdout)'))
    parser_export.add_argument('running_lab', metavar='running_lab', help=_('running lab name'))
    parser_export.add_argument('--sep', type=int, default=3, metavar='N',
                               help=_('schema node separation level 0-9 (default: 3)'))
    parser_export.add_argument('--curved', action='store_true',
                               help=_('draw schema edges as curved lines (default: straight)'))
    parser_export.add_argument('--shapes', action='store_true',
                               help=_('draw schema nodes as geometric shapes instead of icons'))
    parser_export.add_argument('--reverse', action='store_true',
                               help=_('reverse node insertion order in the schema'))
    parser_export.add_argument('--random-seed', type=int, default=None, metavar='N',
                               help=_('random seed for node order permutation in the schema'))

    subparsers.add_parser('eval-exam', help=_('Evaluate all running exam projects concurrently'))
    subparsers.add_parser('end-exam', help=_('Mark the exam as ended and run a final evaluation of all projects'))
    subparsers.add_parser('pre-start-exam', help=_('Pre-start exam: stop other projects and start exam projects'))
    subparsers.add_parser('start-exam',
                          help=_('Do pre-start-exam and mark the exam as started (sets started_at timestamp)'))

    a = parser.parse_args()
    if a.action is None:
        parser.print_help()
        sys.exit(1)
    if a.action == 'preload-images':
        refused = _preload_options_refused(a)
        if refused:
            parser_preload.error(refused)
    if a.user and a.debug:
        error_quit(_("--user and --debug are mutually exclusive"))
    return a


# with open('/tmp/sre-log', 'a') as _f:
#     from datetime import datetime as _dt
#     print(f"{_dt.now().isoformat(timespec='seconds')} {' '.join(sys.argv[1:])}", file=_f)


if '--version' in sys.argv[1:]:
    print(params.sre_version)
    sys.exit(0)

# Student path (sudo ran sre itself, through sre-wrapper): the clock of every command is the
# host's.  sudo lets the TZ of the caller through, and the times of an exam, the names of the
# archives and the count of the self-evaluations are local times.  Before anything reads one.
# sudo also lets the umask and the resource limits of the caller through: the files and the
# directories the command makes for everybody get the modes its code asks for, and no limit of
# the caller stops it in the middle of a write.  Before anything is made.
if access.launched_by_sudo(os.environ, params.sre_exe):
    access.use_host_time_zone(os.environ)
    access.use_host_file_modes()
    access.use_host_limits()

uid = os.geteuid()
if not access.is_allowed_user(uid, set(os.getgroups()) | {os.getegid()},
                              sre_uid=params.sre_uid,
                              admin_uids=params.admin_uids, admin_gids=params.admin_gids):
    error_quit(_("illegal userid"))

SRE.args = parse_args()

if not access.is_allowed_action(uid, SRE.args.action, sre_uid=params.sre_uid):
    error_quit(_("illegal userid"))

SRE.username = access.resolve_username(os.environ, user_flag=SRE.args.user,
                                       use_sudo_user=params.use_sudo_user_for_username)
if not access.is_valid_username(SRE.username):
    error_quit(_("invalid username: '{}'").format(SRE.username))

# Student path: sudo ran sre itself (through sre-wrapper).  Such a call must
# carry --user and have sre-wrapper as an ancestor.  An admin running sre from a
# "sudo -i" shell is not caught here because SUDO_COMMAND is then the shell.
if access.launched_by_sudo(os.environ, params.sre_exe):
    if not SRE.args.user or not access.launched_from_wrapper(params.sre_wrapper, os.getppid()):
        error_quit(_("must be launched via sre-wrapper"))

if uid == 0:
    # Each engine this command may ask (those the host allows, those the projects still there
    # record) must see the process as root before the effective uid is lowered below, or it
    # could never raise it again for a lab with privileged machines.
    try:
        for engine_name in engine_names_in_use():
            get_engine(engine_name).capture_root_privileges()
    except EngineError as e:  # an engine parameter of params.py that names no engine, an engine not installed
        error_quit(str(e))
    if root_only_at_entry():
        # A host none of whose engines needs root: the groups of root (group 0 under sudo) go
        # now, while they can be dropped.  With the effective uid lowered below they would stay,
        # for this process and for every command of an engine it runs meanwhile.
        try:
            os.setgroups([])
        except OSError as e:
            error_quit(f"cannot drop the supplementary groups: {e}")

# A host where root is given up before the code of a lab and that kept a Docker daemon: nothing
# that runs as the account reaches that daemon there.  A command that may copy images out of
# its store starts, while it is root, the process that reads the store for it.
if uid == 0 and docker_store.needed(SRE.args.action, getattr(SRE.args, 'from_other_stores', False) is True):
    docker_store.start()

# The saved projects of the host: what the configuration of its web agent says of them, and the
# projects that agent marks as exam projects.  Read now: root alone reads that file.  Where the
# code of a lab later runs in a child of this process (root_only_at_entry), by a process of its
# own: the files that configuration imports hold the secrets of the agent.
if uid == 0 and SRE.args.action in ('save', 'restore', 'saves'):
    save_store.load(apart=root_only_at_entry())

# `update` writes the root-owned tree: root stays available to it whatever allow_privileged_machines says.
# `set-drain` leaves its request as root (the web agent of a host where root is given up before
# the code of a lab takes no other) and gives root up itself right after (command/drain.py).
# `status` asks the kernel, as root, whether the account opens the socket of the Docker daemon,
# and gives root up itself before it reads anything else (command/status.py).
if SRE.args.action in ('update', 'set-drain', 'status') or (
        params.allow_privileged_machines and SRE.args.action in ('start', 'start-exam', 'pre-start-exam', 'connect', 'exec',
                                                                 'links',
                                                                 'eval', 'eval-all',
                                                                 'eval-exam', 'state', 'hint', 'transfer-hints',
                                                                 'stop', 'stop-all', 'wipe',
                                                                 'wipe-local', 'del-exam',
                                                                 'save', 'restore', 'saves',
                                                                 'set-instructor-mode', 'remove-instructor-mode')):
    drop_privileges_temporarily()
else:
    drop_privileges_permanently()

logger = logging.getLogger(__name__)
logger.setLevel(logging.ERROR)

try:
    match SRE.args.action:
        case 'wipe':
            action_wipe()
        case 'wipe-local':
            action_wipe_local()
        case 'status':
            action_status(as_json=SRE.args.json)
        case 'set-drain':
            action_set_drain()
        case 'remove-drain':
            action_remove_drain()
        case 'list':
            action_list(with_titles=SRE.args.with_titles, include_exam_only=SRE.args.include_exam_only,
                        with_readmes=SRE.args.with_readmes)
        case 'make-titles':
            action_make_titles(SRE.args.directory, SRE.args.output_file, SRE.args.recursive,
                               SRE.args.directories, keep_titles=SRE.args.keep_titles)
        case 'start':
            action_start()
        case 'check':
            action_check()
        case 'connect':
            action_connect()
        case 'exec':
            action_exec()
        case 'links':
            action_links()
        case 'state':
            action_state()
        case 'hint':
            action_hint()
        case 'transfer-hints':
            action_transfer_hints()
        case 'eval':
            action_eval()
        case 'eval-all':
            action_eval_all()
        case 'stop':
            action_stop()
        case 'stop-all':
            action_stop_all()
        case 'save':
            action_save()
        case 'restore':
            action_restore()
        case 'saves':
            action_saves()
        case 'eval-exam':
            action_eval_exam()
        case 'set-exam':
            action_set_exam()
        case 'del-exam':
            action_del_exam()
        case 'pre-start-exam':
            action_pre_start_exam()
        case 'start-exam':
            action_start_exam()
        case 're-eval':
            action_re_eval()
        case 'check-eval':
            action_check_eval()
        case 'watch':
            action_watch()
        case 'sheet':
            action_sheet()
        case 'cat':
            action_cat()
        case 'export':
            action_export()
        case 'end-exam':
            action_end_exam()
        case 'outline':
            action_outline()
        case 'report':
            action_report()
        case 'save-records':
            action_save_records()
        case 'preload-images':
            action_preload_images()
        case 'set-instructor-mode':
            action_set_instructor_mode()
        case 'remove-instructor-mode':
            action_remove_instructor_mode()
        case 'update':
            action_update()
except EngineFull as e:
    # the engine has no room for the new project: nothing was started, and the same command may
    # succeed later (a status of its own: the web agent tells the page to try again).  What
    # says which thing is full, and so how the project would have been run, is for a privileged
    # caller only: a student is not told the engine.  One line: the last one is what is shown.
    told = f" ({e.detail})" if e.detail and not SRE.args.user else ""
    print(f"sre: {e}{told}", file=sys.stderr)
    sys.exit(params.exit_code_host_full)
except EngineError as e:
    # the container engine cannot do what was asked: its message is the error, no traceback
    error_quit(str(e))

# lab = Lab(name='a', path="/home/etudiant/tp-arp")
# Kathara.get_instance().deploy_lab(lab)
