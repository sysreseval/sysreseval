#!/usr/bin/env python3
"""
Mock of the ``sre`` CLI for the offline tests of the web agent (``src/sreweb/agent/``).

The agent spawns ``<sre_exe> --user <cmd...>`` with the environment ``LOGNAME=root
SUDO_USER=<login> USER_USERNAME=<login>`` and reads the JSON events of stderr, the JSON of stdout
and the project directories.  This script answers like ``sre`` itself (not like ``sre-wrapper``):
same argument parser (subset), same exit codes and messages, same events of ``SRE/progress.py``,
same project layout and an ``info.json`` built through ``SRE.common.InfoLab`` so that it has every
key of a real one.  No Docker, no Kathara, no root: the "containers" are the stub below.

Environment variables (all optional but the first):
  SRE_PUB_DIR         the public dir: projects in <SRE_PUB_DIR>/projects, cooldown files in
                      <SRE_PUB_DIR>/last_self_grades, archives in <SRE_PUB_DIR>/archives, user
                      public dirs in <SRE_PUB_DIR>/home (required: the mock never touches /var/lib/sre)
  MOCK_X11            set: the open machine of the stub lab is an x11_host (its info.json)
  MOCK_SRE_LOG        a file where every invocation appends one JSON line
                      {"argv": [...], "env": {<the keys of LOGGED_ENV present in the environment>},
                       "username": <the SRE username of the call>, "user_mode": <--user given>}
  MOCK_LAB_LIST       JSON list of the lab names `list` prints (default DEFAULT_LAB_LIST); the
                      exam-only ones (a component holding one of params.exam_only_affix, like
                      `sre/_EXAM_/exam1.py` of the default) only with `--include-exam-only`
                      (privileged only, like the real CLI); `start` and `restore` take them from
                      everybody but a student at the host (user mode, not run by the web agent),
                      for whom they do not exist, like the real CLI;
                      `list --with-titles` prints their tree in display order like the real CLI
                      (the directory entries included, every entry in the "name" mode)
  MOCK_LAB_READMES    JSON {directory: {language: markdown}} of the README texts
                      `list --with-titles --with-readmes` gives like the real CLI: the "readme"
                      key of the entry of a directory of the tree, "" being the top directory
                      (an entry of its own, first) and "" the language of README.md; none by
                      default, and a directory the list does not hold is ignored
  MOCK_LAB_WEIGHTS    JSON {lab name: weight}: the "weight" key `list --with-titles` gives the
                      entry of a lab whose titles.json stores one (`sre make-titles`); none by
                      default, and a lab the list does not hold is ignored
  MOCK_ENGINES        JSON list of the container engines this fake host allows, the default
                      one first (["kathara"] by default): what `start` and `restore` choose
                      the engine of a project among, as the real CLI does (`engine/choice.py`);
                      the engine is recorded in the origin file of the project, and told by
                      info.json for a debug project only
  MOCK_LAB_ENGINES    JSON {lab name: [engine, ...]}: the engines a lab accepts (its
                      `container_engines` attribute), given by `list --with-titles` as the
                      "engines" key of its entry; a lab not named accepts every engine
  MOCK_LAB_LANGUAGES  JSON {lab name: [language code, ...]}: the "languages" key
                      `list --with-titles` gives the entry of a lab whose titles.json tells the
                      languages it exists in (`sre make-titles`), the lab's own first; none by
                      default, and a lab the list does not hold is ignored
  MOCK_LAB_SAVE_RESTORE  JSON list of lab names: the labs whose entry of `list --with-titles`
                      has "save_restore": true (their titles.json says their projects may be
                      saved and restored, `sre make-titles`); none by default, and a lab the
                      list does not hold is ignored
  MOCK_LAB_DISABLE_LOCAL_RUN  JSON list of lab names: the labs students start from the web
                      site only (their `disable_local_run` attribute).  For a student at the
                      host (user mode, not run by the web agent: the fake knows no
                      instructor of the host) their entry of `list --with-titles` has
                      "disable_local_run": true, and `start` and `restore` refuse them;
                      nothing changes for any other caller; none by default
  MOCK_LAB_SUBTITLES  JSON {entry name: subtitle} (a text or {language: text}): the "subtitle" key
                      `list --with-titles` gives the first entry of a group of a titles.json in
                      the "manual" mode; the entries of the directory of a named entry are then
                      in the "manual" mode (their order unchanged); none by default, and an
                      entry the list does not hold is ignored
  MOCK_FLAVOR_FORM    when set, `start` without --flavor-json (user mode) exits 3 with the
                      flavor_form event, `form` being its value
  MOCK_FLAVOR_REFUSE  when set, `start --flavor-json` exits 4 with the flavor_error event carrying
                      this message
  MOCK_FLAVOR_PRESETS JSON list of the preset names `start --set-flavor-name` (privileged only)
                      accepts (any name without it); the preset is stored as
                      {"@preset": <name>} in .private/flavor.json
  MOCK_CABLES_AS_HUBS when set, `start` says that the cables of the lab are hubs on this host, and
                      why (its value)
  MOCK_START_DELAY    seconds (float) slept between two progress events of start / restore
  MOCK_EVAL_DELAY     seconds (float) slept by `eval` while it holds .private/eval_in_progress
  MOCK_EVAL_ERRORS    JSON list of [category, text] pairs: the `errors` of the archives `eval` writes
                      (real archives: zstandard + msgpack, the keys of Grade0.save_tests_on_file,
                      `tests` keyed by tuples); a `--user eval --auto-eval` also appends one line
                      to .private/auto_eval.log like sre (the self-evaluation count of the agent)
  MOCK_ARCHIVES_BY_DAY
                      when set, the archive directory is by day (the entry of archive_dirs ends
                      with params.archive_dir_by_day_suffix): `eval` writes its archive, and the
                      recordings of `--save-records`, in the subdirectory of the day
  MOCK_ARCHIVES_SUFFIX
                      the suffixes of the entry of archive_dirs, as a site writes them
                      (`@@@start`, `@@@daystart`, `@@@day@@@start`…: params.archive_dir_suffixes);
                      it wins over MOCK_ARCHIVES_BY_DAY, which is `@@@day`.  `eval` then writes
                      where Grade0.save_tests() does: the directory of the day of the evaluation
                      or of the start of the project, the directory of the project, or both
  MOCK_EVAL_INTERVAL  seconds (int): the `eval_interval_without_exam_mode` of the info.json `start`
                      writes (default 0: no periodic evaluation by the agent)
  MOCK_MAX_SELF_GRADES_IN_EXAM
                      the `max_self_grades_in_exam` of the info.json `start` writes (default 0); the
                      agent counts and refuses for an exam of the web site.  This fake still
                      refuses every user command while the host has an exam.json
  MOCK_COOLDOWN       seconds (int): `eval --auto-eval` answers {"grades": null,
                      "delay_before_self_grade": N} when the previous auto-eval of the same lab
                      and owner is younger than that (timestamp file of
                      params.self_grade_timestamp_file(lab, user)); also the delay_before_self_grade
                      of the grades JSON (0 without it), of a privileged `eval` too: sre prints
                      the delay of the lab there whoever runs it, and applies it to the
                      self-evaluations alone
  MOCK_NO_MARK        set: the lab hides the marks on a self-evaluation (no_mark_on_self_grade):
                      `--user eval --auto-eval` prints the grades as letters
                      (GradeElement.to_grade_letter(): OK / MEH / FAIL, grade and max_grade null)
                      and null mark / maximum_mark, as sre does; a privileged `eval` and the
                      archive stay numeric
  MOCK_PRELOAD_IMAGES JSON list of the images `preload-images` (privileged only) "pulls", in this
                      order (default: the default image alone); a name starting with `!` is an
                      image whose pull fails (reported without the `!`; exit 1 at the end, the
                      other images still pulled, like the real command)
  MOCK_PRELOAD_DELAY  seconds (float) each of these pulls lasts
  MOCK_FAIL           the subcommand that exits 1 with `sre: mock failure` on stderr
  MOCK_HOST_FULL      the number of projects this host holds: with that many running, `start`
                      and `restore` exit 5 (params.exit_code_host_full) with the message of
                      an engine that has no room, as the real commands do, and create nothing
  MOCK_NO_SAVE_RESTORE set: the stub lab has no `allow_save_restore` (its info.json says so, and
                      `save` / `restore` refuse as the real commands do)
  MOCK_SAVE_SIZE      bytes (int) of the payload `save` writes after its header (default 1024)
  MOCK_SAVE_BREAK     set: `save` writes its header and half its payload, then exits 1 with
                      `sre: mock failure` (a save that dies while it streams)
  MOCK_HINTS          set: the stub lab has hints (`hint()` in the descriptions of its questions):
                      two levels on the text question, the second being HINT_SECRET, and one on
                      the form.  info.json then tells them as the real one does (the counts per
                      question, the text of the levels taken and of no other; every level in a
                      debug or instructor-mode project), `hint <project> <question> <level>`
                      takes a level like the real command (.private/hints.log, info.json written
                      again, the same JSON on stdout, the same refusals: `take_hint()` of
                      SRE/command/hint.py itself) and the archives of `eval` have the `hints`
                      list.  Without it the lab has no hint: nothing of the above is written,
                      and `hint` refuses
  MOCK_HINTS_TEXT     set (with MOCK_HINTS): the lab says what its hints cost
                      (`Grade0.set_hints_text()`): the `hints_text` of info.json, which tells
                      the number taken
  MOCK_HINT_PENALTIES set (with MOCK_HINTS): the hints of the stub lab cost points, as a lab
                      that sets `hint_penalties` (SRE/hint_penalties.py): HINT_PENALTIES on
                      the first grade element for the hints of the text question (a percentage,
                      another one in a self-evaluation and in the instructor's), and
                      HINT_PENALTY_OF_FORM on the second for the hint of the form (points).
                      info.json then tells the costs of each question (`hint_costs`), the
                      elements of `eval` and of its archive carry their `hint_penalty`, and the
                      totals and marks of each scope count it
  MOCK_HINT_MESSAGES  set (with MOCK_HINTS): the stub lab wrote the text shown beside the button
                      of its hints, as a lab that sets `hint_messages` (SRE/hint_messages.py):
                      HINT_MESSAGES for the lab (one text for the first level, one for the
                      levels after it) and HINT_MESSAGE_OF_FORM for its form question.
                      info.json then tells the messages of each question (`hint_messages`):
                      those of the lab only where a level costs (MOCK_HINT_PENALTIES), the one
                      of the form whatever its hint costs
  MOCK_HINT_TRANSFER_PERIOD  the `hint_transfer_period` of the stub lab ("30m", "infinity", 0...;
                      the default of the parameters without it): what `transfer-hints <project>`
                      (privileged only; the hints on stdin, `transfer()` of
                      SRE/command/transfer_hints.py itself) keeps of the hints the student took
                      in other projects of the lab.  info.json then counts them per question
                      (`hints_transferred`).  As with the real command, the project takes them
                      only where a hint costs points (MOCK_HINT_PENALTIES): a stub lab whose
                      hints are free takes none and answers `{"added": 0}`
  MOCK_ADJUSTED_PARAMETERS  set: the stub lab names a script (`adjust_parameters`) that adjusts
                      the parameters of every project when it starts, with one answer for
                      everybody, STUB_ADJUSTED.  A new project (`start`, `restore`) then keeps
                      it in .private/adjusted_parameters.json, written by
                      `SRE.adjust_parameters.write()` itself, and the archives of `eval` have
                      the key `adjusted_parameters`, as those of the real command.  Nothing
                      else of the fake follows the answer (its grades, its hints and its flavor
                      are those of before): it is there for what is sent to whom
  MOCK_REPORT_MANIFEST  a JSON object {login: {key: value, ...} | null}: the manifest of
                      `report outline --manifest` tells these values for the reports of those
                      students in place of the true ones (null: no entry for the student), as
                      a host that gives a student another mark, or a report another address,
                      would.  The PDF stubs and records.json are those of before

`main(argv, env)` runs one invocation and returns its exit code (the script itself runs
`main(sys.argv[1:], os.environ)`); `connect` replaces the process by a shell, so never call it
in-process.
"""
import argparse
import base64
import datetime
import fcntl
import hashlib
import importlib.util
import io
import json
import math
import os
import re
import shlex
import shutil
import socket
import sys
import time
import warnings
import zipfile
from dataclasses import asdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'src'))

if __name__ == '__main__':
    warnings.simplefilter('ignore')
    # SRE.common needs msgpack: when run through the shebang with a Python that lacks it (the
    # agent runs <sre_exe> directly), start again under the interpreter of the venv
    if importlib.util.find_spec('msgpack') is None:
        _venv_python = ROOT / 'venv' / 'bin' / 'python3'
        if _venv_python.is_file() and Path(sys.executable).resolve() != _venv_python.resolve():
            os.execv(str(_venv_python), [str(_venv_python), '-W', 'ignore', __file__, *sys.argv[1:]])

import msgpack  # noqa: E402
import zstandard as zstd  # noqa: E402

from SRE import (access, adjust_parameters, archive_summary, hint_messages, hint_penalties,  # noqa: E402
                 link_states, params, periods)
from SRE import hints as hints_log  # noqa: E402
from SRE.answers import load_answers  # noqa: E402
from SRE.origin import project_origin, write_origin  # noqa: E402
from SRE.engine.choice import EngineChoiceError, choose_engine  # noqa: E402
from SRE.instructor_text import (hint, hint_levels, instructor, keep_fragments,  # noqa: E402
                                 set_instructor_context, strip_instructor)
from SRE.common import (GradeElement, GradePart, InfoInterface, InfoLab, InfoMachine, InfoSwitch,  # noqa: E402
                        project_accessible,
                        QuestionForm, QuestionText, TranslatedText)

ENV_PUB_DIR = 'SRE_PUB_DIR'
ENV_LOG = 'MOCK_SRE_LOG'
ENV_LAB_LIST = 'MOCK_LAB_LIST'
ENV_LAB_READMES = 'MOCK_LAB_READMES'
ENV_LAB_WEIGHTS = 'MOCK_LAB_WEIGHTS'
ENV_LAB_SUBTITLES = 'MOCK_LAB_SUBTITLES'
ENV_ENGINES = 'MOCK_ENGINES'
ENV_LAB_ENGINES = 'MOCK_LAB_ENGINES'
ENV_LAB_LANGUAGES = 'MOCK_LAB_LANGUAGES'
ENV_LAB_SAVE_RESTORE = 'MOCK_LAB_SAVE_RESTORE'
ENV_LAB_DISABLE_LOCAL_RUN = 'MOCK_LAB_DISABLE_LOCAL_RUN'
ENV_FLAVOR_FORM = 'MOCK_FLAVOR_FORM'
ENV_FLAVOR_REFUSE = 'MOCK_FLAVOR_REFUSE'
ENV_FLAVOR_PRESETS = 'MOCK_FLAVOR_PRESETS'
ENV_START_DELAY = 'MOCK_START_DELAY'
ENV_EVAL_DELAY = 'MOCK_EVAL_DELAY'
ENV_EVAL_ERRORS = 'MOCK_EVAL_ERRORS'
ENV_ARCHIVES_BY_DAY = 'MOCK_ARCHIVES_BY_DAY'
ENV_ARCHIVES_SUFFIX = 'MOCK_ARCHIVES_SUFFIX'
ENV_EVAL_INTERVAL = 'MOCK_EVAL_INTERVAL'
ENV_MAX_SELF_GRADES_IN_EXAM = 'MOCK_MAX_SELF_GRADES_IN_EXAM'
ENV_COOLDOWN = 'MOCK_COOLDOWN'
ENV_NO_MARK = 'MOCK_NO_MARK'       # set: letters and no mark on a self-evaluation (no_mark_on_self_grade)
ENV_PRELOAD_IMAGES = 'MOCK_PRELOAD_IMAGES'
ENV_PRELOAD_DELAY = 'MOCK_PRELOAD_DELAY'
# `preload-images --prune` / `--prune-only`: the images of the store no lab names, a JSON list
# ("+name": a container was made from it, "!name": the engine keeps it), or a string: why the
# store cannot be listed.  None by default.
ENV_PRUNE_IMAGES = 'MOCK_PRUNE_IMAGES'
ENV_PRUNE_DELAY = 'MOCK_PRUNE_DELAY'    # seconds each removal takes
# A file: no removal ends while it exists.  A test that must see a prune in progress makes the
# file, looks, then removes it: what it sees does not depend on how fast a program starts.
ENV_PRUNE_HOLD = 'MOCK_PRUNE_HOLD'
HOLD_LIMIT = 120.0          # seconds: a file left there does not keep the command for ever
ENV_FAIL = 'MOCK_FAIL'
ENV_HOST_FULL = 'MOCK_HOST_FULL'   # the number of projects the host holds: one more start exits 5
ENV_X11 = 'MOCK_X11'               # set: the open machine of the stub lab is an x11_host
ENV_NO_SAVE_RESTORE = 'MOCK_NO_SAVE_RESTORE'   # set: the stub lab does not allow save / restore
ENV_SAVE_SIZE = 'MOCK_SAVE_SIZE'   # bytes of the payload of a save
ENV_SAVE_BREAK = 'MOCK_SAVE_BREAK'  # set: a save fails half-way through its stream
ENV_HINTS = 'MOCK_HINTS'            # set: the stub lab has hints
ENV_HINTS_TEXT = 'MOCK_HINTS_TEXT'  # set: and says what they cost
ENV_HINT_PENALTIES = 'MOCK_HINT_PENALTIES'  # set: and its hints cost points
ENV_HINT_MESSAGES = 'MOCK_HINT_MESSAGES'    # set: and the lab wrote the text shown beside their button
ENV_HINT_TRANSFER_PERIOD = 'MOCK_HINT_TRANSFER_PERIOD'  # the hint_transfer_period of the stub lab
ENV_ADJUSTED_PARAMETERS = 'MOCK_ADJUSTED_PARAMETERS'  # set: a script adjusts the parameters of each project
ENV_REPORT_MANIFEST = 'MOCK_REPORT_MANIFEST'  # what the manifest of the reports tells in place of the truth
SAVE_PAYLOAD_SIZE = 1024
NO_SAVE_RESTORE_MESSAGE = "save/restore is not allowed for this lab (set allow_save_restore = True in the lab file)"
NO_LOCAL_RUN_MESSAGE = "this lab can only be started from the web site"

#: the environment keys written to MOCK_SRE_LOG (when present in the environment)
LOGGED_ENV = ('SUDO_USER', 'USER_USERNAME', 'LOGNAME', 'SUDO_COMMAND', 'SRE_IN_RECORDER', 'TERM',
              'SRE_XAUTH_COOKIE', 'SRE_X11_DISPLAY', 'SRE_ORIGIN', 'SRE_EXAM_START')

DEFAULT_LAB_LIST = ["sre/dhcp.py", "s4/tp_ssh", "sre/_EXAM_/exam1.py"]
#: the exam-only lab of the default list (listed with `--include-exam-only` only)
EXAM_ONLY_LAB = DEFAULT_LAB_LIST[2]
#: the key of the preset name in .private/flavor.json (`start --set-flavor-name`)
FLAVOR_PRESET_KEY = '@preset'
#: the title of the first lab of the list (`list --with-titles`, `info.json`); the others have none
FIRST_LAB_TITLE = {"en": "DHCP lab", "fr": "TP DHCP"}
DEFAULT_LANGUAGE = 'en'

#: the machines of the stub lab: the hidden one is listed in info.json of debug projects only
MACHINE_OPEN = 'm1'
MACHINE_CLOSED = 'm2'
MACHINE_HIDDEN = 'probe'
DEPLOY_ORDER = (MACHINE_OPEN, MACHINE_CLOSED, MACHINE_HIDDEN)
#: the networks: a managed switch with a console and a plain switch without
SWITCH_MANAGED = 'lan'
SWITCH_PLAIN = 'dmz'
FINAL_STATE = 'final'
#: the cheat answers of the final state (the form answer is JSON-encoded, like Grade0.question_form)
CHEAT_TEXT_ANSWER = "42"
# the hints of the stub lab (MOCK_HINTS): two levels on the text question, one on the form
HINT_FIRST = "Look at the routing table of m1."
HINT_FIRST_FR = "Regardez la table de routage de m1."
HINT_SECRET = "the-second-hint-nobody-reads-before-taking-it"
HINT_FORM = "The address of m2 is in its interfaces file."
HINT_FORM_FR = "L'adresse de m2 est dans son fichier interfaces."
# what the hints of the stub lab cost (MOCK_HINT_PENALTIES): the attribute `hint_penalties` of
# the lab, which the first grade element takes for the hints of the text question, and the list
# the second one gives itself for the hint of the form
HINT_PENALTIES = {'self': ["10%", "20%"], 'exo': ["20%", "50%"]}
HINT_PENALTY_OF_FORM = [0.5]
ELEMENT_OF_TEXT = "Default route of m1"
ELEMENT_OF_FORM = "Address of m2"
# the text the stub lab wrote for the button of its hints (MOCK_HINT_MESSAGES): the attribute
# `hint_messages` of the lab (the hints of the text question cost another percentage in a
# self-evaluation than in the instructor's: no single number, so the words of the cost), and the
# message the form question gives itself (points: one number)
HINT_MESSAGES = [
    {'en': "Before you take this hint: {cost}.", 'fr': "Avant de prendre cet indice : {cost}."},
    {'en': "Hint {level} of {levels}: {cost}. Until now: {now}.",
     'fr': "Indice {level} sur {levels} : {cost}. Jusqu'ici : {now}."},
]
HINT_MESSAGE_OF_FORM = {'en': "Penalty of this hint, in points: {penalty}.",
                        'fr': "Pénalité de cet indice, en points : {penalty}."}
CHEAT_FORM_ANSWER = {"ip": "10.0.0.1", "ok": True}
FLAVOR_FILE_NAME = 'flavor.json'   # .private/flavor.json: the --flavor-json value of the start
#: the Data of a project of the stub lab (.private/data.json, the envelope and the markers of
#: Data0.save_to_json_file()); its secret is what no student is ever sent
STUB_DATA_TYPE = 'srelab.Data'
STUB_DATA_SECRET = 'only-an-instructor-reads-this'
STUB_DATA = {'secret': STUB_DATA_SECRET, 'server': {params.data_json_iface_marker: '10.0.0.1/24'},
             'ips': {'m1': '10.0.0.2/24', 'm2': '10.0.0.3/24'}, 'nets': {'lan': '10.0.0.0/24'},
             params.data_json_ips6_key: {}, params.data_json_nets6_key: {}, 'macs': {}}
#: what the script of the stub lab adjusts when a project starts (MOCK_ADJUSTED_PARAMETERS): the
#: record of .private/adjusted_parameters.json and of each archive of the project.  Its flavor
#: and the place of its script are what no student is ever sent
STUB_ADJUSTED_SECRET = 'a-flavor-only-an-instructor-reads'
STUB_ADJUSTED_SCRIPT = '/srv/labs/tools/who-gets-what.py'
STUB_ADJUSTED = {params.adjusted_attributes_keyword: {params.max_hint_level_attribute: 1,
                                                      'no_mark_on_self_grade': False},
                 params.adjusted_flavor_keyword: STUB_ADJUSTED_SECRET,
                 params.adjusted_script_keyword: STUB_ADJUSTED_SCRIPT}
FORM_SIZE = [640, 480]
SWITCH_PROMPT = 'switch> '
SHELL_PROMPT = 'mock$ '
STUB_IMAGE = params.default_docker_image
#: the first character of an image of MOCK_PRELOAD_IMAGES whose pull fails, or that is not
#: loaded for lack of free space (--min-free-space)
PRELOAD_FAILING_MARK = '!'
PRELOAD_NO_SPACE_MARK = '~'
PRUNE_IN_USE_MARK = '+'
PRUNE_REFUSED_MARK = '!'
PRUNE_FREED = 1 << 30           # the bytes each image removed gives back
EVAL_PART_TITLE = 'Routing'

MOCK_FAILURE_MESSAGE = "mock failure"
# what the real command says when the engine has no room for the project (engine.EngineFull)
HOST_FULL_MESSAGE = "this host has no room for this lab at the moment: close a project, or try again later"

# the attributes of params that follow SRE_PUB_DIR (what the tmp_pub_dir fixture of conftest patches)
_PATCHED_PARAMS = ('sre_pub_dir', 'sre_projects_dir', 'self_grade_timestamp_dir', 'archive_dirs',
                   'sre_user_public_dir', 'save_tmp_dir')


def archives_suffix(env) -> str:
    """The suffixes of the archive directory of the fake sre (what follows the directory in its
    entry of archive_dirs): MOCK_ARCHIVES_SUFFIX, else `@@@day` with MOCK_ARCHIVES_BY_DAY, else
    none.  The harnesses give their agent the same entry."""
    return env.get(ENV_ARCHIVES_SUFFIX) or (params.archive_dir_by_day_suffix if env.get(ENV_ARCHIVES_BY_DAY) else '')


class _Quit(SystemExit):
    pass


def error_quit(message: str):
    print(f"sre: {message}", file=sys.stderr, flush=True)
    raise _Quit(1)


def emit(obj: dict):
    print(json.dumps(obj), file=sys.stderr, flush=True)


# ---------------------------------------------------------------------------------------------
# the stub lab
# ---------------------------------------------------------------------------------------------

def _tr(en: str, fr: str) -> TranslatedText:
    return TranslatedText({'en': en, 'fr': fr})


def stub_questions(hints: bool = False) -> list:
    """The two questions of the stub lab: a free-text one and a form with a regex field and a
    checkbox.  Their hashes are those of the real classes (title, or title + description, in
    the default language of the lab).  With *hints* their descriptions end with hints, as a lab
    writes them (two levels for the text question, one for the form); the hashes are the same,
    a hash leaving the hints out."""
    text_hints = form_hints = ''
    if hints:
        text_hints = (hint(_tr("\n\n" + HINT_FIRST, "\n\n" + HINT_FIRST_FR))
                      + hint(_tr("\n\n" + HINT_SECRET, "\n\n" + HINT_SECRET), level=2))
        form_hints = hint(_tr("\n\n" + HINT_FORM, "\n\n" + HINT_FORM_FR))
    text = QuestionText(_tr("Gateway of m1", "Passerelle de m1"),
                        _tr("Give the IPv4 address of the default gateway of `m1`.",
                            "Donnez l'adresse IPv4 de la passerelle par défaut de `m1`.") + text_hints,
                        order=100, default_language=DEFAULT_LANGUAGE)
    form = QuestionForm(_tr("Addressing plan", "Plan d'adressage"),
                        _tr("Address of m2: @@{ip:[0-9.]+}@@\n\nConfiguration done: @@{ok:?}@@",
                            "Adresse de m2 : @@{ip:[0-9.]+}@@\n\nConfiguration terminée : @@{ok:?}@@")
                        + form_hints,
                        order=200,
                        fields=[{"name": "ip", "regex": "[0-9.]+"}, {"name": "ok", "checkbox": False}],
                        default_language=DEFAULT_LANGUAGE)
    return [text, form]


def question_hashes() -> tuple:
    """``(text_hash, form_hash)`` of the stub questions."""
    text, form = stub_questions()
    return text.question_hash, form.question_hash


def stub_hint_rules() -> dict:
    """What the hints of the stub lab cost (MOCK_HINT_PENALTIES): ``{title of a grade element:
    (the question whose hints it names, its penalties as hint_penalties.parse() gives them)}``."""
    text, form = stub_questions(hints=True)
    return {ELEMENT_OF_TEXT: (text, hint_penalties.parse(HINT_PENALTIES)),
            ELEMENT_OF_FORM: (form, hint_penalties.parse(HINT_PENALTY_OF_FORM))}


def stub_hint_costs() -> dict:
    """``{question hash: its hint_costs}`` of the stub lab whose hints cost points, as
    ``Grade0._hint_costs()`` gives them for ``info.json``."""
    costs = {}
    for question, scales in stub_hint_rules().values():
        levels = max(hint_levels(question.description), default=0)
        costs[question.question_hash] = hint_penalties.costs([(params.BOTH_EVAL_SCOPE, scales)], levels)
    return costs


def stub_hint_messages(costs: dict) -> dict:
    """``{question hash: its hint_messages}`` of the stub lab that wrote the text of its hint
    button, as ``Grade0`` chooses them for ``info.json`` from the *costs* of its questions
    (``stub_hint_costs()``, or nothing for hints that are free): the form question has its own
    message, the text question those of the lab."""
    text, form = stub_questions(hints=True)
    of_lab = hint_messages.parse(HINT_MESSAGES, DEFAULT_LANGUAGE)
    own = {form.question_hash: hint_messages.parse(HINT_MESSAGE_OF_FORM, DEFAULT_LANGUAGE)}
    found = {}
    for question in (text, form):
        levels = max(hint_levels(question.description), default=0)
        messages = hint_messages.of_question(own.get(question.question_hash), of_lab,
                                             costs.get(question.question_hash), levels)
        if messages is not None:
            found[question.question_hash] = messages
    return found


def questions_with_hints(taken: list, *, every_level: bool, penalties: bool = False,
                         messages: bool = False) -> list:
    """The questions of the stub lab with hints, as ``Grade0.save_lab_info()`` writes them for
    a project whose log of hints holds the entries *taken*: the number of levels of each and of
    those taken, and in its description the levels taken and no other (*every_level*: all of
    them, what a debug or instructor-mode project keeps).  *penalties*: the hints cost points,
    and each question tells what (``hint_costs``); *messages*: the lab wrote the text shown
    beside the button of its hints (``hint_messages``)."""
    questions = stub_questions(hints=True)
    costs = stub_hint_costs() if penalties else {}
    written = stub_hint_messages(costs) if messages else {}
    transferred = hints_log.transferred_levels(taken)
    for q in questions:
        q.hints = max(hint_levels(q.description), default=0)
        q.hints_used = min(hints_log.used(taken, q.question_hash), q.hints)
        # the levels that came from another project of the lab (`transfer-hints`)
        q.hints_transferred = min(transferred.get(q.question_hash, 0), q.hints_used)
        q.hint_costs = costs.get(q.question_hash)
        q.hint_messages = written.get(q.question_hash)
        if not every_level:
            q.description = keep_fragments(q.description, instructor=False, hints=q.hints_used)
    return questions


def stub_hints_text(taken: list):
    """What the stub lab says of its hints (MOCK_HINTS_TEXT), with the number taken."""
    count = sum(hints_log.used_levels(taken).values())
    return _tr(f"Hints taken: **{count}**. Each hint costs half a point of its question.",
               f"Indices pris : **{count}**. Chaque indice coûte un demi-point de sa question.")


def stub_machines(include_hidden: bool, x11_host: bool = False) -> list:
    lan, dmz = SWITCH_MANAGED, SWITCH_PLAIN
    machines = [
        InfoMachine(name=MACHINE_OPEN, status="running", allow_connection=True, hidden=False,
                    interfaces=[InfoInterface(lan, "eth0"), InfoInterface(dmz, "eth1")],
                    ports=["2222:22/tcp"], bridged=True, x11_host=x11_host),
        InfoMachine(name=MACHINE_CLOSED, status="running", allow_connection=False, hidden=False,
                    interfaces=[InfoInterface(lan, "eth0")], ports=[], bridged=False),
    ]
    if include_hidden:
        machines.append(InfoMachine(name=MACHINE_HIDDEN, status="running", allow_connection=False,
                                    hidden=True, interfaces=[InfoInterface(lan, "eth0"),
                                                             InfoInterface(dmz, "eth1")],
                                    ports=[], bridged=False))
    return machines


def stub_info(running_lab_name: str, title, *, debug_project: bool, instructor_mode: bool,
              x11_host: bool = False, eval_interval: int = 0, allow_save_restore: bool = True,
              max_self_grades_in_exam: int = 0, hints: bool = False, hints_text: bool = False,
              hints_taken=(), hints_cost: bool = False, hints_messages: bool = False) -> InfoLab:
    """The ``info.json`` of a project of the stub lab, as ``Grade0.save_lab_info()`` would write
    it: the hidden machine and every state only in a debug project; an ``instructor()`` fragment
    (the solution) at the top of the informations of an instructor-mode or debug project, as a
    real lab keeps it there (stripped everywhere else).  *hints*: the lab has hints, of which
    the entries *hints_taken* were taken (the log of the project); *hints_text*: and it says
    what they cost; *hints_cost*: and they cost points (the ``hint_costs`` of the
    questions); *hints_messages*: and the lab wrote the text shown beside their button (the
    ``hint_messages`` of the questions)."""
    taken = list(hints_taken)
    set_instructor_context(debug_project or instructor_mode)
    try:
        solution = instructor(_tr("**Solution:** the gateway of m1 is 10.0.0.254.\n\n",
                                  "**Solution :** la passerelle de m1 est 10.0.0.254.\n\n"))
    finally:
        set_instructor_context(False)
    return InfoLab(
        lab_name=params.get_lab_name_from_running_lab_name(running_lab_name),
        lab_hash=hashlib.md5(running_lab_name.encode()).hexdigest(),
        title=TranslatedText.from_value(title, DEFAULT_LANGUAGE),
        informations=solution + _tr(
            "# Mock lab\n\nA stub project of `tests/mock_sre.py`: two machines on `lan`, "
            "`m1` also on `dmz`.\n\n| Machine | Role |\n|---|---|\n| m1 | client |\n| m2 | server |\n",
            "# TP factice\n\nUn projet factice de `tests/mock_sre.py` : deux machines sur `lan`, "
            "`m1` aussi sur `dmz`.\n\n| Machine | Rôle |\n|---|---|\n| m1 | client |\n| m2 | serveur |\n"),
        export_kathara_project=True,
        allow_self_grade=True,
        machines=stub_machines(include_hidden=debug_project, x11_host=x11_host),
        questions=(questions_with_hints(taken, every_level=debug_project or instructor_mode,
                                        penalties=hints_cost, messages=hints_messages) if hints
                   else stub_questions()),
        hints_text=stub_hints_text(taken) if hints and hints_text else None,
        delay_between_self_grade=5,
        max_self_grades_in_exam=max_self_grades_in_exam,
        eval_interval_without_exam_mode=eval_interval,
        eval_before_exit=False,
        user_allowed_states={FINAL_STATE: _tr("Solution", "Solution")},
        debug_project=debug_project,
        instructor_mode=instructor_mode,
        allow_save_restore=allow_save_restore,
        export_schema_pdf=True,
        admin_only_states=[],
        default_language=DEFAULT_LANGUAGE,
        network_colors={SWITCH_PLAIN: "lightyellow"},
        network_shapes={},
        show_nat_network=params.default_show_nat_network,
        nat_network_name=params.default_host_network_name,
        nat_network_color=params.default_host_network_color,
        host_network_exploded=params.default_host_network_exploded,
        host_network_edge_relative_length=params.default_host_network_edge_relative_length,
        schema_splines=params.graphviz_default_splines,
        schema_overlap=params.graphviz_default_overlap,
        switches=[InfoSwitch(SWITCH_MANAGED, params.network_mode_managed, True),
                  InfoSwitch(SWITCH_PLAIN, params.network_mode_switch, True)],
    )


def stub_tests() -> dict:
    """The ``tests`` of an archive as ``Grade0`` keeps them: ``{(machine, step): {(command,
    timeout): (stdout, exit code)}}``; msgpack writes the tuple keys as arrays, which a reader
    unpacking them as lists cannot use as keys."""
    return {(MACHINE_OPEN, 1): {('cat /etc/hostname', 10): (f'{MACHINE_OPEN}\n', 0),
                                ('ip -4 -j addr', 10): ('[]', 0)},
            (MACHINE_CLOSED, 1): {('cat /etc/hostname', 10): (f'{MACHINE_CLOSED}\n', 0)}}


def stub_totals(elements, scope: int) -> tuple:
    """``(total, total_max, mark)`` of the grade elements in the scope *scope*, as
    ``Grade0.compute_total()`` and its mark: the grades less what the hints removed there."""
    removed = [hint_penalties.removed(e.hint_penalty, scope) for e in elements]
    total = sum(hint_penalties.after(e.grade, taken_off) for e, taken_off in zip(elements, removed))
    if any(removed):
        total = round(total, 6)
    total_max = sum(e.max_grade for e in elements if not e.bonus)
    mark = min(params.default_maximum_mark, params.default_maximum_mark * total / total_max)
    return total, total_max, mark


def stub_without_hints(elements, scope: int):
    """``(total, mark)`` of the grade elements in the scope *scope* had no hint been taken: the
    sum of the grades obtained and its mark; ``None`` unless an element has a penalty rule in
    that scope, as ``Grade0.compute_total()`` keeps it (a lab whose hints are free tells
    nothing)."""
    if not any(hint_penalties.entry_of(e.hint_penalty, scope) is not None for e in elements):
        return None
    total = sum(e.grade for e in elements)
    total_max = sum(e.max_grade for e in elements if not e.bonus)
    return total, min(params.default_maximum_mark, params.default_maximum_mark * total / total_max)


def stub_grades(hints_taken=None) -> tuple:
    """``(grade_parts, grade_elements, mark)``: two elements in a part plus one bonus element;
    the mark of a self-evaluation.  *hints_taken*: the log of the hints of the project of a lab
    whose hints cost points (MOCK_HINT_PENALTIES; ``None``: they are free): the two elements
    of the part then carry their penalty, as ``Grade0.compute_total()`` stores it."""
    part = GradePart(title=EVAL_PART_TITLE, description=_tr("Routing between lan and dmz",
                                                             "Routage entre lan et dmz"))
    elements = [
        GradeElement(title=ELEMENT_OF_TEXT, max_grade=2, grade=2, grade_part=EVAL_PART_TITLE),
        GradeElement(title=ELEMENT_OF_FORM, max_grade=3, grade=1.5, grade_part=EVAL_PART_TITLE),
        GradeElement(title="IPv6 route of m1", max_grade=1, grade=1, bonus=True),
    ]
    if hints_taken is not None:
        rules = stub_hint_rules()
        for e in elements:
            if e.title in rules:
                question, scales = rules[e.title]
                levels = min(hints_log.used(hints_taken, question.question_hash),
                             max(hint_levels(question.description), default=0))
                e.hint_penalty = {name: hint_penalties.entry(scales[name], [levels], e.grade)
                                  for name, _ in hint_penalties.SCOPES}
    return [part], elements, stub_totals(elements, params.SELF_EVAL_SCOPE)[2]


# ---------------------------------------------------------------------------------------------
# one invocation
# ---------------------------------------------------------------------------------------------

class Mock:
    def __init__(self, args, env: dict):
        self.args = args
        self.env = env
        self.user_mode = bool(args.user)
        self.username = access.resolve_username(env, user_flag=args.user,
                                                use_sudo_user=params.use_sudo_user_for_username)

    # --- environment ---

    def lab_list(self, include_exam_only: bool = False) -> list:
        """The lab names, the exam-only ones (a component holding one of
        ``params.exam_only_affix``, the rule of ``SRE.utils``) left out unless asked."""
        value = self.env.get(ENV_LAB_LIST)
        labs = json.loads(value) if value else list(DEFAULT_LAB_LIST)
        if include_exam_only:
            return labs
        return [lab for lab in labs
                if not any(affix in component for component in lab.split('/') for affix in params.exam_only_affix)]

    def lab_title(self, lab_cli_arg: str):
        labs = self.lab_list()
        return dict(FIRST_LAB_TITLE) if labs and lab_cli_arg == labs[0] else None

    def lab_tree(self, labs: list) -> list:
        """The entries of `list --with-titles` as the real CLI prints them: the tree of the lab
        names flattened in display order, a directory entry (no title) right before its content,
        the sub-directories of a directory before its labs, each group by name; a lab named by
        MOCK_LAB_WEIGHTS has its "weight", one named by MOCK_LAB_LANGUAGES its "languages", one
        named by MOCK_LAB_SAVE_RESTORE "save_restore": true, one named by
        MOCK_LAB_DISABLE_LOCAL_RUN "disable_local_run": true for a student at the host; an
        entry named by MOCK_LAB_SUBTITLES has its "subtitle", and it and its siblings the
        "manual" mode."""
        value = self.env.get(ENV_LAB_WEIGHTS)
        weights = json.loads(value) if value else {}
        value = self.env.get(ENV_LAB_SUBTITLES)
        subtitles = json.loads(value) if value else {}
        value = self.env.get(ENV_LAB_LANGUAGES)
        languages = json.loads(value) if value else {}
        value = self.env.get(ENV_LAB_SAVE_RESTORE)
        savable = set(json.loads(value)) if value else set()
        web_only = self.labs_without_local_run() if self.student_at_the_host() else set()
        engines = self.lab_engines()
        tree: dict = {}
        for lab in labs:
            parts = lab.split('/')
            node = tree
            for segment in parts[:-1]:
                node = node.setdefault(segment, {})
            node[parts[-1]] = None

        def flatten(node, prefix):
            result = []
            for name in sorted(k for k, v in node.items() if v is not None):
                result.append({"name": prefix + name, "title": None, "kind": "dir", "sort": "name"})
                result.extend(flatten(node[name], f"{prefix}{name}/"))
            for name in sorted(k for k, v in node.items() if v is None):
                result.append({"name": prefix + name, "title": self.lab_title(prefix + name),
                               "kind": "lab", "sort": "name"})
                if prefix + name in weights:
                    result[-1]["weight"] = weights[prefix + name]
                if prefix + name in engines:
                    result[-1]["engines"] = list(engines[prefix + name])
                if prefix + name in languages:
                    result[-1]["languages"] = list(languages[prefix + name])
                if prefix + name in savable:
                    result[-1]["save_restore"] = True
                if prefix + name in web_only:
                    result[-1]["disable_local_run"] = True
            return result

        def directory(name):
            return name.rpartition('/')[0]

        entries = flatten(tree, '')
        manual = {directory(entry["name"]) for entry in entries if entry["name"] in subtitles}
        for entry in entries:
            if directory(entry["name"]) in manual:
                entry["sort"] = "manual"
            if entry["name"] in subtitles:
                entry["subtitle"] = subtitles[entry["name"]]
        return entries

    def with_readmes(self, entries: list) -> list:
        """The entries of `list --with-titles --with-readmes`: the "readme" texts of
        MOCK_LAB_READMES on the directory entries, and an entry of the top directory first when
        it has some, as the real CLI prints them."""
        value = self.env.get(ENV_LAB_READMES)
        readmes = json.loads(value) if value else {}
        for entry in entries:
            if entry["kind"] == "dir" and readmes.get(entry["name"]):
                entry["readme"] = readmes[entry["name"]]
        if entries and readmes.get(''):
            entries.insert(0, {"name": "", "title": None, "kind": "dir", "sort": "name", "readme": readmes['']})
        return entries

    def delay(self, name: str) -> float:
        value = self.env.get(name)
        return float(value) if value else 0.0

    def wait_while_held(self, name: str):
        """Returns once the file the variable *name* gives is gone (at once without one)."""
        path = self.env.get(name)
        limit = time.monotonic() + HOLD_LIMIT
        while path and os.path.exists(path) and time.monotonic() < limit:
            time.sleep(0.02)

    def sleep_between_events(self):
        delay = self.delay(ENV_START_DELAY)
        if delay > 0:
            time.sleep(delay)

    # --- projects ---

    def require_project(self, running_lab_name: str) -> str:
        """The running lab name, which must be exact (no substring resolution), exist and, in user
        mode, be accessible to the caller (the ownership check of the real resolver)."""
        if (not re.fullmatch(params.running_lab_name_match_pattern, running_lab_name)
                or not os.path.isdir(params.public_lab_dir(running_lab_name))):
            error_quit(f"unknown running lab '{running_lab_name}'")
        if self.user_mode and not project_accessible(running_lab_name, self.username):
            error_quit(f"you're not allowed to access project '{running_lab_name}'")
        return running_lab_name

    @staticmethod
    def is_debug_project(running_lab_name: str) -> bool:
        return os.path.exists(params.debug_project_marker_filename(running_lab_name))

    @staticmethod
    def logs_operations(running_lab_name: str) -> bool:
        return (os.path.exists(params.debug_project_marker_filename(running_lab_name))
                or os.path.exists(params.instructor_mode_marker_filename(running_lab_name)))

    def not_allowed_in_exam_mode(self):
        if self.user_mode and os.path.exists(os.path.join(params.sre_pub_dir, params.exam_json_name)):
            error_quit("you're not allowed to run this command in exam mode")

    def student_at_the_host(self) -> bool:
        """As ``utils.student_at_the_host`` of the real CLI, the instructors of the host apart
        (the fake knows none): in user mode, and not run by the web agent."""
        origin = project_origin(self.env, by_sudo=access.launched_by_sudo(self.env, params.sre_exe))
        return self.user_mode and origin != params.origin_web

    def labs_without_local_run(self) -> set:
        """The labs students start from the web site only (MOCK_LAB_DISABLE_LOCAL_RUN)."""
        value = self.env.get(ENV_LAB_DISABLE_LOCAL_RUN)
        return set(json.loads(value)) if value else set()

    def refuse_local_run(self, lab_cli_arg: str):
        """As the real `start` and `restore`: such a lab is not started for a student at the host."""
        if self.student_at_the_host() and lab_cli_arg in self.labs_without_local_run():
            error_quit(NO_LOCAL_RUN_MESSAGE)

    def lab_engines(self) -> dict:
        """``{lab: (engine, ...)}`` of the labs that restrict their engines (MOCK_LAB_ENGINES)."""
        value = self.env.get(ENV_LAB_ENGINES)
        return {lab: tuple(engines) for lab, engines in (json.loads(value) if value else {}).items()}

    def engine_of_new_project(self, lab_cli_arg: str, requested: str | None) -> str:
        """The engine of a new project of *lab_cli_arg*, chosen as the real CLI does
        (``start.engine_of_new_project``): *requested* (``--engine``, privileged only), else
        the first engine of the host (MOCK_ENGINES) that the lab accepts; a student is only
        told that the lab cannot be started here."""
        if requested is not None and self.user_mode:
            error_quit("--engine is not available in user mode")
        value = self.env.get(ENV_ENGINES)
        allowed = tuple(json.loads(value)) if value else (params.container_engine_kathara,)
        try:
            return choose_engine(requested, allowed, self.lab_engines().get(lab_cli_arg))
        except EngineChoiceError as e:
            error_quit("this lab cannot be started on this host" if self.user_mode else str(e))

    def create_project(self, lab_cli_arg: str, *, is_path: bool, debug_project: bool, instructor_mode: bool,
                       flavor=None, engine: str | None = None) -> str:
        """The project directory of a new instance of *lab_cli_arg* (layout of
        ``start.create_project_directories``), the progress events, ``info.json``, then the
        ``project created`` event; returns the running lab name.  *engine*: the container
        engine of the project, recorded in its origin file."""
        lab_name = params.get_lab_name_from_cli_arg(lab_cli_arg, is_path)
        now = datetime.datetime.now()
        running_lab_name = params.get_running_lab_name(lab_name, now, self.username)
        while os.path.exists(params.public_lab_dir(running_lab_name)):
            now += datetime.timedelta(seconds=1)   # same-second collision
            running_lab_name = params.get_running_lab_name(lab_name, now, self.username)

        os.makedirs(params.sre_projects_dir, mode=0o755, exist_ok=True)
        os.mkdir(params.public_lab_dir(running_lab_name))
        os.mkdir(params.private_lab_dir(running_lab_name))
        os.chmod(params.private_lab_dir(running_lab_name), 0o700)
        if debug_project:
            Path(params.debug_project_marker_filename(running_lab_name)).touch(mode=0o600)
        if instructor_mode:
            Path(params.instructor_mode_marker_filename(running_lab_name)).touch(mode=0o600)
        write_origin(params.origin_filename(running_lab_name),
                     project_origin(self.env, by_sudo=access.launched_by_sudo(self.env, params.sre_exe)),
                     self.username, engine=engine)
        os.makedirs(params.files_dir(running_lab_name))
        os.mkdir(params.answers_dir(running_lab_name))
        os.chmod(params.answers_dir(running_lab_name), 0o777)
        os.symlink(str(Path(__file__).resolve()), params.srelab_link_filename(running_lab_name))

        base = f"{params.sre_user_public_dir}/{params.get_abbreviated_lab_name_from_running_lab_name(running_lab_name)}"
        os.makedirs(params.sre_user_public_dir, exist_ok=True)
        user_public_dir, counter = base, 1
        while True:
            try:
                os.mkdir(user_public_dir)   # atomic: a concurrent start of the same lab by another user takes the next suffix
                break
            except FileExistsError:
                user_public_dir = f"{base}_{counter}"
                counter += 1
        os.chmod(user_public_dir, 0o755)
        os.symlink(user_public_dir, params.link_to_user_public_dir(running_lab_name))

        if flavor is not None:
            Path(params.private_lab_dir(running_lab_name), FLAVOR_FILE_NAME).write_text(json.dumps(flavor))

        self.emit_deployment()

        # as the real CLI for every project: the Data of the lab, readable by the account alone
        data_file = Path(params.data_filename(running_lab_name))
        data_file.touch(mode=0o600)
        data_file.write_text(json.dumps({params.data_json_type_key: STUB_DATA_TYPE,
                                         params.data_json_data_key: STUB_DATA}, indent=2))
        # ... and what the script of the lab adjusted for this project, when the lab has one
        if self.env.get(ENV_ADJUSTED_PARAMETERS):
            adjust_parameters.write(params.adjusted_parameters_filename(running_lab_name), STUB_ADJUSTED)

        info = stub_info(running_lab_name, self.lab_title(lab_cli_arg) or lab_name.removesuffix('.py'),
                         debug_project=debug_project, instructor_mode=instructor_mode, x11_host=bool(self.env.get(ENV_X11)),
                         eval_interval=int(self.env.get(ENV_EVAL_INTERVAL) or 0),
                         allow_save_restore=not self.env.get(ENV_NO_SAVE_RESTORE),
                         max_self_grades_in_exam=int(self.env.get(ENV_MAX_SELF_GRADES_IN_EXAM) or 0),
                         hints=self.has_hints(), hints_text=bool(self.env.get(ENV_HINTS_TEXT)),
                         hints_cost=self.hints_cost_points(), hints_messages=self.hints_have_messages())
        # as the real CLI: info.json tells the engine of a debug project only
        info.container_engine = (engine or '') if debug_project else ''
        Path(params.info_filename(running_lab_name)).write_text(info.to_json())
        emit({"phase": "project", "status": "created", "running_lab_name": running_lab_name})
        return running_lab_name

    # --- hints ---

    def has_hints(self) -> bool:
        return bool(self.env.get(ENV_HINTS))

    def hints_cost_points(self) -> bool:
        return self.has_hints() and bool(self.env.get(ENV_HINT_PENALTIES))

    def hints_have_messages(self) -> bool:
        return self.has_hints() and bool(self.env.get(ENV_HINT_MESSAGES))

    def hints_taken(self, running_lab_name: str) -> list:
        return hints_log.read_log(params.hints_log_filename(running_lab_name))

    def grades_of(self, running_lab_name: str) -> tuple:
        """``stub_grades()`` of a project: with the penalties of the hints it took when the
        hints of the lab cost points."""
        return stub_grades(self.hints_taken(running_lab_name) if self.hints_cost_points() else None)

    def write_hints_in_info(self, running_lab_name: str):
        """info.json written again after a hint was taken, as ``Grade0.save_lab_info()`` does:
        the questions and the text of the lab about its hints, everything else as it was; the
        file is replaced, never changed in place."""
        path = Path(params.info_filename(running_lab_name))
        info = json.loads(path.read_text())
        taken = self.hints_taken(running_lab_name)
        every_level = bool(info.get('debug_project') or info.get('instructor_mode'))
        fresh = stub_info(running_lab_name, '', debug_project=every_level, instructor_mode=False, hints=True,
                          hints_text=bool(self.env.get(ENV_HINTS_TEXT)), hints_taken=taken,
                          hints_cost=self.hints_cost_points(), hints_messages=self.hints_have_messages()).to_dict()
        info['questions'] = fresh['questions']
        if params.info_hints_text_keyword in fresh:
            info[params.info_hints_text_keyword] = fresh[params.info_hints_text_keyword]
        temporary = path.with_name(path.name + '.tmp')
        temporary.write_text(json.dumps(info, indent=4))
        os.replace(temporary, path)

    def action_hint(self):
        """``sre hint``: the real ``take_hint()`` on the questions of the stub lab (no exam
        rule, as the real command: whether a lab of an exam has hints is the lab's choice)."""
        from SRE.command.hint import HintError, take_hint   # the real rules and messages
        running_lab_name = self.require_project(self.args.running_lab)
        questions = {q.question_hash: q for q in stub_questions(hints=self.has_hints())}
        # what take_hint() asks of a grade: the questions, and the levels of one (the stub lab
        # never ignores its hints: a lab that does is, for the pages, a lab without hints)
        grade = type('Grade', (), {'_questions': questions, '_hint_levels_of': staticmethod(
            lambda q: max(hint_levels(q.description), default=0))})()
        try:
            result = take_hint(grade, running_lab_name, self.args.question, self.args.level)
        except HintError as e:
            error_quit(str(e))
        with hints_log.locked(params.hints_lock_filename(running_lab_name)):
            self.write_hints_in_info(running_lab_name)
        print(json.dumps(result))

    def action_transfer_hints(self):
        """``sre transfer-hints`` (privileged only): the real ``read_given()`` and ``transfer()``
        on the questions of the stub lab, with the period MOCK_HINT_TRANSFER_PERIOD (the default
        of the parameters without it).  The same input, the same lines in the log, the same
        JSON on stdout as the real command; and, as there, nothing taken by a project whose
        hints are free (the stub lab without MOCK_HINT_PENALTIES)."""
        from SRE.command.transfer_hints import TransferError, read_given, transfer   # the real rules
        if self.user_mode:
            error_quit("you're not allowed to run this command")
        try:
            given = read_given(sys.stdin.buffer)
        except TransferError as e:
            error_quit(str(e))
        running_lab_name = self.require_project(self.args.running_lab)
        questions = {q.question_hash: q for q in stub_questions(hints=self.has_hints())}
        costly = self.hints_cost_points()
        grade = type('Grade', (), {'_questions': questions, '_hint_levels_of': staticmethod(
            lambda q: max(hint_levels(q.description), default=0)),
            '_hints_have_a_cost': staticmethod(lambda: costly)})()
        period = periods.parse_period(self.env.get(ENV_HINT_TRANSFER_PERIOD) or params.default_hint_transfer_period)
        try:
            added = transfer(grade, running_lab_name, given, period)
        except TransferError as e:
            error_quit(str(e))
        if added:
            with hints_log.locked(params.hints_lock_filename(running_lab_name)):
                self.write_hints_in_info(running_lab_name)
        print(json.dumps({params.transfer_hints_added_keyword: added}))

    def hints_for_archive(self, running_lab_name: str) -> list | None:
        """The ``hints`` list of an archive (``Grade0._hints_for_archive()``): the entries of
        the log with the title of their question and its number of levels; ``None`` for the
        lab without hints."""
        if not self.has_hints():
            return None
        questions = {q.question_hash: q for q in stub_questions(hints=True)}
        entries = []
        for e in self.hints_taken(running_lab_name):
            e = dict(e)
            q = questions.get(e[hints_log.QUESTION])
            if q is not None:
                e[hints_log.TITLE] = dict(strip_instructor(q.title))
                e[hints_log.LEVELS] = max(hint_levels(q.description), default=0)
            entries.append(e)
        return entries

    def emit_deployment(self):
        """The pull and deploy events of ``SRE/progress.py`` (``machine`` only in privileged mode)."""
        emit({"phase": "pull", "status": "start"})
        self.sleep_between_events()
        emit({"phase": "pull", "status": "downloading", "layer": "a1b2c3d4e5f6", "current": 512, "total": 1024,
              "overall_percent": 50})
        self.sleep_between_events()
        emit({"phase": "pull", "status": "end"})
        self.sleep_between_events()
        if "MOCK_CABLES_AS_HUBS" in self.env:
            emit({"phase": "network", "status": "cables_as_hubs", "networks": ["wan", "back"],
                  "reason": self.env["MOCK_CABLES_AS_HUBS"]})
        emit({"phase": "deploy", "status": "start", "total": len(DEPLOY_ORDER)})
        self.sleep_between_events()
        for current, machine in enumerate(DEPLOY_ORDER, 1):
            msg = {"phase": "deploy", "status": "progress", "current": current, "total": len(DEPLOY_ORDER)}
            if not self.user_mode:
                msg["machine"] = machine
            emit(msg)
            self.sleep_between_events()
        emit({"phase": "deploy", "status": "end"})

    @staticmethod
    def append_operations_log(running_lab_name: str, title: str, lines: list):
        """One block of ``operations.log``: ``=== <time>  <title>`` (preceded by a blank line unless
        the file is empty) then *lines*."""
        path = params.operations_log_filename(running_lab_name)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
        try:
            separator = "\n" if os.fstat(fd).st_size > 0 else ""
            header = f"=== {datetime.datetime.now():%Y-%m-%d %H:%M:%S}  {title}\n"
            os.write(fd, (separator + header + ''.join(lines)).encode())
        finally:
            os.close(fd)

    # --- actions ---

    def action_list(self):
        self.not_allowed_in_exam_mode()
        if self.args.include_exam_only and self.user_mode:
            error_quit("you're not allowed to run this command")
        if self.args.with_readmes and not self.args.with_titles:
            error_quit("--with-readmes needs --with-titles")
        labs = self.lab_list(include_exam_only=bool(self.args.include_exam_only))
        if self.args.with_titles:
            data = self.lab_tree(labs)
            if self.args.with_readmes:
                data = self.with_readmes(data)
        else:
            data = labs
        print(json.dumps(data, ensure_ascii=False))

    def action_start(self):
        args = self.args
        if args.data_version is not None:
            if args.data is not None:
                error_quit("--data and data_version are mutually exclusive")
            if self.user_mode:
                error_quit("data_version argument is only available to privileged users")
        if args.set_flavor_name is not None and self.user_mode:
            error_quit("--set-flavor-name is not available in user mode")
        if args.data is not None and self.user_mode:
            error_quit("--data is only available to privileged users")
        if args.debug_project and self.user_mode:
            error_quit("--debug-project is not available in user mode")
        if args.debug_web_project and self.user_mode:
            error_quit("--debug-web-project is not available in user mode")
        if args.debug_web_project and (args.debug_project or args.path):
            error_quit("--debug-web-project and --path/--debug-project are mutually exclusive")
        if args.instructor_mode and self.user_mode:
            error_quit("--instructor-mode is not available in user mode")
        if args.xauth_file is not None and self.user_mode:
            error_quit("--xauth-file is only available to privileged users")
        self.not_allowed_in_exam_mode()
        # --debug-web-project: the same debug project, the lab given by its name (like start.py)
        is_path = bool(args.path) or bool(args.debug_project)
        if is_path and self.user_mode:
            error_quit("--user and --path options are mutually exclusive")
        # as the real command: a hidden lab does not exist for a student at the host
        if not is_path and args.lab not in self.lab_list(include_exam_only=not self.student_at_the_host()):
            error_quit(f"lab '{args.lab}' does not exist")
        self.refuse_local_run(args.lab)
        engine = self.engine_of_new_project(args.lab, args.engine)

        flavor = None
        if args.set_flavor_name is not None:
            presets = self.env.get(ENV_FLAVOR_PRESETS)
            if presets and args.set_flavor_name not in json.loads(presets):
                error_quit(f"Flavor has no preset named '{args.set_flavor_name}'")
            flavor = {FLAVOR_PRESET_KEY: args.set_flavor_name}
        elif args.flavor_json is not None or args.flavor is not None:
            if args.flavor_json is not None:
                try:
                    flavor = json.loads(args.flavor_json)
                except ValueError:
                    error_quit("--flavor-json: invalid JSON")
            else:
                flavor = {}
                for item in args.flavor:
                    if ':' not in item:
                        error_quit(f"--flavor: expected key:value, got '{item}'")
                    key, value = item.split(':', 1)
                    flavor[key] = value
            refusal = self.env.get(ENV_FLAVOR_REFUSE)
            if refusal:
                emit({"phase": "flavor_error", "message": refusal})
                raise _Quit(params.exit_code_flavor_not_allowed)
        elif self.user_mode and self.env.get(ENV_FLAVOR_FORM):
            emit({"phase": "flavor_form", "status": "needed", "form": self.env[ENV_FLAVOR_FORM],
                  "form_size": FORM_SIZE})
            raise _Quit(params.exit_code_flavor_form_needed)

        self.room_for_one_more()
        self.create_project(args.lab, is_path=is_path, debug_project=bool(args.debug_project or args.debug_web_project),
                            instructor_mode=bool(args.instructor_mode), flavor=flavor, engine=engine)

    def room_for_one_more(self):
        """MOCK_HOST_FULL: the host that holds no more project refuses the one being created,
        as the engine of the real `start` / `restore` does before it deploys anything."""
        holds = self.env.get(ENV_HOST_FULL)
        running = len(os.listdir(params.sre_projects_dir)) if os.path.isdir(params.sre_projects_dir) else 0
        if holds and running >= int(holds):
            print(f"sre: {HOST_FULL_MESSAGE}", file=sys.stderr, flush=True)
            raise _Quit(params.exit_code_host_full)

    def action_eval(self):
        self.not_allowed_in_exam_mode()
        by_sudo = access.launched_by_sudo(self.env, params.sre_exe)
        if self.args.save_records and self.user_mode and project_origin(self.env, by_sudo=by_sudo) != params.origin_web:
            error_quit("--save-records is not allowed in user mode")
        running_lab_name = self.require_project(self.args.running_lab)
        try:
            self.evaluate(running_lab_name)
        finally:
            self.save_records(running_lab_name)

    def save_records(self, running_lab_name: str):
        """``--save-records``: the recordings saved by the functions of sre itself, with the
        default interval (the stub lab sets none)."""
        if self.args.save_records is None:
            return
        from SRE.command import save_records
        age = save_records._latest_archive_age_seconds(running_lab_name, params.archive_dirs)
        if (self.args.save_records == params.save_records_now or age is None
                or age >= params.default_save_record_interval_during_exams):
            save_records.save_records_for_project(running_lab_name, params.archive_dirs)

    def evaluate(self, running_lab_name: str):
        owner = params.get_username_from_running_lab_name(running_lab_name)
        lab_name = params.get_lab_name_from_running_lab_name(running_lab_name)
        auto_eval = bool(self.args.auto_eval)
        cooldown = int(self.env.get(ENV_COOLDOWN) or 0)
        if self.user_mode and auto_eval and cooldown > 0:
            ts_file = params.self_grade_timestamp_file(lab_name=lab_name, username=owner)
            if os.path.exists(ts_file):
                diff = time.time() - os.stat(ts_file).st_mtime
                if diff < cooldown:
                    print(json.dumps({'grades': None,
                                      'delay_before_self_grade': math.ceil(cooldown - diff)}, indent=2))
                    return
            Path(params.self_grade_timestamp_dir).mkdir(parents=True, exist_ok=True)
            Path(ts_file).touch()

        lock_path = Path(params.private_lab_dir(running_lab_name)) / params.eval_in_progress_name
        lock_fd = os.open(str(lock_path), os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        os.ftruncate(lock_fd, 0)
        os.write(lock_fd, str(os.getpid()).encode())
        try:
            delay = self.delay(ENV_EVAL_DELAY)
            if delay > 0:
                time.sleep(delay)
            now = datetime.datetime.now()
            parts, elements, mark = self.grades_of(running_lab_name)
            if not (auto_eval and self.user_mode):
                # the instructor's evaluation: the mark of the exo-eval scope
                mark = stub_totals(elements, params.EXO_EVAL_SCOPE)[2]
            # no_mark_on_self_grade: sre converts the grades of a --user run to letters after the
            # archive is written (SRE/command/eval.py), and prints no mark
            no_mark = self.user_mode and bool(self.env.get(ENV_NO_MARK))
            result = {
                params.running_lab_name_keyword: running_lab_name,
                params.eval_date_keyword: now.isoformat(),
                params.login_keyword: owner,
                params.hostname_keyword: socket.gethostname(),
                'grades': [(e.to_grade_letter() if no_mark else e).to_dict() for e in elements],
                'grade_parts': [asdict(p) for p in parts],
                'mark': None if no_mark else mark,
                'maximum_mark': None if no_mark else params.default_maximum_mark,
                # the delay of the lab, as sre: a privileged run prints it too (and waits for none)
                'delay_before_self_grade': cooldown,
            }
            self.write_archive(running_lab_name, now, parts, elements, auto_eval=auto_eval)
            if auto_eval and self.user_mode:
                # the student's self-evaluation, counted like sre does (SRE/command/eval.py): one
                # line of .private/auto_eval.log, the live count of the agent's Watch rows
                with open(params.auto_eval_log_filename(running_lab_name), 'a') as f:
                    f.write(now.isoformat() + '\n')
            if self.is_debug_project(running_lab_name):
                lines = [f"grade - [{e.grade_part}] {e.title} : {e.grade} / {e.max_grade}\n"
                         if e.grade_part else f"grade - {e.title} : {e.grade} / {e.max_grade}\n"
                         for e in elements]
                lines.append(f"total - self-eval : mark {mark:g} / {params.default_maximum_mark}\n")
                self.append_operations_log(running_lab_name, "evaluation", lines)
            if auto_eval or not self.user_mode:
                print(json.dumps(result, indent=2))
        finally:
            os.close(lock_fd)
            lock_path.unlink(missing_ok=True)

    def write_archive(self, running_lab_name: str, now, parts, elements, *, auto_eval: bool):
        """The archive of an evaluation, as ``Grade0.save_tests_on_file()`` writes it (zstandard +
        msgpack, same keys): the answers of the project with the metadata ``sre eval`` adds, the
        errors of MOCK_EVAL_ERRORS, the grade list, the totals and mark of each scope (the same
        for both unless the hints cost points), and then also what each scope would have given
        without any hint."""
        # the directory the suffixes of the entry ask for (of the day, of the project), made as
        # Grade0.save_tests() makes it
        base, levels = params.archive_write_levels(params.archive_dirs[0], now, running_lab_name)
        archive_dir = Path(base, *levels)
        archive_dir.mkdir(parents=True, exist_ok=True)
        answers = dict(load_answers(params.answers_filename(running_lab_name)))
        answers.setdefault(params.login_keyword, params.get_username_from_running_lab_name(running_lab_name))
        answers.setdefault(params.hostname_keyword, socket.gethostname())
        previous = [p for p in map(Path, archive_summary.scan_archive_dirs(params.archive_dirs[:1]))
                    if (m := re.fullmatch(params.archive_name_match_pattern, p.name)) and m.group(2) == running_lab_name]
        answers[params.auto_eval_count_keyword] = len(previous) + 1 if auto_eval and self.user_mode else len(previous)
        errors = [tuple(e) if isinstance(e, list) else e for e in json.loads(self.env.get(ENV_EVAL_ERRORS) or '[]')]
        total_self, total_max, mark_self = stub_totals(elements, params.SELF_EVAL_SCOPE)
        total_exo, _, mark_exo = stub_totals(elements, params.EXO_EVAL_SCOPE)
        archive = {
            params.running_lab_name_keyword: running_lab_name,
            params.eval_date_keyword: now.isoformat(),
            params.re_eval_date_keyword: None,
            'data_json': '{}',
            'tests': stub_tests(),
            'errors': errors,
            'answers': answers,
            'grade_list': [e.to_dict() for e in elements],
            'grade_parts': [asdict(p) for p in parts],
            'total_grade_self_eval': total_self, 'total_max_self_eval': total_max, 'mark_self_eval': mark_self,
            'total_grade_exo_eval': total_exo, 'total_max_exo_eval': total_max, 'mark_exo_eval': mark_exo,
            'maximum_mark': params.default_maximum_mark,
            'files': {},
        }
        hints = self.hints_for_archive(running_lab_name)
        if hints is not None:
            archive[params.archive_hints_keyword] = hints
        # what the evaluation would have given without any hint: the two keys of a scope in
        # which the hints cost points, and no other (Grade0._without_hints_for_archive())
        for scope, total_key, mark_key in (
                (params.SELF_EVAL_SCOPE, params.archive_total_without_hints_self_keyword,
                 params.archive_mark_without_hints_self_keyword),
                (params.EXO_EVAL_SCOPE, params.archive_total_without_hints_exo_keyword,
                 params.archive_mark_without_hints_exo_keyword)):
            without = stub_without_hints(elements, scope)
            if without is not None:
                archive[total_key], archive[mark_key] = without
        # what the script of the lab adjusted when the project started: the record the project
        # keeps, for a project that has one (Grade0.load_adjusted_parameters())
        try:
            adjusted = adjust_parameters.read(params.adjusted_parameters_filename(running_lab_name))
        except adjust_parameters.AdjustError:
            adjusted = None
        if adjusted is not None:
            archive[params.archive_adjusted_parameters_keyword] = adjusted
        packed = msgpack.packb(archive, use_bin_type=True)
        (archive_dir / params.get_archive_name(running_lab_name, now)).write_bytes(
            zstd.ZstdCompressor(level=6).compress(packed))
        if len(levels) == 2:
            # the directory of a project in the directory of a day: the day is given the time of
            # its last archive, as Grade0.save_tests() does (what the collector of the agent reads)
            os.utime(Path(base, levels[0]))

    def action_state(self):
        self.not_allowed_in_exam_mode()
        running_lab_name = self.require_project(self.args.running_lab)
        state = self.args.state
        if state not in (params.initial_state_name, FINAL_STATE):
            error_quit(f"unknown state '{state}'")
        if self.logs_operations(running_lab_name):
            self.append_operations_log(running_lab_name, f"state {state}", [
                f"step1 - on {MACHINE_OPEN} : hostname\n",
                f"    {MACHINE_OPEN}\n",
                "    exit code 0\n",
            ])
        cheat_path = Path(params.cheat_filename(running_lab_name))
        cheat_path.parent.mkdir(parents=True, exist_ok=True)
        if state == FINAL_STATE:
            text_hash, form_hash = question_hashes()
            cheat = {text_hash: CHEAT_TEXT_ANSWER, form_hash: json.dumps(CHEAT_FORM_ANSWER)}
            fd = os.open(str(cheat_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o666)
            with os.fdopen(fd, 'w') as f:
                f.write(json.dumps(cheat, indent=2, ensure_ascii=False))
        else:
            cheat_path.unlink(missing_ok=True)

    def action_connect(self):
        args = self.args
        running_lab_name = self.require_project(args.running_lab)
        device = args.device
        debug_project = self.is_debug_project(running_lab_name)
        if args.shell is not None and self.user_mode:
            error_quit("--shell is not allowed in user mode")
        if args.no_records and self.user_mode:
            error_quit("--no-records is not allowed in user mode")
        if device == SWITCH_MANAGED:
            if args.shell is not None:
                error_quit("--shell does not apply to a switch")
            if args.exec_cmd:
                if self.user_mode:
                    error_quit("--exec is not allowed in user mode")
                print("ok")   # one console command, privileged only
                return
            self.switch_console(device, running_lab_name)
            return
        if device == SWITCH_PLAIN:
            error_quit(f"device {device} is a {params.network_mode_switch}: it has no console")
        if device not in DEPLOY_ORDER:
            error_quit(f"device {device} is unknown")
        if device == MACHINE_HIDDEN and self.user_mode and not debug_project:
            error_quit(f"device {device} is unknown")
        if args.exec_cmd:
            if self.user_mode:
                error_quit("--exec is not allowed in user mode")
            sys.stdout.flush()
            os.execv('/bin/sh', ['sh', '-c', shlex.join(args.exec_cmd)])
        if not os.isatty(0):
            error_quit("Machine not running")
        sys.stdout.flush()
        sys.stderr.flush()
        if self.env.get('MOCK_CONNECT_WAIT_INPUT'):
            # like Kathara on a machine whose startup never ends: nothing is printed until the
            # user "requests the control", i.e. until stdin becomes readable (nothing is read)
            import select
            while not select.select([0], [], [], 0.1)[0]:
                pass
            import termios
            termios.tcflush(0, termios.TCIFLUSH)   # the raw switch of Kathara discards the queue
        os.execve('/bin/sh', ['sh', '-i'], dict(os.environ, PS1=SHELL_PROMPT))

    def action_links(self):
        """The states of the links: what the test wrote in ``.private/links.json`` of the project
        (``{machine: {interface: state} | None}``, ``"quit"``: the command fails), every
        interface up without it.  With
        ``--follow``, again at each change, until the project or the standard input is closed (a
        line in ``links_ended`` of the public dir then)."""
        import select
        args = self.args
        running_lab_name = self.require_project(args.running_lab)
        with open(params.info_filename(running_lab_name)) as f:
            info = json.load(f)
        if self.user_mode and not link_states.told_to_students(info):
            error_quit("this lab does not show the state of the links")
        machines = link_states.machines_told(info, student=self.user_mode)
        chosen = Path(params.private_lab_dir(running_lab_name)) / 'links.json'
        told = None
        while True:
            try:
                all_states = json.loads(chosen.read_text())
            except (FileNotFoundError, ValueError):     # not there, or being written
                all_states = told or {m['name']: {i['interface_name']: params.link_up for i in m['interfaces']}
                                      for m in machines}
            if all_states == 'quit':
                error_quit("the engine does not answer")
            states = {m['name']: all_states.get(m['name']) for m in machines}
            if states != told:
                print(json.dumps({params.link_states_keyword: states}), flush=True)
                told = states
            if not args.follow or not os.path.isdir(params.public_lab_dir(running_lab_name)):
                return
            if select.select([0], [], [], 0.03)[0] and not os.read(0, 4096):
                with open(f"{params.sre_pub_dir}/links_ended", 'a') as f:
                    f.write(running_lab_name + "\n")
                return

    def switch_console(self, network: str, running_lab_name: str):
        """The management console of the managed switch: ``ok`` to every command (in user mode
        only those of ``params.switch_user_commands`` reach it), ends on exit / quit / logout, on
        the end of the input and when the project is closed."""
        print(f"Switch {network}: management console ('help' lists the commands, 'exit' leaves)")
        while os.path.isdir(params.public_lab_dir(running_lab_name)):
            try:
                line = input(SWITCH_PROMPT).strip()
            except EOFError:
                print()
                return
            if not line:
                continue
            name = line.split()[0]
            if name in params.switch_console_exit_commands:
                return
            if self.user_mode and name not in params.switch_user_commands:
                print(f"error: command '{name}' is not allowed", file=sys.stderr, flush=True)
                continue
            print("ok", flush=True)
        print(f"The project was closed: end of the session on {network}.")

    def action_stop(self):
        self.not_allowed_in_exam_mode()
        running_lab_name = self.require_project(self.args.running_lab)
        self.remove_project(running_lab_name)

    @staticmethod
    def remove_project(running_lab_name: str):
        link = Path(params.link_to_user_public_dir(running_lab_name))
        if link.is_symlink():
            user_public_dir = link.resolve()
            if user_public_dir.is_dir() and str(user_public_dir).startswith(params.sre_user_public_dir + "/"):
                shutil.rmtree(user_public_dir, ignore_errors=True)
        home_dir = Path(params.sre_user_public_dir) / params.get_abbreviated_lab_name_from_running_lab_name(
            running_lab_name)
        if home_dir.is_dir():
            shutil.rmtree(home_dir, ignore_errors=True)
        shutil.rmtree(params.public_lab_dir(running_lab_name), ignore_errors=True)

    def action_wipe(self):
        if self.user_mode:
            error_quit("you're not allowed to run this command")
        projects = Path(params.sre_projects_dir)
        if projects.is_dir():
            for entry in projects.iterdir():
                if entry.is_dir():
                    self.remove_project(entry.name)

    def action_stop_all(self):
        """Every project the caller may access (all of them for a privileged caller)."""
        self.not_allowed_in_exam_mode()
        projects = Path(params.sre_projects_dir)
        if projects.is_dir():
            for entry in sorted(projects.iterdir()):
                if entry.is_dir() and (not self.user_mode or project_accessible(entry.name, self.username)):
                    self.remove_project(entry.name)

    def action_end_exam(self):
        """``sre end-exam``: ``ended_at`` stamped into ``exam.json`` (rewritten in place, as the
        CLI does), then the final evaluation of every running project: one archive each."""
        exam_path = Path(params.sre_pub_dir) / params.exam_json_name
        if not exam_path.exists():
            error_quit("exam.json not found; run 'sre set-exam' first")
        exam = json.loads(exam_path.read_text())
        exam[params.exam_ended_at] = datetime.datetime.now().isoformat()
        exam_path.write_text(json.dumps(exam, indent=4))
        projects = Path(params.sre_projects_dir)
        if projects.is_dir():
            for entry in sorted(projects.iterdir()):
                if entry.is_dir() and (entry / params.info_json_name).exists():
                    parts, elements, _ = self.grades_of(entry.name)
                    self.write_archive(entry.name, datetime.datetime.now(), parts, elements, auto_eval=False)

    def action_save(self):
        self.not_allowed_in_exam_mode()
        args = self.args
        if self.user_mode:
            if args.output is not None:
                error_quit("-o/--output is not available in user mode (the save file is written to stdout)")
            if args.full_images:
                error_quit("--full-images is only available to privileged users")
        running_lab_name = self.require_project(args.running_lab)
        if self.env.get(ENV_NO_SAVE_RESTORE):
            error_quit(NO_SAVE_RESTORE_MESSAGE)
        header = {
            params.save_meta_format_version: params.save_format_version,
            params.save_meta_sre_version: params.sre_version,
            params.save_meta_lab_name: params.get_lab_name_from_running_lab_name(running_lab_name),
            params.save_meta_running_lab_name: running_lab_name,
            params.save_meta_username: params.get_username_from_running_lab_name(running_lab_name),
            params.save_meta_saved_at: datetime.datetime.now().isoformat(timespec='seconds'),
            params.save_meta_debug_project: self.is_debug_project(running_lab_name),
            params.save_meta_full_images: bool(args.full_images),
            params.save_meta_encrypted: False,
        }
        size = int(self.env.get(ENV_SAVE_SIZE) or SAVE_PAYLOAD_SIZE)
        payload = params.save_file_magic + json.dumps(header).encode() + b"\n" + os.urandom(size)
        if self.env.get(ENV_SAVE_BREAK):
            sys.stdout.buffer.write(payload[:len(payload) - size // 2])
            sys.stdout.buffer.flush()
            error_quit(MOCK_FAILURE_MESSAGE)
        if args.output is not None:
            try:
                Path(args.output).write_bytes(payload)
            except OSError as e:
                error_quit(f"cannot write '{args.output}': {e}")
        else:
            sys.stdout.buffer.write(payload)
            sys.stdout.buffer.flush()

    def action_restore(self):
        args = self.args
        if args.instructor_mode and self.user_mode:
            error_quit("--instructor-mode is not available in user mode")
        self.not_allowed_in_exam_mode()
        if args.save_file == params.save_stdio_arg:
            source = sys.stdin.buffer
        else:
            if self.user_mode:
                error_quit(f"in user mode the save file is read from stdin (use '{params.save_stdio_arg}')")
            try:
                source = open(args.save_file, 'rb')
            except OSError as e:
                error_quit(f"cannot open '{args.save_file}': {e}")
        with source:
            if source.read(len(params.save_file_magic)) != params.save_file_magic:
                error_quit("not an SRE save file")
            line = source.readline()
            if not line.endswith(b"\n"):
                error_quit("truncated save file header")
            try:
                header = json.loads(line)
            except ValueError:
                error_quit("invalid save file header")
            source.read()   # the payload
        # the lab of the save file: a name of the lab list, or a path (project started with
        # --path / --debug-project) that only a privileged user may restore
        lab_cli_arg = header[params.save_meta_lab_name].replace("@", "/")
        is_path = lab_cli_arg.startswith("/")
        if is_path and self.user_mode:
            error_quit("this save file refers to a lab outside the lab directory; restoring it requires privileges")
        # as the real command: the exam-only labs too, in user mode as well (what the web agent
        # checks itself before a restore), but for a student at the host
        if not is_path and lab_cli_arg not in self.lab_list(include_exam_only=not self.student_at_the_host()):
            error_quit(f"lab '{lab_cli_arg}' does not exist")
        if self.env.get(ENV_NO_SAVE_RESTORE):
            error_quit(NO_SAVE_RESTORE_MESSAGE)
        self.refuse_local_run(lab_cli_arg)
        engine = self.engine_of_new_project(lab_cli_arg, args.engine)
        self.room_for_one_more()
        debug_project = bool(header.get(params.save_meta_debug_project)) and not self.user_mode
        running_lab_name = self.create_project(lab_cli_arg, is_path=is_path, debug_project=debug_project,
                                               instructor_mode=bool(args.instructor_mode), engine=engine)
        if not self.user_mode:
            print(running_lab_name)

    def action_export(self):
        self.not_allowed_in_exam_mode()
        running_lab_name = self.require_project(self.args.running_lab)
        lab_display = params.get_abbreviated_lab_name_from_running_lab_name(running_lab_name)
        lines = []
        for machine in stub_machines(include_hidden=True):
            for index, interface in enumerate(machine.interfaces):
                lines.append(f'{machine.name}[{index}]="{interface.network}"')
            lines.append(f'{machine.name}[image]="{STUB_IMAGE}"')
            if machine.bridged:
                lines.append(f'{machine.name}[bridged]="true"')
            lines.append("")
        lines.append(f'CD_MODE[{SWITCH_PLAIN}]="{params.network_mode_switch}"')
        lines.append(f'CD_MODE[{SWITCH_MANAGED}]="{params.network_mode_managed}"')
        lines.append("")
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as zf:
            zf.writestr(f"{lab_display}/lab.conf", "\n".join(lines))
        print(base64.b64encode(buf.getvalue()).decode("ascii"))

    def action_report(self):
        """``sre report <kind>`` (privileged only): the download of the Archives page, built from
        the JSON archive records of stdin.  The mock answers a zip (an ODS is one too) holding
        ``records.json`` (the records as received) and ``flags.txt`` (the options given, one per
        line), plus for ``outline`` one PDF stub per student and lab whatever the host, named
        ``<login>__<lab>.pdf`` (per running instance with ``--separate-instances``:
        ``<login>__<lab>__<host>__<start>.pdf``), like the real command, and the summary
        ``outline.ods`` (``sheet`` and ``summary`` get the ODS ``mimetype`` member instead), so
        that the tests see what reached the command.  With ``--manifest`` (``outline``) the members
        are stored and ``manifest.json`` is added: one entry per PDF, the student and the result
        of the best record of its group (the highest grade, then the earliest), like the real
        command."""
        if self.user_mode:
            error_quit("you're not allowed to run this command")
        try:
            data = json.loads(sys.stdin.buffer.read())
        except ValueError as e:
            error_quit(f"invalid JSON on stdin: {e}")
        records = data.get('records') if isinstance(data, dict) else None
        if not isinstance(records, list) or not records:
            error_quit("no records to process")
        args = self.args
        flags = [flag for flag, given in (('--separate-instances', args.separate_instances),
                                          ('--bonus-in-prefix', args.bonus_in_prefix), ('--no-timeline', args.no_timeline),
                                          ('--remaining-time', args.remaining_time), ('--no-parts', args.no_parts),
                                          ('--manifest', args.manifest)) if given]
        if args.lang:
            flags.append(f'--lang {args.lang}')
        manifest = args.manifest and args.kind == 'outline'
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, 'w', zipfile.ZIP_STORED if manifest else zipfile.ZIP_DEFLATED) as zf:
            if args.kind in ('sheet', 'summary'):
                zf.writestr('mimetype', 'application/vnd.oasis.opendocument.spreadsheet')
            zf.writestr('records.json', json.dumps(records))
            zf.writestr('flags.txt', '\n'.join(flags))
            if args.kind == 'outline':
                groups = {}
                for r in records:
                    if not isinstance(r, dict):
                        continue
                    rln = str(r.get('running_lab_name', ''))
                    name = f"{r.get('login', '')}__{params.get_abbreviated_lab_name_from_running_lab_name(rln)}"
                    if args.separate_instances:
                        name += f"__{r.get('hostname', '')}__{params.get_start_date_string_from_running_lab_name(rln)}"
                    groups.setdefault(name, []).append(r)
                for name in sorted(groups):
                    zf.writestr(f'{name}.pdf', f'%PDF-1.4 mock {name}' if manifest else '%PDF-1.4 mock')
                zf.writestr('outline.ods', 'ods')
                if manifest:
                    zf.writestr(params.report_manifest_name, json.dumps({
                        params.report_manifest_version_keyword: params.report_manifest_version,
                        params.report_manifest_reports_keyword: self._manifest_told([
                            self._manifest_entry(f'{name}.pdf', groups[name]) for name in sorted(groups)])}))
        out = buf.getvalue()
        if args.output and args.output != '-':
            Path(args.output).write_bytes(out)
        else:
            sys.stdout.buffer.write(out)
            sys.stdout.buffer.flush()

    def _manifest_told(self, entries: list) -> list:
        """The entries of a manifest as this host tells them: the true ones, unless
        MOCK_REPORT_MANIFEST gives other values for some students, or no entry at all."""
        other = json.loads(self.env.get(ENV_REPORT_MANIFEST) or '{}')
        told = []
        for entry in entries:
            change = other.get(entry[params.login_keyword], {})
            if change is not None:
                told.append({**entry, **change})
        return told

    def _manifest_entry(self, file: str, records: list) -> dict:
        """The entry of one PDF stub in the manifest of ``sre report outline --manifest``, with
        the keys of the real command (``SRE.command.outline.manifest_entry``)."""
        best = min(records, key=lambda r: (-(r.get('grade') or 0), str(r.get('eval_date') or '')))
        rln = str(best.get('running_lab_name', ''))
        emails = {str(r.get('email') or '').strip().lower(): str(r.get('email') or '').strip()
                  for r in records if str(r.get('email') or '').strip()}
        mark = best.get('mark')
        return {
            params.report_manifest_file_keyword: file,
            params.login_keyword: str(best.get('login', '')),
            params.fullname_keyword: next((str(r['fullname']) for r in records if r.get('fullname')), ''),
            params.email_keyword: next(iter(emails.values())) if len(emails) == 1 else '',
            params.report_manifest_lab_keyword: params.get_abbreviated_lab_name_from_running_lab_name(rln),
            # the lab as the running lab name tells it, like the real command
            params.report_manifest_lab_name_keyword: (
                rln.split('@@@')[1] if rln.count('@@@') == 2 else rln).removesuffix('.py').replace('@', '/'),
            params.hostname_keyword: str(best.get('hostname', '')),
            params.report_manifest_instance_start_keyword: (
                params.get_start_date_string_from_running_lab_name(rln) if self.args.separate_instances else None),
            params.report_manifest_grade_keyword: best.get('grade') or 0,
            params.report_manifest_max_grade_keyword: best.get('max_grade') or 0,
            params.report_manifest_mark_keyword: mark if isinstance(mark, (int, float)) and not isinstance(mark, bool) else None,
            params.report_manifest_maximum_mark_keyword: best.get('maximum_mark'),
            params.eval_date_keyword: str(best.get('eval_date') or ''),
        }

    def action_preload_images(self):
        """``sre preload-images [--progress] <file_or_dir...>`` (privileged only): the images of
        ``MOCK_PRELOAD_IMAGES`` are "pulled" one by one, ``MOCK_PRELOAD_DELAY`` seconds each;
        the lines of stdout, the ``preload`` events of ``--progress`` on stderr and the exit
        status (1 when a path does not exist or a pull failed) are those of the real command.
        ``--prune`` then removes the images of ``MOCK_PRUNE_IMAGES``, and ``--prune-only`` does
        that alone; with ``--dry-run`` either only tells them."""
        if self.user_mode:
            error_quit("you're not allowed to run this command")
        args = self.args
        for path in args.paths + (args.keep_labs or []):
            if not os.path.exists(path):
                error_quit(f"'{path}' does not exist")
        dry_run = args.dry_run and (args.prune or args.prune_only)
        if args.prune_only or dry_run:
            if not self.prune_images(dry_run):
                error_quit("the images of 1 store(s) could not be listed")
            return
        names = json.loads(self.env.get(ENV_PRELOAD_IMAGES) or 'null') or [STUB_IMAGE]
        marks = PRELOAD_FAILING_MARK + PRELOAD_NO_SPACE_MARK
        images = [(name.lstrip(marks), name[:1] if name[:1] in marks else '') for name in names]
        print(f"Found {len(images)} image(s) across {len(args.paths)} file(s):")
        for image, _ in images:
            print(f"  {image}")
        sys.stdout.flush()
        if args.progress:
            emit({"phase": "preload", "status": "start", "total": len(images)})
        delay = self.delay(ENV_PRELOAD_DELAY)
        errors = 0
        for current, (image, failing) in enumerate(images, 1):
            if args.progress:
                emit({"phase": "preload", "status": "pull", "image": image, "current": current, "total": len(images)})
            print(f"  pulling {image} …", flush=True)
            if delay > 0:
                time.sleep(delay)
            if failing == PRELOAD_NO_SPACE_MARK:
                errors += 1
                print(f"  ERROR {image}: not downloaded: 1 GiB free on /, 10 GiB asked", file=sys.stderr, flush=True)
                if args.progress:
                    emit({"phase": "preload", "status": "error", "image": image, "reason": "space"})
            elif failing:
                errors += 1
                print(f"  ERROR pulling {image}:\nmanifest unknown", file=sys.stderr, flush=True)
                if args.progress:
                    emit({"phase": "preload", "status": "error", "image": image})
        pruned = self.prune_images() if args.prune else True
        if errors or not pruned:
            error_quit(", ".join(([f"{errors} image(s) failed to pull"] if errors else [])
                                 + ([] if pruned else ["the images of 1 store(s) could not be listed"])))
        print(f"All {len(images)} image(s) preloaded successfully.")

    def prune_images(self, dry_run: bool = False) -> bool:
        """The prune of ``preload-images``: the lines and the events of the real command for the
        images of ``MOCK_PRUNE_IMAGES``.  False when the store "cannot be listed".  *dry_run*:
        the images that would go are told (one the engine would refuse too: that is not known
        before)."""
        progress = self.args.progress
        print("The images no lab uses, dry run: none is removed …" if dry_run
              else "Removing the images no lab uses …", flush=True)
        stored = json.loads(self.env.get(ENV_PRUNE_IMAGES) or '[]')
        if isinstance(stored, str):
            said = f"the images of the store cannot be listed, none is removed: {stored}"
            print(f"  ERROR {said}", file=sys.stderr, flush=True)
            if progress:
                emit({"phase": "preload", "status": "prune_error", "text": said})
            return False
        delay = self.delay(ENV_PRUNE_DELAY)
        removed = not_removed = in_use = 0
        for name in stored:
            image = name.lstrip(PRUNE_IN_USE_MARK + PRUNE_REFUSED_MARK)
            if name.startswith(PRUNE_IN_USE_MARK):
                in_use += 1
                print(f"  kept (in use): {image}", flush=True)
                continue
            if dry_run:
                removed += 1
                print(f"  would be removed: {image}", flush=True)
                if progress:
                    emit({"phase": "preload", "status": "would_prune", "image": image})
                continue
            if progress:
                emit({"phase": "preload", "status": "prune", "image": image})
            self.wait_while_held(ENV_PRUNE_HOLD)
            if delay > 0:
                time.sleep(delay)
            if name.startswith(PRUNE_REFUSED_MARK):
                not_removed += 1
                print(f"  not removed: {image}: image is in use by a container", flush=True)
            else:
                removed += 1
                print(f"  removed: {image}", flush=True)
        if dry_run:
            print(f"  {removed} image(s) would be removed" + (f", {in_use} in use" if in_use else ""), flush=True)
            if progress:
                emit({"phase": "preload", "status": "pruned", "dry_run": True, "would_remove": removed, "removed": 0,
                      "in_use": in_use, "kept": 0, "not_removed": 0, "freed": 0})
            return True
        freed = removed * PRUNE_FREED
        print(f"  {removed} image(s) removed" + (f", {removed} GiB freed" if removed else "")
              + (f", {not_removed} not removed" if not_removed else "") + (f", {in_use} in use" if in_use else ""),
              flush=True)
        if progress:
            emit({"phase": "preload", "status": "pruned", "removed": removed, "in_use": in_use, "kept": 0,
                  "not_removed": not_removed, "freed": freed})
        return True


# ---------------------------------------------------------------------------------------------
# the parser (the subset of src/sre.py the agent uses) and the entry point
# ---------------------------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog='SRE', description='SRE (mock)')
    parser.add_argument('--user', action='store_true')
    parser.add_argument('--debug', action='store_true')
    parser.add_argument('--version', action='version', version=params.sre_version)
    subparsers = parser.add_subparsers(title='Actions', dest='action')

    parser_start = subparsers.add_parser('start')
    parser_start.add_argument('-d', '--data', metavar='src_data_file')
    parser_start.add_argument('-p', '--path', action='store_true')
    parser_start.add_argument('lab', metavar='lab')
    parser_start.add_argument('data_version', metavar='data_version', nargs='?', default=None)
    flavor_group = parser_start.add_mutually_exclusive_group()
    flavor_group.add_argument('--flavor', metavar='key:value', nargs='+')
    flavor_group.add_argument('--flavor-json', metavar='flavor_json')
    flavor_group.add_argument('--set-flavor-name', metavar='flavor_name')
    parser_start.add_argument('--debug-project', dest='debug_project', action='store_true')
    parser_start.add_argument('--debug-web-project', dest='debug_web_project', action='store_true')
    parser_start.add_argument('--instructor-mode', dest='instructor_mode', action='store_true')
    parser_start.add_argument('--xauth-file', metavar='x-authority-file', dest='xauth_file', default=None)
    parser_start.add_argument('--engine', metavar='engine', dest='engine', default=None,
                              choices=params.container_engines)

    parser_stop = subparsers.add_parser('stop')
    parser_stop.add_argument('running_lab', metavar='running_lab')

    parser_save = subparsers.add_parser('save')
    parser_save.add_argument('running_lab', metavar='running_lab')
    parser_save.add_argument('-o', '--output', metavar='save_file', default=None)
    parser_save.add_argument('--full-images', dest='full_images', action='store_true')

    parser_restore = subparsers.add_parser('restore')
    parser_restore.add_argument('--instructor-mode', dest='instructor_mode', action='store_true')
    parser_restore.add_argument('--engine', metavar='engine', dest='engine', default=None,
                                choices=params.container_engines)
    parser_restore.add_argument('save_file', metavar='save_file')

    subparsers.add_parser('stop-all')

    subparsers.add_parser('wipe')

    subparsers.add_parser('end-exam')

    parser_connect = subparsers.add_parser('connect')
    parser_connect.add_argument('--shell', metavar='shell', default=None)
    parser_connect.add_argument('--exec', metavar='argument', dest='exec_cmd', nargs=argparse.REMAINDER)
    parser_connect.add_argument('--no-records', action='store_true', dest='no_records')
    parser_connect.add_argument('running_lab', metavar='running_lab')
    parser_connect.add_argument('device')

    parser_links = subparsers.add_parser('links')
    parser_links.add_argument('--follow', action='store_true')
    parser_links.add_argument('--json', action='store_true')
    parser_links.add_argument('running_lab', metavar='running_lab')

    parser_eval = subparsers.add_parser('eval')
    parser_eval.add_argument('-p', '--path', metavar='path')
    parser_eval.add_argument('--auto-eval', dest='auto_eval', action='store_true')
    parser_eval.add_argument('--save-records', dest='save_records',
                             choices=[params.save_records_if_due, params.save_records_now])
    parser_eval.add_argument('running_lab', metavar='running_lab')

    parser_state = subparsers.add_parser('state')
    parser_state.add_argument('running_lab', metavar='running_lab')
    parser_state.add_argument('state')

    parser_hint = subparsers.add_parser('hint')
    parser_hint.add_argument('running_lab', metavar='running_lab')
    parser_hint.add_argument('question')
    parser_hint.add_argument('level', type=int)

    parser_transfer_hints = subparsers.add_parser('transfer-hints')
    parser_transfer_hints.add_argument('running_lab', metavar='running_lab')

    parser_list = subparsers.add_parser('list')
    parser_list.add_argument('--with-titles', action='store_true')
    parser_list.add_argument('--include-exam-only', dest='include_exam_only', action='store_true')
    parser_list.add_argument('--with-readmes', dest='with_readmes', action='store_true')

    parser_export = subparsers.add_parser('export')
    parser_export.add_argument('running_lab', metavar='running_lab')
    parser_export.add_argument('--sep', type=int, default=3, metavar='N')
    parser_export.add_argument('--curved', action='store_true')
    parser_export.add_argument('--shapes', action='store_true')
    parser_export.add_argument('--reverse', action='store_true')
    parser_export.add_argument('--random-seed', type=int, default=None, metavar='N')

    parser_report = subparsers.add_parser('report')
    parser_report.add_argument('kind', choices=['sheet', 'outline', 'summary'])
    parser_report.add_argument('--lang', metavar='lang', default=None)
    for flag in ('--separate-instances', '--bonus-in-prefix', '--no-timeline', '--remaining-time', '--no-parts',
                 '--manifest'):
        parser_report.add_argument(flag, action='store_true')
    parser_report.add_argument('-o', '--output', metavar='file', default='-')

    parser_preload = subparsers.add_parser('preload-images')
    parser_preload.add_argument('--random-delay', type=int, default=0, metavar='seconds')
    parser_preload.add_argument('--progress', action='store_true')
    parser_preload.add_argument('--engine', action='append', default=None, choices=params.container_engines)
    parser_preload.add_argument('--from-other-stores', action='store_true', dest='from_other_stores')
    parser_preload.add_argument('--uid-ranges', type=int, default=0, dest='uid_ranges')
    parser_preload.add_argument('--min-free-space', type=int, default=0, dest='min_free_space')
    parser_preload.add_argument('--prune', action='store_true')
    parser_preload.add_argument('--prune-only', action='store_true', dest='prune_only')
    parser_preload.add_argument('--keep-labs', action='append', default=None, dest='keep_labs', metavar='file_or_dir')
    parser_preload.add_argument('-n', '--dry-run', action='store_true', dest='dry_run')
    parser_preload.add_argument('paths', nargs='+', metavar='file_or_dir')
    return parser


def log_invocation(argv: list, env: dict):
    log_file = env.get(ENV_LOG)
    if not log_file:
        return
    user_mode = '--user' in argv
    try:
        username = access.resolve_username(env, user_flag=user_mode, use_sudo_user=params.use_sudo_user_for_username)
    except Exception:
        username = None
    entry = {"argv": list(argv), "env": {key: env[key] for key in LOGGED_ENV if key in env},
             "username": username, "user_mode": user_mode}
    with open(log_file, 'a') as f:
        f.write(json.dumps(entry) + "\n")


def run(argv: list, env: dict):
    log_invocation(argv, env)
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.action is None:
        parser.print_help()
        raise _Quit(1)
    if args.user and args.debug:
        error_quit("--user and --debug are mutually exclusive")
    mock = Mock(args, env)
    if not access.is_valid_username(mock.username):
        error_quit(f"invalid username: '{mock.username}'")
    pub_dir = env.get(ENV_PUB_DIR)
    if not pub_dir:
        error_quit(f"{ENV_PUB_DIR} is not set (the mock never uses {params.sre_pub_dir})")
    if env.get(ENV_FAIL) == args.action:
        error_quit(MOCK_FAILURE_MESSAGE)

    saved = {name: getattr(params, name) for name in _PATCHED_PARAMS}
    params.sre_pub_dir = pub_dir
    params.sre_projects_dir = f"{pub_dir}/projects"
    params.self_grade_timestamp_dir = f"{pub_dir}/last_self_grades"
    params.archive_dirs = [f"{pub_dir}/archives" + archives_suffix(env)]
    params.sre_user_public_dir = f"{pub_dir}/home"
    params.save_tmp_dir = f"{pub_dir}/tmp"
    try:
        getattr(mock, 'action_' + args.action.replace('-', '_'))()
    finally:
        for name, value in saved.items():
            setattr(params, name, value)


def main(argv: list, env: dict) -> int:
    """One invocation of the mock: the exit code of ``sre`` (``connect`` never returns)."""
    try:
        run(argv, env)
    except SystemExit as e:
        code = e.code
        if code is None:
            return 0
        return code if isinstance(code, int) else 1
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:], os.environ))
