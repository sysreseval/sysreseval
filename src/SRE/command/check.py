import importlib.util
import json
import os
import sys
from pathlib import Path

from .. import adjust_parameters, hint_messages, hint_penalties, params, periods, titles_settings
from ..params import SRE
from ..utils import (user_not_allowed, error_quit, generate_default_data, offline_net_scheme,
                     normalized_weight, declared_lab_weight, local_save_restore_allowed, local_run_disabled,
                     cables_required, link_states_shown, hints_ignored, set_hint_settings,
                     lab_hint_transfer_period, lab_max_hint_level, lab_script, ask_lab_script, get_lab_list,
                     lab_version, remember_overwritten_by_titles, sources_of_lab)
from ..common import TranslatedText
from ..engine.choice import lab_engines
from ..informations import resolve_informations, resolve_text, outline
from ..instructor_text import hint_levels, strip_instructor


def _resolve_srelab_path(lab_cli_arg: str) -> tuple[str, str]:
    """Return (lab_name, srelab_file_path)."""
    p = Path(lab_cli_arg).resolve()
    if p.is_dir():
        srelab_file = str(p / params.srelab_py_name)
    else:
        srelab_file = str(p)
        if not srelab_file.endswith('.py'):
            error_quit(f"'{srelab_file}' does not end with .py")
    lab_name = params.get_lab_name_from_cli_arg(str(p), is_path=True)

    if not Path(srelab_file).is_file():
        error_quit(f"'{srelab_file}' does not exist")
    if not any(Path(d) in Path(srelab_file).parents for d in params.authorized_src_dir):
        error_quit(f"'{srelab_file}' is not in an allowed directory")

    return lab_name, srelab_file


def _load_module(srelab_file: str):
    """Import srelab_file as a module, letting all exceptions propagate."""
    lib_path = Path(params.lib_dir).resolve()
    sys.path.insert(0, str(lib_path))
    spec = importlib.util.spec_from_file_location(
        params.srelab_py_name.removesuffix(".py"), srelab_file)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _ok(msg: str):
    print(f"  ok  {msg}")


def _fail(msg: str):
    print(f"  FAIL  {msg}")


def _settings_of_its_directory(module, lab_cli_arg: str):
    """What the ``titles.json`` of the directory the lab is named in gives it (the path of the
    command line, links not resolved: a directory that links the lab of another one has its own
    settings): the attributes it overwrites are set on *module*, as every command that imports
    the lab does, one line each with the value of the lab file; its flavor is returned, the one
    the lab starts with there, ``None`` without one.  A faulty entry fails the check: the
    commands refuse the lab.  A file that cannot be read gives the lab nothing, as for those
    commands, and is named."""
    directory, local_name = titles_settings.entry_of(
        params.get_lab_name_from_cli_arg(lab_cli_arg, is_path=True), params.lab_dir)
    titles_file = os.path.join(directory, params.titles_file_name)
    if not os.path.exists(titles_file):
        return None
    try:
        with open(titles_file, 'r', encoding='utf-8') as f:
            titles = json.load(f)
        if not isinstance(titles, dict):
            raise ValueError("not a JSON object")
    except (OSError, ValueError) as e:
        print(f"  --  {titles_file} cannot be read ({e}): it gives this lab no flavor and overwrites none of "
              f"its attributes")
        return None
    try:
        attributes = titles_settings.attributes_of(titles, local_name)
        value = titles_settings.flavor_of(titles, local_name)
    except titles_settings.SettingsError as e:
        _fail(f"{titles_file}: {e}")
        error_quit("the titles.json of the directory of the lab has a faulty entry for it")
    # what the sources of the lab tell of these attributes: as the file gives them
    remember_overwritten_by_titles(module, attributes)
    # (a script named there is relative to that directory)
    attributes = adjust_parameters.anchored(attributes, directory)
    for name, (before, after) in titles_settings.apply(module, attributes).items():
        _ok(f"{name} = {after!r}: overwritten by {titles_file} (the lab file: {before!r})")
    if value is None:
        return None
    try:
        flavor, preset = titles_settings.build_flavor(getattr(module, 'Flavor', None), value)
    except titles_settings.SettingsError as e:
        _fail(f'{titles_file}: "{params.titles_flavors_key}", {local_name}: {e}')
        error_quit("the titles.json of the directory of the lab gives it a flavor it does not take")
    told = f"the preset {preset!r}" if preset is not None else json.dumps(value, ensure_ascii=False)
    _ok(f"flavor: {told}, given by {titles_file}: the lab starts with it, without its form, and is checked "
        f"with it")
    return flavor


def _sources_of_the_lab(module) -> None:
    """The version the lab says (``lab_version``; a value that is none fails the check) and its
    sources as a project and an evaluation of it record them now: the id git gives the content
    of the lab file (``git hash-object <file>`` gives the same) and the files of ``lib/`` the
    lab uses, with the digest that names them all."""
    version, fault = lab_version(module)
    if fault is not None:
        _fail(fault)
        error_quit(f"the {params.lab_version_attribute} attribute of the lab is not a version")
    if version is not None:
        _ok(f"{params.lab_version_attribute}: {version} (a label: the ids of the sources tell the content)")
    sources = sources_of_lab(module)
    if sources is None:
        print("  --  sources: they cannot be told (the lab file, or a file of lib/ it uses, cannot be read): "
              "a project and an evaluation of this lab would record none")
        return
    used = sources[params.sources_lib_keyword]
    _ok(f"sources: {sources[params.sources_digest_keyword]} "
        f"(lab file {sources[params.sources_lab_keyword][params.sources_id_keyword]}, "
        f"{len(used)} file(s) of {params.sources_lib_keyword}/"
        f"{': ' + ', '.join(used) if used else ''})")


def _listed_name(lab_cli_arg: str) -> str:
    """The lab of the command line as a project of it is named: its path below the lab
    directory when it is there (``sre@dhcp.py``, what a start from a picker gives), its
    absolute path otherwise; links not resolved."""
    path = os.path.abspath(lab_cli_arg)
    top = os.path.abspath(params.lab_dir)
    if os.path.commonpath([top, path]) == top and path != top:
        path = os.path.relpath(path, top)
    return params.get_lab_name_from_cli_arg(path, is_path=False)


def _told_of(adjustment) -> str:
    """What a script answered, on one line."""
    told = adjust_parameters.as_text(adjustment.record())
    return told if told else "nothing adjusted"


def _listed_to_students(script: str) -> str | None:
    """The name under which the students see the file *script* (its links resolved) in the list
    of labs, ``None`` when they do not: every ``.py`` file of the lab tree is listed as a lab,
    unless a component of its path holds one of ``params.exam_only_affix``."""
    for name in get_lab_list():
        if os.path.realpath(os.path.join(params.lab_dir, name)) == script:
            return name
    return None


def _adjusted_by_its_script(module, lab_cli_arg: str, srelab_file: str, for_users) -> None:
    """What the script the lab names (``adjust_parameters``) gives a project that starts: the
    script is loaded and asked for the caller, then for each login of *for_users* as a student
    who starts the lab at the host, one line each.  A script that cannot be used, or an answer
    that cannot, fails the check: every start of the lab would be refused.  Nothing is set on
    *module*: the lab is checked as its file and the ``titles.json`` of its directory give it."""
    name = params.adjust_parameters_attribute
    try:
        loaded = lab_script(module, srelab_file)
    except adjust_parameters.AdjustError as e:
        _fail(f"{name}: {e}")
        error_quit("the script that adjusts the parameters of the lab cannot be used")
    if loaded is None:
        if for_users:
            print(f"  --  --for-user: this lab names no script ({name})")
        return
    script, _ = loaded
    _ok(f"{name}: {script}, run when a project of the lab starts")
    listed = _listed_to_students(script)
    if listed is not None:
        print(f"  --  {name}: the script is a file of the lab tree, and the students see it in the list of labs "
              f"as {listed!r}: a directory or a file name holding one of {', '.join(params.exam_only_affix)} "
              "keeps it out of that list")
    lab_name = _listed_name(lab_cli_arg)
    asked = [("the caller", {})] + [(f"the student {login!r}", {'user': login, 'privileged': False})
                                    for login in dict.fromkeys(for_users)]
    for who, told in asked:
        try:
            adjustment = ask_lab_script(loaded, module, lab_name, srelab_file, **told)
        except adjust_parameters.AdjustError as e:
            _fail(f"{name}, for {who}: {e}")
            error_quit("the script that adjusts the parameters of the lab failed: no project of it would start")
        _ok(f"{name}, for {who}: {_told_of(adjustment)}")


def hint_findings(questions, *, informations='', hints_text=None, default_language: str = 'en',
                  allow_save_restore: bool = False) -> tuple[list, list, tuple]:
    """What ``sre check`` says of the hints of a lab (``hint()`` texts): ``(failures, notes,
    (questions with hints, levels in all))``.  A failure: a question whose levels are not 1, 2,
    ... without a gap (a level nobody could take).  Notes: a hint outside the description of a
    question (shown to nobody), a description whose languages do not have the same levels, a
    text about the hints in a lab without hints, hints in a lab whose projects can be saved."""
    failures, notes = [], []
    with_hints = levels_in_all = 0

    def name(q):
        # by its text: a title that holds a hint() or an instructor text is named without it
        return repr(TranslatedText.from_value(strip_instructor(q.title), default_language)
                    .resolve(default_language))

    for q in questions:
        levels = hint_levels(q.description)
        if hint_levels(q.title):
            notes.append(f"question {name(q)}: a hint() in a title is shown to nobody (put it in the description)")
        if not levels:
            continue
        with_hints += 1
        levels_in_all += levels[-1]
        missing = [level for level in range(1, levels[-1] + 1) if level not in levels]
        if missing:
            failures.append(f"question {name(q)}: its hints have the level(s) {', '.join(map(str, levels))}; "
                            f"missing: {', '.join(map(str, missing))}")
        if isinstance(q.description, dict):
            per_language = {lang: hint_levels(text) for lang, text in q.description.items()}
            if len({tuple(found) for found in per_language.values()}) > 1:
                notes.append(f"question {name(q)}: its hints do not have the same levels in every language ("
                             + ', '.join(f"{lang}: {found or 'none'}" for lang, found in per_language.items()) + ")")
    if hint_levels(informations):
        notes.append("informations: a hint() outside the description of a question is shown to nobody")
    if hints_text is not None and not with_hints:
        notes.append("set_hints_text() in a lab without hint(): the text is shown nowhere")
    if with_hints and allow_save_restore:
        notes.append("hints with allow_save_restore = True: a project restored from an earlier save has only the "
                     "hints taken before that save")
    return failures, notes, (with_hints, levels_in_all)


def hint_transfer_findings(module, period: float, *, with_hints: int, no_hints: bool,
                           cost: bool = True) -> tuple[str | None, list]:
    """What ``sre check`` says of the hints a project of the lab takes from the other projects of
    the same lab of its student (``hint_transfer_period``, *period* in seconds as
    ``utils.lab_hint_transfer_period()`` gives it): ``(the line of the lab, notes)``.  The line
    is ``None`` for a lab nobody takes a hint in (without hints, or one that ignores them).
    *cost*: a hint costs something in a project of the lab (``Grade0._hints_have_a_cost()``);
    where the hints are free a project takes none, whatever the period."""
    name = params.hint_transfer_period_attribute
    set_by_the_lab = getattr(module, name, None) is not None
    if not with_hints or no_hints:
        if not set_by_the_lab:
            return None, []
        return None, [f"{name} in a lab without hint(): there is no hint to take from another project"
                      if not with_hints else
                      f"{name} in a lab that ignores its hints ({params.no_hints_attribute} = True): "
                      f"none is taken from another project"]
    whose = "set by the lab" if set_by_the_lab else f"the {params.default_hint_transfer_period!r} of the site"
    if not period > 0:
        return (f"{name}: a project of this lab takes no hint from another project of its student "
                f"({whose})"), []
    since = ("whenever they were taken" if period == float('inf')
             else f"since {periods.period_text(period)} before its own start")
    if not cost:
        return (f"{name}: the hints of this lab are free, so a project of it takes no hint from another project "
                f"of its student (where they cost points, it takes them, {since}; {whose})"), []
    return (f"{name}: a project of this lab takes the hints its student took in another project of the lab, "
            f"{since} ({whose})"), []


def questions_another_draw_loses(first, second, default_language: str = 'en') -> list:
    """The questions with hints of *first* (the questions of one build of the lab) whose hash no
    question of *second* (those of a build with other drawn data) has, by their title: their
    hints cannot be found again in another project of the lab, whose values differ."""
    known = {q.question_hash for q in second}
    return [repr(TranslatedText.from_value(strip_instructor(q.title), default_language).resolve(default_language))
            for q in first if hint_levels(q.description) and q.question_hash not in known]


def _cost_words(groups) -> str:
    """The cost of one level in one scope (groups ``[kind, value, number of elements]``)."""
    if not groups:
        return "free"
    return ", ".join(f"-{hint_penalties.fmt(value)}{'%' if kind == hint_penalties.PERCENT else ''} "
                     f"on {count} element(s)" for kind, value, count in groups)


def hint_penalty_findings(grade, *, declared=None, no_hints: bool = False,
                          default_language: str = 'en') -> tuple[list, list, list]:
    """What ``sre check`` says of the penalties of the hints (``hint_penalties``): ``(failures,
    notes, lines)``.  *grade*: the grading object after its ``grade()``; *declared*: the
    penalties of the lab attribute as ``hint_penalties.parse()`` gives them (``None``: the lab
    sets none); *no_hints*: the lab ignores its hints.

    A failure: a grade element whose ``hints=`` names no question of the lab, or a question
    without hints (a penalty nobody could get).  Notes: penalties that apply to nothing,
    questions whose hints stay free beside others that cost, a list shorter than the levels of
    a question, an element without points, the lab counting the hints itself as well
    (``hints_used()``), penalties in a lab that ignores its hints.  Lines: what each level of
    the hints of a question costs."""
    failures, notes, lines = [], [], []
    questions = grade._questions
    levels_of = {question_hash: max(hint_levels(q.description), default=0)
                 for question_hash, q in questions.items()}

    def text(value):
        return repr(TranslatedText.from_value(strip_instructor(value), default_language)
                    .resolve(default_language))

    links = grade.hint_penalty_links()
    some_penalties = not hint_penalties.is_free(declared) or any(
        not hint_penalties.is_free(link['own']) for link in links)
    rules = {}      # hash of a question -> [(scope of an element, its penalties)]
    short = {}      # hash of a question -> the elements whose list has fewer values than its levels
    for link in links:
        if link['named']:
            for question_hash in link['questions']:
                if question_hash not in questions:
                    failures.append(f"grade element {text(link['title'])}: hints= names {question_hash!r}, "
                                    f"which is the hash of no question")
                elif not levels_of[question_hash]:
                    failures.append(f"grade element {text(link['title'])}: hints= names the question "
                                    f"{text(questions[question_hash].title)}, which has no hint()")
        scales = link['own'] if link['own'] is not None else declared
        with_hints = [question_hash for question_hash in link['questions'] if levels_of.get(question_hash)]
        if hint_penalties.is_free(scales) or not with_hints:
            continue
        if not hint_penalties.gives_points(link['max_grade']):
            if link['named']:
                notes.append(f"grade element {text(link['title'])}: it gives no points (max_grade "
                             f"{link['max_grade']}), the hints cost nothing on it")
            continue
        for question_hash in with_hints:
            rules.setdefault(question_hash, []).append((link['scope'], scales))
            if any(scale is not None and len(scale[1]) < levels_of[question_hash] for scale in scales.values()):
                short.setdefault(question_hash, []).append(text(link['title']))

    if no_hints:
        if some_penalties:
            notes.append(f"{params.hint_penalties_attribute} in a lab that ignores its hints "
                         f"({params.no_hints_attribute} = True): they cost nothing")
        return failures, notes, lines
    if not rules:
        if not hint_penalties.is_free(declared):
            notes.append(f"{params.hint_penalties_attribute} is set and the hints of no question count on a "
                         f"grade element (add_grade_element(..., hints=), or "
                         f"{params.hint_penalties_by_order_attribute} = True): every hint is free")
        elif grade._hint_penalties_by_order and not some_penalties:
            notes.append(f"{params.hint_penalties_by_order_attribute} = True without "
                         f"{params.hint_penalties_attribute}: every hint is free")
        return failures, notes, lines
    for q in grade.get_questions_ordered():
        question_hash = q.question_hash
        if question_hash not in rules:
            continue
        costs = hint_penalties.costs(rules[question_hash], levels_of[question_hash]) or {}
        per_level = []
        for level in range(levels_of[question_hash]):
            of_self, of_exo = (_cost_words(costs[name][level]) if name in costs else "free"
                               for name in (hint_penalties.SELF, hint_penalties.EXO))
            per_level.append(f"level {level + 1}: " + (of_self if of_self == of_exo
                                                       else f"self {of_self}, exo {of_exo}"))
        lines.append(f"hints of {text(q.title)}: " + "; ".join(per_level))
        if question_hash in short:
            notes.append(f"question {text(q.title)}: {levels_of[question_hash]} levels of hints, and the penalties "
                         f"of {', '.join(short[question_hash])} have fewer values (the last one holds for the "
                         f"levels beyond)")
    free = [text(q.title) for q in grade.get_questions_ordered()
            if levels_of[q.question_hash] and q.question_hash not in rules]
    if free:
        notes.append(f"the hints of {len(free)} question(s) are free while others cost (no grade element with "
                     f"penalties takes them): {', '.join(free)}")
    if grade._hints_used_called:
        notes.append("the lab counts the hints taken itself (hints_used()) and declares penalties: check that a "
                     "hint does not cost twice")
    return failures, notes, lines


def _placeholder_names(names) -> str:
    return ', '.join('{%s}' % name for name in names)


def hint_message_findings(grade, *, declared=None, written=None, no_hints: bool = False,
                          default_language: str = 'en') -> tuple[list, list]:
    """What ``sre check`` says of the messages of the hints (``hint_messages``): ``(notes,
    lines)``; nothing for a lab that writes none.  *grade*: the grading object after its
    ``grade()``; *declared*: the messages of the lab attribute as ``hint_messages.parse()``
    gives them (``None``: the lab sets none) and *written*: that attribute as the lab wrote it;
    *no_hints*: the lab ignores its hints.

    Lines: the text a student reads beside the button before each level, for the questions the
    lab wrote one for, those that read the same on one line.  Notes: messages of the lab where
    no hint costs anything, messages of a question without hints, more messages than levels, a
    name between braces that is no placeholder, a ``{penalty}`` that one number does not tell,
    a fragment in a message, messages in a lab that ignores its hints."""
    notes, lines = [], []
    name = params.hint_messages_attribute
    own = grade._hint_messages_of
    of_lab = not hint_messages.is_empty(declared)
    if not of_lab and not own:
        return notes, lines
    if no_hints:
        notes.append(f"{name} in a lab that ignores its hints ({params.no_hints_attribute} = True): no message "
                     f"is shown")
        return notes, lines

    def text(value):
        return repr(TranslatedText.from_value(strip_instructor(value), default_language)
                    .resolve(default_language))

    def not_placeholders(messages) -> list:
        return list(dict.fromkeys(found for entry in messages if entry is not None
                                  for found in hint_messages.unknown_placeholders(entry)))

    shown_as_written = (f"it is shown as written (the placeholders: "
                        f"{_placeholder_names(hint_messages.PLACEHOLDERS)})")
    questions = grade.get_questions_ordered()
    levels_of = {q.question_hash: grade._hint_levels_of(q) for q in questions}
    costs = grade._hint_costs()
    if of_lab:
        most = max(levels_of.values(), default=0)
        if not costs:
            notes.append(f"{name} is set and no hint of the lab costs anything "
                         f"({params.hint_penalties_attribute}): a message of the lab is shown before a level "
                         f"that costs something, so none is shown")
        elif len(declared) > most:
            notes.append(f"{name}: {len(declared)} messages, and no question has more than {most} level(s) of "
                         f"hints: the messages beyond are shown nowhere")
        unknown = not_placeholders(declared)
        if unknown:
            notes.append(f"{name}: {_placeholder_names(unknown)} is no placeholder, {shown_as_written}")
        if written is not None and hint_messages.has_fragment(written):
            notes.append(f"{name}: a hint() or instructor() text in a message is taken out of it (a message is "
                         f"read by every student)")
    for q in questions:
        mine = own.get(q.question_hash)
        if mine is None:
            continue
        levels = levels_of[q.question_hash]
        if not levels:
            notes.append(f"question {text(q.title)}: {name} on a question without hint(): shown nowhere")
            continue
        if len(mine) > levels:
            notes.append(f"question {text(q.title)}: {len(mine)} messages for {levels} level(s) of hints: the "
                         f"messages beyond are shown nowhere")
        unknown = not_placeholders(mine)
        if unknown:
            notes.append(f"question {text(q.title)}: {_placeholder_names(unknown)} is no placeholder, "
                         f"{shown_as_written}")
        if q.question_hash in grade._hint_messages_with_fragment:
            notes.append(f"question {text(q.title)}: a hint() or instructor() text in a message is taken out of "
                         f"it (a message is read by every student)")

    # what a student reads before each level, the questions that read the same together
    read = {}       # the texts of the levels -> the titles of the questions
    for q in questions:
        levels = levels_of[q.question_hash]
        of_question = costs.get(q.question_hash)
        messages = grade._hint_messages_for(q, of_question)
        if messages is None:
            continue
        entry = {params.info_hint_costs_keyword: of_question, params.info_hint_messages_keyword: messages}
        texts = tuple(hint_messages.text(entry, levels, taken, lambda message: message.get(default_language)
                                         or next(iter(message.values())), lambda fixed: fixed)
                      for taken in range(levels))
        read.setdefault(texts, []).append(text(q.title))
        # an amount that is no single number is written as the words of {cost}
        in_words = {}       # the placeholder -> the levels it is written so before
        for taken, message in enumerate(messages):
            for found in hint_messages.placeholders(message or {}):
                if found in hint_messages.AMOUNTS and not hint_penalties.is_one_amount(
                        of_question, levels, taken + hint_messages.AMOUNTS[found]):
                    in_words.setdefault(found, []).append(str(taken + 1))
        for found, before in in_words.items():
            notes.append(f"question {text(q.title)}, before level {', '.join(before)}: no single number tells "
                         f"{{{found}}} there (free hints, another penalty in a self-evaluation than in the "
                         f"other evaluations, or several grade elements that lose points): it is written as "
                         f"the words of {{cost}}")
    for texts, titles in read.items():
        whose = titles[0] if len(titles) == 1 else f"{titles[0]} and {len(titles) - 1} other question(s)"
        lines.append(f"beside the hint button of {whose}: "
                     + "; ".join(f"before level {level}: {found!r}" if found else f"before level {level}: nothing"
                                 for level, found in enumerate(texts, start=1)))
    return notes, lines


def _run_state_method(net_scheme, state_name: str) -> dict:
    """Call net_scheme.<state_name>() directly, bypassing compute_state_ops()
    error suppression, so the full traceback is preserved on failure."""
    if not hasattr(net_scheme, state_name):
        error_quit(f"state method '{state_name}' does not exist in NetScheme")
    method = getattr(net_scheme, state_name)
    if not callable(method):
        error_quit(f"'{state_name}' is not callable in NetScheme")
    from ..lib_sre import _SwitchCmdOp
    from ..operations_log import OperationsLog
    net_scheme._ops = {}
    net_scheme._host_ops = {}
    method()
    # Flatten {step: {machine: [ops]}} → {machine: [ops]} in step order for _print_ops(); the
    # console commands of the managed switches are listed with them, under "switch <network>".
    ops: dict = {}
    for step in sorted(set(net_scheme._ops) | set(net_scheme._host_ops)):
        for host_op in net_scheme._host_ops.get(step, []):
            if isinstance(host_op, _SwitchCmdOp):
                ops.setdefault(OperationsLog.switch(host_op.network), []).append(host_op.command)
        for machine, op_list in net_scheme._ops.get(step, {}).items():
            ops.setdefault(machine, []).extend(op_list)
    return ops


def _short(command, limit: int = 70) -> str:
    text = ' '.join(str(command).split())
    return repr(text if len(text) <= limit else text[:limit - 1] + '…')


def _host_operations(net_scheme, state_name: str) -> list[str]:
    """What the state just run does **on the host** with what a project holds, one line per
    operation: the commands it runs there (`host_cmd()`), the Python it calls there
    (`host_callback()`), the files of the project's host directory it copies into a machine
    (`cp_from_host()` with a relative source).  Not the console commands of the switches (SRE's
    own), nor a file of a fixed place of the host."""
    from ..lib_sre import _CpFromHostOp, _HostCallbackOp, _HostCmdOp
    files_dir = Path(params.files_dir(net_scheme.running_lab_name))
    found = []
    for step in sorted(net_scheme._host_ops):
        for op in net_scheme._host_ops[step]:
            if isinstance(op, _HostCmdOp):
                found.append(f"host_cmd() in {state_name}(): {_short(op.command)}")
            elif isinstance(op, _HostCallbackOp):
                found.append(f"host_callback() in {state_name}(): {getattr(op.callback, '__name__', repr(op.callback))}")
    for step in sorted(net_scheme._ops):
        for machine, machine_ops in net_scheme._ops[step].items():
            for op in machine_ops:
                if isinstance(op, _CpFromHostOp) and Path(op.src_path).is_relative_to(files_dir):
                    found.append(f"cp_from_host() in {state_name}(): "
                                 f"{Path(op.src_path).relative_to(files_dir)} -> {machine}")
    return found


def _host_tests(grade) -> list[str]:
    """The commands the grade runs on the host (`test_host()`), one line each."""
    return [f"test_host() in grade(): {_short(command)}"
            for step in sorted(grade._host_tests) for command, _timeout in grade._host_tests[step]]


def _state_names(net_scheme) -> list[str]:
    scheme_class = type(net_scheme)
    return sorted(name for name in dir(scheme_class) if getattr(getattr(scheme_class, name), '_is_sre_state', False))


def _network_details(net) -> str:
    """Type of switch and declared VLANs of a network that is not a hub ('' for a hub)."""
    if net.mode == params.network_mode_hub:
        return ""
    details = f"  mode: {net.mode}"
    ports = []
    for machine, adapter in net.net_adapters.items():
        vlans = []
        if adapter.vlan is not None:
            vlans.append(f"vlan {adapter.vlan}")
        if adapter.tagged_vlans:
            vlans.append("trunk " + ",".join(map(str, adapter.tagged_vlans)))
        if vlans:
            ports.append(f"{machine.name}: {' '.join(vlans)}")
    if ports:
        details += "  ports: " + "; ".join(ports)
    if net.is_managed() and not net.allow_connection:
        details += "  (console closed to students)"
    return details


def _print_ops(ops: dict):
    from ..lib_sre import _FileOp, _AppendOp, _IdempotentAppendOp
    total_ops = sum(len(v) for v in ops.values())
    for machine_name, machine_ops in ops.items():
        for op in machine_ops:
            if isinstance(op, _FileOp):
                print(f"         {machine_name}: file {op.filename!r}")
            elif isinstance(op, _AppendOp):
                print(f"         {machine_name}: append {op.filename!r}")
            elif isinstance(op, _IdempotentAppendOp):
                print(f"         {machine_name}: idempotent_append {op.filename!r}")
            else:
                print(f"         {machine_name}: cmd {op!r}")
    return total_ops


def action_check():
    user_not_allowed()

    lab_cli_arg = SRE.args.path
    extra_state = SRE.args.state  # None or a state name string

    total_steps = 6 if extra_state else 5

    lab_name, srelab_file = _resolve_srelab_path(lab_cli_arg)
    print(f"Checking: {srelab_file}\n")

    # ── Step 1: import the module ─────────────────────────────────────
    print(f"[ 1/{total_steps} ] Importing module …")
    try:
        module = _load_module(srelab_file)
    except Exception:
        _fail("module import failed:")
        raise
    _ok("module imported")
    flavor = _settings_of_its_directory(module, lab_cli_arg)
    _sources_of_the_lab(module)
    for_users = getattr(SRE.args, 'for_user', None)
    _adjusted_by_its_script(module, lab_cli_arg, srelab_file,
                            for_users if isinstance(for_users, (list, tuple)) else ())
    try:
        engines = lab_engines(module)
    except ValueError as e:
        _fail(str(e))
        error_quit(f"the {params.lab_engines_attribute} attribute of the lab is not a list of container engines")
    if engines is not None:
        _ok(f"{params.lab_engines_attribute}: a project of this lab runs with {' or '.join(engines)} only")
    if hasattr(module, params.disable_local_run_attribute):
        # a value that is no bool is read as true or false by its truth: "False" would disable
        if not isinstance(getattr(module, params.disable_local_run_attribute), bool):
            _fail(f"{params.disable_local_run_attribute} = "
                  f"{getattr(module, params.disable_local_run_attribute)!r}: True or False is expected")
            error_quit(f"the {params.disable_local_run_attribute} attribute of the lab is not a boolean")
        if local_run_disabled(module):
            _ok(f"{params.disable_local_run_attribute}: students start this lab from the web site only "
                f"(instructors, privileged callers and exams are not concerned)")

    if hasattr(module, params.cables_required_attribute):
        if not isinstance(getattr(module, params.cables_required_attribute), bool):
            _fail(f"{params.cables_required_attribute} = "
                  f"{getattr(module, params.cables_required_attribute)!r}: True or False is expected")
            error_quit(f"the {params.cables_required_attribute} attribute of the lab is not a boolean")
        if cables_required(module):
            _ok(f"{params.cables_required_attribute}: not started on a host that makes no cable (its "
                f"'{params.network_mode_cable}' networks would be hubs there)")

    if hasattr(module, params.show_link_states_attribute):
        if not isinstance(getattr(module, params.show_link_states_attribute), bool):
            _fail(f"{params.show_link_states_attribute} = "
                  f"{getattr(module, params.show_link_states_attribute)!r}: True or False is expected")
            error_quit(f"the {params.show_link_states_attribute} attribute of the lab is not a boolean")
        if not link_states_shown(module):
            _ok(f"{params.show_link_states_attribute}: the students are not told the state of the links")

    if hasattr(module, params.no_hints_attribute):
        # read by its truth, like the attributes above: "False" would turn the hints off
        if not isinstance(getattr(module, params.no_hints_attribute), bool):
            _fail(f"{params.no_hints_attribute} = "
                  f"{getattr(module, params.no_hints_attribute)!r}: True or False is expected")
            error_quit(f"the {params.no_hints_attribute} attribute of the lab is not a boolean")

    # the highest level of the hints the lab offers and counts
    max_hint_level, fault = lab_max_hint_level(module)
    if fault is not None:
        _fail(fault)
        error_quit(f"the {params.max_hint_level_attribute} attribute of the lab is not a number of levels")

    # what the hints cost on the grade elements (SRE.hint_penalties)
    if hasattr(module, params.hint_penalties_by_order_attribute):
        if not isinstance(getattr(module, params.hint_penalties_by_order_attribute), bool):
            _fail(f"{params.hint_penalties_by_order_attribute} = "
                  f"{getattr(module, params.hint_penalties_by_order_attribute)!r}: True or False is expected")
            error_quit(f"the {params.hint_penalties_by_order_attribute} attribute of the lab is not a boolean")
    declared_penalties = None
    if getattr(module, params.hint_penalties_attribute, None) is not None:
        try:
            declared_penalties = hint_penalties.parse(getattr(module, params.hint_penalties_attribute))
        except hint_penalties.PenaltyError as e:
            _fail(f"{params.hint_penalties_attribute}: {e}")
            error_quit(f"the {params.hint_penalties_attribute} attribute of the lab does not give the "
                       f"penalties of its hints")
    # the words of the lab for the text beside the button of the hints (SRE.hint_messages)
    declared_messages = None
    if getattr(module, params.hint_messages_attribute, None) is not None:
        try:
            declared_messages = hint_messages.parse(getattr(module, params.hint_messages_attribute),
                                                    getattr(module, 'default_language', 'en'))
        except hint_messages.MessageError as e:
            _fail(f"{params.hint_messages_attribute}: {e}")
            error_quit(f"the {params.hint_messages_attribute} attribute of the lab does not give the messages "
                       f"of its hints")
    # how far back a project takes the hints of another project of the lab (`sre transfer-hints`)
    transfer_period, fault = lab_hint_transfer_period(module)
    if fault is not None:
        _fail(fault)
        error_quit("the period of the hints taken from another project of the lab cannot be read")

    if hasattr(module, params.max_self_grades_in_exam_attribute):
        value = getattr(module, params.max_self_grades_in_exam_attribute)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            _fail(f"{params.max_self_grades_in_exam_attribute} = {value!r}: a number (0: none) is expected")
            error_quit(f"the {params.max_self_grades_in_exam_attribute} attribute of the lab is not a number "
                       f"of self-evaluations")
        if value:
            _ok(f"{params.max_self_grades_in_exam_attribute}: {value} self-evaluation(s) during an exam")

    # ── Step 2: generate Data ─────────────────────────────────────────
    print(f"\n[ 2/{total_steps} ] Calling Data.generate() …")
    try:
        data = generate_default_data(module, flavor)
    except Exception:
        _fail("Data.generate() raised an exception:")
        raise
    _ok(f"Data.generate() returned {type(data).__name__}")
    # `sre start` writes data.json and every later command reloads it: a field that does not
    # serialise (a set, an unknown object) would only fail then.
    try:
        reloaded = module.Data.from_json(data.to_json())
        if reloaded.to_dict() != data.to_dict():
            raise ValueError("Data differs after a to_json()/from_json() round trip")
        module.Data.unpack(data.pack())
    except Exception:
        _fail("Data does not survive the data.json round trip (to_json/from_json):")
        raise
    _ok("Data survives the JSON/msgpack round trip (as at sre eval)")

    # ── Step 3: instantiate NetScheme ──────────────────────────────────
    print(f"\n[ 3/{total_steps} ] Instantiating NetScheme …")
    try:
        net_scheme = offline_net_scheme(module, data, lab_name)
    except Exception:
        _fail("NetScheme() raised an exception:")
        raise
    machines = list(net_scheme.get_machines())
    networks = list(net_scheme.get_networks())
    _ok(f"NetScheme instantiated — {len(machines)} machine(s), {len(networks)} network(s)")
    for m in machines:
        print(f"         machine: {m.name}  image: {m.image}  weight: {m.get_weight():g}")
    for n in networks:
        print(f"         network: {n.name}{_network_details(n)}")
    # the weight of the lab, as `sre make-titles` stores it for the web portal: what the module
    # declares, else the sum of its machines (for this Data: the flavor its directory gives the
    # lab, else the default one)
    summed = normalized_weight(net_scheme.get_weight())
    try:
        declared = declared_lab_weight(module)
    except ValueError as exc:
        _fail(f"weight: {exc}")
        raise
    if declared is None:
        _ok(f"weight: {summed:g} ({len(machines)} machine(s))")
    else:
        _ok(f"weight: {declared:g} (declared by the module with {params.lab_weight_attribute}; "
            f"its {len(machines)} machine(s) sum to {summed:g})")
    # the numbered sections / references / table of contents of the course (SRE.informations
    # markers), resolved as save_lab_info() does when it writes info.json
    default_language = getattr(module, 'default_language', 'en')
    try:
        _, numbering = resolve_informations(
            TranslatedText.from_value(net_scheme.informations, default_language))
    except ValueError as exc:
        _fail(f"informations: {exc}")
        raise
    for line in outline(numbering, default_language):
        print(f"         {line}")
    _ok(f"informations: {len(numbering.sections(default_language))} numbered section(s), "
        f"{len(numbering.targets(default_language))} tag(s)")

    # ── Step 4: run initial state ──────────────────────────────────────
    # Call initial() directly instead of via compute_state_ops() so that
    # the full traceback is preserved (compute_state_ops catches and flattens
    # all exceptions into a single error_quit string).
    print(f"\n[ 4/{total_steps} ] Running NetScheme.initial() …")
    try:
        ops = _run_state_method(net_scheme, params.initial_state_name)
    except Exception:
        _fail("NetScheme.initial() raised an exception:")
        raise
    total_ops = _print_ops(ops)
    _ok(f"initial() produced {total_ops} operation(s) across {len(ops)} machine(s)")
    # what the lab does on the host, state by state (see the last check)
    host_operations = _host_operations(net_scheme, params.initial_state_name)
    states_run = {params.initial_state_name}

    if getattr(module, 'allow_save_restore', False):
        for lifecycle_state in (params.save_state_name, params.restore_state_name):
            try:
                ops = _run_state_method(net_scheme, lifecycle_state)
            except Exception:
                _fail(f"NetScheme.{lifecycle_state}() raised an exception:")
                raise
            _ok(f"{lifecycle_state}() produced {_print_ops(ops)} operation(s) (allow_save_restore)")
            host_operations += _host_operations(net_scheme, lifecycle_state)
            states_run.add(lifecycle_state)

    # ── Step 5 (optional): run extra state ────────────────────────────
    if extra_state:
        print(f"\n[ 5/{total_steps} ] Running NetScheme.{extra_state}() …")
        try:
            ops = _run_state_method(net_scheme, extra_state)
        except Exception:
            _fail(f"NetScheme.{extra_state}() raised an exception:")
            raise
        total_ops = _print_ops(ops)
        _ok(f"{extra_state}() produced {total_ops} operation(s) across {len(ops)} machine(s)")
        host_operations += _host_operations(net_scheme, extra_state)
        states_run.add(extra_state)

    # ── Step 5 or 6: instantiate Grade and call grade() ────────────────
    grade_step = 6 if extra_state else 5
    print(f"\n[ {grade_step}/{total_steps} ] Instantiating Grade and calling grade() …")
    try:
        grade = module.Grade(net_scheme=net_scheme)
        grade._default_language = getattr(module, 'default_language', 'en')
        set_hint_settings(grade, module)
        grade.grade()
    except Exception:
        _fail("Grade() / grade() raised an exception:")
        raise
    _ok(f"grade() registered {len(grade.get_grade_list())} grade element(s)")
    for elem in grade.get_grade_list():
        print(f"         {elem.title!r}  max={elem.max_grade}{'  bonus' if elem.bonus else ''}")
    for q in grade.get_questions_ordered():
        for field in ('title', 'description'):
            try:
                resolve_text(TranslatedText.from_value(getattr(q, field), default_language), numbering)
            except ValueError as exc:
                _fail(f"question {TranslatedText.from_value(q.title, default_language).resolve(default_language)!r}, "
                      f"{field}: {exc}")
                raise
    _ok(f"{len(grade.get_questions_ordered())} question(s): references to the course resolved")
    # the hints of the questions (hint()): levels 1, 2, ... without a gap, in descriptions only
    no_hints = hints_ignored(module)
    failures, notes, (with_hints, levels_in_all) = hint_findings(
        grade.get_questions_ordered(), informations=net_scheme.informations, hints_text=grade._hints_text,
        default_language=default_language,
        # nobody takes the hints of a lab that ignores them: nothing to say of a restored project
        allow_save_restore=getattr(module, 'allow_save_restore', False) is True and not no_hints)
    if no_hints:
        # the lab ignores its hints: a level nobody could take is no failure, only a remark for
        # the day the attribute goes
        notes, failures = failures + notes, []
    for note in notes:
        print(f"  --  {note}")
    if no_hints:
        if with_hints:
            _ok(f"{params.no_hints_attribute}: the hints of this lab are ignored ({with_hints} question(s) with "
                f"hints, {levels_in_all} level(s) in all): none is offered to the students and none counts "
                f"in the grading")
        else:
            print(f"  --  {params.no_hints_attribute} = True in a lab without hint(): there is nothing to ignore")
    elif failures:
        for failure in failures:
            _fail(failure)
        error_quit("the hints of a question must have the levels 1, 2, ... without a gap")
    elif with_hints:
        _ok(f"hints: {with_hints} question(s) with hints, {levels_in_all} level(s) in all"
            + ("" if grade._hints_text is None else ", with the text of the lab (set_hints_text())"))
    if max_hint_level is not None and not no_hints:
        name = params.max_hint_level_attribute
        beyond = sum(1 for q in grade.get_questions_ordered()
                     if max(hint_levels(q.description), default=0) > max_hint_level)
        if not with_hints:
            print(f"  --  {name} = {max_hint_level} in a lab without hint(): there is nothing to cap")
        elif max_hint_level == 0:
            _ok(f"{name} = 0: no level of the hints is offered to the students and none counts in the grading")
        else:
            _ok(f"{name} = {max_hint_level}: the hints of a question are offered up to that level "
                f"({beyond} question(s) have more)")
    # what the hints cost (hint_penalties): the grade elements they count on
    failures, notes, lines = hint_penalty_findings(grade, declared=declared_penalties, no_hints=no_hints,
                                                   default_language=default_language)
    for line in lines:
        print(f"         {line}")
    for note in notes:
        print(f"  --  {note}")
    if failures:
        for failure in failures:
            _fail(failure)
        error_quit("a grade element names, for the penalties of the hints, a question that has none")
    if lines:
        _ok(f"hint penalties: the hints of {len(lines)} question(s) cost points"
            + (f" ({params.hint_penalties_by_order_attribute}: a grade element takes the questions "
               f"registered just before it)" if grade._hint_penalties_by_order else ""))
    # the text beside the button of the hints, where the lab wrote it (hint_messages)
    notes, lines = hint_message_findings(grade, declared=declared_messages,
                                         written=getattr(module, params.hint_messages_attribute, None),
                                         no_hints=no_hints, default_language=default_language)
    for line in lines:
        print(f"         {line}")
    for note in notes:
        print(f"  --  {note}")
    if lines:
        _ok(f"hint messages: the lab wrote the text shown beside the button of the hints "
            f"({len(lines)} wording(s))")
    # the hints a project takes from the other projects of the lab of its student
    line, notes = hint_transfer_findings(module, transfer_period, with_hints=with_hints, no_hints=no_hints,
                                         cost=grade._hints_have_a_cost())
    for note in notes:
        print(f"  --  {note}")
    if line is not None:
        _ok(line)
    # also for a lab whose hints are free here: the same file may be given penalties by the
    # titles.json of another directory, and its projects there take the hints of the others
    hints_taken_from_other_projects = line is not None and transfer_period > 0

    # ── Save files and the host ───────────────────────────────────────
    # Without save_key a save file is the student's to write: the Data and the host files
    # (.private/files) of a restored project are theirs.  A lab that uses them in what it does
    # on the host (a command, a callback, a file copied into a machine, a host test of the
    # grade) would do it with the student's content, as the sre account.
    if getattr(module, 'allow_save_restore', False):
        from .save import get_save_key
        if get_save_key(module) is not None:
            _ok("allow_save_restore with save_key: the save files are encrypted, only the lab writes them")
        elif not local_save_restore_allowed(module):
            # no file of the student: the saves stay in the saved projects of the web site, written
            # by sre alone, and a restore in user mode reads nothing else
            _ok(f"allow_save_restore with {params.allow_local_save_restore_attribute} = False: the saves stay "
                f"in the saved projects, which a student cannot write")
        else:
            host_operations += _host_tests(grade)
            for state_name in _state_names(net_scheme):
                if state_name in states_run:
                    continue
                try:
                    _run_state_method(net_scheme, state_name)
                except Exception as exc:
                    # not this check's matter (`sre check <lab> <state>` shows it): say what was not seen
                    print(f"  --  state {state_name}() could not be run here ({type(exc).__name__}: {exc}): "
                          f"what it does on the host was not looked at")
                    continue
                host_operations += _host_operations(net_scheme, state_name)
            host_operations = list(dict.fromkeys(host_operations))      # a file copied twice: one line
            if host_operations:
                _fail("allow_save_restore = True without save_key, in a lab that works on the host:")
                for line in host_operations[:10]:
                    print(f"         {line}")
                if len(host_operations) > 10:
                    print(f"         … and {len(host_operations) - 10} more")
                print("         A student may change the Data and the host files of a save file before restoring it:\n"
                      "         these operations would then run with that content.  Set save_key (the save files are\n"
                      "         then encrypted and only the lab writes them), or allow_local_save_restore = False\n"
                      "         (no save file of the student: only the saved projects of the web site), or do not\n"
                      "         allow saving.")
                error_quit("the lab allows saving without save_key and works on the host")
            _ok("allow_save_restore without save_key: nothing of the lab runs on the host")

    elif hasattr(module, params.allow_local_save_restore_attribute):
        print(f"  --  {params.allow_local_save_restore_attribute} is only read with allow_save_restore = True")

    if hints_taken_from_other_projects:
        # A hint taken in another project is found again by the hash of its question: one that
        # changes with the data drawn names another question there.  Seen on a second draw, the
        # last thing done here: nothing above is looked at with it.
        try:
            other = module.Grade(net_scheme=offline_net_scheme(module, generate_default_data(module, flavor),
                                                               lab_name))
            other._default_language = default_language        # the hashes are those of that language
            other.grade()
            lost = questions_another_draw_loses(grade.get_questions_ordered(), other.get_questions_ordered(),
                                                default_language)
        except Exception as exc:
            print(f"  --  the lab could not be built a second time ({type(exc).__name__}: {exc}): whether the "
                  f"hash of a question with hints changes with the data drawn was not looked at")
        else:
            for title in lost:
                print(f"  --  question {title}: its hash changes with the data drawn, so its hints are not "
                      f"taken from another project of the lab (give it a fixed hash: hash=)")

    print("\nAll checks passed.")
