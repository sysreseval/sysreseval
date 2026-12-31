"""What a browser is told about a running project: the sanitised, resolved view of ``info.json``.

``info.json`` is readable by the students of a workstation, so it holds nothing secret; still,
the web view drops what a student has no use for or must not see: the hidden machines of a debug
project (and their networks), ``lab_hash``, the admin-only states, the scheduling fields of the
agent.  ``display`` says whether the project has a virtual X desktop (the Display tab: the host
runs one, *display_enabled*, and a visible machine is an ``x11_host``).  Texts are resolved to the user's language and rendered (markdown to HTML)
here, once, with the instructor fragments stripped unless the instructor view applies; the
question descriptions of the forms are split into chunks the browser renders as inputs.

The hints of a question (``hint()`` in its description): the text of a question is rendered with
the levels its student took and no other, whatever ``info.json`` holds (the one of a debug or
instructor-mode project holds every level); every level only where the instructor view applies.
A question that has hints tells how many (``hints``) and how many were taken (``hints_used``),
and how many of those were taken in another project of the lab of the student
(``hints_transferred``, when there is one: ``sre transfer-hints``);
``hints_text_html`` is what the lab says of its hints, ``''`` when it says nothing.  A question
also has ``hint_cost`` when there is a text to show beside its button, in the language of the
user: the message the lab wrote for the next level (``hint_messages`` in info.json,
``SRE.hint_messages``), its placeholders filled, else, where its hints cost points
(``hint_costs`` in info.json, ``SRE.hint_penalties``), what that level costs and what those
taken cost.  No such key for a question with nothing to tell (free hints and no message); the
costs and the messages themselves are not given.
"""
from SRE import common, hint_messages, hints as hints_log, params
from SRE.form_spec import parse_form_description, placeholder_label, chunks_to_json
from SRE.instructor_text import markdown_to_html
from SRE.schema_graph import render_schema_svg, render_schema_pdf, parse_order

from .agent.access import (visible_machines, visible_switches, hidden_networks, instructor_view_allowed,
                           full_schema_allowed, log_allowed, data_allowed, display_available, engine_of_info,
                           links_shown)
from .identity import Identity

SCHEMA_SEP_MAX = 9
SCHEMA_THEME_DARK = 'dark'      # ?theme= of schema.svg: the drawing of the dark theme (tabs/schema.js)


def lang_priority(identity: Identity, info: dict) -> list:
    """The user's language, then English, then the lab's default language: a user whose language
    the lab lacks (German on a French lab with English texts) reads English."""
    default_language = info.get('default_language', '') or 'en'
    return list(dict.fromkeys([identity.language, 'en', default_language]))


def sanitise(info: dict, identity: Identity, *, exam_mode: bool = False, display_enabled: bool = False,
             privileged: bool = False, exam: dict | None = None, exam_self_evals: dict | None = None,
             can_save: bool = False, translate=None) -> dict:
    """*privileged*: an instructor on somebody else's project (``access.is_privileged_caller``):
    every device opens, as in a debug project, and the Evaluation tab is shown whatever the lab
    says (the last archived evaluation).  The owner, instructor or not, gets the student's view.
    *exam_mode*: the host-wide ``exam.json``, or an exam project (``agent/exam.py``) seen by its
    owner: no Apply Config tab, as in the Qt GUI, and the Evaluation tab only with
    *exam_self_evals*, the ``{max, used, left}`` self-evaluations the lab allows the owner during
    that exam (given back under the same name, null otherwise: never on a host whose own exam.json
    refuses them); *exam* is the view of that exam (``exam.view``), given back as ``exam`` (null
    for a plain project).  *can_save*: the
    project may be saved now (the lab allows it, the host has the saved projects, no exam): the
    Save button of the page.  *translate*: the fixed texts of the interface in the language of
    the user (``i18n.translator``; English without it), for the cost of the hints."""
    translate = translate or (lambda text: text)
    priority = lang_priority(identity, info)
    show_instructor = instructor_view_allowed(info, identity)
    display = bool(display_enabled) and display_available(info, identity)
    open_all = bool(info.get('debug_project', False)) or bool(privileged)
    # an instructor gets the Evaluation tab of every project of somebody else (the last archived
    # evaluation); on their own project, allow_self_grade rules as for a student
    evaluation = True if privileged else False if exam_mode and exam_self_evals is None else None

    def text(value) -> str:
        return common.resolve_text(value, priority, show_instructor=show_instructor)

    def html(value, hints: int | None = 0) -> str:
        return markdown_to_html(common.TranslatedText.from_value(value).resolve_priority(priority),
                                show_instructor=show_instructor, hints=hints)

    machines = visible_machines(info, identity)
    visible_names = {m.get('name') for m in machines}
    # the networks only hidden machines use: not listed to who does not see the hidden machines,
    # and marked hidden like them for who does (an instructor on a debug project).  A cable is
    # listed to everybody (a cable-hub as a cable but to who sees the hidden machines)
    switches = visible_switches(info, identity)
    switch_names = {s.get('name') for s in switches}
    only_hidden = hidden_networks(info)
    devices = []
    for d in common.terminal_devices(info):
        is_machine = any(m.get('name') == d.get('name') for m in info.get('machines', []) or [])
        if d.get('name') not in (visible_names if is_machine else switch_names):
            continue
        devices.append({'name': d.get('name', ''), 'kind': 'machine' if is_machine else 'switch',
                        'allow_connection': bool(d.get('allow_connection', False)) or open_all,
                        'hidden': bool(d.get('hidden', False)) if is_machine else d.get('name') in only_hidden})
    # the Data tab: an instructor on a debug project (the tab alone: the route decides again
    # before it reads the file)
    tabs = common.visible_tabs(info, exam_mode=exam_mode, instructor_shown=show_instructor, display=display,
                               evaluation=evaluation, data=data_allowed(info, identity))
    if not log_allowed(info, identity):
        tabs = [t for t in tabs if t != common.TAB_LOG]
    if identity.spectator and info.get('debug_project'):
        # a student watching the presentation of a debug project: no drawing of its hidden machines
        tabs = [t for t in tabs if t != common.TAB_FULL_SCHEMA]
    questions = []
    for q in info.get('questions', []) or []:
        # the hints drawn in the text: the levels taken; every level with the instructor view
        # (which a student never has: `instructor_view_allowed`)
        levels, taken = hints_log.of_question(q)
        shown = None if show_instructor else taken
        entry = {
            'question_hash': q.get('question_hash', ''),
            'order': q.get('order', 0),
            'question_type': q.get('question_type', common.QuestionType.TEXT.value),
            'title': text(q.get('title', '')),
            'description_html': html(q.get('description', ''), shown),
        }
        if levels:
            entry[params.info_hints_keyword] = levels
            entry[params.info_hints_used_keyword] = taken
            # those of them the student took in another project of the lab
            transferred = hints_log.transferred_of(q)
            if transferred:
                entry[params.info_hints_transferred_keyword] = transferred
            cost = hint_messages.text(q, levels, taken, text, translate)
            if cost:
                entry['hint_cost'] = cost
        if entry['question_type'] == common.QuestionType.FORM.value:
            description = common.TranslatedText.from_value(q.get('description', '')).resolve_priority(priority)
            # every dropdown starts on a placeholder of value '': an untouched one is never saved on its first answer
            chunks = parse_form_description(description,
                                            placeholder=placeholder_label(q.get('description', ''), priority))
            entry['chunks'] = chunks_to_json(chunks, show_instructor=show_instructor, hints=shown)
        questions.append(entry)
    hints_text = info.get(params.info_hints_text_keyword)
    states = [{'name': name, 'label': label, 'admin_only': admin_only}
              for name, label, admin_only in common.state_rows(
                  info.get('user_allowed_states', {}), info.get('admin_only_states', []),
                  show_admin_only=bool(info.get('debug_project', False)) or show_instructor, lang_priority=priority)]
    return {
        'lab_name': info.get('lab_name', ''),
        'title': common.project_title(info, priority),
        'default_language': info.get('default_language', '') or 'en',
        'languages': sorted(common.info_languages(info)),
        'informations_html': html(info.get('informations', '')),
        'machines': [{
            'name': m.get('name', ''), 'status': m.get('status', ''),
            'allow_connection': bool(m.get('allow_connection', False)) or open_all,
            'interfaces': [{'network': i.get('network', ''), 'interface_name': i.get('interface_name', '')}
                           for i in m.get('interfaces', []) or []],
            'ports': list(m.get('ports', []) or []), 'ports_text': common.format_ports(m.get('ports', []) or []),
            'bridged': bool(m.get('bridged', False)), 'color': m.get('color', '') or '',
            'shape': m.get('shape', '') or '', 'hidden': bool(m.get('hidden', False)),
            'x11_host': bool(m.get('x11_host', False)),
        } for m in machines],
        'switches': [{'name': s.get('name', ''), 'mode': s.get('mode', ''),
                      'allow_connection': bool(s.get('allow_connection', False)),
                      'hidden': s.get('name') in only_hidden}
                     for s in switches],
        # the Networks tab has the column of the states of the links (`links` events, links.py)
        'link_states': links_shown(info, identity),
        'terminal_devices': devices,
        'questions': questions,
        # what the lab says of its hints (the Evaluation tab, the question asked before a hint)
        'hints_text_html': html(hints_text) if hints_text and hints_log.of_info(info)[0] else '',
        'states': states,
        'tabs': tabs,
        'display': {'available': display},
        'exam': exam,
        params.exam_self_evals_keyword: exam_self_evals,
        'allow_self_grade': bool(info.get('allow_self_grade', True)),
        'export_schema_pdf': bool(info.get('export_schema_pdf', True)),
        'can_save': bool(can_save),
        'delay_between_self_grade': info.get('delay_between_self_grade', 0) or 0,
        'debug_project': bool(info.get('debug_project', False)),
        'instructor_mode': bool(info.get('instructor_mode', False)),
        # the engine of a debug project is told to its instructor, never to a student watching
        # its presentation: a student is not told which engine runs a project
        'container_engine': '' if identity.spectator else engine_of_info(info),
        'has_instructor_texts': bool(info.get('instructor_mode', False) or info.get('debug_project', False)),
        'instructor_view': show_instructor,
    }


def _schema_options(query) -> dict:
    """The drawing options of the query string of ``schema.svg`` / ``schema.pdf`` (``curved``,
    ``sep``, ``order``, ``icons``, and ``theme``: ``dark`` asks for the drawing of the dark theme
    of the page, anything else is the light one); ValueError when malformed."""
    def flag(name, default):
        value = query.get(name)
        if value is None:
            return default
        return str(value).lower() in ('1', 'true', 'yes', 'on')
    try:
        sep_pos = int(query.get('sep', 3))
    except (TypeError, ValueError):
        raise ValueError("sep must be an integer")
    sep_pos = max(0, min(SCHEMA_SEP_MAX, sep_pos))
    order = str(query.get('order', 'forward'))
    parse_order(order)   # ValueError when malformed
    return {'curved': flag('curved', False), 'sep_pos': sep_pos, 'order': order, 'use_icons': flag('icons', True),
            'hidden': flag('hidden', False), 'dark': str(query.get('theme', '')) == SCHEMA_THEME_DARK}


def schema_svg(info: dict, identity: Identity, query) -> str:
    """The schema SVG of a project for the query string of ``schema.svg`` (``curved``, ``sep``,
    ``order``, ``icons``, ``hidden``, ``theme``): the hidden machines only for an instructor on a
    debug project (the Full Schema tab), with or without the instructor view, as in the Qt GUI;
    the drawing of the dark theme for a page that is drawn dark (``theme=dark``)."""
    options = _schema_options(query)
    include_hidden = options.pop('hidden') and full_schema_allowed(info, identity)
    view = dict(info)
    if not include_hidden:
        view['machines'] = visible_machines(info, identity)
    return render_schema_svg(view, include_hidden=include_hidden, **options)


def schema_pdf(info: dict, identity: Identity, query) -> bytes:
    """The schema PDF of a project for the same query string as ``schema.svg`` (the Export Schema
    to PDF button: the drawing of the Schema tab, never the hidden machines, like the GUI's
    File → Export Schema to PDF; ``hidden`` is ignored, and ``theme`` too: a PDF is a sheet of
    paper, the drawing of the light theme)."""
    options = _schema_options(query)
    options.pop('hidden')
    options.pop('dark')
    view = dict(info)
    view['machines'] = visible_machines(info, identity)
    return render_schema_pdf(view, **options)
