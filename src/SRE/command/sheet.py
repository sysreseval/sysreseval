import gettext
import sys
from pathlib import Path

from odf.opendocument import OpenDocumentSpreadsheet
from odf.style import Style, TextProperties, TableCellProperties
from odf.table import Table, TableRow, TableCell
from odf.text import P

from .. import adjust_parameters
from .. import archive_pack
from .. import archive_summary
from .. import hint_penalties
from .. import hints as hints_log
from .. import params
from ..common import bonus_texts
from ..params import SRE
from ..utils import user_not_allowed, collect_archive_paths, parse_time_interval_args, format_instance_start


def _setup_i18n():
    for _d in params.locale_dirs:
        try:
            return gettext.translation('sre', localedir=str(_d)).gettext
        except FileNotFoundError:
            pass
    return lambda s: s

_ = _setup_i18n()


def _read_archive(path) -> dict:
    """The dict of the archive *path*: its file, or, once the archives of its project were
    packed, the member of the pack beside it (archive_pack.load, the one reader of archives:
    arrays as tuples, the keys of the tests being tuples)."""
    return archive_pack.load(path)


def _lab_name_from_running(running_lab_name: str) -> str:
    """Extract the lab name (middle part of {ts}@@@{lab}@@@{user})."""
    parts = running_lab_name.split('@@@')
    if len(parts) == 3:
        return parts[1]
    return running_lab_name


def _tt_str(v, lang='en') -> str:
    """Resolve a possibly-multilingual title/description to a plain string: the language asked,
    else English (a German report of a French lab with English texts), else the first one."""
    if isinstance(v, dict):
        return (v.get(lang) or v.get('en') or next(iter(v.values()), '')) if v else ''
    return str(v) if v else ''


def _safe_sheet_name(name: str) -> str:
    """Sanitize and truncate a sheet name for ODS."""
    invalid = r'\/*?:[]'
    for ch in invalid:
        name = name.replace(ch, '_')
    return name[:31]


def _str_cell(value) -> TableCell:
    tc = TableCell(valuetype="string")
    tc.addElement(P(text=str(value) if value is not None else ""))
    return tc


def _num_cell(value) -> TableCell:
    if value is None:
        return _str_cell("")
    tc = TableCell(valuetype="float", value=str(value))
    tc.addElement(P(text=str(value)))
    return tc


def _formula_cell(formula: str) -> TableCell:
    tc = TableCell(valuetype="float", formula=formula)
    tc.addElement(P(text=""))
    return tc


def _col_letter(idx: int) -> str:
    """Convert 0-based column index to spreadsheet column letter (A, B, ..., Z, AA, ...)."""
    result = ''
    n = idx + 1
    while n:
        n, r = divmod(n - 1, 26)
        result = chr(65 + r) + result
    return result


def _make_header_style(doc) -> Style:
    style = Style(name="HeaderCell", family="table-cell")
    style.addElement(TextProperties(fontweight="bold"))
    style.addElement(TableCellProperties(backgroundcolor="#CCCCFF"))
    doc.automaticstyles.addElement(style)
    return style


def _header_cell(value, style_name: str) -> TableCell:
    tc = TableCell(valuetype="string", stylename=style_name)
    tc.addElement(P(text=str(value)))
    return tc


def _grade_titles_for(rows: list) -> list[str]:
    """Return grade element titles in order of first appearance across all rows."""
    grade_titles: dict[str, None] = {}
    for row in rows:
        lang = row.get('language', 'en')
        for elem in row['grade_list']:
            title = _tt_str(elem.get('title', ''), lang)
            if title:
                grade_titles[title] = None
    return list(grade_titles)


def _bonus_titles_for(rows: list) -> set[str]:
    """The titles (as _grade_titles_for gives them) of the bonus grade elements."""
    bonus_titles: set[str] = set()
    for row in rows:
        lang = row.get('language', 'en')
        for elem in row['grade_list']:
            if elem.get('bonus'):
                title = _tt_str(elem.get('title', ''), lang)
                if title:
                    bonus_titles.add(title)
    return bonus_titles


def _title_header(title: str, bonus_titles: set, bonus_in_prefix: bool) -> str:
    """The header of a grade element column: ``Bonus: title`` for a bonus element with
    --bonus-in-prefix (those columns hold grades, not maxima: nothing to mark otherwise)."""
    if bonus_in_prefix and title in bonus_titles:
        return bonus_texts(title, '', True, True, _('Bonus'))[0]
    return title


def _add_questions_sheet(doc, sname: str, lab_name: str, rows: list, grade_titles_list: list,
                         bonus_in_prefix: bool = False):
    sheet = Table(name=_safe_sheet_name(f"Questions {lab_name}"))
    doc.spreadsheet.addElement(sheet)

    header_row = TableRow()
    for col in ['question', 'max_grade', 'maximum grade', 'average', 'number of projects', 'projects grade 0']:
        header_row.addElement(_header_cell(col, sname))
    sheet.addElement(header_row)

    for title in grade_titles_list:
        grades = []
        max_grade_val = None
        bonus = False
        for row in rows:
            lang = row.get('language', 'en')
            for elem in row['grade_list']:
                if _tt_str(elem.get('title', ''), lang) == title:
                    g = elem.get('grade')
                    if g is not None:
                        grades.append(g)
                    if max_grade_val is None:
                        max_grade_val = elem.get('max_grade')
                    bonus = bonus or bool(elem.get('bonus'))
                    break

        n = len(grades)
        maximum = max(grades) if grades else None
        average = round(sum(grades) / n, 2) if grades else None
        n_zero = sum(1 for g in grades if g == 0)

        tr = TableRow()
        if bonus and not bonus_in_prefix:
            # "2 (Bonus)" in the max_grade column (a text cell), the question untouched
            max_text = '' if max_grade_val is None else str(max_grade_val)
            tr.addElement(_str_cell(title))
            tr.addElement(_str_cell(bonus_texts(title, max_text, True, False, _('Bonus'))[1]))
        else:
            tr.addElement(_str_cell(bonus_texts(title, '', bonus, True, _('Bonus'))[0]))
            tr.addElement(_num_cell(max_grade_val))
        tr.addElement(_num_cell(maximum))
        tr.addElement(_num_cell(average))
        tr.addElement(_num_cell(n))
        tr.addElement(_num_cell(n_zero))
        sheet.addElement(tr)


def _add_sessions_sheet(doc, sname: str, lab_name: str, rows: list, grade_titles_list: list,
                        separate_instances: bool = False, bonus_in_prefix: bool = False,
                        merge_hosts: bool = False):
    """One row per session: per (login, hostname), i.e. the best of every
    archive of that student, or per running project instance of the lab
    (adding the instance start) with *separate_instances*.  With
    *merge_hosts* (and without *separate_instances*) a session is a login
    whatever the hosts (the web front-end: each instance of a student may
    run on another host of the pool); its hostname cell is the host of the
    evaluation with the best total (the earliest among equals)."""
    per_host = separate_instances or not merge_hosts
    bonus_titles = _bonus_titles_for(rows)
    sheet = Table(name=_safe_sheet_name(f"Sessions {lab_name}"))
    doc.spreadsheet.addElement(sheet)

    # Column layout: login(A=0), hostname(B=1), [project start], max score,
    # sum of maxima, then the questions
    n_fixed = 5 if separate_instances else 4
    q_start = _col_letter(n_fixed)
    q_end = _col_letter(n_fixed - 1 + len(grade_titles_list)) if grade_titles_list else q_start

    header_row = TableRow()
    cols = ['login', 'hostname'] + (['project start'] if separate_instances else []) + ['max score', 'sum of maxima']
    for col in cols + [_title_header(t, bonus_titles, bonus_in_prefix) for t in grade_titles_list]:
        header_row.addElement(_header_cell(col, sname))
    sheet.addElement(header_row)

    sessions: dict[tuple, list] = {}
    for row in rows:
        key = (row['login'], row['hostname'] if per_host else '')
        if separate_instances:
            key += (row['instance_start'],)
        sessions.setdefault(key, []).append(row)

    row_num = 2  # row 1 is the header
    for key, session_rows in sorted(sessions.items()):
        login, hostname = key[:2]
        max_score = max(r['total_grade'] for r in session_rows)
        if not per_host:
            hostname = min((r for r in session_rows if r['total_grade'] == max_score),
                           key=lambda r: r['eval_date'] or '')['hostname']

        question_maxima: dict[str, float | None] = {}
        for title in grade_titles_list:
            q_grades = []
            for row in session_rows:
                lang = row.get('language', 'en')
                for elem in row['grade_list']:
                    if _tt_str(elem.get('title', ''), lang) == title:
                        g = elem.get('grade')
                        if g is not None:
                            q_grades.append(g)
                        break
            question_maxima[title] = max(q_grades) if q_grades else None

        tr = TableRow()
        tr.addElement(_str_cell(login))
        tr.addElement(_str_cell(hostname))
        if separate_instances:
            tr.addElement(_str_cell(format_instance_start(key[2])))
        tr.addElement(_num_cell(max_score))
        if grade_titles_list:
            tr.addElement(_formula_cell(f"of:=SUM([.{q_start}{row_num}:.{q_end}{row_num}])"))
        else:
            tr.addElement(_num_cell(0))
        for title in grade_titles_list:
            tr.addElement(_num_cell(question_maxima.get(title)))
        sheet.addElement(tr)
        row_num += 1


def _record_of_raw(archive: dict) -> dict:
    """The record of one archive dict: what the sheets read of it (the student metadata of the
    answers, the exo-eval totals and grade list, the number of errors).  Also fed by
    ``sre report`` with the pseudo archives of ``archive_summary.raw_from_record``."""
    answers = archive.get('answers') or {}
    running_lab_name = archive.get(params.running_lab_name_keyword, '')
    grade_list = [dict(e) for e in archive.get('grade_list', [])
                  if e.get('scope', params.BOTH_EVAL_SCOPE) & params.EXO_EVAL_SCOPE]
    return {
        'running_lab_name': running_lab_name,
        'instance_start': params.get_start_date_string_from_running_lab_name(running_lab_name),
        'lab_name': _lab_name_from_running(running_lab_name),
        'login': answers.get(params.login_keyword, ''),
        'fullname': answers.get(params.fullname_keyword, ''),
        'email': answers.get(params.email_keyword, ''),
        'hostname': answers.get(params.hostname_keyword, ''),
        'eval_date': archive.get(params.eval_date_keyword, ''),
        'errors': len(list(archive.get('errors', []))),
        # the levels of hints the student had taken; None for the archive of a lab without hints
        'hints': None if hints_log.of_archive(archive) is None else len(hints_log.of_archive(archive)),
        # the points those hints removed from the grades; None when no element has a penalty rule
        'hint_penalty': hint_penalties.removed_in(grade_list, params.EXO_EVAL_SCOPE),
        'total_grade': archive.get('total_grade_exo_eval', archive.get('total_grade', 0)) or 0,
        'total_max': archive.get('total_max_exo_eval', archive.get('total_max', 0)) or 0,
        'mark': archive.get('mark_exo_eval', archive.get('mark')),
        'maximum_mark': archive.get('maximum_mark'),
        # what the evaluation would have given without any hint; None unless the archive tells it
        # (a lab whose hints cost points)
        'total_grade_without_hints': archive.get(params.archive_total_without_hints_exo_keyword),
        'mark_without_hints': archive.get(params.archive_mark_without_hints_exo_keyword),
        # what the script of the lab adjusted when the project started, on one line; None for a
        # project without it
        'adjusted_parameters': adjust_parameters.as_text(archive_summary.adjusted_parameters(archive)) or None,
        # the sources that gave the grade (the lab file and the files of lib/ it uses), as one
        # short text; None for an archive that records none
        'sources': archive_summary.sources_text(archive),
        'grade_list': grade_list,
        'language': answers.get(params.language_keyword, 'en'),
    }


def _collect_archives(args, start=None, finish=None) -> list:
    """One record dict per readable archive named by args.files; *start* /
    *finish* are the -S/--start and -F/--finish bounds (see
    utils.collect_archive_paths)."""
    records = []
    for path in collect_archive_paths(args.files, args.recursive, start, finish):
        try:
            archive = _read_archive(str(path))
        except Exception as e:
            print(_("warning: cannot read {path}: {e}").format(path=path, e=e), file=sys.stderr)
            continue
        records.append(_record_of_raw(archive))
    return records


def build_sheet(records: list, output, *, separate_instances: bool = False, bonus_in_prefix: bool = False,
                merge_hosts: bool = False):
    """The spreadsheet of *records* (``_record_of_raw`` dicts), saved to *output* (a path, or a
    file object odfpy accepts): per lab, the table of every evaluation (one row per archive, the
    grade of each element in its column), the ``Questions`` statistics and the ``Sessions`` best
    grades (one row per student and host, or per running instance with *separate_instances*;
    per student whatever the hosts with *merge_hosts*).  A lab one of whose archives tells the
    hints taken (a lab with ``hint()`` texts) has a ``hints`` column after ``errors``: the
    levels taken when the evaluation ran; and a lab one of whose archives has a penalty rule for
    its hints a ``hint_penalty`` column after it: the points the hints removed from the grades.
    A lab one of whose archives tells the parameters the script of the lab adjusted when its
    project started has an ``adjusted_parameters`` column before the elements.
    A lab one of whose archives records the sources that graded it has a ``sources`` column
    there too: the digest of the lab file and of the files of ``lib/`` it uses, after the
    version the lab says when it says one.
    The column of an element keeps the grade obtained, the totals and the mark count the
    penalties (so the ``sum of maxima`` of the Sessions sheet, which adds the element columns,
    may be above ``max score``)."""
    # Group by lab_name
    groups: dict[str, list] = {}
    for rec in records:
        groups.setdefault(rec['lab_name'], []).append(rec)

    doc = OpenDocumentSpreadsheet()
    header_style = _make_header_style(doc)
    sname = header_style.getAttribute("name")

    for lab_name, rows in groups.items():
        # Each running project instance's evaluations contiguous, in order
        rows = sorted(rows, key=lambda r: (r['login'], r['hostname'], r['instance_start'], r['eval_date'] or ''))
        grade_titles_list = _grade_titles_for(rows)
        bonus_titles = _bonus_titles_for(rows)
        with_hints = any(row.get('hints') is not None for row in rows)
        with_penalty = any(row.get('hint_penalty') is not None for row in rows)
        without_hints = any(row.get('total_grade_without_hints') is not None for row in rows)
        adjusted = any(row.get('adjusted_parameters') is not None for row in rows)
        with_sources = any(row.get('sources') is not None for row in rows)

        sheet = Table(name=_safe_sheet_name(lab_name))
        doc.spreadsheet.addElement(sheet)

        # Header row
        header_row = TableRow()
        for col in (['login', 'fullname', 'email', 'hostname', 'project_start', 'eval_date', 'errors']
                    + (['hints'] if with_hints else [])
                    + (['hint_penalty'] if with_penalty else [])
                    + ['total_grade', 'total_max', _('mark'), _('maximum_mark')]
                    + (['total_grade_without_hints', _('mark_without_hints')] if without_hints else [])
                    + ([params.archive_adjusted_parameters_keyword] if adjusted else [])
                    + ([params.archive_sources_keyword] if with_sources else [])
                    + [_title_header(t, bonus_titles, bonus_in_prefix) for t in grade_titles_list]):
            header_row.addElement(_header_cell(col, sname))
        sheet.addElement(header_row)

        # Data rows
        for row in rows:
            lang = row.get('language', 'en')
            grade_by_title = {_tt_str(e.get('title', ''), lang): e.get('grade') for e in row['grade_list']}
            tr = TableRow()
            tr.addElement(_str_cell(row['login']))
            tr.addElement(_str_cell(row['fullname']))
            tr.addElement(_str_cell(row['email']))
            tr.addElement(_str_cell(row['hostname']))
            tr.addElement(_str_cell(format_instance_start(row['instance_start'])))
            tr.addElement(_str_cell(row['eval_date']))
            tr.addElement(_num_cell(row['errors']))
            if with_hints:
                tr.addElement(_num_cell(row.get('hints')))
            if with_penalty:
                tr.addElement(_num_cell(row.get('hint_penalty')))
            tr.addElement(_num_cell(row['total_grade']))
            tr.addElement(_num_cell(row['total_max']))
            mark = row.get('mark')
            tr.addElement(_num_cell(mark) if isinstance(mark, (int, float)) else _str_cell(mark or ''))
            tr.addElement(_num_cell(row.get('maximum_mark')))
            if without_hints:
                tr.addElement(_num_cell(row.get('total_grade_without_hints')))
                mark = row.get('mark_without_hints')
                tr.addElement(_num_cell(mark) if isinstance(mark, (int, float)) else _str_cell(mark or ''))
            if adjusted:
                tr.addElement(_str_cell(row.get('adjusted_parameters') or ''))
            if with_sources:
                tr.addElement(_str_cell(row.get('sources') or ''))
            for title in grade_titles_list:
                tr.addElement(_num_cell(grade_by_title.get(title)))
            sheet.addElement(tr)

        _add_questions_sheet(doc, sname, lab_name, rows, grade_titles_list, bonus_in_prefix)
        _add_sessions_sheet(doc, sname, lab_name, rows, grade_titles_list, separate_instances, bonus_in_prefix,
                            merge_hosts)

    doc.save(output)


def action_sheet():
    user_not_allowed()
    args = SRE.args
    start, finish = parse_time_interval_args(args.start, args.finish)

    records = _collect_archives(args, start, finish)
    if not records:
        print(_("no archives to process"), file=sys.stderr)
        return

    build_sheet(records, args.output, separate_instances=bool(args.separate_instances),
                bonus_in_prefix=bool(args.bonus_in_prefix))
    print(f"saved: {args.output}")
