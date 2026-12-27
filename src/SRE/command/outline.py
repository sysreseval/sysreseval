import gettext
import locale
import os
import pwd
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path

from fpdf.enums import XPos, YPos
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
from ..pdf import SrePDF
from ..utils import user_not_allowed, collect_archive_paths, parse_time_interval_args, format_instance_start

# i18n — same lookup as sre.py
def _setup_i18n(lang: str | None = None):
    for _d in params.locale_dirs:
        try:
            languages = [lang] if lang else None
            return gettext.translation('sre', localedir=str(_d), languages=languages).gettext
        except FileNotFoundError:
            pass
    return lambda s: s

_ = _setup_i18n()

# A4 effective width with default margins
_PAGE_W = 190

# In the table of the hints taken: the mark of a hint taken in another project of the lab and
# given to this one (`sre transfer-hints`), after its time; one line below the table says so.
OTHER_PROJECT_MARK = '*'

# The names of the long date of the report header, translated by the catalog of the report's
# language (``t``) rather than by the C library: the web agent runs ``sre report`` with
# LC_ALL=C.UTF-8, whose names are English whatever ``--lang``.  The order of the words is a msgid
# of its own: "{weekday}, {month} {day}, {year}" (fr "{weekday} {day} {month} {year}", de
# "{weekday}, {day}. {month} {year}").
_WEEKDAYS = ('Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday')
_MONTHS = ('January', 'February', 'March', 'April', 'May', 'June', 'July', 'August',
           'September', 'October', 'November', 'December')


def _long_date(iso_date: str, t) -> str:
    """*iso_date* (``YYYY-mm-dd``…) as the long date of the language of the catalog *t*; the
    string unchanged when it is not a date."""
    try:
        dt = datetime.fromisoformat(iso_date)
    except (TypeError, ValueError):
        return iso_date
    return t('{weekday}, {month} {day}, {year}').format(
        weekday=t(_WEEKDAYS[dt.weekday()]), month=t(_MONTHS[dt.month - 1]), day=dt.day, year=dt.year)


def _read_archive(path) -> dict:
    """The dict of the archive *path*: its file, or, once the archives of its project were
    packed, the member of the pack beside it (archive_pack.load, the one reader of archives:
    arrays as tuples, the keys of the tests being tuples)."""
    return archive_pack.load(path)


def _lab_name_from_running(running_lab_name: str) -> str:
    parts = running_lab_name.split('@@@')
    name = parts[1] if len(parts) == 3 else running_lab_name
    return name.removesuffix('.py').replace('@', '/')


def _format_remaining(seconds) -> str:
    if seconds is None:
        return ''
    try:
        s = int(seconds)
        h, rem = divmod(abs(s), 3600)
        m, sec = divmod(rem, 60)
        return f"{h:02d}:{m:02d}:{sec:02d}"
    except (TypeError, ValueError):
        return str(seconds)


def _format_dt(eval_date: str) -> str:
    try:
        dt = datetime.fromisoformat(eval_date)
        return dt.strftime('%Y-%m-%d %H:%M:%S')
    except Exception:
        return str(eval_date)


def _safe_filename(s: str) -> str:
    for ch in '/\\:*?"<>|@':
        s = s.replace(ch, '-')
    return s


def _record_of_raw(archive: dict) -> dict:
    """The record of one archive dict: what the reports read of it (the student metadata of the
    answers, the exo-eval totals, grade list and parts).  Also fed by ``sre report`` with the
    pseudo archives of ``archive_summary.raw_from_record``."""
    answers = archive.get('answers') or {}
    running_lab_name = archive.get(params.running_lab_name_keyword, '')
    return {
        'running_lab_name': running_lab_name,
        'instance_start': params.get_start_date_string_from_running_lab_name(running_lab_name),
        'lab_name': _lab_name_from_running(running_lab_name),
        'abbreviated_lab_name': params.get_abbreviated_lab_name_from_running_lab_name(running_lab_name),
        'login': answers.get(params.login_keyword, ''),
        'fullname': answers.get(params.fullname_keyword, ''),
        'email': answers.get(params.email_keyword, ''),
        'hostname': answers.get(params.hostname_keyword, ''),
        'eval_date': archive.get(params.eval_date_keyword, ''),
        'exam_time_remaining': answers.get(params.sysreseval_exam_time_remaining),
        'total_grade': archive.get('total_grade_exo_eval', archive.get('total_grade')) or 0,
        'total_max': archive.get('total_max_exo_eval', archive.get('total_max')) or 0,
        'mark': archive.get('mark_exo_eval', archive.get('mark')),
        'maximum_mark': archive.get('maximum_mark'),
        # what the evaluation would have given without any hint; None unless the archive tells it
        # (a lab whose hints cost points).  For the summary sheet alone: never in a PDF report,
        # which is given to the student
        'grade_without_hints': archive.get(params.archive_total_without_hints_exo_keyword),
        'mark_without_hints': archive.get(params.archive_mark_without_hints_exo_keyword),
        # what the script of the lab adjusted when the project started, on one line; None for a
        # project without it.  For the summary sheet alone, as the two above: never in a PDF report
        'adjusted_parameters': adjust_parameters.as_text(archive_summary.adjusted_parameters(archive)) or None,
        # the sources that gave the grade (the lab file and the files of lib/ it uses), as one
        # short text; None for an archive that records none.  For the summary sheet alone too
        'sources': archive_summary.sources_text(archive),
        'grade_list': [dict(e) for e in archive.get('grade_list', [])
                       if e.get('scope', params.BOTH_EVAL_SCOPE) & params.EXO_EVAL_SCOPE],
        'grade_parts': [dict(p) for p in archive.get('grade_parts', [])],
        'language': answers.get(params.language_keyword, 'en'),
        # the hints the student had taken (entries of SRE.hints); None for a lab without hints
        'hints': hints_log.of_archive(archive),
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


def _group_records(records: list, separate_instances: bool = False,
                   merge_hosts: bool = False) -> list[tuple[tuple, list]]:
    """Group archive records, one group per report: by (lab_name, login,
    hostname), plus the instance start timestamp when *separate_instances*
    (one report per running project instance instead of one per student,
    for a lab the student opened several times).  With *merge_hosts* the
    hostname is left out of the key, (lab_name, login): one group per
    student and lab whatever the hosts their instances ran on (the web
    front-end, whose portal places each instance on any host of the pool);
    it changes nothing with *separate_instances*, an instance being on one
    host.  Sorted by key."""
    groups: dict[tuple, list] = defaultdict(list)
    for rec in records:
        key = (rec['lab_name'], rec['login'])
        if separate_instances:
            key += (rec['hostname'], rec['instance_start'])
        elif not merge_hosts:
            key += (rec['hostname'],)
        groups[key].append(rec)
    return sorted(groups.items(), key=lambda kv: kv[0])


def _best_record(records: list) -> dict:
    """The best evaluation of a group of records: the highest total, then the
    earliest date (the first of the list among equals)."""
    return max(records, key=lambda r: (r['total_grade'],
                                       -(datetime.fromisoformat(r['eval_date']).timestamp() if r['eval_date'] else 0)))


def _group_email(records: list) -> str:
    """The e-mail of the student of a group of records: the one address its records tell
    (compared without case), ``''`` when none tells one **or when they tell several**: what
    reads it hands a report to the student of that address, and must not be given one of two."""
    emails = {}
    for rec in records:
        email = rec.get('email')
        if isinstance(email, str) and email.strip():
            emails.setdefault(email.strip().lower(), email.strip())
    return next(iter(emails.values())) if len(emails) == 1 else ''


def manifest_entry(pdf_path: Path, lab_name: str, login: str, records: list, best: dict,
                   separate_instances: bool = False) -> dict:
    """The entry of one PDF in the manifest of ``sre report outline --manifest``: the file, the
    student (login, the first full name told, the e-mail of ``_group_email``), the lab (its
    file name and its whole path), and of *best*, the best evaluation of the group: its host,
    totals, mark (``None`` unless a number or a letter) and date.  The start of the instance
    only with *separate_instances*, where a group is one instance."""
    mark = best.get('mark')
    return {
        params.report_manifest_file_keyword: pdf_path.name,
        params.login_keyword: login,
        params.fullname_keyword: next((r['fullname'] for r in records if r.get('fullname')), ''),
        params.email_keyword: _group_email(records),
        params.report_manifest_lab_keyword: best['abbreviated_lab_name'],
        params.report_manifest_lab_name_keyword: lab_name,
        params.hostname_keyword: best['hostname'],
        params.report_manifest_instance_start_keyword: (best['instance_start'] or None) if separate_instances else None,
        params.report_manifest_grade_keyword: best['total_grade'],
        params.report_manifest_max_grade_keyword: best['total_max'],
        params.report_manifest_mark_keyword: mark if isinstance(mark, (int, float, str)) and not isinstance(mark, bool) else None,
        params.report_manifest_maximum_mark_keyword: best.get('maximum_mark'),
        params.eval_date_keyword: best['eval_date'],
    }


def _tt_str(v, lang='en') -> str:
    """Resolve a possibly-multilingual title/description to a plain string: the language asked,
    else English (a German report of a French lab with English texts), else the first one."""
    if isinstance(v, dict):
        return (v.get(lang) or v.get('en') or next(iter(v.values()), '')) if v else ''
    return str(v) if v else ''


def _fmt_num(v) -> str:
    """Format a numeric grade value: drop the decimal point for whole numbers."""
    if v is None:
        return ''
    if isinstance(v, (int, float)) and v == int(v):
        return str(int(v))
    return str(v)


def _pdf_fit(pdf: SrePDF, text: str, width: float) -> str:
    """Shorten *text* with '...' so that it fits a cell of *width* in the current font."""
    available = width - 2 * pdf.c_margin
    if pdf.get_string_width(text) <= available:
        return text
    while text and pdf.get_string_width(text + '...') > available:
        text = text[:-1]
    return text + '...'


def _pdf_row(pdf: SrePDF, widths: list, values: list, aligns: list = None, h: float = 6):
    """Output a table row of border=1 cells then ln()."""
    if aligns is None:
        aligns = [''] * len(widths)
    for w, v, a in zip(widths, values, aligns):
        pdf.cell(w, h, str(v), border=1, align=a)
    pdf.ln()


def _read_aux_file(path: str) -> dict[str, dict]:
    """Parse a whitespace- or comma-separated user file (LOGIN NAME EMAIL ...).
    Returns {login: {'name': ..., 'email': ...}}."""
    import csv
    result = {}
    with open(path, newline='', encoding='utf-8') as f:
        sample = f.read(4096)
        f.seek(0)
        dialect = csv.Sniffer().sniff(sample, delimiters=',\t;:') if ',' in sample or '\t' in sample or ';' in sample or ':' in sample else None
        reader = csv.reader(f, dialect) if dialect else (line.split() for line in f if line.strip())
        for row in reader:
            row = list(row)
            if len(row) < 3 or row[0].startswith('#'):
                continue
            login, name, email = row[0].strip(), row[1].strip(), row[2].strip()
            if login:
                result[login] = {'name': name, 'email': email}
    return result


def _make_pdf(records: list, output_path: Path, forced_lang: str | None = None,
              no_timeline: bool = False, user_info: dict | None = None,
              show_remaining: bool = False, show_parts: bool = True,
              show_instance: bool = False, bonus_in_prefix: bool = False):
    """Write the PDF report of one group of records (see _group_records).
    The best archive is taken across every record; the evaluation history
    gets one table per running project instance when the records span
    several.  *show_instance* adds the instance start to the header (one
    report per instance).  A bonus element shows "Bonus" next to its maximum,
    or before its label with *bonus_in_prefix*.  The records of a group
    merged across hosts (``merge_hosts``) may name several: the header shows
    the host of the best evaluation, each history table its own.  When a
    record tells the hints taken (a lab with ``hint()`` texts), the report
    has a table of those of the best evaluation (question, level, time) and
    a column of their number in the history.  When an element of the best
    evaluation has a penalty rule for its hints (``SRE.hint_penalties``),
    the grade table has two more columns, Hints (``-20%`` or ``-0.5``) and
    Final (the score less that penalty), also in its subtotals and total."""
    if not records:
        return

    records = sorted(records, key=lambda r: r['eval_date'] or '')
    first = records[0]
    best = _best_record(records)
    login, hostname, lab_name = first['login'], best['hostname'], first['abbreviated_lab_name']
    several_hosts = len({r['hostname'] for r in records}) > 1
    best_index = next(i + 1 for i, r in enumerate(records) if r is best)
    has_remaining = show_remaining and any(r['exam_time_remaining'] is not None for r in records)
    has_hints = any(r.get('hints') is not None for r in records)

    def hint_count(record):
        return None if record.get('hints') is None else len(record['hints'])

    t = _setup_i18n(forced_lang)

    pdf = SrePDF()
    pdf.add_page()
    pdf.set_auto_page_break(auto=True, margin=15)

    # --- Header ---
    pdf.set_font(pdf.text_font, 'B', 14)
    pdf.cell(0, 9, t("Evaluation Report"), new_x=XPos.LMARGIN, new_y=YPos.NEXT, align='C')
    pdf.ln(2)

    pdf.set_font(pdf.text_font, '', 11)
    info = user_info.get(login) if user_info else None
    fullname = first.get('fullname', '')
    email    = first.get('email', '')
    name_str  = info['name']  if info else (fullname if fullname else '')
    email_str = info['email'] if info else email
    fields = [(t('Login:'), login), (t('Hostname:'), hostname), (t('Project:'), lab_name)]
    if show_instance:
        fields.append((t('Project started:'), format_instance_start(first.get('instance_start', '')) or '?'))
    if name_str:
        fields.append((t('Name:'), name_str))
    if email_str:
        fields.append((t('Email:'), email_str))
    for label, value in fields:
        pdf.cell(40, 7, label)
        pdf.set_font(pdf.text_font, 'B', 11)
        pdf.cell(0, 7, value, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.set_font(pdf.text_font, '', 11)

    lang = forced_lang or (locale.getlocale()[0] or '').split('_')[0].lower()

    dates = sorted({r['eval_date'][:10] for r in records if r['eval_date']})
    pdf.cell(40, 7, t('Date:'))
    pdf.set_font(pdf.text_font, 'B', 11)
    pdf.cell(0, 7, '   '.join(_long_date(d, t) for d in dates), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font(pdf.text_font, '', 11)

    pdf.cell(40, 7, t('Raw grade:'))
    pdf.set_font(pdf.text_font, 'B', 11)
    pdf.cell(0, 7, f"{best['total_grade']} / {best['total_max']}", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font(pdf.text_font, '', 11)

    if best.get('mark') is not None:
        max_mark = best.get('maximum_mark')
        mark_str = f"{best['mark']} / {max_mark}" if max_mark is not None else str(best['mark'])
        pdf.cell(40, 7, t('Mark:'))
        pdf.set_font(pdf.text_font, 'B', 11)
        pdf.cell(0, 7, mark_str, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.set_font(pdf.text_font, '', 11)
    pdf.ln(4)

    w_time = 55
    w_rem = 35
    w_grade = 25
    w_max = 20
    w_hints = 20
    if not has_remaining:
        # redistribute remaining width to time column
        w_time += w_rem
        w_rem = 0

    single_day = len({r['eval_date'][:10] for r in records if r['eval_date']}) == 1

    def _fmt_eval_dt(eval_date: str, time_alone: bool = single_day) -> str:
        try:
            dt = datetime.fromisoformat(eval_date)
            return dt.strftime('%H:%M:%S') if time_alone else dt.strftime('%Y-%m-%d %H:%M:%S')
        except Exception:
            return str(eval_date)

    # --- Best evaluation detail ---
    pdf.set_font(pdf.text_font, 'B', 12)
    best_title = t("Best evaluation  -  {date}  ({grade} / {max})").format(
        date=_fmt_eval_dt(best['eval_date']),
        grade=best_index,
        max=len(records)) if not no_timeline else t("Best evaluation  -  {date}").format(
        date=_fmt_eval_dt(best['eval_date']))
    pdf.cell(0, 7, best_title, new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.ln(1)

    grade_list = best['grade_list']
    if grade_list:
        w_g = 18
        # room for "2 (Bonus)" when a bonus element shows the word in the Max column
        w_m = 28 if any(e.get('bonus') for e in grade_list) and not bonus_in_prefix else 18
        # the penalties of the hints of this evaluation (the exo-eval ones, as its grades): two
        # more columns, of the width of the score, when an element has a rule
        with_hints = hint_penalties.has_rule(grade_list, params.EXO_EVAL_SCOPE)
        w_title = _PAGE_W - w_g - w_m - (2 * w_g if with_hints else 0)

        def removed_of(elem) -> float:
            return hint_penalties.points(elem, params.EXO_EVAL_SCOPE) if elem.get('grade') is not None else 0

        pdf.set_font(pdf.text_font, 'B', 9)
        pdf.set_fill_color(200, 200, 220)
        columns = [(t('Element'), w_title), (t('Score'), w_g)]
        if with_hints:
            columns += [(t('Hints'), w_g), (t('Final'), w_g)]
        for h_txt, w in columns + [(t('Max'), w_m)]:
            pdf.cell(w, 7, h_txt, border=1, fill=True)
        pdf.ln()

        def _emit_grade_row(elem):
            title = _tt_str(elem.get('title', ''), lang)
            grade = elem.get('grade')
            max_grade = elem.get('max_grade')
            desc = _tt_str(elem.get('description') or '', lang)

            grade_str = '' if grade is None else str(grade)
            max_str = '' if max_grade is None else str(max_grade)
            label = desc if desc else title
            label, max_str = bonus_texts(label, max_str, bool(elem.get('bonus')), bonus_in_prefix, t('Bonus'))
            pdf.cell(w_title, 6, _pdf_fit(pdf, label, w_title), border=1)
            pdf.cell(w_g, 6, grade_str, border=1, align='C')
            if with_hints:
                removed = removed_of(elem)
                final_str = _fmt_num(hint_penalties.after(grade, removed)) if removed else grade_str
                pdf.cell(w_g, 6, hint_penalties.cell_text(hint_penalties.of_element(elem, params.EXO_EVAL_SCOPE))
                         if grade is not None else '', border=1, align='C')
                pdf.cell(w_g, 6, final_str, border=1, align='C')
            pdf.cell(w_m, 6, max_str, border=1, align='C')
            pdf.ln()

        def _emit_subtotal_row(label_txt: str, grade_val: float, max_val: float, removed: float = 0):
            pdf.set_font(pdf.text_font, 'B', 9)
            pdf.set_fill_color(220, 230, 245)
            pdf.cell(w_title, 6, _pdf_fit(pdf, label_txt, w_title) if with_hints else label_txt, border=1, fill=True)
            pdf.cell(w_g, 6, _fmt_num(grade_val), border=1, align='C', fill=True)
            if with_hints:
                pdf.cell(w_g, 6, hint_penalties.removed_text(removed), border=1, align='C', fill=True)
                pdf.cell(w_g, 6, _fmt_num(hint_penalties.after(grade_val, round(removed, 6))),
                         border=1, align='C', fill=True)
            pdf.cell(w_m, 6, _fmt_num(max_val), border=1, align='C', fill=True)
            pdf.ln()
            pdf.set_font(pdf.text_font, '', 9)

        def _emit_part_header_row(part: dict):
            desc = _tt_str(part.get('description') or '', lang) or _tt_str(part.get('title', ''), lang)
            pdf.set_font(pdf.text_font, 'B', 9)
            pdf.set_fill_color(220, 230, 245)
            pdf.cell(_PAGE_W, 6, desc, border=1, align='C', fill=True)
            pdf.ln()
            pdf.set_font(pdf.text_font, '', 9)

        grade_parts = best.get('grade_parts') or []
        pdf.set_font(pdf.text_font, '', 9)
        if show_parts and grade_parts:
            ungrouped: list = []
            elements_by_part: dict[str, list] = {p.get('title', ''): [] for p in grade_parts}
            for elem in grade_list:
                gp = elem.get('grade_part')
                if gp in elements_by_part:
                    elements_by_part[gp].append(elem)
                else:
                    ungrouped.append(elem)

            for part in grade_parts:
                items = elements_by_part[part.get('title', '')]
                if not items:
                    continue
                _emit_part_header_row(part)
                for elem in items:
                    _emit_grade_row(elem)
                part_grade = sum(e.get('grade') or 0 for e in items if e.get('grade') is not None)
                part_max = sum(e.get('max_grade') or 0 for e in items
                               if e.get('max_grade') is not None and not e.get('bonus'))
                if any(e.get('grade') is not None for e in items):
                    part_label = (_tt_str(part.get('description') or '', lang)
                                  or _tt_str(part.get('title', ''), lang))
                    _emit_subtotal_row(t('Total for {part}').format(part=part_label),
                                       part_grade, part_max, sum(removed_of(e) for e in items))
            for elem in ungrouped:
                _emit_grade_row(elem)
        else:
            for elem in grade_list:
                _emit_grade_row(elem)

        # Grand total row
        pdf.set_font(pdf.text_font, 'B', 9)
        pdf.set_fill_color(220, 230, 245)
        pdf.cell(w_title, 6, t('Total'), border=1, fill=True)
        if with_hints:
            # the total of the evaluation counts the final grades: the scores are that total and
            # what the hints removed
            removed = round(sum(removed_of(e) for e in grade_list), 6)
            pdf.cell(w_g, 6, _fmt_num(round(best['total_grade'] + removed, 6)), border=1, align='C', fill=True)
            pdf.cell(w_g, 6, hint_penalties.removed_text(removed), border=1, align='C', fill=True)
        pdf.cell(w_g, 6, str(best['total_grade']), border=1, align='C', fill=True)
        pdf.cell(w_m, 6, str(best['total_max']), border=1, align='C', fill=True)
        pdf.ln()

        if best.get('mark') is not None:
            max_mark = best.get('maximum_mark')
            mark_str = f"{best['mark']} / {max_mark}" if max_mark is not None else str(best['mark'])
            pdf.cell(w_title, 6, t('Mark'), border=1)
            pdf.cell(_PAGE_W - w_title, 6, mark_str, border=1, align='C')
            pdf.ln()

        pdf.set_font(pdf.text_font, '', 9)
    else:
        pdf.set_font(pdf.text_font, 'I', 10)
        pdf.cell(0, 7, t('(no details available)'), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    pdf.ln(4)

    if best.get('hints') is not None:
        # --- The hints taken when the best evaluation ran ---
        pdf.set_font(pdf.text_font, 'B', 12)
        pdf.cell(0, 7, t("Hints taken"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.ln(1)
        if best['hints']:
            # the time alone when every hint was taken on the one day of the evaluations
            days = {r['eval_date'][:10] for r in records if r['eval_date']}
            same_day = single_day and all(taken.get(hints_log.AT, '')[:10] in days for taken in best['hints'])
            w_level, w_at = 18, 40
            w_question = _PAGE_W - w_level - w_at
            pdf.set_font(pdf.text_font, 'B', 9)
            pdf.set_fill_color(200, 200, 220)
            for h_txt, w in [(t('Question'), w_question), (t('Level'), w_level), (t('Time'), w_at)]:
                pdf.cell(w, 7, h_txt, border=1, fill=True)
            pdf.ln()
            pdf.set_font(pdf.text_font, '', 9)
            from_another_project = False
            for taken in best['hints']:
                question = _tt_str(taken.get(hints_log.TITLE) or '', lang) or taken[hints_log.QUESTION]
                level = str(taken[hints_log.LEVEL])
                if taken.get(hints_log.LEVELS):
                    level += f" / {taken[hints_log.LEVELS]}"
                at = _fmt_eval_dt(taken.get(hints_log.AT, ''), same_day)
                if taken.get(hints_log.FROM):
                    # taken in another project of the lab and given to this one (`sre transfer-hints`)
                    from_another_project = True
                    at += f" {OTHER_PROJECT_MARK}"
                pdf.cell(w_question, 6, _pdf_fit(pdf, question, w_question), border=1)
                pdf.cell(w_level, 6, level, border=1, align='C')
                pdf.cell(w_at, 6, at, border=1, align='C')
                pdf.ln()
            if from_another_project:
                pdf.set_font(pdf.text_font, 'I', 8)
                pdf.cell(0, 5, f"{OTHER_PROJECT_MARK} " + t("taken in another project of this lab"),
                         new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        else:
            pdf.set_font(pdf.text_font, 'I', 10)
            pdf.cell(0, 7, t('(no hint taken)'), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.ln(4)

    if not no_timeline:
        # --- Timetable ---
        pdf.set_font(pdf.text_font, 'B', 12)
        pdf.cell(0, 7, t("Evaluation History"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.ln(1)

        pdf.set_font(pdf.text_font, 'B', 9)
        pdf.set_fill_color(200, 200, 220)

        headers = [t("Evaluation Time")]
        widths = [w_time]
        aligns = ['']
        if has_remaining:
            headers.append(t('Time Remaining'))
            widths.append(w_rem)
            aligns.append('C')
        if has_hints:
            headers.append(t('Hints'))
            widths.append(w_hints)
            aligns.append('C')
        headers += [t('Score'), t('Max')]
        widths += [w_grade, w_max]
        aligns += ['C', 'C']

        # One table per running project instance (a student who opened the
        # lab several times), so the evaluations of two instances are never
        # interleaved.  A single instance gets no title: same output as before.
        # An instance is a start time on a host: the title names the host
        # when the records are of several (a group merged across hosts).
        instances: dict[tuple, list] = {}
        for rec in records:
            instances.setdefault((rec.get('instance_start', ''), rec.get('hostname', '')), []).append(rec)
        titled = len(instances) > 1

        for i_inst, ((instance_start, instance_host), inst_records) in enumerate(sorted(instances.items())):
            if titled:
                if i_inst:
                    pdf.ln(2)
                pdf.set_font(pdf.text_font, 'B', 9)
                title = f"{t('Project started:')} {format_instance_start(instance_start) or '?'}"
                if several_hosts:
                    title += f" ({instance_host or '?'})"
                pdf.cell(0, 6, title, new_x=XPos.LMARGIN, new_y=YPos.NEXT)

            pdf.set_font(pdf.text_font, 'B', 9)
            for h_txt, w in zip(headers, widths):
                pdf.cell(w, 7, h_txt, border=1, fill=True)
            pdf.ln()

            # Collapse consecutive rows with identical grade/max (and number of hints) into one
            groups = []
            for rec in inst_records:
                if (groups and groups[-1][0]['total_grade'] == rec['total_grade']
                        and groups[-1][0]['total_max'] == rec['total_max']
                        and hint_count(groups[-1][0]) == hint_count(rec)):
                    groups[-1].append(rec)
                else:
                    groups.append([rec])

            pdf.set_font(pdf.text_font, '', 9)
            for grp in groups:
                if len(grp) == 1:
                    time_str = _fmt_eval_dt(grp[0]['eval_date'])
                else:
                    time_str = (
                        f"{_fmt_eval_dt(grp[0]['eval_date'])} - {_fmt_eval_dt(grp[-1]['eval_date'])}"
                        f" ({len(grp)} {t('evaluations')})"
                    )
                values = [time_str]
                row_widths = [w_time]
                row_aligns = ['']
                if has_remaining:
                    r0 = _format_remaining(grp[0]['exam_time_remaining'])
                    r1 = _format_remaining(grp[-1]['exam_time_remaining'])
                    rem_str = r0 if r0 == r1 else f"{r0} - {r1}"
                    values.append(rem_str)
                    row_widths.append(w_rem)
                    row_aligns.append('C')
                if has_hints:
                    values.append('' if hint_count(grp[0]) is None else hint_count(grp[0]))
                    row_widths.append(w_hints)
                    row_aligns.append('C')
                values += [grp[0]['total_grade'], grp[0]['total_max']]
                row_widths += [w_grade, w_max]
                row_aligns += ['C', 'C']
                _pdf_row(pdf, row_widths, values, row_aligns)

    pdf.output(str(output_path))


# --- ODS helpers (same pattern as sheet.py) ---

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


def action_outline():
    user_not_allowed()
    args = SRE.args
    start, finish = parse_time_interval_args(args.start, args.finish)

    if not args.output_file and not args.pdf_directory:
        print(_("error: at least one of --output-file or --pdf-directory must be provided"), file=sys.stderr)
        sys.exit(1)

    output_dir = Path(args.pdf_directory) if args.pdf_directory else None
    if output_dir is not None:
        try:
            output_dir.mkdir(parents=True, exist_ok=True)
        except OSError as e:
            print(_("error: cannot create output directory {path}: {e}").format(path=output_dir, e=e), file=sys.stderr)
            sys.exit(1)
        if not os.access(output_dir, os.W_OK):
            euid = os.geteuid()
            try:
                ename = pwd.getpwuid(euid).pw_name
            except KeyError:
                ename = '?'
            print(_("error: output directory {path} is not writable by user {name} (uid {uid})").format(
                path=output_dir, name=ename, uid=euid), file=sys.stderr)
            sys.exit(1)

    user_info: dict | None = None
    if args.users_file:
        try:
            user_info = _read_aux_file(args.users_file)
        except Exception as e:
            print(_("warning: cannot read aux file {path}: {e}").format(path=args.users_file, e=e), file=sys.stderr)

    records = _collect_archives(args, start, finish)
    if not records:
        print(_("no archives to process"), file=sys.stderr)
        return

    try:
        build_outline(records, pdf_dir=output_dir, summary_path=args.output_file, lang=args.lang,
                      separate_instances=bool(args.separate_instances), bonus_in_prefix=bool(args.bonus_in_prefix),
                      no_timeline=bool(args.no_timeline), remaining_time=bool(args.remaining_time),
                      no_parts=bool(args.no_parts), user_info=user_info,
                      log=print, warn=lambda text: print(text, file=sys.stderr))
    except OSError as e:
        print(_("error: cannot write {path}: {e}").format(path=args.output_file, e=e), file=sys.stderr)
        sys.exit(1)
    if args.output_file:
        print(_("saved: {path}").format(path=args.output_file))


def build_outline(records: list, *, pdf_dir: Path | None, summary_path=None, lang: str | None = None,
                  separate_instances: bool = False, bonus_in_prefix: bool = False, no_timeline: bool = False,
                  remaining_time: bool = False, no_parts: bool = False, user_info: dict | None = None,
                  merge_hosts: bool = False, log=None, warn=None, manifest: list | None = None) -> list[Path]:
    """The reports of *records* (``_record_of_raw`` dicts): one PDF per group of
    ``_group_records`` (per student, lab and host; per running instance with
    *separate_instances*) named ``<login>__<lab>__<host>[__<start>].pdf`` in *pdf_dir* (``None``:
    no PDF), and the summary spreadsheet (one row per group: the best evaluation) saved to
    *summary_path* (a path or a file object; ``None``: none).  With *merge_hosts* (and without
    *separate_instances*) a group is a student and a lab whatever the hosts: the PDF is named
    ``<login>__<lab>.pdf`` and the hostname of the row is the host of the best evaluation.
    When a record tells the hints taken, the summary has a ``hints`` column after the maximum
    mark: the levels taken when the best evaluation ran; and, when an element of a record has a
    penalty rule for its hints, a ``hint_penalty`` column after it: the points the hints removed
    from the best grade (which counts them).
    ``<lab>`` is the file name of the lab, or its whole path (``sre-dns1``) for the second of
    two labs that would give the same PDF name.  *log* receives the ``written:`` line of each PDF, *warn* the warnings and the error of a PDF
    that could not be written (that group is skipped); both silent when ``None``.  The paths of
    the PDFs written are returned; an ``OSError`` of the summary save propagates.

    *manifest*, a list, receives one ``manifest_entry`` per PDF written, in the order of the
    groups: who the report is about and the result of the best evaluation, for a program that
    hands each PDF to its student (``sre report outline --manifest``).  ``None``: nothing."""
    log = log or (lambda text: None)
    warn = warn or (lambda text: None)
    if pdf_dir is not None:
        Path(pdf_dir).mkdir(parents=True, exist_ok=True)
    # One group per report: per student, or per running instance of a lab
    # with --separate-instances.
    sorted_groups = _group_records(records, separate_instances, merge_hosts)
    per_host = separate_instances or not merge_hosts

    has_any_name  = any(r['fullname'] for r in records) or user_info is not None
    has_any_email = any(r['email']    for r in records) or user_info is not None
    has_any_hints = any(r.get('hints') is not None for r in records)
    has_any_penalty = any(hint_penalties.has_rule(r['grade_list'], params.EXO_EVAL_SCOPE) for r in records)
    # the grade without hints of the best evaluation of a group: asked of the rows the sheet
    # shows, so the light records of a report of the web site (the best ones alone are whole)
    # give the same columns as every record
    has_any_without_hints = any(_best_record(recs).get('grade_without_hints') is not None
                                for _key, recs in sorted_groups)
    # the same for what the script of the lab adjusted for the project of the best evaluation
    has_any_adjusted = any(_best_record(recs).get('adjusted_parameters') is not None
                           for _key, recs in sorted_groups)
    # and for the sources that gave the best evaluation its grade
    has_any_sources = any(_best_record(recs).get('sources') is not None for _key, recs in sorted_groups)

    # ODS setup (only with a summary)
    doc = sheet = sname = None
    if summary_path is not None:
        doc = OpenDocumentSpreadsheet()
        header_style = _make_header_style(doc)
        sname = header_style.getAttribute("name")
        sheet = Table(name=_("outline"))
        doc.spreadsheet.addElement(sheet)

        hrow = TableRow()
        ods_cols = [_('login'), _('hostname'), _('project')]
        if separate_instances:
            ods_cols.append(_('project_start'))
        ods_cols += [_('best_grade'), _('best_grade_time'), _('max_points'), _('mark'), _('maximum_mark')]
        if has_any_hints:
            ods_cols.append(_('hints'))
        if has_any_penalty:
            ods_cols.append(_('hint_penalty'))
        if has_any_without_hints:
            ods_cols += [_('grade_without_hints'), _('mark_without_hints')]
        if has_any_adjusted:
            ods_cols.append(_('adjusted_parameters'))
        if has_any_sources:
            ods_cols.append(_('sources'))
        if has_any_name:
            ods_cols.append(_('name'))
        if has_any_email:
            ods_cols.append(_('email'))
        for col in ods_cols:
            hrow.addElement(_header_cell(col, sname))
        sheet.addElement(hrow)

    written = []
    used_names: set[str] = set()
    for key, recs in sorted_groups:
        lab_name, login = key[:2]
        abbreviated = recs[0]['abbreviated_lab_name']
        instance_start = recs[0]['instance_start']
        # The host of the group, or of its best evaluation when it spans several.
        best = _best_record(recs)
        hostname = best['hostname']

        if user_info is not None and login not in user_info:
            warn(_("warning: login '{login}' not found in aux file").format(login=login))

        if pdf_dir is not None:
            def pdf_name(lab: str) -> str:
                name = f"{_safe_filename(login)}__{_safe_filename(lab)}"
                if per_host:
                    name += f"__{_safe_filename(hostname)}"
                if separate_instances:
                    name += f"__{instance_start or 'unknown'}"
                return name

            safe = pdf_name(abbreviated)
            if safe in used_names:
                # Two labs of the same file name by one student (a course copy and the
                # shipped lab): the whole lab path, not a report written over the other.
                safe = pdf_name(lab_name)
            used_names.add(safe)
            pdf_path = Path(pdf_dir) / f"{safe}.pdf"
            try:
                _make_pdf(recs, pdf_path, forced_lang=lang, no_timeline=no_timeline,
                          user_info=user_info, show_remaining=remaining_time,
                          show_parts=not no_parts, show_instance=separate_instances,
                          bonus_in_prefix=bonus_in_prefix)
            except OSError as e:
                warn(_("error: cannot write {path}: {e}").format(path=pdf_path, e=e))
                continue
            written.append(pdf_path)
            log(_("written: {path}").format(path=pdf_path))
            if manifest is not None:
                manifest.append(manifest_entry(pdf_path, lab_name, login, recs, best, separate_instances))

        if sheet is not None:
            info = user_info.get(login) if user_info else None

            tr = TableRow()
            tr.addElement(_str_cell(login))
            tr.addElement(_str_cell(hostname))
            tr.addElement(_str_cell(abbreviated))
            if separate_instances:
                tr.addElement(_str_cell(format_instance_start(instance_start)))
            tr.addElement(_num_cell(best['total_grade']))
            tr.addElement(_str_cell(_format_dt(best['eval_date'])))
            tr.addElement(_num_cell(best['total_max']))
            best_mark = best.get('mark')
            tr.addElement(_num_cell(best_mark) if isinstance(best_mark, (int, float)) else _str_cell(str(best_mark) if best_mark is not None else ''))
            tr.addElement(_num_cell(best.get('maximum_mark')))
            if has_any_hints:
                tr.addElement(_num_cell(None if best.get('hints') is None else len(best['hints'])))
            if has_any_penalty:
                tr.addElement(_num_cell(hint_penalties.removed_in(best['grade_list'], params.EXO_EVAL_SCOPE)))
            if has_any_without_hints:
                tr.addElement(_num_cell(best.get('grade_without_hints')))
                mark = best.get('mark_without_hints')
                tr.addElement(_num_cell(mark) if isinstance(mark, (int, float))
                              else _str_cell(str(mark) if mark is not None else ''))
            if has_any_adjusted:
                tr.addElement(_str_cell(best.get('adjusted_parameters') or ''))
            if has_any_sources:
                tr.addElement(_str_cell(best.get('sources') or ''))
            if has_any_name:
                name_val = info['name'] if info else recs[0]['fullname']
                tr.addElement(_str_cell(name_val))
            if has_any_email:
                email_val = info['email'] if info else recs[0]['email']
                tr.addElement(_str_cell(email_val))
            sheet.addElement(tr)

    if doc is not None:
        doc.save(summary_path)
    return written
