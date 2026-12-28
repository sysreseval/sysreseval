"""The hints of a lab: the `hint()` fragments of the question texts and their filter
(SRE/instructor_text.py), the log of the hints a student took (SRE/hints.py), what the grading
reads (`Grade0.hints_used()`), and what `sre check` says of them.

The commands on a running project are in tests/test_hint_command.py."""
import json
import os
import stat
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from SRE import hints as hints_log
from SRE import params
from SRE.command.check import action_check, hint_findings
from SRE.common import InfoLab, QuestionDummy, QuestionForm, QuestionText, TranslatedText
from SRE.form_spec import chunks_to_json, parse_form_description
from SRE.instructor_text import (HINT_CLASS, has_instructor, hint, hint_levels, instructor, keep_fragments,
                                 markdown_to_html, set_instructor_context, strip_instructor, unwrap_instructor)
from SRE.lib_sre import Grade0, make_tr
from SRE.utils import hints_ignored
from SRE import lib_sre

tr = make_tr('en')

BEGIN, ARGS_END, END = params.instructor_begin_mark, params.instructor_args_end_mark, params.instructor_end_mark
HINT_SPAN = (f'<span class="lab-hint" style="color:{params.hint_text_color};'
             f'background-color:{params.hint_background_color}">')
LAB = Path(__file__).parent / 'labs' / 'hints_test_lab.py'
FREE_LAB = Path(__file__).parent / 'labs' / 'free_hints_test_lab.py'


def fragment(text: str, level: int = 1, color: str = '', background: str = '') -> str:
    return f'{BEGIN}{color};{background};{level}{ARGS_END}{text}{END}'


# -- hint() --------------------------------------------------------------------------------------

class TestHint:
    def test_a_fragment_with_its_level(self):
        assert hint('look') == fragment('look')
        assert hint('look', level=3) == fragment('look', 3)
        assert hint('look', 2, color='#004488', background='#ddeeff') == fragment('look', 2, '#004488', '#ddeeff')

    def test_it_is_kept_whatever_the_mode_of_the_project(self):
        """Unlike instructor(): what is shown is decided when info.json is written."""
        for mode in (False, True):
            set_instructor_context(mode)
            assert hint('look') == fragment('look')

    def test_a_translated_text(self):
        text = tr("Statement.", fr="Énoncé.") + hint(tr(" Look.", fr=" Regarder."), level=2)
        assert isinstance(text, TranslatedText)
        assert text == {'en': 'Statement.' + fragment(' Look.', 2), 'fr': 'Énoncé.' + fragment(' Regarder.', 2)}
        assert hint(tr("a {x}", fr="b {x}").format(x=4)) == {'en': fragment('a 4'), 'fr': fragment('b 4')}

    @pytest.mark.parametrize('level', [0, -1, True, False, 1.0, '1', None, 100, 10 ** 9])
    def test_a_level_is_a_number_from_one(self, level):
        with pytest.raises(ValueError, match='level'):
            hint('look', level=level)

    def test_the_highest_level_is_read_back(self):
        assert hint_levels(hint('look', level=99)) == [99]

    @pytest.mark.parametrize('colours', [{'color': 'red; x'}, {'background': 'url(x)'}, {'color': '#12'}])
    def test_a_colour_is_checked(self, colours):
        with pytest.raises(ValueError, match='hint'):
            hint('look', **colours)

    def test_an_empty_text_gives_nothing(self):
        assert hint('') == '' and not has_instructor(hint(''))
        assert hint(tr('', fr='')) == {'en': '', 'fr': ''}

    def test_the_outer_call_decides(self):
        """A hint holds no instructor text (it is shown to students) and an instructor text holds
        no hint (it is the instructor's): the inner marks go, in every mode."""
        for mode in (False, True):
            set_instructor_context(mode)
            assert hint('a ' + instructor('SECRET') + ' c') == fragment('a  c')
            assert hint('a ' + hint('b', level=3) + ' c', level=2) == fragment('a b c', 2)
        set_instructor_context(True)
        inside = instructor('a ' + hint('b'))
        assert hint_levels(inside) == [] and unwrap_instructor(inside) == 'a b'
        assert strip_instructor(inside) == ''

    def test_labs_import_it_with_the_grading_classes(self):
        assert lib_sre.hint is hint


class TestLevels:
    def test_the_levels_of_a_text(self):
        text = 'S' + hint('a', 2) + hint('b') + instructor('x') + hint('c', 2) + hint('d', 5)
        assert hint_levels(text) == [1, 2, 5]
        assert hint_levels('no hint') == [] and hint_levels('') == [] and hint_levels(None) == []

    def test_an_instructor_fragment_is_no_hint(self):
        set_instructor_context(True)
        assert hint_levels(instructor('x') + 'y') == []

    def test_every_language(self):
        assert hint_levels({'en': 'a' + hint('x'), 'fr': 'b' + hint('y', 2)}) == [1, 2]

    def test_arguments_that_are_no_level(self):
        """A fragment whose third argument cannot be read is an instructor fragment: never shown
        to a student."""
        for args in (';;', ';;0', ';;-1', ';;x', ';;1;2', ';;1.5', ';;01', ';;1 ', ';1', '1', ';;١', ';;100'):
            text = f'{BEGIN}{args}{ARGS_END}SECRET{END}'
            assert hint_levels(text) == []
            assert keep_fragments(text, instructor=False, hints=None) == ''


class TestKeepFragments:
    @pytest.fixture
    def text(self):
        set_instructor_context(True)
        return 'S' + hint(' H1') + instructor(' I') + hint(' H2', 2) + hint(' H1b') + ' E' + hint(' H3', 3)

    @pytest.mark.parametrize('hints, shown', [(0, 'S E'), (1, 'S H1 H1b E'), (2, 'S H1 H2 H1b E'),
                                              (3, 'S H1 H2 H1b E H3'), (7, 'S H1 H2 H1b E H3'),
                                              (None, 'S H1 H2 H1b E H3')])
    def test_the_levels_up_to_the_one_taken(self, text, hints, shown):
        kept = keep_fragments(text, instructor=False, hints=hints)
        assert unwrap_instructor(kept) == shown
        assert hint_levels(kept) == [level for level in (1, 2, 3) if hints is None or level <= hints]
        assert ' I' not in kept

    def test_the_instructor_fragments_apart(self, text):
        assert unwrap_instructor(keep_fragments(text, instructor=True, hints=0)) == 'S I E'
        assert unwrap_instructor(keep_fragments(text, instructor=True, hints=1)) == 'S H1 I H1b E'
        assert keep_fragments(text, instructor=True, hints=None) == text

    def test_nothing_kept_is_strip_instructor(self, text):
        assert keep_fragments(text, instructor=False, hints=0) == strip_instructor(text) == 'S E'

    def test_a_dict_keeps_its_type_and_languages(self):
        text = tr("S", fr="E") + hint(tr(" a", fr=" b"))
        kept = keep_fragments(text, instructor=False, hints=0)
        assert isinstance(kept, TranslatedText) and kept == {'en': 'S', 'fr': 'E'}

    def test_stray_marks_go(self):
        assert keep_fragments(f'a{END}b{BEGIN}c', instructor=True, hints=None) == 'abc'
        assert keep_fragments(f'a{ARGS_END}b', instructor=False, hints=0) == 'ab'

    def test_a_fragment_that_is_not_closed_runs_to_the_end(self):
        """What follows an opening mark is never shown by mistake."""
        text = f'a{BEGIN};;2{ARGS_END}open'
        assert keep_fragments(text, instructor=False, hints=1) == 'a' == strip_instructor(text)
        assert keep_fragments(text, instructor=False, hints=2) == text and hint_levels(text) == [2]

    def test_other_values_pass(self):
        for value in (None, 4, '', 'plain'):
            assert keep_fragments(value, instructor=False, hints=0) == value


class TestMarkdown:
    TEXT = "Statement." + hint("\n\nFirst: look at `ip route`.") + hint("\n\nSecond: **default**.", level=2)

    def test_no_hint_by_default(self):
        """Every caller of before (the PDFs, the pickers, an export) shows none."""
        assert markdown_to_html(self.TEXT) == '<p>Statement.</p>'
        assert markdown_to_html(self.TEXT, show_instructor=True) == '<p>Statement.</p>'

    def test_the_levels_taken_in_green(self):
        html = markdown_to_html(self.TEXT, hints=1)
        assert html == f'<p>Statement.</p>\n<p>{HINT_SPAN}First: look at</span> <code>{HINT_SPAN}ip route</span></code>' \
                       f'{HINT_SPAN}.</span></p>'
        assert 'Second' not in html
        both = markdown_to_html(self.TEXT, hints=2)
        assert 'Second' in both and both.count(HINT_SPAN) == 6 and both == markdown_to_html(self.TEXT, hints=None)

    def test_the_colours_of_the_theme(self):
        html = markdown_to_html(self.TEXT, hints=1, hint_color='#a6e3b0', hint_background='#173d22')
        assert html.count('<span class="lab-hint" style="color:#a6e3b0;background-color:#173d22">') == 3
        assert params.hint_text_color not in html

    def test_a_hint_with_its_own_colours_has_no_class(self):
        html = markdown_to_html('S' + hint(' own', color='#004488', background='#ddeeff'), hints=1)
        assert html == '<p>S <span style="color:#004488;background-color:#ddeeff">own</span></p>'
        assert HINT_CLASS not in html

    def test_beside_an_instructor_fragment(self):
        set_instructor_context(True)
        text = "S" + hint("\n\nHINT") + instructor("\n\nSOLUTION")
        both = markdown_to_html(text, show_instructor=True, hints=None)
        assert f'{HINT_SPAN}HINT</span>' in both and 'class="instructor"' in both and 'SOLUTION' in both
        only_instructor = markdown_to_html(text, show_instructor=True)
        assert 'HINT' not in only_instructor and 'SOLUTION' in only_instructor
        only_hint = markdown_to_html(text, hints=1)
        assert 'HINT' in only_hint and 'SOLUTION' not in only_hint and 'instructor' not in only_hint

    def test_a_block_inside_a_hint(self):
        text = "S" + hint("""

            - one
            - two

            ```
            ip route
            ```
            """)
        html = markdown_to_html(text, hints=1)
        assert '<li>' in html and '<pre><code>' in html and html.count('<li>') == 2

    def test_the_form_of_a_question(self):
        description = "Mask: @@{mask:[0-9]+}@@" + hint("\n\nBetween 0 and 32.") + "\n\nNet: @@{net:.+}@@" \
                      + hint(" SECOND", level=2)
        chunks = parse_form_description(description)
        hidden = chunks_to_json(chunks, show_instructor=False)
        assert [item.get('name') for item in hidden if item['type'] != 'text'] == ['mask', 'net']
        assert 'Between' not in json.dumps(hidden) and 'SECOND' not in json.dumps(hidden)
        one = json.dumps(chunks_to_json(chunks, show_instructor=False, hints=1))
        assert 'Between 0 and 32.' in one and 'class=\\"lab-hint\\"' in one and 'SECOND' not in one
        assert 'SECOND' in json.dumps(chunks_to_json(chunks, show_instructor=False, hints=None))

    def test_a_text_of_a_form_that_is_a_hint_alone(self):
        """Between two fields, a text made of one hint is there once that level is taken and is
        no block at all before: an empty one would be a row of the form."""
        chunks = parse_form_description("First: @@{mask:[0-9]+}@@" + hint("\n\nBetween 0 and 32.\n\n", level=2)
                                        + "@@{net:.+}@@")

        def kinds(hints):
            return [item['type'] for item in chunks_to_json(chunks, show_instructor=False, hints=hints)]
        assert kinds(0) == kinds(1) == ['text', 'field', 'field']
        assert kinds(2) == kinds(None) == ['text', 'field', 'text', 'field']
        (alone,) = [chunk for chunk in chunks if 'Between' in getattr(chunk, 'text', '')]
        assert [alone.has_text(False, level) for level in (0, 1, 2, None)] == [False, False, True, True]


# -- the questions -------------------------------------------------------------------------------

def info_lab(questions) -> InfoLab:
    return InfoLab(lab_name='l', lab_hash='h', title='t', informations='', export_kathara_project=True,
                   allow_self_grade=False, machines=[], questions=questions, delay_between_self_grade=0,
                   eval_interval_without_exam_mode=0, eval_before_exit=False, user_allowed_states={})


class TestQuestions:
    def test_the_hash_ignores_the_hints(self):
        """A lab given hints later keeps the answers of its students."""
        plain, hinted = "Which gateway?", "Which gateway?" + hint(" Look.") + hint(" Again.", 2)
        for kind, extra in ((QuestionText, {}), (QuestionDummy, {})):
            assert kind('T', hinted, **extra).question_hash == kind('T', plain, **extra).question_hash
        fields = [{'name': 'a', 'regex': '.+'}]
        assert (QuestionForm('T', "A: @@{a:.+}@@" + hint(" x"), fields=fields).question_hash
                == QuestionForm('T', "A: @@{a:.+}@@", fields=fields).question_hash)

    def test_info_json_names_the_hints_of_the_questions_that_have_some(self):
        with_hints, without = QuestionText('A', 'a'), QuestionText('B', 'b')
        with_hints.hints, with_hints.hints_used = 3, 1
        info = info_lab([with_hints, without])
        written = json.loads(info.to_json())
        assert (written['questions'][0]['hints'], written['questions'][0]['hints_used']) == (3, 1)
        assert 'hints' not in written['questions'][1] and 'hints_used' not in written['questions'][1]
        assert 'hints_text' not in written
        info.hints_text = TranslatedText({'en': 'Each hint costs a point.'})
        written = json.loads(info.to_json())
        assert written['hints_text'] == {'en': 'Each hint costs a point.'}
        assert InfoLab.from_json(info.to_json()).hints_text == {'en': 'Each hint costs a point.'}

    @pytest.mark.parametrize('stored, read', [(1, 1), (2, 2), (5, 2), (0, 0), (-1, 0), (True, 0), ('1', 0), (None, 0)])
    def test_the_levels_taken_in_another_project_come_back_too(self, stored, read):
        """Never more of them than were taken, and written again only when there is one."""
        question = QuestionText('A', 'a')
        question.hints, question.hints_used = 3, 2
        values = json.loads(info_lab([question]).to_json())
        assert params.info_hints_transferred_keyword not in values['questions'][0]
        values['questions'][0][params.info_hints_transferred_keyword] = stored
        back = InfoLab.from_json(json.dumps(values))
        assert back.questions[0].hints_transferred == read
        assert json.loads(back.to_json())['questions'][0].get(params.info_hints_transferred_keyword) == (read or None)

    def test_the_counts_come_back_from_info_json(self):
        """Who reads the file and writes it again (`sre export` reads it) keeps the hints."""
        kinds = (QuestionText('A', 'a'), QuestionDummy('B', 'b'),
                 QuestionForm('C', "A: @@{a:.+}@@", fields=[{'name': 'a', 'regex': '.+'}]), QuestionText('D', 'd'))
        for number, question in enumerate(kinds[:3]):
            question.hints, question.hints_used = 3 + number, number
        written = info_lab(list(kinds)).to_json()
        back = InfoLab.from_json(written)
        assert [(q.hints, q.hints_used) for q in back.questions] == [(3, 0), (4, 1), (5, 2), (0, 0)]
        again = json.loads(back.to_json())
        assert [(q.get('hints'), q.get('hints_used')) for q in again['questions']] == [
            (3, 0), (4, 1), (5, 2), (None, None)]
        assert again['questions'] == json.loads(InfoLab.from_json(back.to_json()).to_json())['questions']

    @pytest.mark.parametrize('stored', [None, 'two', 2.5, -1, True, [2], {'n': 2}])
    def test_a_count_of_info_json_that_is_no_number(self, stored):
        values = json.loads(info_lab([QuestionText('A', 'a')]).to_json())
        values['questions'][0].update({params.info_hints_keyword: stored, params.info_hints_used_keyword: stored})
        (question,) = InfoLab.from_json(json.dumps(values)).questions
        assert (question.hints, question.hints_used) == (0, 0)

    def test_info_json_of_a_lab_without_hints_is_what_it_was(self):
        info = info_lab([QuestionText('A', 'a')])
        written = info.to_json()
        assert 'hints' not in written
        assert InfoLab.from_json(written).hints_text is None


# -- the log -------------------------------------------------------------------------------------

class TestLog:
    def test_an_entry(self):
        e = hints_log.entry('q1', 2, '2026-12-20T10:00:00')
        assert e == {'question': 'q1', 'level': 2, 'at': '2026-12-20T10:00:00'}
        now = hints_log.entry('q1', 1)['at']
        assert len(now) == 19 and now[10] == 'T'          # local time, to the second

    def test_the_names_are_those_of_the_parameters(self):
        assert (hints_log.QUESTION, hints_log.LEVEL, hints_log.AT, hints_log.TITLE, hints_log.LEVELS) == (
            params.hint_question_keyword, params.hint_level_keyword, params.hint_at_keyword,
            params.hint_title_keyword, params.hint_levels_keyword)
        assert params.hints_log_filename('P') == os.path.join(params.private_lab_dir('P'), 'hints.log')
        assert params.hints_lock_filename('P') == os.path.join(params.private_lab_dir('P'), 'hints.lock')

    @pytest.mark.parametrize('value', [None, 'x', 3, [], {}, {'question': 'q'}, {'level': 1},
                                       {'question': '', 'level': 1}, {'question': 3, 'level': 1},
                                       {'question': 'q', 'level': 0}, {'question': 'q', 'level': -2},
                                       {'question': 'q', 'level': True}, {'question': 'q', 'level': '1'},
                                       {'question': 'q', 'level': 1.0}])
    def test_what_is_no_entry(self, value):
        assert hints_log.clean_entry(value) is None

    def test_what_an_entry_keeps(self):
        assert hints_log.clean_entry({'question': 'q', 'level': 1}) == {'question': 'q', 'level': 1, 'at': ''}
        assert hints_log.clean_entry({'question': 'q', 'level': 1, 'at': 5, 'more': 'x'}) == {
            'question': 'q', 'level': 1, 'at': ''}
        kept = hints_log.clean_entry({'question': 'q', 'level': 2, 'at': 'T', 'title': {'en': 'A', 'fr': 'B'},
                                      'levels': 3})
        assert kept == {'question': 'q', 'level': 2, 'at': 'T', 'title': {'en': 'A', 'fr': 'B'}, 'levels': 3}
        assert hints_log.clean_entry({'question': 'q', 'level': 1, 'title': 'A', 'levels': True}) == {
            'question': 'q', 'level': 1, 'at': '', 'title': 'A'}
        assert 'title' not in hints_log.clean_entry({'question': 'q', 'level': 1, 'title': ['A']})

    def test_the_entries_of_an_archive(self):
        entries = ({'question': 'q', 'level': 1, 'at': 'T'}, 'junk', {'question': 'q', 'level': 0})
        assert hints_log.clean_entries(entries) == [{'question': 'q', 'level': 1, 'at': 'T'}]
        for value in (None, 'x', {'question': 'q', 'level': 1}, 4):
            assert hints_log.clean_entries(value) == []

    def test_append_and_read(self, tmp_path):
        log = tmp_path / 'hints.log'
        assert hints_log.read_log(log) == []
        first = hints_log.append(log, 'q1', 1, '2026-12-20T10:00:00')
        second = hints_log.append(log, 'q2', 1)
        assert hints_log.read_log(log) == [first, second]
        assert stat.S_IMODE(log.stat().st_mode) == 0o600
        assert log.read_text().count('\n') == 2 and log.read_text().endswith('\n')

    def test_a_text_that_is_not_ascii(self, tmp_path):
        log = tmp_path / 'hints.log'
        hints_log.append(log, 'é-q', 1, 'T')
        assert hints_log.read_log(log) == [{'question': 'é-q', 'level': 1, 'at': 'T'}]

    def test_lines_that_are_no_entry(self):
        content = ('\n{"question": "q", "level": 1, "at": "T"}\nnot json\n[1, 2]\n"x"\n'
                   '{"question": "q", "level": "2"}\n   {"question": "q", "level": 2}   \n{"question": "q"')
        assert [e['level'] for e in hints_log.parse_log(content)] == [1, 2]

    def test_a_link_is_never_followed(self, tmp_path):
        target = tmp_path / 'target'
        target.write_text('{"question": "q", "level": 1}\n')
        link = tmp_path / 'hints.log'
        link.symlink_to(target)
        assert hints_log.read_log(link) == []
        with pytest.raises(OSError):
            hints_log.append(link, 'q', 2)
        with pytest.raises(OSError):
            hints_log.write_log(link, [])
        assert target.read_text() == '{"question": "q", "level": 1}\n'

    def test_what_is_no_regular_file(self, tmp_path):
        directory = tmp_path / 'd'
        directory.mkdir()
        assert hints_log.read_log(directory) == []
        fifo = tmp_path / 'fifo'
        os.mkfifo(fifo)
        result = []
        reader = threading.Thread(target=lambda: result.append(hints_log.read_log(fifo)), daemon=True)
        reader.start()
        reader.join(5)
        assert not reader.is_alive() and result == [[]]           # opening it never waits for a writer

    def test_no_more_than_the_limit_is_read(self, tmp_path, monkeypatch):
        log = tmp_path / 'hints.log'
        line = '{"question": "q", "level": 1, "at": "T"}\n'
        log.write_text(line * 10)
        monkeypatch.setattr(params, 'hints_log_max_size', len(line) * 3 + 5)
        assert len(hints_log.read_log(log)) == 3

    def test_a_log_written_whole(self, tmp_path):
        log = tmp_path / 'hints.log'
        hints_log.write_log(log, [{'question': 'q', 'level': 1, 'at': 'T', 'title': 'x', 'levels': 9},
                                  {'question': 'q', 'level': 2}])
        assert [json.loads(line) for line in log.read_text().splitlines()] == [
            {'question': 'q', 'level': 1, 'at': 'T'}, {'question': 'q', 'level': 2, 'at': ''}]
        assert stat.S_IMODE(log.stat().st_mode) == 0o600
        with pytest.raises(FileExistsError):
            hints_log.write_log(log, [])

    def test_given_to_the_account_when_root_writes(self, tmp_path, monkeypatch):
        chowned = []
        monkeypatch.setattr(os, 'geteuid', lambda: 0)
        monkeypatch.setattr(os, 'fchown', lambda fd, uid, gid: chowned.append((uid, gid)))
        hints_log.append(tmp_path / 'hints.log', 'q', 1)
        hints_log.write_log(tmp_path / 'other.log', [])
        with hints_log.locked(tmp_path / 'hints.lock'):
            pass
        assert chowned == [(params.sre_uid, -1)] * 3

    def test_the_levels_used(self):
        entries = [hints_log.entry('a', 1, ''), hints_log.entry('b', 1, ''), hints_log.entry('a', 2, ''),
                   hints_log.entry('a', 1, '')]
        assert hints_log.used_levels(entries) == {'a': 2, 'b': 1}
        assert (hints_log.used(entries, 'a'), hints_log.used(entries, 'b'), hints_log.used(entries, 'c')) == (2, 1, 0)
        assert hints_log.used_levels([]) == {} and hints_log.used([], 'a') == 0


class TestCounts:
    """What info.json tells of the hints of a question, as the views read it (the Qt GUI, the web
    agent): the file is the account's, so its numbers are taken for what they are."""

    @pytest.mark.parametrize('question, counts', [
        ({params.info_hints_keyword: 2, params.info_hints_used_keyword: 1}, (2, 1)),
        ({params.info_hints_keyword: 2, params.info_hints_used_keyword: 0}, (2, 0)),
        ({params.info_hints_keyword: 2}, (2, 0)),
        ({params.info_hints_keyword: 2, params.info_hints_used_keyword: 2}, (2, 2)),
        ({params.info_hints_keyword: 2, params.info_hints_used_keyword: 9}, (2, 2)),      # never more than it has
        ({params.info_hints_keyword: 2, params.info_hints_used_keyword: -1}, (2, 0)),
        ({params.info_hints_keyword: 2, params.info_hints_used_keyword: '1'}, (2, 0)),
        ({params.info_hints_keyword: 2, params.info_hints_used_keyword: 1.0}, (2, 0)),
        ({params.info_hints_keyword: 2, params.info_hints_used_keyword: True}, (2, 0)),   # a bool is no count
        ({params.info_hints_keyword: 2, params.info_hints_used_keyword: None}, (2, 0)),
        ({params.info_hints_keyword: 0, params.info_hints_used_keyword: 1}, (0, 0)),
        ({params.info_hints_keyword: -2, params.info_hints_used_keyword: 1}, (0, 0)),
        ({params.info_hints_keyword: '2', params.info_hints_used_keyword: 1}, (0, 0)),
        ({params.info_hints_keyword: True, params.info_hints_used_keyword: True}, (0, 0)),
        ({params.info_hints_keyword: 2.0, params.info_hints_used_keyword: 1}, (0, 0)),
        ({params.info_hints_used_keyword: 1}, (0, 0)),
        ({}, (0, 0)), (None, (0, 0)), ('question', (0, 0)), ([2, 1], (0, 0)), (7, (0, 0)),
    ])
    def test_of_a_question(self, question, counts):
        assert hints_log.of_question(question) == counts

    def test_of_a_project(self):
        questions = [{params.info_hints_keyword: 2, params.info_hints_used_keyword: 1},
                     {'title': 'no hint'}, None, 'x',
                     {params.info_hints_keyword: 3, params.info_hints_used_keyword: 7},
                     {params.info_hints_keyword: 1}]
        assert hints_log.of_info({'questions': questions}) == (6, 4)

    @pytest.mark.parametrize('info', [{}, {'questions': []}, {'questions': None}, {'questions': 'x'},
                                      {'questions': {'a': 1}}, None, [], 'info'])
    def test_of_what_has_no_question(self, info):
        assert hints_log.of_info(info) == (0, 0)


class TestLock:
    def test_one_holder_at_a_time(self, tmp_path):
        lock = tmp_path / 'hints.lock'
        inside, order = threading.Event(), []

        def second():
            with hints_log.locked(lock):
                order.append('second')

        with hints_log.locked(lock):
            other = threading.Thread(target=second)
            other.start()
            time.sleep(0.2)
            order.append('first')
            inside.set()
        other.join(5)
        assert order == ['first', 'second'] and not other.is_alive()
        assert stat.S_IMODE(lock.stat().st_mode) == 0o600

    def test_without_the_directory_the_block_still_runs(self, tmp_path):
        ran = []
        with hints_log.locked(tmp_path / 'missing' / 'hints.lock'):
            ran.append(True)
        assert ran == [True] and not (tmp_path / 'missing').exists()

    def test_released_when_the_block_raises(self, tmp_path):
        lock = tmp_path / 'hints.lock'
        with pytest.raises(RuntimeError):
            with hints_log.locked(lock):
                raise RuntimeError('x')
        done = []
        thread = threading.Thread(target=lambda: [hints_log.locked(lock).__enter__(), done.append(True)])
        thread.start()
        thread.join(5)
        assert done == [True]


# -- the grading ---------------------------------------------------------------------------------

class Lab(Grade0):
    """A grade whose questions are registered as a lab does."""

    def grade(self):
        super().grade()
        self.question_text(title="Gateway", description="Which?" + hint(" a") + hint(" b", 2) + hint(" c", 3),
                           hash="gateway")
        self.seen_gateway = self.hints_used("gateway")
        self.question_text(title="Free", description="No hash." + hint(" one"))
        self.seen_last = self.hints_used(self.last_question_hash)
        self.last = self.last_question_hash
        self.question_dummy(title="Plain", description="No hint.", hash="plain")
        self.seen_plain = self.hints_used("plain")
        self.seen_all = self.hints_used()
        self.set_hints_text("Hints taken: {n}".format(n=self.hints_used()))


@pytest.fixture
def graded(tmp_pub_dir):
    """`graded(entries)`: the grade of a project whose log holds *entries*, after one grade();
    *no_hints*: of a lab that ignores its hints, *max_hint_level*: of a lab that offers the first
    levels only, as the command that grades tells the grade."""
    def make(entries=(), load=True, no_hints=False, max_hint_level=None):
        rln = '20261220100000@@@lab@@@alice'
        os.makedirs(params.private_lab_dir(rln), exist_ok=True)
        log = Path(params.hints_log_filename(rln))
        log.write_text(''.join(json.dumps(e) + '\n' for e in entries))
        grade = Lab(net_scheme=SimpleNamespace(running_lab_name=rln, instructor_texts=False))
        grade._no_hints = no_hints
        grade._max_hint_level = max_hint_level
        if load:
            grade.load_hints()
        grade.reset_before_grade()
        grade.grade()
        return grade
    return make


class TestGrade:
    def test_nothing_taken(self, graded):
        grade = graded()
        assert (grade.seen_gateway, grade.seen_last, grade.seen_plain, grade.seen_all) == (0, 0, 0, 0)
        assert grade.hints == [] and grade._hints_text == 'Hints taken: 0'

    def test_per_question_and_in_all(self, graded):
        free = Lab(net_scheme=SimpleNamespace(running_lab_name='x', instructor_texts=False))
        free.reset_before_grade()
        free.grade()
        grade = graded([hints_log.entry('gateway', 1, 'T1'), hints_log.entry(free.last, 1, 'T2'),
                        hints_log.entry('gateway', 2, 'T3')])
        assert (grade.seen_gateway, grade.seen_last, grade.seen_plain, grade.seen_all) == (2, 1, 0, 3)
        assert grade.last == free.last and grade.last not in ('gateway', 'plain')
        assert [e['at'] for e in grade.hints] == ['T1', 'T2', 'T3']
        assert grade._hints_text == 'Hints taken: 3'

    def test_never_more_than_the_levels_of_the_question(self, graded):
        grade = graded([hints_log.entry('gateway', 9, ''), hints_log.entry('plain', 2, '')])
        assert (grade.seen_gateway, grade.seen_plain) == (3, 0)

    def test_a_hash_that_is_no_question_of_the_lab(self, graded):
        grade = graded([hints_log.entry('gone', 2, '')])
        assert grade.hints_used('gone') == 2 and grade.hints_used('never') == 0 and grade.hints_used() == 2

    def test_the_log_is_read_when_asked(self, graded):
        """An evaluation loads it once (run_tests): grade() itself never reads the file."""
        assert graded([hints_log.entry('gateway', 1, '')], load=False).seen_gateway == 0

    def test_the_entries_are_copies(self, graded):
        grade = graded([hints_log.entry('gateway', 1, 'T')])
        grade.hints[0]['level'] = 7
        grade.hints.append('x')
        assert grade.hints == [{'question': 'gateway', 'level': 1, 'at': 'T'}]

    def test_last_question_hash_before_any_question(self):
        grade = Grade0(net_scheme=SimpleNamespace(running_lab_name='x', instructor_texts=False))
        assert grade.last_question_hash is None

    def test_the_list_of_the_archive(self, graded):
        grade = graded([hints_log.entry('gateway', 1, 'T1'), hints_log.entry('gone', 1, 'T2')])
        assert grade._hints_for_archive() == [
            {'question': 'gateway', 'level': 1, 'at': 'T1', 'title': {'en': 'Gateway'}, 'levels': 3},
            {'question': 'gone', 'level': 1, 'at': 'T2'}]
        assert graded()._hints_for_archive() == []

    def test_no_list_for_a_lab_without_hints(self, tmp_pub_dir):
        grade = Grade0(net_scheme=SimpleNamespace(running_lab_name='x', instructor_texts=False))
        grade.question_text(title="A", description="a")
        assert grade._hints_for_archive() is None
        grade._hints = [hints_log.entry('old', 1, 'T')]          # taken before the lab lost its hints
        assert grade._hints_for_archive() == [{'question': 'old', 'level': 1, 'at': 'T'}]

    def test_graded_again_the_list_of_the_archive_is_written_back(self, graded):
        grade = graded()
        grade._archive_hints = [{'question': 'gateway', 'level': 1, 'at': 'T', 'title': 'Old title', 'levels': 2}]
        assert grade._hints_for_archive() == grade._archive_hints
        assert grade._hints_for_archive() is not grade._archive_hints


class TestALabThatIgnoresItsHints:
    """`no_hints = True` in a lab file: no question has a level to take, no level taken counts.
    The grade is told by the command that grades (`Grade0._no_hints`), like its language."""

    TAKEN = [hints_log.entry('gateway', 1, 'T1'), hints_log.entry('gone', 1, 'T2'), hints_log.entry('gateway', 2, 'T3')]

    def test_the_attribute(self):
        assert params.no_hints_attribute == 'no_hints'
        assert hints_ignored(SimpleNamespace(no_hints=True)) is True
        assert hints_ignored(SimpleNamespace(no_hints=False)) is False
        assert hints_ignored(SimpleNamespace()) is False        # a lab that does not say
        assert hints_ignored(None) is False                     # no lab loaded

    def test_a_grade_ignores_nothing_by_itself(self):
        assert Grade0(net_scheme=SimpleNamespace(running_lab_name='x', instructor_texts=False))._no_hints is False

    def test_nothing_counts(self, graded):
        grade = graded(self.TAKEN, no_hints=True)
        assert (grade.seen_gateway, grade.seen_last, grade.seen_plain, grade.seen_all) == (0, 0, 0, 0)
        assert (grade.hints_used('gateway'), grade.hints_used('gone'), grade.hints_used()) == (0, 0, 0)
        assert grade.hints == [] and grade._hints_text == 'Hints taken: 0'
        # the same log in the lab that does not ignore them: the zeros above are the attribute's
        grade = graded(self.TAKEN)
        assert (grade.seen_gateway, grade.hints_used('gone'), grade.seen_all, len(grade.hints)) == (2, 1, 3, 3)

    def test_no_question_has_a_level(self, graded):
        grade = graded(self.TAKEN, no_hints=True)
        assert [grade._hint_levels_of(q) for q in grade.get_questions_ordered()] == [0, 0, 0]
        grade = graded(self.TAKEN)
        assert [grade._hint_levels_of(q) for q in grade.get_questions_ordered()] == [3, 1, 0]

    def test_no_list_for_the_archive(self, graded):
        assert graded(self.TAKEN, no_hints=True)._hints_for_archive() is None
        assert graded(no_hints=True)._hints_for_archive() is None
        assert len(graded(self.TAKEN)._hints_for_archive()) == 3

    def test_graded_again_the_list_of_the_archive_is_written_back(self, graded):
        """What the student took then is no choice of the lab: the list stays, and counts for
        nothing."""
        grade = graded(no_hints=True)
        recorded = [{'question': 'gateway', 'level': 1, 'at': 'T', 'title': 'Old title', 'levels': 2}]
        grade._hints, grade._archive_hints = list(recorded), list(recorded)        # as `sre re-eval` does
        assert grade._hints_for_archive() == recorded
        assert grade.hints_used('gateway') == 0 and grade.hints_used() == 0


class TestALabThatOffersTheFirstLevelsOnly:
    """`max_hint_level = N` in a lab file: no question has a level above N, no level taken above
    it counts.  The grade is told by the command that grades (`Grade0._max_hint_level`)."""

    TAKEN = [hints_log.entry('gateway', 1, 'T1'), hints_log.entry('gone', 1, 'T2'),
             hints_log.entry('gateway', 2, 'T3'), hints_log.entry('gone', 2, 'T4'),
             hints_log.entry('gateway', 3, 'T5')]

    def test_a_grade_caps_nothing_by_itself(self):
        grade = Grade0(net_scheme=SimpleNamespace(running_lab_name='x', instructor_texts=False))
        assert grade._max_hint_level is None

    def test_a_level_above_it_counts_for_nothing(self, graded):
        grade = graded(self.TAKEN, max_hint_level=1)
        assert (grade.seen_gateway, grade.seen_all) == (1, 2)
        # a question the lab has, one it does not have (any more), one nobody took a hint of, all
        assert (grade.hints_used('gateway'), grade.hints_used('gone'), grade.hints_used('never'),
                grade.hints_used()) == (1, 1, 0, 2)
        assert [e['at'] for e in grade.hints] == ['T1', 'T2'] and grade._hints_text == 'Hints taken: 2'
        # the same log in the lab that offers every level: the numbers above are the attribute's
        grade = graded(self.TAKEN)
        assert (grade.seen_gateway, grade.hints_used('gone'), grade.seen_all, len(grade.hints)) == (3, 2, 5, 5)

    def test_the_level_itself_counts(self, graded):
        grade = graded(self.TAKEN, max_hint_level=2)
        assert (grade.hints_used('gateway'), grade.hints_used('gone'), grade.hints_used()) == (2, 2, 4)
        assert [e['at'] for e in grade.hints] == ['T1', 'T2', 'T3', 'T4']

    @pytest.mark.parametrize('cap, levels', [(0, [0, 0, 0]), (1, [1, 1, 0]), (2, [2, 1, 0]), (3, [3, 1, 0]),
                                             (9, [3, 1, 0]), (None, [3, 1, 0])])
    def test_the_levels_of_a_question(self, graded, cap, levels):
        grade = graded(max_hint_level=cap)
        assert [grade._hint_levels_of(q) for q in grade.get_questions_ordered()] == levels

    def test_none_at_all(self, graded):
        grade = graded(self.TAKEN, max_hint_level=0)
        assert (grade.hints_used('gateway'), grade.hints_used('gone'), grade.hints_used()) == (0, 0, 0)
        assert grade.hints == []

    def test_the_list_for_the_archive(self, graded):
        entries = graded(self.TAKEN, max_hint_level=2)._hints_for_archive()
        assert [(e['question'], e['level'], e.get('levels')) for e in entries] == [
            ('gateway', 1, 2), ('gone', 1, None), ('gateway', 2, 2), ('gone', 2, None)]
        assert len(graded(self.TAKEN)._hints_for_archive()) == 5

    def test_graded_again_the_list_of_the_archive_is_written_back(self, graded):
        """What the student took then stays in the archive, whatever the lab offers now."""
        grade = graded(max_hint_level=1)
        recorded = [{'question': 'gateway', 'level': level, 'at': 'T', 'title': 'Old title', 'levels': 3}
                    for level in (1, 2, 3)]
        grade._hints, grade._archive_hints = list(recorded), list(recorded)        # as `sre re-eval` does
        assert grade._hints_for_archive() == recorded
        assert grade.hints_used('gateway') == 1 and grade.hints_used() == 1


# -- sre check -----------------------------------------------------------------------------------

def question(title, description):
    return SimpleNamespace(title=title, description=description)


class TestFindings:
    def test_a_lab_without_hints(self):
        assert hint_findings([question('A', 'a')]) == ([], [], (0, 0))

    def test_the_count(self):
        questions = [question('A', 'a' + hint('x') + hint('y', 2)), question('B', 'b'), question('C', hint('z'))]
        assert hint_findings(questions) == ([], [], (2, 3))

    def test_a_gap_in_the_levels(self):
        failures, notes, _count = hint_findings([question('A', 'a' + hint('x') + hint('y', 3) + hint('z', 5))])
        assert failures == ["question 'A': its hints have the level(s) 1, 3, 5; missing: 2, 4"] and notes == []
        failures, _notes, _count = hint_findings([question(tr('A', fr='B'), hint('y', 2))])
        assert failures == ["question 'A': its hints have the level(s) 2; missing: 1"]

    def test_a_hint_nobody_sees(self):
        _failures, notes, count = hint_findings([question('A' + hint('x'), 'a')], informations='I' + hint('y'))
        assert count == (0, 0) and len(notes) == 2
        # the question is named by its title without the hint
        assert notes[0] == "question 'A': a hint() in a title is shown to nobody (put it in the description)"
        assert notes[1].startswith('informations:')

    def test_languages_that_disagree(self):
        description = {'en': 'a' + hint('x') + hint('y', 2), 'fr': 'b' + hint('x')}
        failures, notes, _count = hint_findings([question('A', description)])
        assert failures == [] and "do not have the same levels in every language (en: [1, 2], fr: [1])" in notes[0]

    def test_a_text_without_hints_and_a_savable_lab(self):
        assert hint_findings([question('A', 'a')], hints_text='x')[1] == [
            "set_hints_text() in a lab without hint(): the text is shown nowhere"]
        notes = hint_findings([question('A', hint('x'))], allow_save_restore=True)[1]
        assert len(notes) == 1 and notes[0].startswith("hints with allow_save_restore = True")
        assert hint_findings([question('A', 'a')], allow_save_restore=True)[1] == []


class TestCheckCommand:
    @pytest.fixture
    def check(self, tmp_path, monkeypatch, mock_sre_args, capsys):
        monkeypatch.setattr(params, 'authorized_src_dir', [str(tmp_path)])
        mock_sre_args.state = None
        mock_sre_args.user = False

        def run(transform=lambda text: text):
            lab = tmp_path / 'lab.py'
            lab.write_text(transform(LAB.read_text()))
            mock_sre_args.path = str(lab)
            capsys.readouterr()
            try:
                action_check()
            except SystemExit as e:
                return e.code, capsys.readouterr()
            return 0, capsys.readouterr()
        return run

    def test_the_lab_of_the_tests(self, check):
        code, said = check()
        assert code == 0 and "All checks passed." in said.out
        assert "ok  hints: 3 question(s) with hints, 5 level(s) in all, with the text of the lab" in said.out
        assert "--  hints with allow_save_restore = True" in said.out

    def test_a_gap_fails(self, check):
        code, said = check(lambda text: text.replace('level=3)', 'level=4)'))
        assert code == 1 and "All checks passed." not in said.out
        assert "FAIL  question 'Gateway': its hints have the level(s) 1, 2, 4; missing: 3" in said.out
        assert "the hints of a question must have the levels 1, 2, ... without a gap" in said.err

    def test_a_lab_without_hints_hears_nothing(self, check):
        code, said = check(lambda text: text.replace('hint(tr(', 'drop(tr(').replace('self.set_hints_text', 'drop')
                           + "\n\ndef drop(text, level=1):\n    return ''\n")
        assert code == 0 and 'hints:' not in said.out and 'hint()' not in said.out
        assert 'allow_save_restore = True:' not in said.out


    NO_HINTS = "\nno_hints = True\n"

    def test_a_lab_that_ignores_its_hints(self, check):
        code, said = check(lambda text: text + self.NO_HINTS)
        assert code == 0 and "All checks passed." in said.out
        assert ("ok  no_hints: the hints of this lab are ignored (3 question(s) with hints, 5 level(s) in all): "
                "none is offered to the students and none counts in the grading") in said.out
        # neither the line of a lab that offers them nor the remark on its restored projects
        assert "ok  hints:" not in said.out and "allow_save_restore = True:" not in said.out

    def test_a_gap_in_hints_that_are_ignored_is_a_remark(self, check):
        code, said = check(lambda text: text.replace('level=3)', 'level=4)') + self.NO_HINTS)
        assert code == 0 and "All checks passed." in said.out and "FAIL" not in said.out
        assert "--  question 'Gateway': its hints have the level(s) 1, 2, 4; missing: 3" in said.out
        assert "(3 question(s) with hints, 6 level(s) in all)" in said.out

    def test_the_other_remarks_stay(self, check):
        code, said = check(lambda text: text.replace('title=tr("Remark", fr="Remarque")',
                                                     'title=tr("Remark", fr="Remarque") + hint(" T")') + self.NO_HINTS)
        assert code == 0 and "--  question 'Remark': a hint() in a title is shown to nobody" in said.out

    @pytest.mark.parametrize('written, shown', [('"False"', "'False'"), ('1', '1'), ('None', 'None')])
    def test_the_attribute_is_true_or_false(self, check, written, shown):
        code, said = check(lambda text: text + f"\nno_hints = {written}\n")
        assert code == 1 and "All checks passed." not in said.out
        assert f"FAIL  no_hints = {shown}: True or False is expected" in said.out
        assert "the no_hints attribute of the lab is not a boolean" in said.err

    def test_false_is_the_lab_as_it_was(self, check):
        code, said = check(lambda text: text + "\nno_hints = False\n")
        assert code == 0 and "ok  hints: 3 question(s) with hints, 5 level(s) in all" in said.out
        assert "no_hints" not in said.out and "--  hints with allow_save_restore = True" in said.out

    # -- the hints a project takes from the other projects of the lab of its student --------------

    TAKES = "ok  hint_transfer_period: a project of this lab takes the hints its student took in another project of the lab, "
    NO_HINT_AT_ALL = ("\n\ndef drop(text, level=1):\n    return ''\n", ('hint(tr(', 'drop(tr('),
                      ('self.set_hints_text', 'drop'))

    def test_the_period_of_the_site(self, check, monkeypatch):
        code, said = check()
        assert code == 0 and self.TAKES + "since 4 h before its own start (the '4h' of the site)" in said.out
        monkeypatch.setattr(params, 'default_hint_transfer_period', 'infinity')
        code, said = check()
        assert code == 0 and self.TAKES + "whenever they were taken (the 'infinity' of the site)" in said.out

    @pytest.mark.parametrize('written, told', [('"2d"', 'since 2 d before its own start'),
                                               ('1800', 'since 30 min before its own start'),
                                               ('"infinity"', 'whenever they were taken')])
    def test_the_period_of_the_lab(self, check, written, told):
        code, said = check(lambda text: text + f"\nhint_transfer_period = {written}\n")
        assert code == 0 and self.TAKES + told + " (set by the lab)" in said.out

    def test_a_period_of_none_is_the_one_of_the_site(self, check):
        code, said = check(lambda text: text + "\nhint_transfer_period = None\n")
        assert code == 0 and self.TAKES + "since 4 h before its own start (the '4h' of the site)" in said.out

    def test_a_lab_that_takes_none(self, check, monkeypatch):
        none = "ok  hint_transfer_period: a project of this lab takes no hint from another project of its student "
        code, said = check(lambda text: text + "\nhint_transfer_period = 0\n")
        assert code == 0 and none + "(set by the lab)" in said.out and self.TAKES not in said.out
        monkeypatch.setattr(params, 'default_hint_transfer_period', '0')
        code, said = check()
        assert code == 0 and none + "(the '0' of the site)" in said.out

    # a lab in which no hint costs anything (tests/labs/free_hints_test_lab.py; the lab of the other
    # tests counts its hints itself, with hints_used(): they cost something)
    FREE = ("ok  hint_transfer_period: the hints of this lab are free, so a project of it takes no hint from another "
            "project of its student (where they cost points, it takes them, ")

    @staticmethod
    def free(lines: str = ''):
        return lambda text: FREE_LAB.read_text() + f"\n{lines}\n"

    def test_a_lab_whose_hints_are_free(self, check, monkeypatch):
        code, said = check(self.free())
        assert code == 0 and "All checks passed." in said.out
        assert "ok  hints: 2 question(s) with hints, 4 level(s) in all" in said.out
        assert self.FREE + "since 4 h before its own start; the '4h' of the site)" in said.out
        assert self.TAKES not in said.out
        code, said = check(self.free('hint_transfer_period = "infinity"'))
        assert code == 0 and self.FREE + "whenever they were taken; set by the lab)" in said.out
        # letters in the self-evaluations, a text about the hints, penalties that no element takes: free
        for lines in ('no_mark_on_self_grade = True', 'HINTS_TEXT = "They help."', 'LINKED = "gateway"'):
            code, said = check(self.free(lines))
            assert code == 0 and self.FREE in said.out and self.TAKES not in said.out, lines

    @pytest.mark.parametrize('lines', ['LINKED = "gateway"\nhint_penalties = ["20%", "30%"]',
                                       'hint_penalties = ["20%"]\nhint_penalties_by_order = True',
                                       'LINKED = "gateway"\nOWN_PENALTIES = [1, 2]',
                                       'LINKED = "gateway"\nhint_penalties = {"exo": ["20%"]}',
                                       'LINKED = "gateway"\nhint_penalties = ["20%"]\nno_mark_on_self_grade = True'])
    def test_the_same_lab_once_a_hint_costs_points(self, check, lines):
        code, said = check(self.free(lines))
        assert code == 0 and self.TAKES + "since 4 h before its own start (the '4h' of the site)" in said.out
        assert self.FREE not in said.out

    def test_a_free_lab_whose_period_is_none(self, check):
        """The period says more: no project of the lab takes a hint, free or not."""
        code, said = check(self.free('hint_transfer_period = 0'))
        assert code == 0 and self.FREE not in said.out
        assert ("ok  hint_transfer_period: a project of this lab takes no hint from another project of its student "
                "(set by the lab)") in said.out

    def test_a_free_lab_is_drawn_again_all_the_same(self, check):
        """The same file may cost points under another name (the attributes a directory gives its
        labs): its hints must be found there, so a hash that changes with the draw is told."""
        code, said = check(lambda text: self.drawn(FREE_LAB.read_text()) + self.COUNTED)
        assert code == 0 and self.FREE in said.out and self.LOST in said.out

    @pytest.mark.parametrize('written, shown', [('"four hours"', "'four hours'"), ('True', 'True'), ('-5', '-5')])
    def test_a_period_that_cannot_be_read_fails(self, check, written, shown):
        code, said = check(lambda text: text + f"\nhint_transfer_period = {written}\n")
        assert code == 1 and "All checks passed." not in said.out
        assert (f"FAIL  hint_transfer_period = {shown} of the lab: a number of seconds, \"90s\", \"30m\", \"4h\", "
                f"\"2d\" or \"infinity\" is expected") in said.out
        assert "the period of the hints taken from another project of the lab cannot be read" in said.err

    def test_the_period_of_a_site_that_cannot_be_read_fails(self, check, monkeypatch):
        monkeypatch.setattr(params, 'default_hint_transfer_period', 'soon')
        code, said = check()
        assert code == 1 and "FAIL  default_hint_transfer_period = 'soon' of the parameters: " in said.out

    def test_a_period_in_a_lab_without_hints(self, check):
        tail, *swaps = self.NO_HINT_AT_ALL

        def without(text):
            for old, new in swaps:
                text = text.replace(old, new)
            return text + tail
        code, said = check(lambda text: without(text) + "\nhint_transfer_period = '1h'\n")
        assert code == 0 and "All checks passed." in said.out
        assert "--  hint_transfer_period in a lab without hint(): there is no hint to take from another project" in said.out
        assert "ok  hint_transfer_period" not in said.out
        # and nothing of it when the lab does not set it: the check of before
        code, said = check(without)
        assert code == 0 and 'hint_transfer_period' not in said.out

    def test_a_period_in_a_lab_that_ignores_its_hints(self, check):
        code, said = check(lambda text: text + self.NO_HINTS + "\nhint_transfer_period = '1h'\n")
        assert code == 0 and "ok  hint_transfer_period" not in said.out
        assert ("--  hint_transfer_period in a lab that ignores its hints (no_hints = True): none is taken from "
                "another project") in said.out
        code, said = check(lambda text: text + self.NO_HINTS)
        assert code == 0 and 'hint_transfer_period' not in said.out

    # a lab whose first question has no fixed hash and a title that follows the data drawn
    COUNTED = "\nimport itertools\nDRAWN = itertools.count(1)\n"

    @staticmethod
    def drawn(text: str) -> str:
        return (text.replace('return cls(value=42)', 'return cls(value=next(DRAWN))')
                .replace('title=tr("Gateway", fr="Passerelle")', 'title=tr("Gateway {v}").format(v=data.value)')
                .replace('hash="gateway")', ')'))

    LOST = ("--  question 'Gateway 1': its hash changes with the data drawn, so its hints are not taken from another "
            "project of the lab (give it a fixed hash: hash=)")

    def test_a_question_whose_hash_changes_with_the_data_drawn(self, check):
        code, said = check(lambda text: self.drawn(text) + self.COUNTED)
        assert code == 0 and "All checks passed." in said.out
        assert self.LOST in said.out
        assert said.out.count('its hash changes with the data drawn') == 1      # the other questions are fixed
        assert said.out.index(self.LOST) < said.out.index("All checks passed.")

    def test_fixed_hashes_get_no_remark(self, check):
        code, said = check(lambda text: text.replace('return cls(value=42)', 'return cls(value=next(DRAWN))')
                           + self.COUNTED)
        assert code == 0 and 'changes with the data drawn' not in said.out and 'a second time' not in said.out

    def test_the_second_draw_is_read_in_the_language_of_the_lab(self, check):
        """A question without a fixed hash, whose text is the same at every draw, in a lab whose
        language is not English: its hash is made of the text of that language both times."""
        code, said = check(lambda text: text.replace('hash="gateway")', ')') + "\ndefault_language = 'fr'\n")
        assert code == 0 and "ok  hint_transfer_period" in said.out
        assert 'changes with the data drawn' not in said.out and 'a second time' not in said.out

    def test_a_question_without_hints_may_change(self, check):
        """Only the hints are looked for in another project."""
        code, said = check(lambda text: text.replace('return cls(value=42)', 'return cls(value=next(DRAWN))')
                           .replace('title=tr("Remark", fr="Remarque")', 'title=tr("Remark {v}").format(v=data.value)')
                           .replace('hash="remark")', ')') + self.COUNTED)
        assert code == 0 and 'changes with the data drawn' not in said.out

    def test_a_lab_that_takes_none_is_not_drawn_again(self, check):
        code, said = check(lambda text: self.drawn(text) + self.COUNTED + "\nhint_transfer_period = 0\n")
        assert code == 0 and 'changes with the data drawn' not in said.out
        code, said = check(lambda text: self.drawn(text) + self.COUNTED + self.NO_HINTS)
        assert code == 0 and 'changes with the data drawn' not in said.out

    def test_a_lab_that_cannot_be_built_a_second_time(self, check):
        once = "\nimport itertools\nDRAWN = iter([1])\n"
        code, said = check(lambda text: self.drawn(text) + once)
        assert code == 0 and "All checks passed." in said.out
        assert ("--  the lab could not be built a second time (StopIteration: ): whether the hash of a question with "
                "hints changes with the data drawn was not looked at") in said.out

    def test_nothing_to_ignore(self, check):
        code, said = check(lambda text: text.replace('hint(tr(', 'drop(tr(').replace('self.set_hints_text', 'drop')
                           + "\n\ndef drop(text, level=1):\n    return ''\n" + self.NO_HINTS)
        assert code == 0 and "All checks passed." in said.out
        assert "--  no_hints = True in a lab without hint(): there is nothing to ignore" in said.out
        assert "ok  no_hints" not in said.out
